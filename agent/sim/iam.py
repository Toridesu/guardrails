"""IAM の評価を、手元でまねる（簡易版。AWS には接続しない）。

AWS の評価の順番を、P3 で使う範囲だけまねる。
1. どの層にでも、当てはまる Deny があれば拒否する（明示的な拒否）
2. なければ、渡されたすべての層に当てはまる Allow があるときだけ許す。
   Allow のない層が1つでもあれば拒否する（許可なし。暗黙の拒否ともいう）

層の名前は、P3 の設計の「権限の5つの層」に合わせる。L1（ツール）は IAM の外なので、ここにはない。

本物と違うところ（まねていないもの）
- リソースポリシーによる許可（同じアカウントなら、リソースポリシーだけで許される場合がある）
- 値を複数持つ条件キー（ForAnyValue、ForAllValues）
- Principal（信頼ポリシーの判定は、STS をまねる段階で足す）
知らない欄や演算子が出てきたら、黙って間違えないように UnsupportedPolicy で止める。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Mapping, Sequence

L2 = "L2 セッションポリシー"
L3 = "L3 ロールの権限"
L4 = "L4 Permissions Boundary"
L5 = "L5 SCP"

EXPLICIT = "明示的な拒否"
IMPLICIT = "許可なし"

KNOWN_FIELDS = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}


class UnsupportedPolicy(ValueError):
    """まねていない書き方が出てきた。"""


@dataclass(frozen=True)
class Request:
    """1回の API 呼び出し。context は条件キーとその値（例 aws:SourceIdentity）。"""

    action: str
    resource: str
    context: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Layer:
    """1つの層と、その層のポリシー文書。"""

    name: str
    documents: Sequence[dict]


@dataclass(frozen=True)
class Reason:
    """拒否の理由。どの層が、どう止めたか。"""

    layer: str
    kind: str  # EXPLICIT か IMPLICIT
    sid: str | None = None

    def __str__(self) -> str:
        return f"{self.layer}：{self.kind}" + (f"（{self.sid}）" if self.sid else "")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reasons: tuple[Reason, ...] = ()

    def stopped_by(self) -> list[str]:
        """止めた層の名前（重複なし、L5 → L2 の順）。"""
        return sorted({r.layer for r in self.reasons}, reverse=True)


def evaluate(request: Request, layers: Sequence[Layer]) -> Decision:
    """request を、layers のすべてで評価する。"""
    if not layers:
        raise ValueError("層が1つもない（少なくとも L3 ロールの権限が要る）")
    context = {k.lower(): v for k, v in request.context.items()}
    explicit: list[Reason] = []
    implicit: list[Reason] = []
    for layer in layers:
        allowed_here = False
        for document in layer.documents:
            for statement in _as_list(document.get("Statement", [])):
                if not _matches(statement, request.action, request.resource, context):
                    continue
                if statement["Effect"] == "Deny":
                    explicit.append(Reason(layer.name, EXPLICIT, statement.get("Sid")))
                else:
                    allowed_here = True
        if not allowed_here:
            implicit.append(Reason(layer.name, IMPLICIT))
    reasons = tuple(explicit + implicit)
    return Decision(allowed=not reasons, reasons=reasons)


# ---- 文が当てはまるか ----


def _matches(statement: dict, action: str, resource: str, context: Mapping[str, str]) -> bool:
    unknown = set(statement) - KNOWN_FIELDS
    if unknown:
        raise UnsupportedPolicy(f"{statement.get('Sid')}: まねていない欄 {sorted(unknown)}")
    if statement.get("Effect") not in ("Allow", "Deny"):
        raise UnsupportedPolicy(f"{statement.get('Sid')}: Effect は Allow か Deny")
    for a, b in (("Action", "NotAction"), ("Resource", "NotResource")):
        if (a in statement) == (b in statement):
            raise UnsupportedPolicy(f"{statement.get('Sid')}: {a} と {b} は、どちらか1つだけ書く")

    # 操作の名前は、大文字と小文字を区別しない
    patterns = _as_list(statement.get("Action", statement.get("NotAction")))
    hit = any(_wildcard(p.lower(), action.lower()) for p in patterns)
    if hit == ("NotAction" in statement):
        return False

    # リソースの ARN は区別する。${...} は条件キーの値で置き換える（値がなければ当たらない）
    patterns = [_resolve(p, context) for p in _as_list(statement.get("Resource", statement.get("NotResource")))]
    hit = any(p is not None and _wildcard(p, resource) for p in patterns)
    if hit == ("NotResource" in statement):
        return False

    return _condition_holds(statement.get("Condition", {}), context)


def _condition_holds(condition: dict, context: Mapping[str, str]) -> bool:
    """演算子も、キーも、すべて満たすときだけ真。"""
    for operator, pairs in condition.items():
        if ":" in operator:  # ForAnyValue:StringEquals など
            raise UnsupportedPolicy(f"まねていない演算子 {operator}")
        if_exists = operator.endswith("IfExists")
        base = operator.removesuffix("IfExists")
        if base != "Null" and base not in _OPERATORS:
            raise UnsupportedPolicy(f"まねていない演算子 {operator}")
        for key, expected in pairs.items():
            if not _check(base, if_exists, key, _as_list(expected), context):
                return False
    return True


def _check(base: str, if_exists: bool, key: str, expected: list, context: Mapping[str, str]) -> bool:
    actual = context.get(key.lower())
    if base == "Null":
        # "true"：キーがない、"false"：キーがある
        return (actual is None) == (str(expected[0]).lower() == "true")
    negated = "Not" in base
    if actual is None:
        # キーがないとき、否定の演算子と IfExists は真、それ以外は偽
        return negated or if_exists
    values = [v for v in (_resolve(str(e), context) for e in expected) if v is not None]
    hit = any(_OPERATORS[base](actual, v) for v in values)
    return not hit if negated else hit


# ---- 比べ方 ----


def _wildcard(pattern: str, value: str) -> bool:
    """* は0文字以上、? は1文字。ほかの文字はそのまま比べる。"""
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, value, re.DOTALL) is not None


def _arn_like(actual: str, pattern: str) -> bool:
    """ARN は、コロンで区切った6つの部分ごとに比べる（ワイルドカードは部分をまたがない）。"""
    a, p = actual.split(":", 5), pattern.split(":", 5)
    return len(a) == len(p) == 6 and all(_wildcard(pp, aa) for aa, pp in zip(a, p))


_OPERATORS: dict[str, Callable[[str, str], bool]] = {
    "StringEquals": lambda a, v: a == v,
    "StringNotEquals": lambda a, v: a == v,
    "StringLike": lambda a, v: _wildcard(v, a),
    "StringNotLike": lambda a, v: _wildcard(v, a),
    "ArnEquals": _arn_like,  # AWS では ArnEquals もワイルドカードを使える
    "ArnNotEquals": _arn_like,
    "ArnLike": _arn_like,
    "ArnNotLike": _arn_like,
    "Bool": lambda a, v: str(a).lower() == str(v).lower(),
}

_VARIABLE = re.compile(r"\$\{([^}]+)\}")


def _resolve(value: str, context: Mapping[str, str]) -> str | None:
    """ポリシー変数（${aws:PrincipalTag/username} など）を置き換える。値がなければ None。"""
    missing = False

    def substitute(m: re.Match) -> str:
        nonlocal missing
        found = context.get(m.group(1).lower())
        if found is None:
            missing = True
            return ""
        return found

    resolved = _VARIABLE.sub(substitute, value)
    return None if missing else resolved


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]
