"""STS（ロールの引き受け）を、手元でまねる（簡易版。AWS には接続しない）。

ロールを引き受けるには、次の両方で許されている必要がある。
- 引き受ける側（呼び出し元のセッション）の権限：sim/iam.py の評価（L5〜L2）
- 引き受けられる側のロールの信頼ポリシー

SourceIdentity（指示した人の名前）のきまり
- 一度付けたら変えられない。ロールを連鎖しても、そのまま引き継がれる
- 付ける（引き継ぐ）ときは、両方で sts:SetSourceIdentity も許されている必要がある

本物と違うところ（まねていないもの）
- 信頼ポリシーの Principal は、アカウント（:root）とロールの ARN だけ。
  :root のときと同じく、引き受ける側の権限も必ず要るものとして扱う
  （本物では、信頼ポリシーがロールの ARN を直接書いていれば、同じアカウントなら引き受ける側の権限は要らない）
- セッションの有効期間（連鎖したら最長1時間、など）
- セッションタグの引き継ぎ（transitive）。タグは、渡したセッションにだけ付く
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from sim.iam import Decision, Layer, Reason, Request, UnsupportedPolicy, evaluate
from sim.store import ACCOUNT_ID, PolicyStore, Role
from sim.trail import Trail, denied_message

TRUST = "信頼ポリシー"
STS_RULE = "STS のきまり"

# Identity Center の権限セット AgentOperator から作られる、人のロール
OPERATOR_ROLE = "AWSReservedSSO_AgentOperator_0123456789abcdef"

# SourceIdentity とセッション名に使える文字（AWS と同じ：2〜64文字）
_NAME = re.compile(r"[\w+=,.@-]{2,64}")


class AccessDenied(Exception):
    """拒否された。どの操作が、どの層で止まったか。"""

    def __init__(self, action: str, resource: str, reasons: Sequence[Reason]):
        self.action = action
        self.resource = resource
        self.reasons = tuple(reasons)
        super().__init__(f"{action} を拒否（{resource}）：" + "、".join(str(r) for r in self.reasons))


@dataclass(frozen=True)
class Session:
    """ロールを引き受けて得た、一時的な認証情報（のつもり）。"""

    role: Role
    name: str  # セッション名。オーケストレーターはタスク ID を入れる
    source_identity: str | None = None
    tags: Mapping[str, str] = field(default_factory=dict)
    session_policy: dict | None = None

    @property
    def arn(self) -> str:
        return f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/{self.role.name}/{self.name}"

    def context(self) -> dict[str, str]:
        """このセッションで API を呼ぶときの条件キー。"""
        ctx = {"aws:PrincipalArn": self.role.arn, "aws:PrincipalAccount": ACCOUNT_ID}
        if self.source_identity is not None:
            ctx["aws:SourceIdentity"] = self.source_identity
        for key, value in self.tags.items():
            ctx[f"aws:PrincipalTag/{key}"] = value
        return ctx


class Sts:
    def __init__(
        self,
        store: PolicyStore | None = None,
        *,
        attached: Mapping[str, Sequence[dict]] | None = None,
        scps: Sequence[dict] | None = None,
        trail: Trail | None = None,
    ):
        """attached：ロール名ごとに、追加で付けたポリシー。scps：組織の SCP（None なら組織なし）。
        trail：渡せば、AssumeRole を記録する（許可も拒否も）。"""
        self.store = store or PolicyStore()
        self.attached = dict(attached or {})
        self.scps = scps
        self.trail = trail

    def sign_in(self, username: str) -> Session:
        """人が Identity Center でサインインする。属性 username が、セッションタグとして付く。"""
        _check_name("username", username)
        return Session(self.store.role(OPERATOR_ROLE), username, tags={"username": username})

    def authorize(self, session: Session, action: str, resource: str, extra: Mapping[str, str] | None = None) -> Decision:
        """session で action を呼んだら許されるか（IAM の評価）。"""
        layers = self.store.layers_for(
            session.role.name,
            attached=self.attached.get(session.role.name, ()),
            session_policy=session.session_policy,
            scps=self.scps,
        )
        return evaluate(Request(action, resource, {**session.context(), **(extra or {})}), layers)

    def assume_role(
        self,
        caller: Session,
        role_name: str,
        session_name: str,
        *,
        source_identity: str | None = None,
        tags: Mapping[str, str] | None = None,
        session_policy: dict | None = None,
    ) -> Session:
        """caller が role_name を引き受ける。許されなければ AccessDenied。trail があれば記録する。"""
        target = self.store.role(role_name)
        _check_name("セッション名", session_name)
        if source_identity is not None:
            _check_name("SourceIdentity", source_identity)
        params = {"roleArn": target.arn, "roleSessionName": session_name}
        if source_identity is not None:
            params["sourceIdentity"] = source_identity
        try:
            session = self._assume(caller, target, session_name, source_identity, tags, session_policy)
        except AccessDenied as denied:
            if self.trail is not None:
                self.trail.record(
                    caller, "sts", "AssumeRole", params,
                    error_code="AccessDenied",
                    error_message=denied_message(caller.arn, denied.action, denied.resource, denied.reasons),
                    stopped_by=denied.reasons,
                )
            raise
        if self.trail is not None:
            response = {"assumedRoleUser": {"arn": session.arn}}
            if session.source_identity is not None:
                response["sourceIdentity"] = session.source_identity
            self.trail.record(caller, "sts", "AssumeRole", params, response_elements=response)
        return session

    def _assume(
        self,
        caller: Session,
        target: Role,
        session_name: str,
        source_identity: str | None,
        tags: Mapping[str, str] | None,
        session_policy: dict | None,
    ) -> Session:
        if target.trust is None:
            raise AccessDenied("sts:AssumeRole", target.arn, [Reason(TRUST, "信頼ポリシーがない")])
        if caller.source_identity is not None and source_identity not in (None, caller.source_identity):
            raise AccessDenied("sts:AssumeRole", target.arn, [Reason(STS_RULE, "SourceIdentity は一度付けたら変えられない")])

        new_source_identity = caller.source_identity or source_identity
        request = {"sts:RoleSessionName": session_name}
        if new_source_identity is not None:
            request["sts:SourceIdentity"] = new_source_identity

        actions = ["sts:AssumeRole"]
        if new_source_identity is not None:
            actions.append("sts:SetSourceIdentity")
        if tags:
            actions.append("sts:TagSession")
        for action in actions:
            reasons = self.authorize(caller, action, target.arn, request).reasons
            reasons += self._trust(target, caller, action, request).reasons
            if reasons:
                raise AccessDenied(action, target.arn, reasons)

        return Session(target, session_name, new_source_identity, dict(tags or {}), session_policy)

    def _trust(self, target: Role, caller: Session, action: str, request: Mapping[str, str]) -> Decision:
        """信頼ポリシーの評価。Principal が caller に当たる文だけを、ふつうの文として評価する。"""
        statements = []
        for statement in _as_list(target.trust.get("Statement", [])):
            if not _principal_matches(statement.get("Principal"), caller):
                continue
            rest = {k: v for k, v in statement.items() if k != "Principal"}
            statements.append({**rest, "Resource": target.arn})
        layer = Layer(TRUST, [{"Version": "2012-10-17", "Statement": statements}])
        return evaluate(Request(action, target.arn, {**caller.context(), **request}), [layer])


def _principal_matches(principal, caller: Session) -> bool:
    if not isinstance(principal, dict) or set(principal) != {"AWS"}:
        raise UnsupportedPolicy(f"信頼ポリシーの Principal は {{'AWS': ...}} だけまねる：{principal}")
    for p in _as_list(principal["AWS"]):
        if p in (f"arn:aws:iam::{ACCOUNT_ID}:root", ACCOUNT_ID):
            return True  # アカウントの中の誰でも（条件と、引き受ける側の権限で絞る）
        if p == caller.role.arn:
            return True
    return False


def _check_name(what: str, value: str) -> None:
    if not _NAME.fullmatch(value):
        raise ValueError(f"{what} に使えない値：{value!r}（2〜64文字の英数字と +=,.@-_）")


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]
