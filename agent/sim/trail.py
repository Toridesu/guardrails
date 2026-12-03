"""CloudTrail（操作の記録）を、手元でまねる（簡易版。AWS には接続しない）。

1件の記録は、CloudTrail の形の一部だけをまねる。
- userIdentity.arn：操作したセッション（assumed-role/<ロール>/<セッション名>）
- userIdentity.sessionContext.sourceIdentity：指示した人（SourceIdentity があるときだけ）
- errorCode、errorMessage：拒否や失敗のとき
  errorMessage は、AWS の拒否メッセージと同じ言い方で、止めた層の1つを書く
  （例 "... with an explicit deny in a permissions boundary"）
- additionalEventData.stoppedBy：止めたすべての層（手元で足したもの。本物にはない）
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Mapping, Sequence

from sim.iam import EXPLICIT, IMPLICIT, L2, L3, L4, L5, Reason
from sim.store import ACCOUNT_ID, REGION

if TYPE_CHECKING:
    from sim.sts import Session

# AWS の拒否メッセージの言い方（どの種類のポリシーで止まったか）
_PHRASES = {
    (L5, EXPLICIT): "with an explicit deny in a service control policy",
    (L5, IMPLICIT): "because no service control policy allows the {action} action",
    (L4, EXPLICIT): "with an explicit deny in a permissions boundary",
    (L4, IMPLICIT): "because no permissions boundary allows the {action} action",
    (L3, EXPLICIT): "with an explicit deny in an identity-based policy",
    (L3, IMPLICIT): "because no identity-based policy allows the {action} action",
    (L2, EXPLICIT): "with an explicit deny in a session policy",
    (L2, IMPLICIT): "because no session policy allows the {action} action",
}


def denied_message(principal_arn: str, action: str, resource: str, reasons: Sequence[Reason]) -> str:
    """AWS と同じ言い方の拒否メッセージ。理由は1つだけ書く（明示的な拒否を優先）。"""
    message = f"User: {principal_arn} is not authorized to perform: {action} on resource: {resource}"
    primary = next((r for r in reasons if r.kind == EXPLICIT), reasons[0] if reasons else None)
    phrase = _PHRASES.get((primary.layer, primary.kind)) if primary else None
    return f"{message} {phrase.format(action=action)}" if phrase else message


class Trail:
    def __init__(self, clock: Callable[[], datetime] | None = None):
        self.events: list[dict] = []
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def record(
        self,
        session: "Session",
        service: str,
        event_name: str,
        request_parameters: Mapping[str, str],
        *,
        response_elements: Mapping | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        stopped_by: Sequence[Reason] = (),
    ) -> dict:
        context: dict = {
            "sessionIssuer": {"type": "Role", "arn": session.role.arn, "userName": session.role.name},
        }
        if session.source_identity is not None:
            context["sourceIdentity"] = session.source_identity
        event: dict = {
            "eventVersion": "1.10",
            "eventTime": self._clock().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": f"{service}.amazonaws.com",
            "eventName": event_name,
            "awsRegion": REGION,
            "userIdentity": {
                "type": "AssumedRole",
                "arn": session.arn,
                "accountId": ACCOUNT_ID,
                "sessionContext": context,
            },
            "requestParameters": dict(request_parameters),
        }
        if response_elements is not None:
            event["responseElements"] = dict(response_elements)
        if error_code is not None:
            event["errorCode"] = error_code
            event["errorMessage"] = error_message or error_code
        if stopped_by:
            event["additionalEventData"] = {"stoppedBy": [str(r) for r in stopped_by]}
        self.events.append(event)
        return event

    def by_source_identity(self, name: str) -> list[dict]:
        """その人の指示でされた操作（userIdentity.sessionContext.sourceIdentity が name のもの）。"""
        return [e for e in self.events if e["userIdentity"]["sessionContext"].get("sourceIdentity") == name]

    def denied(self) -> list[dict]:
        return [e for e in self.events if e.get("errorCode") == "AccessDenied"]

    def save(self, path: Path) -> None:
        """CloudTrail のログファイルと同じ形（{"Records": [...]}）で書き出す。"""
        path.write_text(json.dumps({"Records": self.events}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
