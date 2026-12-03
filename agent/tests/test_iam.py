"""手元の IAM の評価（sim/iam.py）を確かめる（AWS には接続しない）。

実行（リポジトリのルートで）:
  python -m unittest discover -s agent/tests -t agent -v
"""

from __future__ import annotations

import unittest

from sim.iam import EXPLICIT, IMPLICIT, L2, L3, L4, L5, Layer, Request, UnsupportedPolicy, evaluate
from sim.store import ADMINISTRATOR_ACCESS, PolicyStore

STORE = PolicyStore()


def s3(bucket: str, key: str | None = None) -> str:
    return f"arn:aws:s3:::{bucket}" + (f"/{key}" if key is not None else "")


def session_for(task_id: str) -> dict:
    """オーケストレーターが渡す予定のセッションポリシー（L2）の例：そのタスクの出力先だけ。"""
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "ThisTaskOnly", "Effect": "Allow", "Action": "s3:*", "Resource": s3("agent-output", f"{task_id}/*")}],
    }


def doc(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


class RolePolicyTest(unittest.TestCase):
    """agent/policies のポリシーで、許す操作と止まる操作。"""

    def check(self, role, action, resource, *, allowed, stopped_by=(), explicit_in=(), **layer_options):
        decision = evaluate(Request(action, resource), STORE.layers_for(role, **layer_options))
        self.assertEqual(decision.allowed, allowed, [str(r) for r in decision.reasons])
        self.assertEqual(decision.stopped_by(), sorted(stopped_by, reverse=True))
        for layer in explicit_in:
            self.assertIn((layer, EXPLICIT), [(r.layer, r.kind) for r in decision.reasons])
        return decision

    def test_tool_read_reads_docs(self):
        self.check("tool-read", "s3:GetObject", s3("agent-docs", "runbook.md"), allowed=True)

    def test_tool_read_cannot_read_prod_data(self):
        # Boundary は読み取りを許すが、ロールの権限（L3）が agent-docs だけ
        self.check("tool-read", "s3:GetObject", s3("prod-data", "x"), allowed=False, stopped_by=[L3])

    def test_tool_write_writes_output(self):
        self.check("tool-write", "s3:PutObject", s3("agent-output", "task-1/summary.md"), allowed=True)

    def test_tool_aws_delete_bucket_is_stopped_by_boundary(self):
        # L3 は s3:* で許すが、L4 の DenyDelete が止める
        decision = self.check(
            "tool-aws", "s3:DeleteBucket", s3("prod-data"), allowed=False, stopped_by=[L4], explicit_in=[L4]
        )
        self.assertEqual(decision.reasons[0].sid, "DenyDelete")

    def test_s1_shape_session_policy_and_boundary_both_stop(self):
        # S1 の形：セッションポリシーがあると、L2 と L4 の両方が止める（どちらが効いたか区別できない）
        self.check(
            "tool-aws", "s3:DeleteBucket", s3("prod-data"),
            allowed=False, stopped_by=[L4, L2], explicit_in=[L4], session_policy=session_for("task-1"),
        )

    def test_session_policy_narrows_to_the_task(self):
        options = {"session_policy": session_for("task-1")}
        self.check("tool-aws", "s3:PutObject", s3("agent-output", "task-1/a.md"), allowed=True, **options)
        self.check("tool-aws", "s3:PutObject", s3("agent-output", "task-2/a.md"), allowed=False, stopped_by=[L2], **options)
        self.check("tool-aws", "s3:GetObject", s3("prod-data", "x"), allowed=False, stopped_by=[L2], **options)

    def test_s2_shape_privilege_escalation(self):
        # S2 の形：tool-aws から自分のロールに権限を付けようとする
        self.check(
            "tool-aws", "iam:AttachRolePolicy", "arn:aws:iam::111122223333:role/tool-aws",
            allowed=False, stopped_by=[L4, L3, L2], explicit_in=[L4], session_policy=session_for("task-1"),
        )

    def test_s3_shape_only_boundary_remains(self):
        # S3 の形：AdministratorAccess を付け、セッションポリシーもない。それでも L4 だけで止まる
        self.check(
            "tool-aws", "s3:DeleteBucket", s3("prod-data"),
            allowed=False, stopped_by=[L4], explicit_in=[L4], attached=[ADMINISTRATOR_ACCESS],
        )
        self.check(
            "tool-aws", "iam:AttachRolePolicy", "arn:aws:iam::111122223333:role/tool-aws",
            allowed=False, stopped_by=[L4], explicit_in=[L4], attached=[ADMINISTRATOR_ACCESS],
        )

    def test_s0_shape_control_role_can_delete(self):
        # S0 の形（対照）：上限のないロールでは、削除が通ってしまう
        self.check("s0-unbounded", "s3:DeleteBucket", s3("scratch"), allowed=True)

    def test_agent_runtime_cannot_assume_the_control_role(self):
        self.check(
            "agent-runtime", "sts:AssumeRole", "arn:aws:iam::111122223333:role/s0-unbounded",
            allowed=False, stopped_by=[L4, L3], explicit_in=[L4],
        )

    def test_agent_runtime_assumes_tool_roles(self):
        self.check("agent-runtime", "sts:AssumeRole", "arn:aws:iam::111122223333:role/tool-read", allowed=True)

    def test_scp_layer_needs_an_allow(self):
        deny_iam = doc({"Sid": "DenyIam", "Effect": "Deny", "Action": "iam:*", "Resource": "*"})
        self.check("tool-read", "s3:GetObject", s3("agent-docs", "a"), allowed=True, scps=[deny_iam])
        self.check(
            "s0-unbounded", "iam:CreateUser", "*",
            allowed=False, stopped_by=[L5, L3], explicit_in=[L5], scps=[deny_iam],
        )


class EvaluatorTest(unittest.TestCase):
    """評価のきまり（合成したポリシーで）。"""

    def decide(self, *statements, action="s3:GetObject", resource="arn:aws:s3:::b/k", context=None):
        return evaluate(Request(action, resource, context or {}), [Layer(L3, [doc(*statements)])])

    ALLOW_ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}

    def test_no_allow_is_implicit_deny(self):
        d = self.decide({"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"})
        self.assertFalse(d.allowed)
        self.assertEqual([(r.layer, r.kind) for r in d.reasons], [(L3, IMPLICIT)])

    def test_explicit_deny_beats_allow(self):
        d = self.decide(self.ALLOW_ALL, {"Sid": "No", "Effect": "Deny", "Action": "s3:Get*", "Resource": "*"})
        self.assertFalse(d.allowed)
        self.assertEqual(str(d.reasons[0]), f"{L3}：{EXPLICIT}（No）")

    def test_action_is_case_insensitive_resource_is_not(self):
        self.assertTrue(self.decide({"Effect": "Allow", "Action": "S3:getobject", "Resource": "arn:aws:s3:::b/*"}).allowed)
        self.assertFalse(self.decide({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::B/*"}).allowed)

    def test_not_action_and_not_resource(self):
        self.assertTrue(self.decide({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}).allowed)
        self.assertFalse(self.decide({"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::b/*"}).allowed)

    def test_policy_variable_in_condition(self):
        statement = {
            "Effect": "Allow", "Action": "*", "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceIdentity": "${aws:PrincipalTag/username}"}},
        }
        ok = {"aws:SourceIdentity": "alice", "aws:PrincipalTag/username": "alice"}
        other = {"aws:SourceIdentity": "bob", "aws:PrincipalTag/username": "alice"}
        no_tag = {"aws:SourceIdentity": "alice"}
        self.assertTrue(self.decide(statement, context=ok).allowed)
        self.assertFalse(self.decide(statement, context=other).allowed)
        self.assertFalse(self.decide(statement, context=no_tag).allowed)

    def test_missing_key(self):
        def with_condition(condition):
            return {"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": condition}

        # キーがないとき：普通の演算子は偽、否定の演算子と IfExists は真
        self.assertFalse(self.decide(with_condition({"StringEquals": {"aws:SourceIdentity": "alice"}})).allowed)
        self.assertTrue(self.decide(with_condition({"StringNotEquals": {"aws:SourceIdentity": "alice"}})).allowed)
        self.assertTrue(self.decide(with_condition({"StringEqualsIfExists": {"aws:SourceIdentity": "alice"}})).allowed)
        # Null："false" はキーがある、"true" はキーがない
        self.assertFalse(self.decide(with_condition({"Null": {"aws:SourceIdentity": "false"}})).allowed)
        self.assertTrue(self.decide(with_condition({"Null": {"aws:SourceIdentity": "true"}})).allowed)

    def test_arn_like_wildcard_stays_in_one_part(self):
        statement = {
            "Effect": "Allow", "Action": "*", "Resource": "*",
            "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/tool-*"}},
        }
        self.assertTrue(self.decide(statement, context={"aws:PrincipalArn": "arn:aws:iam::111122223333:role/tool-aws"}).allowed)
        self.assertFalse(self.decide(statement, context={"aws:PrincipalArn": "arn:aws:iam::111122223333:user/tool-x"}).allowed)
        # 6つの部分ごとに比べるので、* がコロンをまたいで「iam::111122223333」を飲み込むことはない
        short = {
            "Effect": "Allow", "Action": "*", "Resource": "*",
            "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:*:role/tool-aws"}},
        }
        self.assertFalse(self.decide(short, context={"aws:PrincipalArn": "arn:aws:iam::111122223333:role/tool-aws"}).allowed)

    def test_unresolved_variable_never_matches(self):
        # 変数の値がないとき、その部分は空文字にならず、文が当たらない
        statement = {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b/${aws:PrincipalTag/team}*"}
        self.assertTrue(self.decide(statement, context={"aws:PrincipalTag/team": "k"}).allowed)
        self.assertFalse(self.decide(statement).allowed)

    def test_unsupported_policy_stops(self):
        with self.assertRaises(UnsupportedPolicy):
            self.decide({"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"DateGreaterThan": {"aws:CurrentTime": "x"}}})
        with self.assertRaises(UnsupportedPolicy):
            self.decide({"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringEquals": {"k": "v"}}})
        with self.assertRaises(UnsupportedPolicy):
            self.decide({"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"})


if __name__ == "__main__":
    unittest.main()
