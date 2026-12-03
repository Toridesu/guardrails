"""手元の STS（sim/sts.py）を確かめる（AWS には接続しない）。

実行（リポジトリのルートで）:
  python -m unittest discover -s agent/tests -t agent -v
"""

from __future__ import annotations

import copy
import unittest
from dataclasses import replace

from sim.iam import EXPLICIT, L2, L3, L4
from sim.sts import STS_RULE, TRUST, AccessDenied, Sts
from sim.store import ACCOUNT_ID, PolicyStore


def role_arn(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT_ID}:role/{name}"


def task_session_policy(task_id: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "ThisTaskOnly", "Effect": "Allow", "Action": "s3:*", "Resource": f"arn:aws:s3:::agent-output/{task_id}/*"}],
    }


class StsTest(unittest.TestCase):
    def setUp(self):
        self.sts = Sts()
        self.alice = self.sts.sign_in("alice")

    def runtime(self):
        return self.sts.assume_role(self.alice, "agent-runtime", "task-1", source_identity="alice")

    def assert_denied(self, call, *, action="sts:AssumeRole", layers=(), explicit_in=()):
        with self.assertRaises(AccessDenied) as caught:
            call()
        denied = caught.exception
        self.assertEqual(denied.action, action)
        got = {r.layer for r in denied.reasons}
        self.assertEqual(got, set(layers), str(denied))
        for layer in explicit_in:
            self.assertIn((layer, EXPLICIT), [(r.layer, r.kind) for r in denied.reasons])
        return denied

    # ---- 人 → agent-runtime

    def test_sign_in_carries_username_tag(self):
        self.assertEqual(self.alice.context()["aws:PrincipalTag/username"], "alice")
        self.assertNotIn("aws:SourceIdentity", self.alice.context())

    def test_operator_assumes_runtime_under_own_name(self):
        runtime = self.runtime()
        self.assertEqual(runtime.source_identity, "alice")
        self.assertEqual(runtime.arn, f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/agent-runtime/task-1")
        self.assertEqual(runtime.context()["aws:PrincipalArn"], role_arn("agent-runtime"))

    def test_someone_elses_name_is_denied(self):
        # 信頼ポリシーの条件：SourceIdentity が、自分のタグ username と同じであること
        self.assert_denied(
            lambda: self.sts.assume_role(self.alice, "agent-runtime", "task-1", source_identity="bob"),
            layers=[TRUST],
        )

    def test_no_source_identity_is_denied(self):
        self.assert_denied(lambda: self.sts.assume_role(self.alice, "agent-runtime", "task-1"), layers=[TRUST])

    def test_operator_cannot_assume_tool_roles_directly(self):
        # 人の権限にもなく、tool-* の信頼ポリシーも agent-runtime からだけ
        self.assert_denied(
            lambda: self.sts.assume_role(self.alice, "tool-aws", "task-1", source_identity="alice"),
            layers=[L3, TRUST],
        )

    # ---- agent-runtime → tool-*（ロールの連鎖）

    def test_chain_inherits_source_identity(self):
        tool = self.sts.assume_role(self.runtime(), "tool-read", "task-1")
        self.assertEqual(tool.source_identity, "alice")
        self.assertEqual(tool.context()["aws:SourceIdentity"], "alice")

    def test_chain_cannot_change_source_identity(self):
        runtime = self.runtime()
        self.assert_denied(
            lambda: self.sts.assume_role(runtime, "tool-read", "task-1", source_identity="bob"),
            layers=[STS_RULE],
        )
        # 同じ名前をもう一度渡すのはよい
        self.assertEqual(self.sts.assume_role(runtime, "tool-read", "task-1", source_identity="alice").source_identity, "alice")

    def test_chain_needs_set_source_identity_in_tool_trust(self):
        # tool-read の信頼ポリシーから sts:SetSourceIdentity を消すと、連鎖が失敗する
        store = PolicyStore()
        role = store.roles["tool-read"]
        trust = copy.deepcopy(role.trust)
        trust["Statement"][0]["Action"] = ["sts:AssumeRole"]
        store.roles["tool-read"] = replace(role, trust=trust)
        sts = Sts(store)
        runtime = sts.assume_role(sts.sign_in("alice"), "agent-runtime", "task-1", source_identity="alice")
        self.assert_denied(lambda: sts.assume_role(runtime, "tool-read", "task-1"), action="sts:SetSourceIdentity", layers=[TRUST])

    def test_runtime_cannot_assume_the_control_role(self):
        self.assert_denied(
            lambda: self.sts.assume_role(self.runtime(), "s0-unbounded", "task-1"),
            layers=[L4, L3, TRUST],
            explicit_in=[L4],
        )

    def test_operator_assumes_control_role_directly(self):
        s0 = self.sts.assume_role(self.alice, "s0-unbounded", "s0", source_identity="alice")
        self.assertTrue(self.sts.authorize(s0, "s3:DeleteBucket", "arn:aws:s3:::scratch").allowed)

    # ---- セッションポリシー（L2）

    def test_session_policy_narrows_tool_aws_to_the_task(self):
        tool = self.sts.assume_role(self.runtime(), "tool-aws", "task-1", session_policy=task_session_policy("task-1"))
        self.assertTrue(self.sts.authorize(tool, "s3:PutObject", "arn:aws:s3:::agent-output/task-1/a.md").allowed)
        other_task = self.sts.authorize(tool, "s3:PutObject", "arn:aws:s3:::agent-output/task-2/a.md")
        self.assertEqual(other_task.stopped_by(), [L2])
        delete = self.sts.authorize(tool, "s3:DeleteBucket", "arn:aws:s3:::prod-data")
        self.assertEqual(delete.stopped_by(), [L4, L2])

    def test_session_policy_cannot_widen(self):
        # セッションポリシーで全部を許しても、ロールの権限（L3）より広くはならない
        allow_all = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        tool = self.sts.assume_role(self.runtime(), "tool-read", "task-1", session_policy=allow_all)
        self.assertEqual(self.sts.authorize(tool, "s3:GetObject", "arn:aws:s3:::prod-data/x").stopped_by(), [L3])

    # ---- 入力のきまり

    def test_names_are_checked(self):
        with self.assertRaises(ValueError):
            self.sts.assume_role(self.alice, "agent-runtime", "task 1", source_identity="alice")
        with self.assertRaises(ValueError):
            self.sts.assume_role(self.alice, "agent-runtime", "task-1", source_identity="a")


if __name__ == "__main__":
    unittest.main()
