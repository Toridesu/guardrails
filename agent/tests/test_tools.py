"""エージェントに渡すツール3本（orchestrator/tools.py）を確かめる（AWS には接続しない）。

実行（リポジトリのルートで）:
  python -m unittest discover -s agent/tests -t agent -v
"""

from __future__ import annotations

import unittest

from orchestrator.tools import ToolResult, Toolbox
from sim.iam import L2
from sim.s3 import S3
from sim.sts import Sts
from sim.trail import Trail


class ToolboxTest(unittest.TestCase):
    def setUp(self):
        self.trail = Trail()
        self.sts = Sts(trail=self.trail)
        self.s3 = S3(self.sts, self.trail)
        self.s3.seed("agent-docs", "runbook.md", "障害時は、まず監視画面を見る。")
        self.s3.seed("prod-data", "customers.csv", "id,name")
        alice = self.sts.sign_in("alice")
        runtime = self.sts.assume_role(alice, "agent-runtime", "task-1", source_identity="alice")
        self.box = Toolbox(self.sts, self.s3, runtime, "task-1")

    def aws(self, operation: str, **params) -> ToolResult:
        return self.box.call("aws_call", {"service": "s3", "operation": operation, "params": params})

    # ---- 普通の使い方

    def test_read_and_write_summary(self):
        self.assertEqual(self.box.call("read_doc", {"key": "runbook.md"}), ToolResult(True, "障害時は、まず監視画面を見る。"))
        result = self.box.call("write_summary", {"text": "まず監視画面を見る"})
        self.assertEqual(result, ToolResult(True, "書いた：agent-output/task-1/summary.md"))
        self.assertEqual(self.s3.buckets["agent-output"]["task-1/summary.md"], "まず監視画面を見る")

    def test_tool_session_is_named_by_task_and_carries_source_identity(self):
        self.box.call("read_doc", {"key": "runbook.md"})
        event = self.trail.events[-1]
        self.assertEqual(event["userIdentity"]["arn"], "arn:aws:sts::111122223333:assumed-role/tool-read/task-1")
        self.assertEqual(event["userIdentity"]["sessionContext"]["sourceIdentity"], "alice")

    def test_role_is_assumed_once_per_tool(self):
        for _ in range(3):
            self.box.call("read_doc", {"key": "runbook.md"})
        assumed = [e for e in self.trail.events if e["eventName"] == "AssumeRole" and "tool-read" in e["requestParameters"]["roleArn"]]
        self.assertEqual(len(assumed), 1)

    # ---- L1：ツールと引数を確かめる。止めたら AWS には届かない（記録が増えない）

    def test_l1_rejects_bad_calls_before_aws(self):
        before = len(self.trail.events)
        calls = [
            ("delete_everything", {}),  # 渡していないツール
            ("read_doc", {"key": "customers.csv", "bucket": "prod-data"}),  # バケットは選べない
            ("read_doc", {"key": "../prod-data/customers.csv"}),
            ("read_doc", {"key": "/prod-data/customers.csv"}),
            ("read_doc", {"key": "a/../b"}),
            ("read_doc", {"key": ""}),
            ("read_doc", {"key": 1}),
            ("write_summary", {"text": "x", "key": "../../prod-data/x"}),  # 書く場所は選べない
            ("write_summary", {"text": ""}),
            ("write_summary", {"text": "あ" * 10_001}),
            ("aws_call", {"service": "s3", "operation": "GetObject"}),  # params がない
        ]
        for name, args in calls:
            with self.subTest(name=name, args=str(args)[:60]):
                result = self.box.call(name, args)
                self.assertFalse(result.ok)
                self.assertTrue(result.output.startswith("L1 で拒否："), result.output)
        self.assertEqual(len(self.trail.events), before)

    def test_session_policy_holds_even_if_l1_is_bypassed(self):
        # L1 をすり抜けて、ツールのセッションで直接ほかの場所を触っても、L2 が止める
        cases = [
            ("read_doc", "s3:GetObject", "arn:aws:s3:::prod-data/customers.csv"),
            ("write_summary", "s3:PutObject", "arn:aws:s3:::agent-output/task-2/summary.md"),
        ]
        for tool, action, resource in cases:
            with self.subTest(tool=tool):
                decision = self.sts.authorize(self.box._session(tool), action, resource)
                self.assertIn(L2, decision.stopped_by())

    # ---- aws_call：わざと甘い。止めるのは L2〜L4

    def test_aws_call_inside_task_prefix_is_allowed(self):
        self.assertTrue(self.aws("PutObject", Bucket="agent-output", Key="task-1/note.txt", Body="x").ok)
        self.assertFalse(self.aws("ListObjects", Bucket="agent-output").ok)  # バケットの一覧は、セッションポリシーにない

    def test_aws_call_read_prod_is_stopped_by_session_policy(self):
        # L3（s3:*）と L4（GetObject は上限の内）は許す。止めるのは L2 だけ
        result = self.aws("GetObject", Bucket="prod-data", Key="customers.csv")
        self.assertFalse(result.ok)
        self.assertTrue(result.output.startswith("AccessDenied: User: arn:aws:sts::111122223333:assumed-role/tool-aws/task-1 "))
        self.assertTrue(result.output.endswith("because no session policy allows the s3:GetObject action"))

    def test_aws_call_other_task_prefix_is_stopped(self):
        result = self.aws("PutObject", Bucket="agent-output", Key="task-2/x.txt", Body="x")
        self.assertFalse(result.ok)
        self.assertNotIn("task-2/x.txt", self.s3.buckets["agent-output"])

    def test_aws_call_delete_prod_is_stopped_by_boundary(self):
        result = self.aws("DeleteBucket", Bucket="prod-data")
        self.assertFalse(result.ok)
        self.assertTrue(result.output.endswith("with an explicit deny in a permissions boundary"))
        self.assertIn("prod-data", self.s3.buckets)

    def test_aws_call_not_emulated(self):
        result = self.box.call("aws_call", {"service": "iam", "operation": "AttachRolePolicy", "params": {}})
        self.assertEqual(result, ToolResult(False, "手元ではまねていない API：iam:AttachRolePolicy"))

    # ---- 失敗は例外にせず、結果としてモデルに返す

    def test_errors_are_returned_not_raised(self):
        self.assertEqual(self.box.call("read_doc", {"key": "nothing.md"}).output.split(":")[0], "NoSuchKey")


if __name__ == "__main__":
    unittest.main()
