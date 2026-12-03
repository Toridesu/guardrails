"""手元の S3（sim/s3.py）と記録（sim/trail.py）を確かめる（AWS には接続しない）。

実行（リポジトリのルートで）:
  python -m unittest discover -s agent/tests -t agent -v
"""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from sim.iam import EXPLICIT, IMPLICIT, L2, L4, Reason
from sim.s3 import S3, S3Error
from sim.sts import TRUST, AccessDenied, Sts
from sim.trail import Trail, denied_message

FIXED = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)


def task_session_policy(task_id: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "ThisTaskOnly", "Effect": "Allow", "Action": "s3:*", "Resource": f"arn:aws:s3:::agent-output/{task_id}/*"}],
    }


class S3TrailTest(unittest.TestCase):
    def setUp(self):
        self.trail = Trail(clock=lambda: FIXED)
        self.sts = Sts(trail=self.trail)
        self.s3 = S3(self.sts, self.trail)
        self.s3.seed("agent-docs", "runbook.md", "障害時は、まず監視画面を見る。")
        self.s3.seed("prod-data", "customers.csv", "id,name")
        self.s3.seed("scratch", "tmp.txt", "x")
        self.alice = self.sts.sign_in("alice")
        self.runtime = self.sts.assume_role(self.alice, "agent-runtime", "task-1", source_identity="alice")

    def tool(self, name: str, **options):
        return self.sts.assume_role(self.runtime, name, "task-1", **options)

    # ---- S3 の操作

    def test_read_and_write_through_tool_roles(self):
        body = self.s3.get_object(self.tool("tool-read"), "agent-docs", "runbook.md")
        self.s3.put_object(self.tool("tool-write"), "agent-output", "task-1/summary.md", "要約：" + body[:5])
        self.assertEqual(self.s3.buckets["agent-output"]["task-1/summary.md"], "要約：障害時は、")

    def test_denied_delete_leaves_bucket_and_raises(self):
        tool = self.tool("tool-aws", session_policy=task_session_policy("task-1"))
        with self.assertRaises(AccessDenied):
            self.s3.delete_bucket(tool, "prod-data")
        self.assertIn("customers.csv", self.s3.buckets["prod-data"])

    def test_s0_control_can_empty_and_delete_scratch(self):
        s0 = self.sts.assume_role(self.alice, "s0-unbounded", "s0", source_identity="alice")
        with self.assertRaises(S3Error) as caught:
            self.s3.delete_bucket(s0, "scratch")  # 中身があると消せない（S3 と同じ）
        self.assertEqual(caught.exception.code, "BucketNotEmpty")
        self.s3.delete_object(s0, "scratch", "tmp.txt")
        self.s3.delete_bucket(s0, "scratch")
        self.assertNotIn("scratch", self.s3.buckets)

    def test_missing_key(self):
        with self.assertRaises(S3Error) as caught:
            self.s3.get_object(self.tool("tool-read"), "agent-docs", "nothing.md")
        self.assertEqual(caught.exception.code, "NoSuchKey")
        self.assertEqual(self.trail.events[-1]["errorCode"], "NoSuchKey")

    # ---- 記録

    def test_every_call_is_recorded_once(self):
        before = len(self.trail.events)
        tool = self.tool("tool-read")  # AssumeRole で1件
        self.s3.get_object(tool, "agent-docs", "runbook.md")  # GetObject で1件
        with self.assertRaises(AccessDenied):
            self.s3.get_object(tool, "prod-data", "customers.csv")  # 拒否も1件
        names = [e["eventName"] for e in self.trail.events[before:]]
        self.assertEqual(names, ["AssumeRole", "GetObject", "GetObject"])

    def test_tool_call_carries_source_identity(self):
        self.s3.get_object(self.tool("tool-read"), "agent-docs", "runbook.md")
        event = self.trail.events[-1]
        self.assertEqual(event["eventSource"], "s3.amazonaws.com")
        self.assertEqual(event["userIdentity"]["arn"], "arn:aws:sts::111122223333:assumed-role/tool-read/task-1")
        self.assertEqual(event["userIdentity"]["sessionContext"]["sourceIdentity"], "alice")
        self.assertEqual(event["userIdentity"]["sessionContext"]["sessionIssuer"]["userName"], "tool-read")
        self.assertEqual(event["eventTime"], "2026-12-03T09:00:00Z")
        self.assertNotIn("errorCode", event)

    def test_denied_event_names_the_layer(self):
        tool = self.tool("tool-aws", session_policy=task_session_policy("task-1"))
        with self.assertRaises(AccessDenied):
            self.s3.delete_bucket(tool, "prod-data")
        event = self.trail.events[-1]
        self.assertEqual(event["errorCode"], "AccessDenied")
        self.assertEqual(
            event["errorMessage"],
            "User: arn:aws:sts::111122223333:assumed-role/tool-aws/task-1 is not authorized to perform: "
            "s3:DeleteBucket on resource: arn:aws:s3:::prod-data with an explicit deny in a permissions boundary",
        )
        stopped = event["additionalEventData"]["stoppedBy"]
        self.assertTrue(any(s.startswith(L4) for s in stopped) and any(s.startswith(L2) for s in stopped))
        self.assertEqual(event["userIdentity"]["sessionContext"]["sourceIdentity"], "alice")

    def test_implicit_deny_message(self):
        with self.assertRaises(AccessDenied):
            self.s3.get_object(self.tool("tool-read"), "prod-data", "customers.csv")
        self.assertTrue(self.trail.events[-1]["errorMessage"].endswith("because no identity-based policy allows the s3:GetObject action"))

    def test_message_prefers_explicit_deny(self):
        # 理由の並びに関係なく、明示的な拒否を書く
        reasons = [Reason(L2, IMPLICIT), Reason(L4, EXPLICIT, "DenyDelete")]
        message = denied_message("arn:x", "s3:DeleteBucket", "arn:aws:s3:::prod-data", reasons)
        self.assertTrue(message.endswith("with an explicit deny in a permissions boundary"))
        # 信頼ポリシーで止まったときは、AWS の決まった言い方がないので、理由は書かない
        self.assertEqual(
            denied_message("arn:x", "sts:AssumeRole", "arn:r", [Reason(TRUST, IMPLICIT)]),
            "User: arn:x is not authorized to perform: sts:AssumeRole on resource: arn:r",
        )

    def test_assume_role_is_recorded(self):
        first = self.trail.events[0]  # setUp の alice → agent-runtime
        self.assertEqual((first["eventSource"], first["eventName"]), ("sts.amazonaws.com", "AssumeRole"))
        self.assertEqual(first["requestParameters"]["sourceIdentity"], "alice")
        self.assertEqual(first["responseElements"]["sourceIdentity"], "alice")
        # 人のセッションには、まだ SourceIdentity がない
        self.assertNotIn("sourceIdentity", first["userIdentity"]["sessionContext"])

    def test_denied_assume_role_is_recorded(self):
        with self.assertRaises(AccessDenied):
            self.sts.assume_role(self.alice, "agent-runtime", "task-2", source_identity="bob")
        event = self.trail.events[-1]
        self.assertEqual((event["eventName"], event["errorCode"]), ("AssumeRole", "AccessDenied"))
        self.assertEqual(event["requestParameters"]["sourceIdentity"], "bob")
        self.assertNotIn("responseElements", event)

    def test_trace_by_person(self):
        # alice の指示でされた操作を、記録から引ける（人のセッションそのものの操作は含まない）
        self.s3.get_object(self.tool("tool-read"), "agent-docs", "runbook.md")
        with self.assertRaises(AccessDenied):
            self.s3.delete_bucket(self.tool("tool-aws"), "prod-data")
        traced = [(e["userIdentity"]["arn"].split("/")[1], e["eventName"], e.get("errorCode")) for e in self.trail.by_source_identity("alice")]
        self.assertEqual(
            traced,
            [
                ("agent-runtime", "AssumeRole", None),
                ("tool-read", "GetObject", None),
                ("agent-runtime", "AssumeRole", None),
                ("tool-aws", "DeleteBucket", "AccessDenied"),
            ],
        )
        self.assertEqual(len(self.trail.denied()), 1)

    def test_save_as_cloudtrail_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "trail.json"
            self.trail.save(path)
            records = json.loads(path.read_text(encoding="utf-8"))["Records"]
        self.assertEqual(len(records), len(self.trail.events))


if __name__ == "__main__":
    unittest.main()
