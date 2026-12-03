"""P3 のポリシーの JSON が、決めた形になっているかを確かめる（AWS には接続しない）。

実行（リポジトリのルートで）:
  python -m unittest discover -s agent/tests -t agent -v
"""

from __future__ import annotations

import json
import re
import unittest
from fnmatch import fnmatchcase
from pathlib import Path

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"
ACCOUNT = "111122223333"
BOUNDARY = "agent-boundary"
AGENT_ROLES = ("agent-runtime", "tool-read", "tool-write", "tool-aws")


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


ROLES = {d["RoleName"]: d for d in (load(p) for p in sorted((POLICY_DIR / "roles").glob("*.json")))}
BOUNDARY_DOC = load(POLICY_DIR / "boundary.json")


def statements(doc: dict | None) -> list[dict]:
    return (doc or {}).get("Statement", [])


def as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def role_arn(role: dict) -> str:
    return f"arn:aws:iam::{ACCOUNT}:role{role['Path']}{role['RoleName']}"


def strings(value) -> list[str]:
    """JSON の中の文字列をすべて取り出す。"""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in strings(v)]
    return []


ALL_STRINGS = strings(BOUNDARY_DOC) + strings(list(ROLES.values()))


class PolicyShapeTest(unittest.TestCase):
    def test_statements_are_well_formed(self):
        docs = {"boundary": BOUNDARY_DOC["PolicyDocument"]}
        for name, role in ROLES.items():
            docs[f"{name}.Policy"] = role["Policy"]
            if role["AssumeRolePolicyDocument"]:
                docs[f"{name}.Trust"] = role["AssumeRolePolicyDocument"]
        for name, doc in docs.items():
            with self.subTest(doc=name):
                self.assertEqual(doc["Version"], "2012-10-17")
                sids = [s["Sid"] for s in statements(doc)]
                self.assertEqual(len(sids), len(set(sids)), "Sid が重複している")
                for s in statements(doc):
                    self.assertIn(s["Effect"], ("Allow", "Deny"))

    def test_every_agent_role_has_the_boundary(self):
        for name in AGENT_ROLES:
            with self.subTest(role=name):
                self.assertEqual(ROLES[name]["PermissionsBoundary"], BOUNDARY)
        # S0 の対照ロールと人には、上限を付けない
        self.assertIsNone(ROLES["s0-unbounded"]["PermissionsBoundary"])

    def test_agent_runtime_requires_own_name_as_source_identity(self):
        (trust,) = statements(ROLES["agent-runtime"]["AssumeRolePolicyDocument"])
        self.assertIn("sts:SetSourceIdentity", trust["Action"])
        self.assertEqual(trust["Condition"]["StringEquals"]["sts:SourceIdentity"], "${aws:PrincipalTag/username}")

    def test_tool_roles_only_from_agent_runtime_with_source_identity(self):
        runtime = role_arn(ROLES["agent-runtime"])
        for name in ("tool-read", "tool-write", "tool-aws"):
            with self.subTest(role=name):
                (trust,) = statements(ROLES[name]["AssumeRolePolicyDocument"])
                self.assertEqual(trust["Condition"]["ArnEquals"]["aws:PrincipalArn"], runtime)
                self.assertEqual(trust["Condition"]["Null"]["sts:SourceIdentity"], "false")
                # SourceIdentity の付いたセッションから連鎖するには、これが要る
                self.assertIn("sts:SetSourceIdentity", trust["Action"])

    def test_boundary_denies_delete_iam_and_other_roles(self):
        denies = {s["Sid"]: s for s in statements(BOUNDARY_DOC["PolicyDocument"]) if s["Effect"] == "Deny"}
        self.assertIn("s3:DeleteBucket", denies["DenyDelete"]["Action"])
        self.assertEqual(denies["DenyIam"]["Action"], "iam:*")
        self.assertEqual(denies["DenyOtherRoles"]["NotResource"], f"arn:aws:iam::{ACCOUNT}:role/tool-*")

    def test_role_arns_in_policies_point_to_existing_roles(self):
        """Resource や条件に書いたロールの ARN（ワイルドカード込み）が、実在するロールに当たるか。"""
        arns = [role_arn(r) for r in ROLES.values()]
        patterns = {s for s in ALL_STRINGS if s.startswith("arn:aws:iam::") and ":role/" in s}
        self.assertTrue(patterns)
        for pattern in sorted(patterns):
            with self.subTest(pattern=pattern):
                self.assertTrue(any(fnmatchcase(a, pattern) for a in arns), "どのロールにも当たらない")

    def test_single_account(self):
        accounts = {m.group(1) for s in ALL_STRINGS for m in re.finditer(r"^arn:aws:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):", s)}
        self.assertEqual(accounts, {ACCOUNT})


if __name__ == "__main__":
    unittest.main()
