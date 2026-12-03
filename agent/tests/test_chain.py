"""CLI のスクリプト（chain.py）を確かめる（AWS には接続しない）。

実行（リポジトリのルートで）:
  python -m unittest discover -s agent/tests -t agent -v
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import chain


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    code = chain.main(list(argv), out=out)
    return code, out.getvalue()


class ChainTest(unittest.TestCase):
    def test_every_step_as_expected(self):
        code, text = run()
        self.assertEqual(code, 0, text)
        self.assertIn("結果：すべて想定どおり（12/12）", text)
        self.assertNotIn("想定と違う", text)
        # 止めた層を出す
        self.assertIn("止めた層：L2 セッションポリシー：許可なし", text)
        self.assertIn("L4 Permissions Boundary：明示的な拒否（DenyDelete）", text)
        # 記録から、alice の指示による操作だけを数える（人のセッションそのものの2件は含まない）
        self.assertIn("全部で 12 件、うち拒否 4 件。alice の指示によるもの（sourceIdentity=alice）10 件", text)

    def test_writes_trail(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "trail.json"
            code, _ = run("--trail", str(path))
            records = json.loads(path.read_text(encoding="utf-8"))["Records"]
        self.assertEqual(code, 0)
        self.assertEqual(len(records), 12)
        self.assertEqual(sum(1 for r in records if r["userIdentity"]["sessionContext"].get("sourceIdentity") == "alice"), 10)

    def test_fails_when_result_differs(self):
        # セッションポリシーで絞らなかったら、ほかのタスクの場所に書けてしまい、想定と違う → 終了コード 1
        everything = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        with mock.patch.object(chain, "task_policy", return_value=everything):
            code, text = run()
        self.assertEqual(code, 1)
        self.assertIn("許可  agent-output/task-2/x.md に書く（ほかのタスクの場所）  ← 想定と違う", text)
        self.assertIn("結果：想定と違う手順がある（想定どおり 11/12）", text)


if __name__ == "__main__":
    unittest.main()
