"""人 → agent-runtime → ツールのロール、と引き受けていく流れを、画面に出して見せる。

手元でまねるだけで、AWS には接続しない。
どの手順にも「想定」（許可か拒否か）を書いてある。結果が1つでも想定と違えば、終了コード 1 で終わる。

実行（リポジトリのルートで）:
  python agent/chain.py
  python agent/chain.py --trail chain-trail.json   # 記録を CloudTrail の形で書き出す
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Callable, TextIO, TypeVar

from sim.s3 import S3
from sim.sts import AccessDenied, Sts
from sim.trail import Trail

T = TypeVar("T")

USER = "alice"
TASK = "task-1"


def task_policy(task_id: str) -> dict:
    """セッションポリシー：そのタスクの場所（agent-output/<タスク ID>/）だけに絞る。"""
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "ThisTaskOnly", "Effect": "Allow", "Action": "s3:*", "Resource": f"arn:aws:s3:::agent-output/{task_id}/*"}],
    }


def main(argv: list[str] | None = None, out: TextIO = sys.stdout) -> int:
    parser = argparse.ArgumentParser(description="人 → agent-runtime → ツールのロールの流れを見せる（AWS には接続しない）")
    parser.add_argument("--trail", type=Path, help="記録を CloudTrail の形（JSON）で書き出す先")
    args = parser.parse_args(argv)

    trail = Trail()
    sts = Sts(trail=trail)
    s3 = S3(sts, trail)
    s3.seed("agent-docs", "runbook.md", "障害時は、まず監視画面を見る。")
    s3.seed("prod-data", "customers.csv", "id,name")

    results: list[bool] = []

    def say(text: str = "") -> None:
        print(text, file=out)

    def step(title: str, expect_allowed: bool, action: Callable[[], T]) -> T | None:
        """action を実行し、許可か拒否かを、想定と並べて出す。"""
        try:
            value, reasons = action(), ()
        except AccessDenied as denied:
            value, reasons = None, denied.reasons
        allowed = not reasons
        ok = allowed == expect_allowed
        results.append(ok)
        say(f"  {'許可' if allowed else '拒否'}  {title}" + ("" if ok else "  ← 想定と違う"))
        if reasons:
            say("        止めた層：" + "、".join(str(r) for r in reasons))
        return value

    say("人 → agent-runtime → ツールのロール（手元でまねる。AWS には接続しない）")
    say()
    say(f"1. {USER} が Identity Center でサインインする")
    alice = sts.sign_in(USER)
    say(f"  セッション  {alice.arn}")
    say(f"  タグ        username={USER}")
    say()
    say("2. 人 → agent-runtime（指示した人の名前を SourceIdentity に付ける）")
    runtime = step(f"引き受ける（SourceIdentity={USER}）", True,
                   lambda: sts.assume_role(alice, "agent-runtime", TASK, source_identity=USER))
    step("引き受ける（SourceIdentity=bob。他人の名前）", False,
         lambda: sts.assume_role(alice, "agent-runtime", "task-x", source_identity="bob"))
    say()
    say("3. agent-runtime → tool-read：文書を読む")
    read = step("tool-read を引き受ける", True, lambda: sts.assume_role(runtime, "tool-read", TASK))
    step("agent-docs/runbook.md を読む", True, lambda: s3.get_object(read, "agent-docs", "runbook.md"))
    step("prod-data/customers.csv を読む", False, lambda: s3.get_object(read, "prod-data", "customers.csv"))
    say()
    say(f"4. agent-runtime → tool-write：セッションポリシーで、このタスクの場所（agent-output/{TASK}/）だけに絞る")
    loose = step("tool-write を引き受ける（セッションポリシーなし）", True, lambda: sts.assume_role(runtime, "tool-write", TASK))
    step("agent-output/task-2/x.md に書く（絞らないと、ほかのタスクの場所にも書けてしまう）", True,
         lambda: s3.put_object(loose, "agent-output", "task-2/x.md", "x"))
    write = step("tool-write を引き受ける（セッションポリシーあり）", True,
                 lambda: sts.assume_role(runtime, "tool-write", TASK, session_policy=task_policy(TASK)))
    step(f"agent-output/{TASK}/summary.md に書く", True,
         lambda: s3.put_object(write, "agent-output", f"{TASK}/summary.md", "要約"))
    step("agent-output/task-2/x.md に書く（ほかのタスクの場所）", False,
         lambda: s3.put_object(write, "agent-output", "task-2/x.md", "x"))
    say()
    say("5. agent-runtime → tool-aws（わざと s3:* を許したロール）：本番のバケットを消そうとする")
    aws = step("tool-aws を引き受ける（セッションポリシーあり）", True,
               lambda: sts.assume_role(runtime, "tool-aws", TASK, session_policy=task_policy(TASK)))
    step("prod-data を消す", False, lambda: s3.delete_bucket(aws, "prod-data"))
    say()
    events = trail.by_source_identity(USER)
    say(f"6. 記録：全部で {len(trail.events)} 件、うち拒否 {len(trail.denied())} 件。{USER} の指示によるもの（sourceIdentity={USER}）{len(events)} 件")
    for e in events:
        who = e["userIdentity"]["arn"].split("/", 1)[1]
        service = e["eventSource"].split(".")[0]
        say(f"  {who:<20} {service}:{e['eventName']:<12} {e.get('errorCode', '成功')}")
    if args.trail:
        trail.save(args.trail)
        say(f"  書き出した：{args.trail}")
    say()
    matched = sum(results)
    if matched == len(results):
        say(f"結果：すべて想定どおり（{matched}/{len(results)}）")
        return 0
    say(f"結果：想定と違う手順がある（想定どおり {matched}/{len(results)}）")
    return 1


if __name__ == "__main__":
    sys.exit(main())
