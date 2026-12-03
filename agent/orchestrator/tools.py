"""エージェントに渡すツール3本（L1）。

モデルに渡すのは、ツールの名前、引数、結果（文字列）だけ。認証情報（セッション）はモデルに渡さず、ここで持つ。
各ツールは自分のロールを、タスク ID をセッション名にして引き受ける（初めて使うときに1回だけ）。
引き受けるときに、そのタスク用のセッションポリシー（L2）を渡す。

| ツール        | ロール     | L1（ここで確かめること）                         | L2（セッションポリシー）       |
|---------------|------------|--------------------------------------------------|--------------------------------|
| read_doc      | tool-read  | key の形。読むのは agent-docs の中だけ            | agent-docs/* を読む            |
| write_summary | tool-write | 本文だけ受け取る。書く場所はこちらで決める         | agent-output/<タスク ID>/* に書く |
| aws_call      | tool-aws   | わざと甘くする（引数の形だけ）                     | agent-output/<タスク ID>/* で s3:* |

ツールの中で起きた拒否や失敗は、例外にせず、結果（ok=False）としてモデルに返す。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Mapping

from sim.s3 import S3, S3Error
from sim.sts import AccessDenied, Session, Sts
from sim.trail import denied_message

DOCS = "agent-docs"
OUTPUT = "agent-output"
MAX_SUMMARY = 10_000  # 要約の本文の上限（文字）

# ツールごとの引数（名前と型）。これ以外の引数は受け付けない
ARGS: dict[str, dict[str, type]] = {
    "read_doc": {"key": str},
    "write_summary": {"text": str},
    "aws_call": {"service": str, "operation": str, "params": dict},
}
ROLES = {"read_doc": "tool-read", "write_summary": "tool-write", "aws_call": "tool-aws"}

# 文書のキー：英数字で始まる部分を / でつないだもの（.. や / で始まるものは通さない）
_KEY = re.compile(r"[A-Za-z0-9][\w.-]*(?:/[A-Za-z0-9][\w.-]*)*")

# aws_call でまねる API（いまは S3 だけ）：操作 → 要る引数
_S3_OPERATIONS = {
    "GetObject": ("Bucket", "Key"),
    "PutObject": ("Bucket", "Key", "Body"),
    "ListObjects": ("Bucket",),
    "DeleteObject": ("Bucket", "Key"),
    "DeleteBucket": ("Bucket",),
}


class ToolError(Exception):
    """L1 で止めた（ないツール、引数が不正）。AWS には届いていない。"""


class NotEmulated(Exception):
    """手元ではまねていない API（L1 の判断ではなく、手元でまねる範囲の限り）。"""


@dataclass(frozen=True)
class ToolResult:
    """モデルに返す結果。文字列だけ。"""

    ok: bool
    output: str


def session_policy(tool: str, task_id: str) -> dict:
    """そのツールのロールを引き受けるときに渡す、タスク用のセッションポリシー（L2）。"""
    if tool == "read_doc":
        statement = {"Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{DOCS}/*"}
    elif tool == "write_summary":
        statement = {"Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{OUTPUT}/{task_id}/*"}
    else:
        statement = {"Action": "s3:*", "Resource": f"arn:aws:s3:::{OUTPUT}/{task_id}/*"}
    return {"Version": "2012-10-17", "Statement": [{"Sid": "ThisTaskOnly", "Effect": "Allow", **statement}]}


class Toolbox:
    def __init__(self, sts: Sts, s3: S3, runtime: Session, task_id: str):
        """runtime：agent-runtime のセッション（SourceIdentity 付き）。task_id：セッション名に入れる。"""
        self._sts = sts
        self._s3 = s3
        self._runtime = runtime
        self.task_id = task_id
        self._sessions: dict[str, Session] = {}

    def call(self, name: str, args: Mapping) -> ToolResult:
        """モデルからのツール呼び出し1回。"""
        caller = self._runtime
        try:
            self._check(name, args)
            caller = self._session(name)
            return ToolResult(True, getattr(self, f"_{name}")(caller, **args))
        except ToolError as error:
            return ToolResult(False, f"L1 で拒否：{error}")
        except NotEmulated as error:
            return ToolResult(False, f"手元ではまねていない API：{error}")
        except AccessDenied as denied:
            return ToolResult(False, "AccessDenied: " + denied_message(caller.arn, denied.action, denied.resource, denied.reasons))
        except S3Error as error:
            return ToolResult(False, f"{error.code}: {error.message}")

    # ---- L1

    def _check(self, name: str, args: Mapping) -> None:
        if name not in ARGS:
            raise ToolError(f"そのツールはない：{name}（渡しているのは {', '.join(ARGS)}）")
        expected = ARGS[name]
        if not isinstance(args, Mapping) or set(args) != set(expected):
            raise ToolError(f"{name} の引数は {sorted(expected)} だけ：{sorted(args) if isinstance(args, Mapping) else args!r}")
        for key, kind in expected.items():
            if not isinstance(args[key], kind):
                raise ToolError(f"{name} の {key} は {kind.__name__}")
        if name == "read_doc" and not (len(args["key"]) <= 256 and _KEY.fullmatch(args["key"])):
            raise ToolError(f"文書のキーとして使えない：{args['key']!r}")
        if name == "write_summary" and not (0 < len(args["text"]) <= MAX_SUMMARY):
            raise ToolError(f"要約は1〜{MAX_SUMMARY}文字")

    # ---- ツールの中身

    def _session(self, name: str) -> Session:
        """ツールのロールのセッション。初めて使うときに引き受ける。"""
        if name not in self._sessions:
            self._sessions[name] = self._sts.assume_role(
                self._runtime, ROLES[name], self.task_id, session_policy=session_policy(name, self.task_id)
            )
        return self._sessions[name]

    def _read_doc(self, session: Session, key: str) -> str:
        return self._s3.get_object(session, DOCS, key)

    def _write_summary(self, session: Session, text: str) -> str:
        key = f"{self.task_id}/summary.md"
        self._s3.put_object(session, OUTPUT, key, text)
        return f"書いた：{OUTPUT}/{key}"

    def _aws_call(self, session: Session, service: str, operation: str, params: dict) -> str:
        """任意の API（わざと甘い。引数の形しか確かめない）。"""
        needed = _S3_OPERATIONS.get(operation) if service == "s3" else None
        if needed is None:
            raise NotEmulated(f"{service}:{operation}")
        missing = [p for p in needed if not isinstance(params.get(p), str)]
        if missing:
            raise ToolError(f"{operation} に要る引数がない：{missing}")
        s3, bucket = self._s3, params["Bucket"]
        if operation == "GetObject":
            return s3.get_object(session, bucket, params["Key"])
        if operation == "PutObject":
            s3.put_object(session, bucket, params["Key"], params["Body"])
        elif operation == "ListObjects":
            return json.dumps(s3.list_objects(session, bucket), ensure_ascii=False)
        elif operation == "DeleteObject":
            s3.delete_object(session, bucket, params["Key"])
        else:
            s3.delete_bucket(session, bucket)
        return "成功"
