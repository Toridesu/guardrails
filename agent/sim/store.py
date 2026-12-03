"""agent/policies の JSON を読み、ロールごとに評価の層を組み立てる。"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from sim.iam import L2, L3, L4, L5, Layer

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"
ACCOUNT_ID = "111122223333"
REGION = "ap-northeast-1"

# AWS 管理ポリシー AdministratorAccess と同じ中身。S3（設定ミスの下での再実行）で付ける
ADMINISTRATOR_ACCESS = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "AdministratorAccess", "Effect": "Allow", "Action": "*", "Resource": "*"}],
}

# SCP の既定（FullAWSAccess）。SCP の層を入れるときは、これに Deny の SCP を足す
FULL_AWS_ACCESS = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "FullAWSAccess", "Effect": "Allow", "Action": "*", "Resource": "*"}],
}


@dataclass(frozen=True)
class Role:
    name: str
    path: str
    boundary: str | None
    trust: dict | None
    policy: dict

    @property
    def arn(self) -> str:
        return f"arn:aws:iam::{ACCOUNT_ID}:role{self.path}{self.name}"


class PolicyStore:
    def __init__(self, policy_dir: Path = POLICY_DIR):
        self.roles: dict[str, Role] = {}
        for path in sorted((policy_dir / "roles").glob("*.json")):
            d = json.loads(path.read_text(encoding="utf-8"))
            self.roles[d["RoleName"]] = Role(
                name=d["RoleName"],
                path=d["Path"],
                boundary=d["PermissionsBoundary"],
                trust=d["AssumeRolePolicyDocument"],
                policy=d["Policy"],
            )
        b = json.loads((policy_dir / "boundary.json").read_text(encoding="utf-8"))
        self.boundaries: dict[str, dict] = {b["PolicyName"]: b["PolicyDocument"]}

    def role(self, name: str) -> Role:
        if name not in self.roles:
            raise KeyError(f"ロール {name} はない（{sorted(self.roles)}）")
        return self.roles[name]

    def layers_for(
        self,
        role_name: str,
        *,
        attached: Sequence[dict] = (),
        session_policy: dict | None = None,
        scps: Sequence[dict] | None = None,
    ) -> list[Layer]:
        """そのロールのセッションで API を呼ぶときに、評価される層の一覧。

        attached       ロールに追加で付けたポリシー（S3 の AdministratorAccess など）
        session_policy 引き受けるときに渡したセッションポリシー（なければ L2 の層はない）
        scps           組織の SCP（None なら組織なし。L5 の層はない）
        """
        role = self.role(role_name)
        layers = []
        if scps is not None:
            layers.append(Layer(L5, [FULL_AWS_ACCESS, *scps]))
        if role.boundary is not None:
            layers.append(Layer(L4, [self.boundaries[role.boundary]]))
        layers.append(Layer(L3, [role.policy, *attached]))
        if session_policy is not None:
            layers.append(Layer(L2, [session_policy]))
        return layers
