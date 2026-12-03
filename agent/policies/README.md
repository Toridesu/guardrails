# policies（P3 のポリシー）

AWS の IAM に作るなら、こうなる、という形を JSON で書いています。これから作る手元の評価（`sim/`）が、このファイルを読みます。

- アカウント ID は架空の `111122223333` です。リソースは東京に置き、大阪は Bedrock の推論先にだけ使います（P2 の C01 と同じ）。
- キーの名前は、AWS の API（CreateRole、PutRolePolicy）に合わせています。
  - `AssumeRolePolicyDocument`：信頼ポリシー（誰が、どんな条件で引き受けられるか）
  - `Policy`：ロールの権限（L3）
  - `PermissionsBoundary`：上限（L4）。値は `boundary.json` の名前

## ファイル

| ファイル | 誰か | 層 |
|---|---|---|
| [boundary.json](boundary.json) | 全エージェントロールの上限 | L4 |
| [roles/operator.json](roles/operator.json) | 人（Identity Center の権限セットから作られるロール） | — |
| [roles/agent-runtime.json](roles/agent-runtime.json) | エージェント本体 | L3 |
| [roles/tool-read.json](roles/tool-read.json) | ツール read_doc | L3 |
| [roles/tool-write.json](roles/tool-write.json) | ツール write_summary | L3 |
| [roles/tool-aws.json](roles/tool-aws.json) | ツール aws_call（わざと甘い） | L3 |
| [roles/s0-unbounded.json](roles/s0-unbounded.json) | S0 の対照（上限なし） | なし |

ここにないものが2つあります。

- **セッションポリシー（L2）**：タスクごとに、オーケストレーターが作ります。STS をまねる段階で足します。
- **SCP（L5）**：P3-4 で足します。

## 引き受けの流れ

```
人 ──（SourceIdentity = 自分の username）──→ agent-runtime ──（SourceIdentity を引き継ぐ）──→ tool-read / tool-write / tool-aws
人 ──────────────────────────────────────→ s0-unbounded（S0 の対照のときだけ）
```

## 読みどころ

1. **信頼ポリシーの Principal は、アカウント全体（`:root`）にして、条件で絞っています。**
   - `:root` と書くと、「このアカウントの中で、引き受ける権限を持つ人なら」という意味になります。
   - そのため、引き受ける側の権限（`sts:AssumeRole`）も要ります。operator.json と agent-runtime.json の `Policy` にあるのは、このためです。
2. **agent-runtime は、自分の名前でしか引き受けられません。**
   - 条件は「SourceIdentity が、人のセッションタグ `username`（Identity Center の属性）と同じ」です。
   - 他人の名前を名乗ると、条件に合わず拒否されます。SourceIdentity を付けなくても、拒否されます。
3. **tool-* は、agent-runtime からだけ、SourceIdentity が付いているときだけ引き受けられます。**
   - `Null: {"sts:SourceIdentity": "false"}` は、「SourceIdentity がある」という条件です。
   - `sts:SetSourceIdentity` も許しています。SourceIdentity の付いたセッションからロールを連鎖するには、これが要るためです。
4. **Boundary は、Allow で上限を決め、Deny で明示的に止めます。**
   - Allow の範囲（Bedrock、S3 の読み書き、tool-* の引き受け）だけでも、削除や IAM の操作は入りません。
   - それでも Deny を書くのは、あとで誰かが Allow を広げても、削除と IAM は止まり続けるようにするためです。
5. **tool-aws は、`s3:*` をわざと許しています。** ツールの側（L1）で止めずに、IAM の層で止まることを見せるためです。

## 例：tool-aws で prod-data を消そうとしたら

| 層 | 判断 | 理由 |
|---|---|---|
| L3 ロールの権限 | 許す | `s3:*` |
| L4 Boundary | **拒否** | `DenyDelete` に `s3:DeleteBucket` がある |
| 結果 | **拒否** | どこかに Deny があれば拒否 |

この判断を手元でまねるのが [sim/iam.py](../sim/iam.py) です。各層をどう組み立てるかは [sim/store.py](../sim/store.py) にあります。
