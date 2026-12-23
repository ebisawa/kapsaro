# Kapsaro ユーザーガイド

## 目次

1. [導入と安全上の前提](#1-導入と安全上の前提)
2. [インストール](#2-インストール)
3. [ワークスペースの作成と参加](#3-ワークスペースの作成と参加)
4. [KV 操作](#4-kv-操作)
5. [ファイルの暗号化と復号](#5-ファイルの暗号化と復号)
6. [メンバー管理](#6-メンバー管理)
7. [鍵の管理と更新](#7-鍵の管理と更新)
8. [CI/CD 連携](#8-cicd-連携)
9. [診断](#9-診断)
10. [問題解決とよくある質問](#10-問題解決とよくある質問)
11. [コマンド・設定リファレンス](#11-コマンド設定リファレンス)
12. [用語集](#12-用語集)

---

<a id="1-はじめに"></a>

## 1. 導入と安全上の前提

### Kapsaro とは

Kapsaro はデータベースの接続情報、API トークン、証明書などを暗号化して Git で共有する、オフライン優先の CLI ツールです。次のような共有方法を見直したいチームで利用できます。

- Slack や Teams などのチャットツールに平文でパスワードを貼り付けて共有している
- `.env.example` に実際のシークレットをコメントアウトした状態で残している
- 異動や退職をしたメンバーが、過去に共有されたパスワードを保持し続けている

Kapsaro は Git へ保存する前に秘密情報を暗号化し、署名と開示履歴を付けて変更を記録します。発行元サービスでの資格情報の失効は別途運用で行います。

### Kapsaro が解決すること

- `.env` の値やファイルを暗号化して Git で共有する
- メンバー変更後に `rewrap` を実行して、暗号化ファイルの受信者を更新する
- 除外された受信者を記録し、値の再発行が必要かを判断する材料にする
- 暗号化・復号・署名検証をローカルで行う（任意の GitHub 本人確認にはネットワーク接続を使用）

### Kapsaro が自動では解決しないこと

受信者は復号した値をコピーできます。コピーの回収、発行元サービスでの資格情報の失効、侵害された端末上の秘密情報の保護は Kapsaro だけでは行えません。チームで担う対策については、[後述の安全上の前提](#4-安全に使うための前提) を確認してください。

---

<a id="2-使い始める前に知っておくこと"></a>

### 全体像の把握

共有の流れは次のとおりです。

1. チームはリポジトリ内の `.kapsaro/` ワークスペースで暗号化ファイルとメンバーの公開鍵を共有します。
2. 各メンバーは自分専用の公開鍵と秘密鍵のペアを管理します。
3. 既存メンバーが新メンバーや更新鍵を PR でレビューし、承認した変更を `rewrap` で反映します。

### ワークスペースを Git で共有する

既定のワークスペースは Git リポジトリのルート直下にある `.kapsaro/` ディレクトリです。

```
.kapsaro/
├── members/
│   ├── active/
│   └── incoming/
├── secrets/
└── config.toml
```

- `members/active/`: 現在有効なメンバーの公開鍵ドキュメント
- `members/incoming/`: 参加申請中、または鍵ローテーション中の未承認公開鍵
- `secrets/`: 暗号化されたシークレットストアおよびファイル

> [!IMPORTANT]
> `.kapsaro/` はプロジェクトと一緒にコミットします。`.gitignore` の対象から外してください。

### 鍵の役割を正しく理解する

各メンバーは公開鍵を共有し、対応する秘密鍵を手元で保護します。Kapsaro は内容を共通鍵で暗号化し、その鍵を各受信者の公開鍵で個別に保護します。このため、秘密鍵を配布したりチーム共通のマスターパスワードを管理したりせずに、暗号化データを共有できます。

秘密鍵は他者と共有しないでください。秘密鍵を得た人物はその鍵宛てのファイルを復号し、所有者になりすまして署名できる可能性があります。Git、チャット、暗号化されていないバックアップには保存しないでください。

`members/active/` と `members/incoming/` の公開鍵は、秘密鍵を公開せずに共有できます。ただし、公開鍵ファイルにはメンバーの識別情報も含まれるため、リポジトリを公開する前にその内容を確認してください。

鍵を承認する前に、意図したチームメイトの鍵であることを確認します。公開鍵だけでは所有者の本人確認も、秘密情報を受け取る権限の確認もできません。

### メンバーが有効化されるまでの流れ

新しいメンバーやローテーション後の新鍵は、まず `members/incoming/` に配置されます。その後、既存メンバーが Pull Request をレビューしてマージし、`kapsaro rewrap` を実行することで初めて正式な受信者として有効化されます。

PR では本人確認とアクセスの必要性をレビューします。承認したメンバー構成は `rewrap` で反映し、各端末の鍵承認には本人確認の結果を記録します。署名が有効であることだけでは、本人確認やアクセス許可の判断はできません。

### 主な 2 つの保存形式

- kv-enc は `.env` のようなキーと値の組を保存し、エントリごとに更新できる形式です。
- file-enc は証明書やバイナリデータを含む、ファイル全体を暗号化する形式です。

コマンドは [KV 操作](#4-kv-操作) と [ファイル操作](#5-ファイルの暗号化と復号) を参照してください。

---

<a id="4-安全に使うための前提"></a>

### Kapsaro が保証すること

Kapsaro で作成したファイルには、認証付き暗号と電子署名を使用します。[セキュリティ設計](security_design_ja.md) に示す暗号学的な仮定のもとで、必要な鍵や別経路の平文を持たない第三者から内容を保護します。

### Kapsaro が自動では防げないこと

- 正規メンバーが復号した後の平文データの取り扱い（端末外への持ち出しや漏洩）
- メンバーが過去に復号して閲覧したシークレットの「記憶」や手元コピーの抹消
- 端末の紛失・盗難やマルウェアによる秘密鍵の直接奪取

メンバーを除外しても、その人物が保持する過去の暗号文や平文へのアクセスは残ります。離脱対応では、アクセスできた資格情報を発行元サービスで失効・再発行してください。

### 平文のまま残るメタデータ

Kapsaro が暗号化によって保護するのはシークレットの値そのもの、および file-enc のファイル本文です。一方で、運用と監査に必要な以下のメタデータは平文のまま記録されます。

- kv-enc 内のキー名（環境変数名）
- 受信者一覧（メンバーハンドルおよび `kid`）
- 署名者の公開鍵ファイルの内容すべて。メンバーハンドル、`kid`、Kapsaro の公開鍵、SSH 公開鍵、作成日時、有効期限のほか、関連付けた GitHub アカウントの ID とログイン名を含む
- 作成日時および更新日時のタイムスタンプ
- 過去の開示履歴（除外されたメンバーの記録）

署名者の SSH 公開鍵には末尾のコメントも残り、メールアドレスやホスト名が入っている場合があります。また、暗号文の長さから、kv-enc の各値と file-enc のファイル本文の正確なバイト数が分かります。暗号化の前に余分なデータを加えて長さを隠す処理は行いません。

`kapsaro list` はキー名を、`kapsaro inspect` はメタデータと署名検証結果を、値を復号せずに表示します。開示履歴が示すのは過去の受信者であり、実際に値を読んだ記録ではありません。キー名、日時、値の長さ、メンバーの識別情報を秘匿する場合は、リポジトリへのアクセスを制限するかワークスペースを分けてください。

### SSH 鍵の役割

Ed25519 SSH 鍵は手元の Kapsaro 秘密鍵を保護し、Kapsaro 公開鍵と SSH 鍵を結び付ける証明情報に署名します。ワークスペースのデータを復号するのは Kapsaro 秘密鍵です。

GitHub を使ったオンライン検証では、証明情報内の SSH 公開鍵である `attestation.pub` が、現在も対象の GitHub アカウントに登録されているかを確認します。GitHub から鍵を削除すると、その後のオンライン照合は失敗します。ただし、ワークスペースの既存のアクセス権や手元の承認記録は残ります。

### 将来の量子計算機への備え

Kapsaro はハイブリッド耐量子暗号を使い、将来の量子計算機による復号と署名の偽造に備えます。コンテンツ鍵の暗号化には X-Wing（ML-KEM-768 と X25519）を、署名には ML-DSA-65 と Ed25519 の複合署名を使います。方式の詳細、保護が成り立つ条件、残る弱点は[耐量子暗号](post_quantum_ja.md)を参照してください。

- `key new`、`init`、`join` は既定でハイブリッド耐量子暗号の鍵を作ります。`--no-pqc` を付けると、X25519 と Ed25519 の従来の鍵を作ります。
- 保護が成り立つのは、全受信者の鍵と、読み手が受け付ける署名者の鍵が、すべてハイブリッド耐量子暗号の鍵であるときだけです。状態は `kapsaro inspect`、`kapsaro member show`、`kapsaro doctor -v` または `kapsaro doctor --json` で確認してください。
- この機能に対応する前の Kapsaro は、ハイブリッド耐量子暗号の鍵と、その鍵で暗号化・署名したファイルを読めません。誰かが新しい鍵を作る前に、全メンバーと CI の実行環境を更新してください。

既存の鍵から移る手順は [ハイブリッドの鍵への移行](#migrating-to-hybrid-keys) を参照してください。

### 迷ったときの運用原則

- 見知らぬ公開鍵を含む PR は絶対にマージしない
- 秘密鍵や SSH 秘密鍵を他者と共有しない
- 端末や鍵の侵害が疑われたら、安全な端末から SSH 鍵・Kapsaro 鍵の交換、漏洩鍵の除外、コンテンツ鍵の更新、資格情報の失効、自分の全端末からの漏洩鍵の削除を行う（[鍵の管理](#7-鍵の管理と更新) を参照）
- GitHub 連携を利用している場合、使わなくなった古い SSH 公開鍵は移行完了後に GitHub から削除する

暗号プロトコルの詳細については [セキュリティ設計](security_design_ja.md) を参照してください。

---

<a id="5-インストール"></a>

## 2. インストール

### 前提条件

- Ed25519 SSH 鍵（`~/.ssh/id_ed25519`）
- 稼働中の SSH エージェント（推奨）、または `ssh-keygen` コマンド

### Homebrew によるインストール（推奨）

```bash
brew tap ebisawa/kapsaro
brew install kapsaro
```

### ソースコードからのビルド

```bash
git clone https://github.com/ebisawa/kapsaro.git
cd kapsaro
cargo install --path .
```

インストール後、`kapsaro --help` を実行してコマンド一覧が表示されることを確認します。

### SSH エージェントの確認

Kapsaro はローカル秘密鍵の保護に SSH 鍵を使用します。SSH エージェントが起動し、鍵が登録されていることを確認してください。

```bash
# エージェントに登録されている鍵の一覧を確認
ssh-add -l

# 鍵が登録されていない場合は追加
ssh-add ~/.ssh/id_ed25519
```

> [!NOTE]
> Kapsaro は Ed25519 形式の鍵のみをサポートしています（RSA 等は非対応です）。

```bash
# Ed25519 鍵をお持ちでない場合は生成してください
ssh-keygen -t ed25519 -C "your@email.com"
```

SSH エージェントの代わりに `ssh-keygen` で署名する設定は、[SSH エージェントに関する FAQ](#q-why-is-the-ssh-agent-needed) を参照してください。

---

<a id="6-クイックスタートチームリーダー向け"></a>

## 3. ワークスペースの作成と参加

<a id="global-workspace"></a>

### 複数のプロジェクトで使うグローバルワークスペース

--global（短縮形 -g）は、コマンド開始時の HOME 直下にある .kapsaro/ を選択します。同じ HOME なら、別の Git リポジトリや Git 管理外からも同じストアを利用できます。HOME には空でない絶対パスを設定してください。--home と KAPSARO_HOME は鍵・設定・承認履歴の保存先を切り替えるもので、グローバルの保存先は変えません。この 2 つは別々の場所に置いてください。一方が他方の中にあると、外側のディレクトリを共有やバックアップに出したときに、内側も一緒に出ます。ローカル状態が内側にある場合は、秘密鍵も含まれます。doctor はどちらの配置も必須の指摘とし、そのグローバルワークスペースは診断しません。

Ed25519 SSH 鍵を準備してから初期化します。次の例では、秘密値を表示せずに、値を保存して実際に読み出せることを確認します。

```bash
kapsaro init --global --member-handle alice@example.com
kapsaro set --global API_TOKEN --stdin < ./api-token.txt
kapsaro run --global -- true
kapsaro doctor
```

名前を省略すると default ストアを使います。用途ごとに分ける場合は、保存と実行の両方で同じ -n を指定します。

```bash
kapsaro set -g -n deploy API_TOKEN --stdin < ./api-token.txt
kapsaro run -g -n deploy -- ./deploy.sh
```

run は選択したストアの値を通常と同じ環境変数の適用規則に従って子プロセスへ渡し、呼び出し元の作業ディレクトリと終了コードを維持します。通常ワークスペースの値との合成や自動同期は行いません。ファイル操作の相対入出力パスも、呼び出し元の作業ディレクトリから解決します。

--global と --workspace は排他です。--global は環境変数や設定の workspace より優先します。通常のワークスペース探索と init／join の既定対象からはグローバルを除外するため、ホーム直下でも明示的に選択してください。--workspace、KAPSARO_WORKSPACE、設定の workspace による明示パスでも選択できます。

init --global は既存の有効メンバーを再利用し、不足した構造を補完します。構造がそろっていれば本人情報や鍵の解決も省いて成功します。既存ワークスペースへの参加や鍵更新の申請には join --global を使います。メンバーの認可、鍵と受信者の承認、環境変数鍵モードの操作制限は通常と共通です。

グローバル配下で新設するディレクトリは 0700、ファイルは 0600 です。既存権限の逸脱は W_GLOBAL_WORKSPACE_PERMISSIONS と修復手順で案内します。共有・バックアップは利用者が管理します。

### ワークスペースを作成する

チームに初めて Kapsaro を導入する際の手順です。

#### ステップ 1: リポジトリの準備

プロジェクトの Git リポジトリへ移動します。

```bash
# 既存のリポジトリへ移動
cd /path/to/your-repo

# または新しいリポジトリを作成
git init my-project
cd my-project
```

#### ステップ 2: ワークスペースの初期化

```bash
kapsaro init --member-handle alice@example.com
```

出力例:

```
No local key found for 'alice@example.com'. Generating a new key...

Using SSH key: SHA256:xxxxx... (from ~/.ssh/id_ed25519)
SSH signature determinism: OK

Generated key for 'alice@example.com':
  Key ID: 7M2Q-9D4R-1H8V-W6PK-T3XN-C5JY-2F9A-R8GD
  KEM: MLKEM768-X25519
  Signature: MLDSA65-Ed25519-SHA512
  Expires: 2027-03-19
Creating workspace .kapsaro/
  Created members/active/
  Created members/incoming/
  Created secrets/
Added 'alice@example.com' to members/active/

Ready! Commit .kapsaro/ to your repository.
```

`kapsaro init` は以下の処理を自動で実行します。

- `.kapsaro/` ディレクトリ構造の作成
- 手元の鍵ペアの利用、または必要に応じた `~/.config/kapsaro/keys/` 内での生成。新しい鍵はハイブリッド耐量子暗号の鍵になります。従来の鍵（X25519 と Ed25519）にするには `--no-pqc` を付けます
- `.kapsaro/members/active/alice@example.com.json` への初期公開鍵の登録

すでにワークスペースに有効なメンバーが存在する場合、init は不足した構造だけを補完します。構造がそろっていれば変更せず終了します。既存ワークスペースへの鍵登録には kapsaro join を使用してください。

#### ステップ 3: 最初のシークレットを追加

以下の値は例です。実際の資格情報は、シェル履歴やプロセス引数に残さないよう、[画面に表示しない入力](#secret-input)から登録してください。

```bash
# 個別にシークレットを追加（値はプロンプトに入力する。入力した文字は表示されない）
kapsaro set DATABASE_URL

# 値を引数で渡すこともできる（シェル履歴に残る）
kapsaro set API_KEY "sk-your-api-key"

# または既存の .env ファイルを一括インポート
kapsaro import .env
```

#### ステップ 4: 登録内容の確認

```bash
kapsaro list
kapsaro run -- true
```

`kapsaro list` でキー名の一覧を確認し、`kapsaro run -- true` でシークレットの復号が正常に行えることを検証します（画面にシークレットを出力せずに動作確認できます）。

#### ステップ 5: Git にコミット

```bash
git add .kapsaro/
git commit -m "Initialize kapsaro workspace"
```

#### ステップ 6: チームメンバーの参加

他のメンバーに [ワークスペースへの参加手順](#ワークスペースに参加する) を案内してください。参加 PR をレビューし、[メンバー追加手順](#member-addition-git-workflow) に従って反映します。

---

<a id="7-新しいメンバーとして参加する"></a>

### ワークスペースに参加する

既存のチームワークスペースに参加する手順です。

#### ステップ 1: リポジトリをクローン

```bash
git clone <repo-url>
cd my-project
```

#### ステップ 2: 参加申請（join）を実行

```bash
kapsaro join --member-handle bob@example.com
```

出力例:

```
No local key found for 'bob@example.com'. Generating a new key...

Using SSH key: SHA256:xxxxx... (from ~/.ssh/id_ed25519)
SSH signature determinism: OK

Generated key for 'bob@example.com':
  Key ID: 9N4R-1H8V-W6PK-T3XN-C5JY-2F9A-R8GD-7M2Q
  KEM: MLKEM768-X25519
  Signature: MLDSA65-Ed25519-SHA512
  Expires: 2027-03-19
Added 'bob@example.com' to members/incoming/

Ready! Create a PR to share your public key with the team.
```

`join` は既存ワークスペースへの参加申請です。利用できる自分の鍵があればその公開鍵を使い、なければ鍵ペアを生成して、公開鍵を `members/incoming/` に配置します。新しく生成する鍵は、`--no-pqc` を付けない限りハイブリッド耐量子暗号の鍵です。`--no-pqc` を付けると従来の鍵（X25519 と Ed25519）になります。既存の鍵は種類が変わりません。`join` は既存メンバーの鍵更新にも使います。

#### ステップ 3: PR を作成して提出

```bash
git checkout -b join/bob
git add .kapsaro/members/incoming/bob@example.com.json
git commit -m "Add bob to kapsaro (incoming)"
git push origin join/bob
```

GitHub 等で Pull Request を作成し、既存メンバーにレビューを依頼します。

#### ステップ 4: 既存メンバーによる rewrap の実行を待つ

PR がマージされた後、既存メンバーが [共通完了手順](#membership-completion) に従って `rewrap` を実行し、暗号化ファイルを更新してコミット・プッシュします。この共有が完了するまでお待ちください。

#### ステップ 5: 復号確認とメンバーの信頼承認

```bash
# 最新の変更を取得
git status --short
git pull --ff-only

# 既存メンバーの公開鍵を検証・承認
kapsaro member verify --approve

# シークレットを表示せずに復号動作を確認
kapsaro run -- true
```

表示されたハンドルと指紋から鍵の所有者を確認して承認します。`kapsaro run -- true` の成功で確認できるのは既定ストアへのアクセスです。参加完了とする前に、名前付きストアは `-n` で、単体ファイルは `decrypt` でそれぞれ確認してください。

---

<a id="8-日常的な使い方kv-ストア"></a>

## 4. KV 操作

### エントリの追加と更新

```bash
# デフォルトストアへの保存
kapsaro set DATABASE_URL "postgres://user:pass@localhost/db"

# 環境別の名前付きストアへの保存 (-n オプション)
kapsaro set -n staging DATABASE_URL "postgres://user:pass@staging/db"
kapsaro set -n prod DATABASE_URL "postgres://user:pass@prod/db"
```

ストア名を省略した場合は `default` ストア（`.kapsaro/secrets/default.kvenc`）に保存されます。

<a id="workspace-sharing"></a>

名前付きストア（`dev`、`staging`、`prod` など）は、同じワークスペースのメンバー向けに秘密情報を整理するためのものです。受信者には `members/active/` のメンバーを使うため、メンバー変更後は `rewrap` で既存ファイルを同期してください。同期していない既存ファイルへの `set`、`unset`、`import` は失敗し、`rewrap` を案内します。アクセスできる人を分ける場合は、別のメンバー構成を持つワークスペースを作成し、明示的に指定します。

```bash
kapsaro set --workspace .kapsaro-prod -n prod DATABASE_URL
kapsaro run --workspace .kapsaro-prod -n prod -- ./my-app
```

<a id="secret-input"></a>

機密性の高いトークンやパスワードは、コマンド引数とシェル履歴に残さないよう、VALUE を省略して実行してください。対話端末では値を 2 回入力するよう求められ、入力した文字は画面に表示されません。

```bash
kapsaro set SECRET_TOKEN
Value:
Confirm value:
```

1 回目と 2 回目の入力が一致しない場合や、空の値を入力した場合は、何も保存せずに失敗します。Ctrl+C で入力を中断した場合も、何も保存しません。入力した文字はそのまま値になります。Backspace で直前の 1 文字を消せますが、Ctrl+U などの編集キーは使えず、押すとその文字コードが値に含まれます。プロンプトで入力できるのは 1 行の値です。複数行の値（PEM 形式の証明書など）やファイルの内容は、`--stdin` で渡してください。

```bash
kapsaro set TLS_CERT --stdin < ./server.pem
```

パイプで入力を渡す場合や CI のスクリプトなど、対話端末がない環境で VALUE も `--stdin` も省略すると、入力を待たずに失敗します。

### エントリの削除

```bash
kapsaro unset OLD_KEY
kapsaro unset -n staging OLD_KEY
```

### エントリの取得

```bash
# 特定のキーの値を取得
kapsaro get DATABASE_URL

# KEY="VALUE" 形式で出力
kapsaro get --with-key DATABASE_URL

# すべてのエントリを取得
kapsaro get --all
kapsaro get --all --with-key

# 名前付きストアから取得
kapsaro get -n staging DATABASE_URL
```

### キー名の一覧表示

```bash
# キー名一覧を表示（値は復号されません）
kapsaro list

# 名前付きストアのキー名一覧を表示
kapsaro list -n staging
```

`kapsaro list` は値を復号せずに署名と信頼状態を検証します。

### シークレットを環境変数として注入してコマンドを実行

```bash
# デフォルトストアのシークレットを注入して実行
kapsaro run -- ./my-app

# 名前付きストアのシークレットを注入して実行
kapsaro run -n staging -- ./my-app

# 複数の引数を伴うコマンドを実行
kapsaro run -- python manage.py runserver
```

`kapsaro run` は親シェルの環境変数を継承し、そこから `KAPSARO_` で始まる変数を除去します。最後に復号した値を設定するため、親シェルの同名変数は上書きされます。

注意: kv-enc のキー名の制約は、英字か下線で始まり英数字と下線が続くことだけなので、`LD_PRELOAD`、`DYLD_INSERT_LIBRARIES`、`PATH`、`NODE_OPTIONS` など、ローダーや実行環境に影響する名前も設定できます。kv-enc に書き込めるメンバーは、`run` を実行する他のメンバーや CI の上でコードを実行させられます。dotenv 系のツールに共通する性質で、Kapsaro は名前による拒否や警告を設けていません。kv-enc の変更は、追加されるキー名も含めてレビューで確認してください。キー名は kv-enc の中で平文なので、Git の差分で確認できます。

### `.env` ファイルの一括インポート

```bash
# デフォルトストアへインポート
kapsaro import .env

# 名前付きストアへインポート
kapsaro import -n staging staging.env
```

既存のキーが存在する場合は上書きされます。

値は 1 行に書いてください。引用符で始まる値は同じ行の末尾を同じ引用符で閉じます。行末が同じ引用符でなければエラーになります。値の後ろのコメントには対応していないため、コメントは別の行に書いてください。改行を含む値はダブルクォートの中に `\n` と書きます。値そのものが引用符の文字で始まる場合は、値全体をダブルクォートで囲み、中の `"` を `\"`、`\` を `\\` と書きます。

```bash
PRIVATE_NOTE="first line\nsecond line"
```

形式に誤りがあると、インポート全体を中止し、行番号だけを表示します。値の一部をログに残さないため、行の内容は表示しません。値を途中で改行すると、書き方によっては誤りとして検出できず、続きの行の一部がキー名として平文で保存されることがあります。引用符で始めない値と、1 行目の末尾が同じ引用符で終わる値がこれに当たります。インポート後は `kapsaro list`（名前付きストアでは `kapsaro list -n staging` のように指定）でキー名を確認してから、変更をコミットしてください。

---

<a id="9-ファイルの暗号化と復号"></a>

## 5. ファイルの暗号化と復号

証明書や秘密鍵ファイル、バイナリデータなど、KV 形式に適さないファイルの保護には `encrypt` / `decrypt` を使用します。

### ファイルの暗号化

```bash
# ファイルを暗号化（カレントディレクトリに <ファイル名>.encrypted を生成）
kapsaro encrypt certs/ca.pem

# 出力先パスを明示して暗号化
kapsaro encrypt certs/ca.pem --out .kapsaro/secrets/ca.pem.encrypted

# 標準入力から暗号化してファイルへ保存
cat certs/ca.pem | kapsaro encrypt --stdin --out .kapsaro/secrets/ca.pem.encrypted

# 標準入力から暗号化して JSON を標準出力へ送出
cat certs/ca.pem | kapsaro encrypt --stdin --stdout > ca.pem.encrypted
```

暗号化時に電子署名が自動的に付与されます。

### ファイルの復号

```bash
# 署名を検証してファイルへ復号
kapsaro decrypt ca.pem.encrypted --out certs/ca.pem

# 復号結果を標準出力へ送出
kapsaro decrypt ca.pem.encrypted --stdout > certs/ca.pem

# 標準入力から暗号化 JSON を読み込んで復号
cat ca.pem.encrypted | kapsaro decrypt --stdin --stdout > certs/ca.pem
```

> [!WARNING]
> 復号した平文ファイルを Git にコミットしてはなりません。復号先ファイルは必ず `.gitignore` に指定してください。

### メタデータの確認（inspect）

ファイルを復号せずに、メタデータや署名状態を検査できます。

```bash
kapsaro inspect .kapsaro/secrets/default.kvenc
kapsaro inspect ca.pem.encrypted
```

表示される情報:

- 受信者一覧（メンバーハンドルおよび `kid`）
- 署名者および署名キーの `kid`
- 暗号化アルゴリズム（各 wrap の HPKE スイートを含む）
- 全 wrap が耐量子かどうか（`Post-quantum: yes`、または `Post-quantum: no` に続けて X25519 の鍵を持つ受信者）
- 署名のアルゴリズムと、署名が耐量子かどうか（Signature の節の `Post-quantum:` の行。複合署名は `yes`、Ed25519 は `no (Ed25519 signature)`）。この行は署名方式を示すもので、署名が検証できるかどうかには影響しません
- 作成日時および更新日時
- 開示履歴（除外された受信者の記録）

Signature Verification が `OK`、または JSON 出力の `signature_verification.verified` が `true` であることを確認してください。終了ステータスだけでは署名の有効性を判断できません。アクセスの確認には、KV ストアなら `run -- true`、ファイルなら `decrypt --stdout > /dev/null` も実行します。

### 形式の使い分け

| 対象データ | 推奨形式 | 理由 |
| :--- | :--- | :--- |
| アプリケーション設定値（`.env`） | kv-enc (`set`, `import`) | Git 差分の最小化、キー単位の更新管理 |
| 証明書（PEM） | file-enc (`encrypt`) | バイナリ・複数行データに対応 |
| SSH 秘密鍵 | file-enc (`encrypt`) | 改行・書式を保持 |
| 数十 MB 以上の大容量ファイル | 外部ストレージを推奨 | Base64 エンコードによりデータサイズが約 33% 増加するため |
| 数百 MB 以上の極大ファイル | Git 管理非推奨 | Git リポジトリ自体の肥大化を避けるため |

---

<a id="11-メンバー管理"></a>

## 6. メンバー管理

<a id="メンバー追加の-git-ワークフロー"></a>
<a id="member-addition-git-workflow"></a>

<a id="membership-completion"></a>

### メンバー変更の共通完了手順

`join` の PR をレビューした後は、メンバーの追加・鍵の交換・除外・CI メンバーの登録を、次の手順で完了させます。メンバー情報と、チームで共有するすべての暗号化ファイルを確認してください。

1. レビュー済みの変更を取得します。
   未コミットの変更がないことを確認し、マージされた最新コミットを取得します。
   ```bash
   git status --short
   git pull --ff-only
   ```

2. `rewrap` で受信者を同期します。
   既定では `secrets/` 配下の全ファイルが処理されます。参加メンバーの情報を確認して承認します。
   ```bash
   kapsaro member list
   kapsaro rewrap
   ```
   `secrets/` 外にある暗号化ファイルは `--target` を指定して同期します。
   ```bash
   kapsaro rewrap --target certs/ca.pem.encrypted
   ```
   kv-enc ファイルで受信者の鍵 ID（kid）の集合が変わる `rewrap`（受信者の追加と、同じハンドルでの鍵の交換）は、コンテンツ鍵（MK）を再生成して全エントリを再暗号化します。新メンバーが得るのは新しい MK だけなので、加入前の版は復号できません。ただし、加入時点の全エントリは読めます。受信者を増減させるのは `rewrap` だけで、`set`、`unset`、`import` は受信者を変えません。メンバーを追加した後に `rewrap` していない kv-enc ファイルへ `set`、`unset`、`import` を実行すると、書き込みは失敗し、`rewrap` を案内します。file-enc は、受信者を追加しても MK を維持します。file-enc の平文は作成後に変更できず、過去の版も同じ平文だからです。kv-enc の受信者追加で MK を再生成するようになる前の Kapsaro で、MK を維持したまま受信者を追加した kv-enc ファイルでは、当時の MK がすでに配られているため、後から `--rotate-key` を実行しても過去の版の境界は回復しません。file-enc は、同じハンドルの鍵を交換しても MK を維持します。kv-enc で鍵を交換する場合の扱いは、[定期的な鍵ローテーション手順](#regular-key-rotation) にあります。

3. 署名と復号を検証します。
   すべての対象ファイルについて、受信者が意図した構成であり、署名が有効で、復号できることを確認します。
   ```bash
   kapsaro member list
   kapsaro inspect .kapsaro/secrets/default.kvenc
   kapsaro member verify --approve
   kapsaro run -- true
   git diff --stat
   git diff -- .kapsaro/members/ .kapsaro/secrets/
   ```
   単体ファイルの場合:
   ```bash
   kapsaro inspect certs/ca.pem.encrypted
   kapsaro decrypt certs/ca.pem.encrypted --stdout > /dev/null
   ```
   各 `inspect` の Signature Verification が `OK`（JSON では `signature_verification.verified` が `true`）であることを確認します。名前付きストアは `-n` を付けてすべて確認してください。鍵の交換・除外を含め、`active` と `incoming` の両方を確認します。

4. 変更をコミットして共有します。
   メンバーの昇格、incoming ファイルの削除、暗号化ファイルの更新をまとめてコミットします。
   ```bash
   git add -A -- .kapsaro/members/ .kapsaro/secrets/
   git diff --cached --name-status
   git commit -m "Apply approved member changes and rewrap secrets"
   git push
   ```
   `secrets/` 外の暗号化ファイルも差分を確認し、コミット対象に追加します。

5. 利用するメンバーまたは CI ジョブで確認します。
   メンバーは共有したコミットを取得し、復号を確認します。
   ```bash
   git pull --ff-only
   kapsaro member verify --approve
   kapsaro run -- true
   ```
   利用するすべてのストアと単体ファイルを確認します。鍵交換時は [新鍵だけでの検証](#new-key-verification) を、CI では実際のランナーから共有コミットの検証を行います。

<a id="rewrap-recovery"></a>

### rewrap が途中で失敗した場合の復旧手順

`rewrap` の処理が中断したり一部失敗したりした場合は、次の手順で復旧します。

1. `git status` や `git diff` を確認し、成功したファイルと失敗したファイルを切り分けます。
2. 失敗原因（パーミッション、ロックの競合、マージ競合など）を解消します。
3. 失敗したファイルのみを対象に `--target` を指定して `rewrap` を再実行します。
   ```bash
   kapsaro rewrap --target .kapsaro/secrets/staging.kvenc
   ```
4. 全対象の検証を終えたら、共通完了手順に従ってコミット・共有します。

### 公開鍵ファイルを直接追加する

```bash
# 公開鍵ファイルを incoming へ登録
kapsaro member add bob.public.json

# レビュー用にコミットしてプッシュ
git add .kapsaro/members/incoming/bob@example.com.json
git commit -m "Add bob to kapsaro (incoming)"
git push
```

### メンバーの一覧と検証

```bash
# メンバー一覧を表示（active + incoming）
kapsaro member list

# 特定メンバーの詳細情報（鍵の種類を含む）を表示
kapsaro member show bob@example.com

# active メンバーを GitHub と照合
kapsaro member verify

# active メンバーを GitHub と照合して承認
kapsaro member verify --approve
```

`member verify` の終了ステータスは、検証に失敗したメンバーが 1 人でもいれば `1`、それ以外は `0` です。GitHub のレート制限や通信エラーで照合できなかった場合も失敗として扱い、理由を表示します。GitHub アカウントを登録していないメンバーは、公開鍵の署名などの検証だけを行います。検証に成功すれば `skipped` と数え、終了ステータスには影響しません。

`--approve` を付けた場合も、検証に失敗した鍵や、手元の承認記録と矛盾する鍵があれば `1` になります。確認画面で承認しなかった鍵は、失敗に数えません。

`--approve` を付けない `member verify` は秘密鍵を使わないため、CI での定期的な確認にも使えます。`KAPSARO_PRIVATE_KEY` を設定しないジョブかステップで実行してください。この変数を設定すると環境変数鍵モードになり、`member` コマンドは使えません。

照合では、GitHub アカウントを登録したメンバー 1 人につき、GitHub API を認証なしで 2 回呼び出します。認証なしの呼び出しは同じ IP アドレスから 1 時間に 60 回までに制限されています。レート制限で失敗した場合は、時間をおいて再実行してください。対象のメンバーが 30 人を超えると、1 回の実行では全員を照合できません。`kapsaro member verify alice@example.com bob@example.com` のようにメンバーを指定して 30 人以下に分け、1 時間以上の間隔を空けて実行してください。IP アドレスをほかの利用者と共有するランナーでは、30 人以下でも制限に達することがあります。

`member show` は Algorithm の行に、暗号化用の鍵に続けて署名用の鍵の種類を表示します。たとえば `Algorithm   : MLKEM768-X25519 + MLDSA65-Ed25519-SHA512` です。従来の鍵では `X25519 + Ed25519` と表示されます。

### ローカル信頼ストアの管理

```bash
# 承認済みキーの一覧を表示
kapsaro trust keys list

# 特定の承認キーを削除
kapsaro trust keys remove <kid>

# レビュー済み受信者セットの一覧を表示
kapsaro trust recipients list

# 180 日以上前の古い承認履歴を一括パージ
kapsaro trust keys purge --older-than 180d --force
kapsaro trust recipients purge --older-than 180d --force

# 信頼ストアの署名を現在の active 鍵へ移行
kapsaro trust resign
```

### メンバーの除外（離脱）

```bash
# 最新状態を取得
git status --short
git pull --ff-only

# メンバーを除外して暗号化ファイルを再ラップ
kapsaro member remove alice@example.com
kapsaro rewrap
```

[共通完了手順](#membership-completion) に従って変更内容をコミット・共有します。

### 除外後のシークレット再発行（ローテーション）

メンバーを除外し、関係するすべてのファイルで `rewrap` を実行すると、そのメンバーが新しい受信者一覧から外れ、コンテンツ鍵も更新されます。ただし、過去の暗号文や開示済みの値は引き続き利用できるため、次の手順で資格情報自体を再発行します。

1. 離脱メンバーが閲覧できた資格情報を特定します。
2. 発行元でトークン、パスワード、証明書を失効・再発行します。
3. 新しい値を[画面に表示しない入力](#secret-input)で Kapsaro に反映します。
   ```bash
   kapsaro set API_KEY
   kapsaro set DATABASE_PASSWORD
   ```
4. 対象の値をすべて更新し、利用者が共有後の更新を確認したら、必要に応じて開示履歴を消去します。
   ```bash
   kapsaro rewrap --clear-disclosure-history
   ```

開示履歴の消去は、運用上の判断を反映する操作です。資格情報の失効や Git の過去の履歴の削除は行いません。

---

<a id="12-鍵の管理とローテーション"></a>

## 7. 鍵の管理と更新

### 運用の基本原則

- 公開鍵は `.kapsaro/members/` にコミットし、秘密鍵は保護したローカルキーストアに保管する
- Kapsaro 秘密鍵の保護に使う Ed25519 SSH 鍵を、強いパスフレーズなどで保護する
- 侵害が疑われる場合は安全な端末から対応し、該当する SSH 鍵と Kapsaro 鍵を交換する。古い SSH 鍵は登録先で失効させ、各端末の `kapsaro trust keys remove <kid>` で漏洩鍵の承認を削除する
- 漏洩したのが自分の鍵なら、必要な復号を終えた後に、自分のすべての端末で `kapsaro key remove <kid>` も実行する。自分の端末は、ローカルキーストアにある自分の鍵の署名を、その鍵が `active` から外れた後も受理する。承認の削除だけでは受理は止まらない

以下の通常の手順では、メンバーの鍵を交換します。漏洩が疑われる場合は、漏洩鍵が `active` と `incoming` の両方から外れたことを確認し、関係するすべてのファイルに `rewrap --rotate-key` を実行して、発行元で資格情報を失効させます。同じハンドルの鍵を交換する `rewrap` は、kv-enc のコンテンツ鍵（MK）を再生成するため、古い秘密鍵と Git 履歴の古い MK では、交換後に追加される値を復号できません（[定期的な鍵ローテーション手順](#regular-key-rotation)）。file-enc は MK を維持しますが、平文は作成後に変わらないため、古い鍵で読める内容は交換前と同じです。kv-enc の鍵の交換で MK を再生成するようになる前の Kapsaro で鍵を交換した kv-enc ファイルは、旧版と同じ MK を使い続けている場合があります。古い鍵が漏洩した可能性があるなら、そのファイルに `rewrap --rotate-key` を実行してください。漏洩鍵には、通常の移行用の保管期間を適用しないでください。

### 鍵のステータス

| 状態 | 説明 |
| :--- | :--- |
| active | 新しい操作や署名に使う手元の選択中の鍵。ハンドルごとに 1 つ |
| available | その鍵宛てのファイルを復号できる旧世代の有効鍵 |
| expired | 有効期限を過ぎた鍵。緊急復旧には明示的な許可が必要 |

<a id="regular-key-rotation"></a>

### 定期的な鍵ローテーション手順

鍵の有効期間は既定で生成から 1 年間です。期限の 30 日前から警告が表示されます。

```bash
# 新しいローカル鍵を生成（自動的に active に設定され、既定でハイブリッド）
kapsaro key new

# 新しい公開鍵をワークスペースの incoming へ申請
kapsaro join

# レビュー用にコミットしてプッシュ
git add .kapsaro/members/incoming/alice@example.com.json
git commit -m "Rotate alice's key"
git push
```

マージ後、[共通完了手順](#membership-completion) に従って `rewrap` を実行し、完了コミットを共有します。

同じハンドルの鍵を交換する `rewrap` は、kv-enc のコンテンツ鍵（MK）を再生成して、全エントリを再暗号化します。端末の紛失でも有効期限による定期的な更新でも、交換後に追加する値を、古い秘密鍵と Git 履歴に残る古い MK では復号できないようにするためです。kv-enc は小さなテキストなので、再暗号化の負担は小さく済みます。

file-enc は、鍵を交換しても MK を維持します。file-enc の平文は作成後に変わらず、`encrypt` は毎回新しい MK を作るため、MK を作り直しても保護される内容が増えないからです。

`key new --no-pqc` は、暗号化に X25519、署名に Ed25519 を使う従来の鍵を作ります。更新できていない Kapsaro が残っていて、ハイブリッドの鍵や複合署名を読めない場合にだけ使ってください。

<a id="migrating-to-hybrid-keys"></a>

### ハイブリッドの鍵への移行

移行は任意です。X25519 と Ed25519 の鍵、およびその鍵で暗号化・署名したファイルは、そのまま使えます。ハイブリッドの鍵は暗号化用の鍵と署名用の鍵をどちらも置き換えるため、1 回の移行で済みます。ワークスペースをハイブリッドの鍵へ移す場合は、次の順に進めます。

1. 全メンバーと CI の実行環境で Kapsaro を更新します。古い版はハイブリッドの鍵、ハイブリッドの wrap を含むファイル、複合署名で署名したファイルを読めません。誰かが新しい鍵を作る前に済ませてください。
2. 各メンバーが [定期的な鍵ローテーション手順](#regular-key-rotation) で鍵を交換します。`key new` は既定でハイブリッドの鍵を作ります。新しい鍵 ID は、ほかのメンバーが改めて承認します。CI 用メンバーの鍵も同じ手順で交換し、CI 用の保護付き秘密鍵を書き出し直します。
3. `rewrap` でファイルを書き直します。`rewrap` は書き直したファイルに、実行したメンバーの鍵で署名します。新しい鍵に切り替えたメンバーが実行してください。file-enc では、最後の X25519 の鍵が `rewrap` で置き換わると、ファイル内の wrap がすべてハイブリッドになり、`rewrap` が該当するファイルごとに `rewrap --rotate-key --target <file>` を勧める案内を表示します。kv-enc は鍵の交換で MK を再生成するため、案内は表示されません。
4. 耐量子の保護が必要な file-enc は、案内に示されたコマンド `kapsaro rewrap --rotate-key --target <file>` で、そのファイルのコンテンツ鍵を作り直します。実行するかどうかは利用者が判断します。
5. 各メンバーが `kapsaro trust resign` を実行し、ローカルの信頼ストアの署名を新しい鍵に付け替えます。信頼ストアの次の更新でも自動で付け替わります。
6. 旧鍵を取り除きます。`members/active/` に旧鍵が残っていないことを確認し、不要になった自分の旧鍵を `kapsaro key remove <old_kid>` でローカルキーストアから削除します。
7. `kapsaro doctor -v` または `kapsaro doctor --json` と、ファイルごとの `kapsaro inspect <file>` で、X25519 の鍵または Ed25519 の署名鍵を持つメンバー、X25519 の wrap、Ed25519 で署名したファイルが残っていないことを確認します。旧鍵が残っていても、doctor は鍵の種類と署名方式の結果を問題なし（✓）として示すため、各結果のメッセージを読んでください。メッセージには X25519 や Ed25519 の鍵を使い続けているメンバーと受信者、ファイルごとの署名方式が示されます。

移行の途中でも書き込みは止まりません。Ed25519 で署名したファイルと複合署名のファイルはどちらも受け付けられ、署名鍵の種類についての警告は出ません。この間のファイルには両方の wrap が入り、`encrypt`、`set`、`unset`、`import`、`rewrap` は、X25519 の鍵を持つ受信者を示す警告を表示します。

```
Warning: secrets/app.kvenc is not protected against future quantum attacks because these recipients still use X25519 keys: bob@example.com, carol@example.com
```

wrap がすべてハイブリッドだったファイルに、コンテンツ鍵を維持したまま X25519 の wrap が加わる場合は、旧版のファイルも新しい X25519 の wrap から復号できるようになる旨を警告します。コンテンツ鍵を維持するのは、file-enc への受信者追加と、file-enc で鍵の交換により X25519 の鍵に替わる場合です。kv-enc は受信者の追加でも鍵の交換でもコンテンツ鍵を再生成するため、この警告は出ません。全受信者が X25519 の鍵になり、混在の警告が出ない場合も、この警告は表示されます。

`rewrap` の結果、コンテンツ鍵を維持したままファイルから X25519 の wrap がなくなると、次の案内が表示されます。

```
Note: All recipients of secrets/app.env.encrypted now use hybrid post-quantum (X-Wing) encryption keys. Earlier versions in Git history still hold this content key under X25519 wraps; to replace it, run: kapsaro rewrap --rotate-key --target='/home/alice/project/secrets/app.env.encrypted'
```

これらのメッセージは標準エラー出力に書き出され、`--quiet` を指定しても抑制されません。`rewrap` は案内をファイルの保存直後に表示するため、同じ一括処理が途中で中断しても案内は失われません。案内のコマンドはファイルを絶対パスで指定し、シェルの 1 語になるよう引用しています。`rewrap` が使うワークスペースは `--target` ではなく、実行した場所か `--workspace`、`--global` で決まります。このため、元の `rewrap` と同じワークスペースで実行してください。同じディレクトリで実行するか、同じ `--workspace` または `--global` を付けます。パスを安全に表示できない場合、案内はコマンドを示さず、`--target` で対象のファイルを指定するよう求めます。

署名が量子計算機に耐えるのは、読み手が受け付ける署名者の鍵がすべてハイブリッドの鍵であるときだけです。Ed25519 の署名鍵を持つメンバーが `members/active/` に 1 人でも残っている間は、量子計算機を持つ攻撃者がそのメンバーの署名を偽造できます。ローカルキーストアに残した自分の Ed25519 の旧鍵も、その署名を承認の記録の確認を省いて受け付けるため、同じ弱点になります。このため、手順 6 は移行の一部です。旧鍵を削除すると、その鍵で wrap された Git 履歴上の旧版は復号できなくなります。旧版を読む必要がある間は旧鍵を残すことになり、削除するまでは弱点が残ります。

SSH 鍵による裏付けと、SSH 署名による秘密鍵の保護は、利用者の SSH 鍵（Ed25519）に依存したままです。新しい鍵を `kapsaro member verify --approve` で承認するときは、鍵 ID を本人とリポジトリ以外の経路で照合してください。

> [!IMPORTANT]
> Git の履歴には各ファイルの旧版が残り、その X25519 の wrap から同じコンテンツ鍵を取り出せます。移行しても、過去の内容は耐量子の保護を得られません。コンテンツ鍵を更新して保護されるのは以降の版で、旧版は対象になりません。将来の量子計算機で解読されたくないシークレットは、移行後に発行元サービスで値そのものを更新してください。Ed25519 で署名された旧版も履歴に残ります。Kapsaro が検証するのは作業ツリーにある現行の版で、旧版は検証の対象になりません。旧版をチェックアウトして読む場合は、その版の署名者の鍵を読み手が受け付けている必要があり、扱いは従来と変わりません。

<a id="new-key-verification"></a>

### 新しい鍵単体での復号検証

新鍵が正しく機能しているかを手元の旧鍵に頼らず独立して検証するには、一時ディレクトリを使って隔離テストを行います。

```bash
(
  set -eu
  umask 077
  unset KAPSARO_PRIVATE_KEY KAPSARO_KEY_PASSWORD
  source_home="$HOME/.config/kapsaro"
  new_kid='<new_kid_without_hyphens>'
  rotation_check=$(mktemp -d)
  trap 'rm -rf "$rotation_check"' EXIT
  rotation_home="$rotation_check/home"
  mkdir -p "$rotation_home/keys/alice@example.com"
  cp -R "$source_home/keys/alice@example.com/$new_kid" \
    "$rotation_home/keys/alice@example.com/"
  kapsaro key activate "$new_kid" --home "$rotation_home" \
    --member-handle alice@example.com
  kapsaro key list --home "$rotation_home" --member-handle alice@example.com
  git clone <repo-url> "$rotation_check/repo"
  kapsaro member verify --approve --home "$rotation_home" \
    --workspace "$rotation_check/repo/.kapsaro" --member-handle alice@example.com
  kapsaro run --home "$rotation_home" --workspace "$rotation_check/repo/.kapsaro" \
    --member-handle alice@example.com -- true
)
```

通常の鍵更新では、検証後も 1〜3 か月程度は旧鍵を保持し、チームが更新を取得する時間を確保してから削除します。漏洩した鍵は、前述の侵害時の手順で対応してください。

```bash
kapsaro key remove <old_kid>
```

### コンテンツ暗号化鍵のローテーション

内容のマスター鍵（MK）から、ファイルや KV エントリを暗号化する鍵（CEK）を導出します。`secrets/` 配下のファイルで MK を生成し直し、内容を再暗号化するには、次を実行します。

```bash
kapsaro rewrap --rotate-key
```

別の場所の暗号化ファイルは `--target` で指定し、[共通の検証・コミット手順](#membership-completion) を完了させます。受信者の削除時と、kv-enc ファイルの受信者の kid の集合が変わるとき（受信者の追加と、同じハンドルでの鍵の交換）にも MK は自動で更新されます。kv-enc で追加時に MK を更新するのは、MK を維持すると、新メンバーが Git 履歴から加入前の版や、加入前に削除された項目も復号できてしまうためです。鍵の交換時に更新するのは、古い秘密鍵と Git 履歴の古い MK で、交換後に追加する値を復号できないようにするためです。file-enc への受信者の追加と鍵の交換では MK を維持します。ハイブリッドの鍵へ移行した後は、この更新で、Git 履歴に残る旧い X25519 の wrap から取り出せるコンテンツ鍵を置き換えます（[ハイブリッドの鍵への移行](#migrating-to-hybrid-keys) を参照）。鍵を更新しても平文の値は変わらないため、発行元サービスのパスワードやトークンは別途再発行します。

---

<a id="ci-setup"></a>

<a id="13-cicd-連携"></a>

## 8. CI/CD 連携

CI ジョブでは、パスワードで保護した秘密鍵を環境変数から読み込めます。ランナーにはワークスペースのチェックアウトが必要ですが、SSH エージェントや事前に用意したローカルキーストアは不要です。

### 運用モデル

環境変数鍵モードで使えるのは `run`、`get`、`decrypt`、`list` と、読み取り専用の診断コマンド `doctor` です。鍵生成、`rewrap`、メンバー管理は開発者の端末で行います。これは CLI コマンド側の制限です。エクスポートした鍵自体は署名にも使えます。`member verify` による定期的な確認は、`KAPSARO_PRIVATE_KEY` を設定しない別のジョブかステップで実行できます。

承認記録を保持しない信頼済みジョブでは、`KAPSARO_STRICT_KEY_CHECKING=no` を設定します。読み取り時に手元の鍵承認記録との照合を省略しますが、署名、復号時の鍵所持証明、公開鍵、有効メンバーとしての認可、受信者の整合性は引き続き検証します。既存のローカル状態に安全上の問題がある場合や、信頼ストアが不正な場合はエラーになります。`no` を設定したまま `encrypt`、`set`、`unset`、`import`、`rewrap` を実行すると、暗号化ファイルを書き込む前にエラーで停止します。

CI では使うワークスペースを `--workspace` で指定することを推奨します。`KAPSARO_WORKSPACE` と設定の `workspace` も含めてどれも指定しないと、作業ディレクトリをもとに自動検出します。このため、リポジトリに複数のワークスペースがある場合は、ステップの作業ディレクトリによって使うワークスペースが変わります。

CI の秘密情報を渡してよいのは、次の 3 つの条件をすべて満たす場合だけです。保守担当者がワークフローを管理していること、チェックアウトで保護されたブランチ・タグまたは信頼済みのマージ後コミットを取得すること、ランナーが信頼でき、未承認の処理から分離されていることです。フォークや未承認 PR のジョブ、`pull_request_target`、攻撃者が変更できるコードを取得するジョブ、信頼できないランナーには渡さないでください。秘密情報を渡した後も、取得するコードは信頼済みの版に限定します。

### セットアップ手順

#### ステップ 1: CI 専用メンバーの作成

```bash
git status --short
git pull --ff-only
kapsaro key new --member-handle ci@example.com
kapsaro join --member-handle ci@example.com
```

#### ステップ 2: CI メンバーの追加と rewrap

```bash
git add .kapsaro/members/incoming/ci@example.com.json
git commit -m "Add CI member"
git push

# PR マージ後:
git pull --ff-only
kapsaro rewrap
git add -A -- .kapsaro/members/ .kapsaro/secrets/
git commit -m "Rewrap secrets for CI member"
git push
```

[共通完了手順](#membership-completion) に従って受信者と署名を確認し、復号を検証します。`secrets/` 外の暗号化ファイルも共有コミットに含めてください。

#### ステップ 3: CI 用秘密鍵のエクスポート

```bash
kapsaro key export --private --member-handle ci@example.com --out ci-key.txt
```

強力なパスフレーズ（UTF-8 で 20 バイト以上）を設定します。

#### ステップ 4: CI プラットフォームへのシークレット登録

以下の 2 つの環境変数を CI プラットフォームのシークレット設定に登録します。

- `KAPSARO_PRIVATE_KEY`: `ci-key.txt` の内容
- `KAPSARO_KEY_PASSWORD`: エクスポート時に設定したパスフレーズ

登録後は端末上の `ci-key.txt` を削除し、Git、ログ、バックアップにも残さないでください。エクスポートした鍵とパスワードを同じ CI の保管先に保存できますが、その保管先が侵害されると両方が漏洩します。パスワード保護が主に防ぐのは、鍵ファイルだけが漏洩した場合の被害です。

ランナーで共有コミットを使った `kapsaro run -- true` が成功してから、デプロイを実行します。必要な名前付きストアと単体ファイルもすべて確認してください。CI 鍵を交換する場合は、両方の環境変数を更新して新鍵で確認し、古い受信者鍵を除外した暗号化ファイルを共有します。

### GitHub Actions の設定例

この例は Kapsaro を `v0.99.4-beta` に固定し、ダウンロードしたアーカイブの GitHub 証明を検証してから展開・実行します。`main` とランナーは、上記の条件を満たすように設定してください。

```yaml
name: Deploy
on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4

      - name: Install kapsaro
        shell: bash
        run: |
          set -euo pipefail
          command -v curl
          command -v tar
          command -v gh

          kapsaro_tag=v0.99.4-beta
          kapsaro_archive="kapsaro-${kapsaro_tag}-x86_64-unknown-linux-gnu.tar.gz"
          kapsaro_bundle="kapsaro-${kapsaro_tag}.sigstore.jsonl"
          kapsaro_url="https://github.com/ebisawa/kapsaro/releases/download/${kapsaro_tag}"
          kapsaro_download="$(mktemp -d "${RUNNER_TEMP}/kapsaro-download.XXXXXX")"
          kapsaro_install="$(mktemp -d "${RUNNER_TEMP}/kapsaro-bin.XXXXXX")"
          trap 'rm -rf "${kapsaro_download}"' EXIT

          curl -fsSL "${kapsaro_url}/${kapsaro_archive}" \
            -o "${kapsaro_download}/${kapsaro_archive}"
          curl -fsSL "${kapsaro_url}/${kapsaro_bundle}" \
            -o "${kapsaro_download}/${kapsaro_bundle}"
          gh attestation verify "${kapsaro_download}/${kapsaro_archive}" \
            --bundle "${kapsaro_download}/${kapsaro_bundle}" \
            --repo ebisawa/kapsaro \
            --signer-workflow ebisawa/kapsaro/.github/workflows/release.yml

          tar -xzf "${kapsaro_download}/${kapsaro_archive}" -C "${kapsaro_install}"
          kapsaro_version="$("${kapsaro_install}/kapsaro" --version)"
          printf '%s\n' "${kapsaro_version}"
          if [[ "${kapsaro_version}" != "kapsaro ${kapsaro_tag#v}" ]]; then
            echo "::error::Unexpected kapsaro version"
            exit 1
          fi
          printf '%s\n' "${kapsaro_install}" >> "${GITHUB_PATH}"

      - name: Run with secrets
        env:
          KAPSARO_PRIVATE_KEY: ${{ secrets.KAPSARO_PRIVATE_KEY }}
          KAPSARO_KEY_PASSWORD: ${{ secrets.KAPSARO_KEY_PASSWORD }}
          KAPSARO_STRICT_KEY_CHECKING: "no"
        shell: bash
        run: |
          set -euo pipefail
          kapsaro run --workspace "${GITHUB_WORKSPACE}/.kapsaro" -- true
          kapsaro run --workspace "${GITHUB_WORKSPACE}/.kapsaro" -- ./deploy.sh
```

---

<a id="10-ワークスペースの健全性確認doctor"></a>

## 9. 診断

kapsaro doctor は、通常ワークスペース、HOME/.kapsaro/、手元の鍵・設定・承認履歴を一括して読み取り専用で診断し、いま秘密情報を読み書きできるかと、残っている作業を示します。--workspace は通常側の対象を、--home はローカル状態の対象を変更します。同じディレクトリを別名で選んだ場合は一度だけ検査し、-v の Paths に両方の選択元を表示します。

通常ワークスペースの候補がない場合と、グローバルワークスペースが未作成の場合、その対象は診断しません。どちらもない場合は全体の状態を No workspace とし、kapsaro init、kapsaro join、kapsaro init --global を案内します。明示した対象が存在しない場合、構造が不正な場合、HOME が不正な場合は必須の指摘です。一方が失敗しても、取得できる他の診断を続けます。グローバルワークスペースが Git の管理外にある配置は正常です。

```bash
kapsaro doctor
kapsaro doctor --verbose
kapsaro doctor --json
kapsaro doctor --workspace .kapsaro --home ~/.config/kapsaro
```

参加 PR のレビュー時、`rewrap` や鍵更新の前後、CI 用の `KAPSARO_PRIVATE_KEY` 設定時に実行してください。リリース前の確認、定期監査、端末の移行、ローカル状態の復旧にも使えます。

診断項目は次のとおりです。

- ワークスペース構造と Git との対応
- active と incoming のメンバー情報、鍵の有効期限、重複する `kid`、GitHub 検証状態
- active メンバーの KEM 鍵と署名鍵の種類、暗号化ファイルの署名方式、全 wrap ハイブリッドかどうか。結果は `doctor -v` と `doctor --json` だけに表示します。X25519 の鍵を持つ受信者や Ed25519 の署名鍵を持つメンバーがいても結果は問題なし（✓）で、該当するメンバーをメッセージに挙げます。これらについて `doctor` はコンテンツ鍵のローテーションを勧めません
- ローカルキーストアの利用可否と有効な秘密鍵の読み取り
- ローカル信頼ストアの承認状態
- `<KAPSARO_HOME>` 配下とグローバルワークスペースの権限と所有者
- ローカル状態とグローバルワークスペースの一方が、他方の中にあるかどうか
- 中断された書き込みで残った一時ファイル
- `.kapsaro/secrets/` 配下の暗号化ファイルの完全性と署名
- `KAPSARO_PRIVATE_KEY` に設定した環境変数鍵と `KAPSARO_STRICT_KEY_CHECKING` の値

### 診断ステータスの見方

既定の出力は先頭行、領域の一覧、指摘、参考の順に並びます。初期化した直後で、メンバーが本人だけの場合の例を示します。

```
$ kapsaro doctor
✓ Ready   You can read and write secrets in ./.kapsaro

  ✓ Your key      alice · expires 2027-12-16, in 364 days
  ✓ Members       1 active
  ✓ Secrets       1 store · every member can read it
  ✓ This device   ~/.config/kapsaro · owner-only access

  · GitHub  Keys are not bound to GitHub accounts. Compare SSH
            fingerprints in person before you approve a new member.

  kapsaro doctor -v lists every check
```

先頭行は秘密情報を使えるかどうかを示します。複数の状態に当てはまる場合は、表の上にある状態を表示します。

| 先頭行 | 意味 |
| :--- | :--- |
| Not ready | 必須の指摘が 1 件以上ある |
| No workspace | 診断するワークスペースがない |
| Waiting for approval | すべてのワークスペースで、参加の承認を待っている |
| Partly ready | メンバーかどうかにかかわらず読めないストアがある。または、一部のワークスペースでだけ承認を待っている |
| Ready · N to do | 読み書きできるが、推奨の指摘が N 件ある |
| Ready | 読み書きでき、残っている作業もない |

環境変数鍵モードでは Ready を CI ready、Not ready を CI not ready と表示します。

doctor は、メンバーかどうかと、各ストアを読めるかどうかを別々に判定します。再暗号化しないままメンバーから外された人は、外される前に暗号化されたストアを引き続き読めます。この場合、先頭行は Ready · N to do となり、読み書きではなく読み取りだけができることを示します。メンバーでないことは推奨の指摘として示します。

終了ステータスは、必須の指摘が 1 件以上あれば `1`、それ以外は `0` です。推奨、待ち、参考、確認できなかったチェックは終了ステータスに影響しません。--json を付けた場合も同じです。問題なしが示すのは、そのチェックで確認した範囲です。

領域の一覧は Your key（自分の鍵）、Members（メンバー）、Secrets（暗号化したストア）、This device（この端末のローカル状態）の状態を 1 行ずつ示します。ワークスペース自体に指摘がある場合と -v を付けた場合は、Workspace の行も加わります。行末の → に続く数字はその行の状態の元になった指摘の番号です。その領域のチェックが出した指摘に加えて、前提のチェックが指摘を出したためにその領域のチェックを実行しなかった場合は、前提のチェックの指摘の番号も示します。前提のチェックも実行されなかった場合は、前提をたどり、実行しなかった原因になった指摘の番号を示します。まだ受信者に含まれていないために読めないストアがあって Secrets の行が ○ の場合は、メンバーとしての自分の立場についての指摘の番号も示します。待ちの指摘は ○ で示すため、行には番号を付けません。各チェックは 1 つの対象の 1 つの性質を判定するので、1 つの状態は 1 件の指摘になります。たとえば他人が読める秘密鍵ファイルは This device の指摘 1 件になります。doctor は安全でない鍵ファイルを読み込まないため、Your key の行も同じ番号を示します。通常ワークスペースとグローバルワークスペースの両方が対象の場合は、Members と Secrets をワークスペースごとに示します。環境変数鍵モードでは Your key の代わりに CI key を示し、This device は示しません。

記号と指摘の段階は次のとおりです。

| 記号 | 意味 | 指摘の見出し |
| :--- | :--- | :--- |
| ✗ | 必須。誰かの読み書きを妨げている、または完全性・機密性が損なわれている。続行する前に解消してください | Must fix |
| ! | 推奨。放置すると問題になる、または手順が途中で止まっている | To do |
| ○ | 待ち。自分では進められず、ほかのメンバーの操作を待っている。先頭行の No workspace にも使う | Next |
| ✓ | 問題なし | |
| · | 参考、または確認できなかったチェック | |
| – | 該当なし。-v だけに表示 | |

指摘には通し番号を振り、題、説明、操作の行を並べます。操作の行には次のラベルが付きます。

| ラベル | 内容 |
| :--- | :--- |
| Run | 自分で実行するコマンド。実行すれば指摘が解消する |
| Ask | ほかのメンバーへの依頼。依頼先と、その人が実行するコマンドを示す |
| Verify | 実行前に照合する値。新しいメンバーの SSH 指紋など |
| Share | 相手に渡す値。自分の SSH 指紋など |
| Find | 原因を調べるコマンド。実行しただけでは解消しない |
| Detail | 原因の詳細 |

暗号化ファイルが改変され、鍵ディレクトリをほかのユーザーが読める場合の例を示します。終了ステータスは `1` です。

```
$ kapsaro doctor
✗ Not ready   1 problem must be fixed in ./.kapsaro

  ✓ Your key      alice · expires 2027-12-16, in 364 days
  ✓ Members       1 active
  ✗ Secrets       1 store · default is damaged            → 1
  ! This device   keys/ can be read by other users        → 2

  Must fix
  1  secrets/default.kvenc is damaged or was changed outside kapsaro
     kapsaro refuses to read it until it is restored.
     Detail  Signature verification failed
     Find    git log --oneline -- .kapsaro/secrets/default.kvenc
             then restore the last version you trust

  To do
  2  Your key directory can be read by other users
     Run     chmod -- go-rwx ~/.config/kapsaro/keys

  · GitHub  Keys are not bound to GitHub accounts. Compare SSH
            fingerprints in person before you approve a new member.
```

Run、Ask、Find のコマンドはコピーしてそのまま実行できる形で示し、各引数を POSIX シェル向けに引用します。doctor に --home、-m、-w を指定した場合は、Run で示す kapsaro のコマンドにも同じ指定を付けます。ストア名、メンバーハンドル、パスに表示できない文字が含まれる場合と、パスが UTF-8 として読めない場合は、コマンドを示さず、Detail でその旨を伝えます。

参考は運用方針として知っておくとよい情報と、オフラインでの GitHub 照合のように確認できなかったチェックを、1 件につき 1〜2 行で示します。前提のチェックが問題を見つけたために実行しなかったチェックは参考に含めず、その領域の行がその指摘を示します。指摘がない場合は、最後に -v ですべてのチェックを表示できることを示します。

### 詳細表示と JSON 出力

-v（--verbose）は各領域の下に、属するチェックを 1 行ずつ、記号と内容で示します。該当なしと確認できなかったチェックも含めます。前提のチェックが問題を見つけたために実行しなかったチェックには – を付け、行の先頭にチェックの名前を示します。チェック ID は JSON 出力にだけ含めます。最後の Paths にはワークスペース、ローカル状態、グローバルワークスペースの絶対パスと選択元を示します。

--json は kapsaro-doctor/2 形式の JSON オブジェクトを 1 つ出力します。トップレベルのフィールドは format、status、exit_code、reader、workspaces、areas、issues、notes、checks です。status は先頭行の状態を ready、ready_with_actions、partly_ready、waiting、not_ready、no_workspace のいずれかで示し、exit_code は終了ステータスを示します。workspaces の各要素は id、kind（project または global）、path（絶対パス）、source（選択元）、role（読み手の立場）を持ち、areas、issues、notes、checks の workspace がその id を参照します。issues の番号は text 出力の番号と同じで、areas の各要素の issues は、その領域の行が示す番号を並べます。領域が読み手の立場を待っている場合は、待っている指摘の番号も加えます。前提のチェックが問題を見つけたために実行しなかったチェックの result は not_checked です。--json の出力は -v の有無にかかわらず、すべてのチェックを含みます。機械処理では title や message の文言を使わず、指摘と参考は code、チェックは id で識別してください。

### ローカル状態のパーミッション設定

`<KAPSARO_HOME>` は本人だけがアクセスできるようにし、ディレクトリを `0700`、ファイルを `0600` にします。

```bash
chmod -R go-rwx ~/.config/kapsaro
kapsaro doctor
```

---

<a id="14-よくある質問faq"></a>

## 10. 問題解決とよくある質問

### 全般

#### Q: 専用サーバーやクラウド基盤は必要ですか？
専用サービスは不要です。暗号化・復号・署名検証はローカルで行います。任意の GitHub 本人確認にはネットワーク接続が必要です。

#### Q: GPG や PGP の設定は必要ですか？
不要です。手元の鍵保護には Ed25519 SSH 鍵を使い、暗号化用・署名用の鍵は Kapsaro が管理します。

#### Q: チーム共通のマスターパスワードを管理する必要がありますか？
不要です。Kapsaro は内容のマスター鍵を、各受信者の公開鍵を使って HPKE で個別に保護します。

#### Q: `.kapsaro/members/` を GitHub で公開しても安全ですか？
ファイルに含まれるのは公開鍵と識別情報で、秘密鍵は含まれません。チーム共有のためにコミットできますが、リポジトリを公開する前にメンバーの識別情報などの公開範囲を確認してください。

<a id="q-why-is-the-ssh-agent-needed"></a>

#### Q: SSH エージェントはなぜ必要ですか？

SSH エージェントは SSH 秘密鍵ファイルを Kapsaro に渡さずに署名するために使います。その署名から手元の Kapsaro 鍵を保護・復号します。直接署名する場合は `--ssh-keygen --ssh-identity ~/.ssh/id_ed25519` を指定するか、グローバル設定に `ssh_signing_method = "ssh-keygen"` を保存してください。Windows 側の SSH エージェントを使う場合は [WSL ガイド](wsl_user_guide_ja.md) を参照してください。

使用するエージェントは、`~/.ssh/config` の `IdentityAgent`、環境変数 `SSH_AUTH_SOCK` の順に決まります。Kapsaro が読むのは、`Host` や `Match` より前に書いた `IdentityAgent` と `Host *` の中の `IdentityAgent` だけです。複数ある場合は最初に書かれた値を使います。`Include` で読み込むファイルは参照しません。この範囲で `IdentityAgent none` を指定すると、`SSH_AUTH_SOCK` が設定されていてもエージェントを使いません。この場合、署名方式が `auto` なら `ssh-keygen` で署名します。

#### Q: 将来の量子攻撃に対して保護されていないという警告が出るのはなぜですか？

ファイルに、X25519 の鍵を持つ受信者向けの wrap が残っているためです。X25519 の wrap が 1 つあれば、将来の量子計算機を持つ攻撃者がコンテンツ鍵を取り出せます。このため、全受信者の暗号化用の鍵がハイブリッド（X-Wing）の鍵になって初めてファイルが保護されます。警告には該当する受信者が表示されます。その受信者に鍵の交換を依頼してください。[ハイブリッドの鍵への移行](#migrating-to-hybrid-keys) を参照してください。

#### Q: 古い Kapsaro でファイルや鍵を読めないのはなぜですか？

ハイブリッドの鍵に対応する前の版は、ハイブリッドの公開鍵、複合署名の署名鍵、`hpke-25722-1-3` の wrap、複合署名（`mldsa65-ed25519-sha512`）で署名したファイルを読めません。全端末と CI の実行環境で Kapsaro を更新してください。ハイブリッドの wrap が 1 つでもあるファイルと、ハイブリッドの鍵で署名したファイルは、それらの版では読めなくなります。ワークスペースで最初のハイブリッドの鍵を使う前に、全員を更新してください。

<a id="git-conflict-resolution"></a>

### 暗号化ファイルの Git コンフリクト解消手順

#### Q: Git マージ時に暗号化ファイルが競合した場合はどうすればよいですか？

KV ストアはキーごとに値を暗号化しますが、電子署名はファイル全体を対象としています。そのため、並行ブランチで異なるキーを変更した場合でも、署名メタデータ行の変更によって競合が発生します。暗号化されたテキスト行を手作業で結合してはなりません。両方のコミットを一時ブランチに保持した上で、正常なドキュメントを起点に変更操作を再適用します。

通常のマージで競合が発生した場合は、次の手順で解消します。

1. 両方のコミットを一時ブランチに退避します。
   ```bash
   git status --short
   git branch recovery/local HEAD
   git branch recovery/other MERGE_HEAD
   ```

2. 採用する変更内容に合意します。
   キーの追加・更新・削除についてチーム内で確認・合意します。

3. 起点となる正常なコミットからファイルを復元します。
   ```bash
   base_commit=$(git rev-parse recovery/other)
   git restore --source="$base_commit" --worktree -- .kapsaro/secrets/default.kvenc
   kapsaro inspect .kapsaro/secrets/default.kvenc
   ```
   Signature Verification が `OK` であることを確認します。メンバー構成が異なる場合は先に `rewrap` を実行します。
   ```bash
   kapsaro rewrap --target .kapsaro/secrets/default.kvenc
   ```

4. 他方の変更を `set` と `unset` で再適用します。
   ```bash
   kapsaro set DATABASE_URL
   kapsaro set API_TOKEN
   kapsaro unset OLD_KEY
   ```

5. 検証してマージを完了します。
   ```bash
   kapsaro inspect .kapsaro/secrets/default.kvenc
   kapsaro list
   kapsaro run -- true
   git add -A -- .kapsaro/members/ .kapsaro/secrets/
   git commit -m "Merge approved secret changes"
   git push
   ```

---

<a id="15-コマンドリファレンス"></a>

## 11. コマンド・設定リファレンス

### 共通オプション

| オプション | 説明 |
| :--- | :--- |
| `--home <path>` | ローカル状態ディレクトリを指定（既定: `~/.config/kapsaro/`） |
| `-w` / `--workspace <path>` | ワークスペースのルートパスを指定 |
| -g / --global | HOME/.kapsaro/ を選択。--workspace と排他。doctor はオプションなしで両方を診断 |
| `-m` / `--member-handle <handle>` | 使用するメンバーハンドルを指定 |
| `-i` / `--ssh-identity <path>` | Ed25519 SSH 秘密鍵、またはエージェント署名で使う公開鍵ファイルのパス |
| `--ssh-agent` | `ssh-agent` による署名を強制 |
| `--ssh-keygen` | `ssh-keygen` コマンドによる署名を強制 |
| `--json` | 構造化 JSON 形式で出力 |
| `-q` / `--quiet` | 成功メッセージ等の出力を抑制 |
| `-v` / `--verbose` | 詳細な診断・実行情報を表示 |
| `--debug` | 内部デバッグトレースログを出力 |
| `-n` / `--name <name>` | 名前付き KV ストアを選択（既定: `default`） |
| `-f` / `--force` | 対応するコマンドの確認プロンプトを省略 |
| `--allow-expired-key` | 期限切れ鍵による緊急復号・検証を許可 |

### カテゴリ別コマンド一覧

| カテゴリ | コマンド | 説明 |
| :--- | :--- | :--- |
| 初期設定 | `kapsaro init [--no-pqc]` | ワークスペースを初期化し、初期メンバーを登録。`--no-pqc` で新規生成する鍵を従来の方式（X25519 と Ed25519）にする |
| | `kapsaro join [--no-pqc]` | 既存ワークスペースへの参加申請を作成。`--no-pqc` で新規生成する鍵を従来の方式（X25519 と Ed25519）にする |
| KV 操作 | `kapsaro set <KEY> <VALUE>` | シークレットを追加または更新 |
| | `kapsaro set <KEY>` | 値をプロンプトで 2 回入力して追加または更新（入力した文字は表示されない） |
| | `kapsaro set <KEY> --stdin` | 標準入力からシークレットを入力 |
| | `kapsaro get <KEY>` | 特定のシークレットを復号して表示 |
| | `kapsaro get --all` | すべてのシークレットを復号して表示 |
| | `kapsaro unset <KEY>` | キーをストアから削除 |
| | `kapsaro list` | シークレットを復号せずにキー名一覧を表示 |
| | `kapsaro import <file>` | 既存の `.env` ファイルを一括インポート |
| | `kapsaro run -- <cmd>` | シークレットを環境変数として注入してコマンドを実行 |
| ファイル操作 | `kapsaro encrypt <file>` | 任意ファイルを暗号化（file-enc 形式） |
| | `kapsaro decrypt <file>` | 暗号化ファイルを復号 |
| | `kapsaro inspect <file>` | 暗号化ファイルのメタデータ・署名・受信者を検査 |
| 診断 | `kapsaro doctor` | ワークスペース、鍵、信頼ストアの健全性を診断 |
| メンバー管理 | `kapsaro member list` | 全メンバーと各キー ID を一覧表示 |
| | `kapsaro member show <handle>` | 特定メンバーの詳細情報を表示 |
| | `kapsaro member verify` | メンバー公開鍵を GitHub と照合 |
| | `kapsaro member verify --approve` | メンバー公開鍵を GitHub と照合して承認 |
| | `kapsaro member add <file>` | 公開鍵ファイルを `members/incoming/` に追加 |
| | `kapsaro member remove <handle>` | メンバーをワークスペースから除外 |
| | `kapsaro rewrap` | 受信者情報を同期し、未承認メンバーを昇格 |
| 信頼ストア | `kapsaro trust keys list` | ローカル信頼ストア内の承認済み鍵を表示 |
| | `kapsaro trust keys remove <kid>` | 特定の承認記録を削除 |
| | `kapsaro trust recipients list` | レビュー済み受信者セットを表示 |
| | `kapsaro trust resign` | 信頼ストアの署名を現在の有効鍵で再署名 |
| 鍵管理 | `kapsaro key new [--no-pqc]` | 新しいローカル鍵ペアを生成（既定はハイブリッド耐量子暗号。`--no-pqc` で X25519 と Ed25519） |
| | `kapsaro key list` | 手元の鍵一覧とステータスを表示 |
| | `kapsaro key activate <kid>` | 現在の有効鍵を切り替え |
| | `kapsaro key remove <kid>` | ローカル鍵を削除 |
| | `kapsaro key export` | 公開鍵ドキュメントをエクスポート |
| | `kapsaro key export --private` | CI/CD 用に暗号化秘密鍵をエクスポート |
| 設定管理 | `kapsaro config set <k> <v>` | グローバル設定値を設定 |
| | `kapsaro config get <k>` | グローバル設定値を取得 |
| | `kapsaro config list` | すべてのグローバル設定値を一覧表示 |

---

<a id="16-設定リファレンス"></a>

### 設定の優先順位

Kapsaro は以下の優先順位に従って設定値を解決します。

1. CLI オプション（最優先）
2. 環境変数
3. 設定ファイル（`~/.config/kapsaro/config.toml`）
4. 組み込みの既定値（最低優先）

### 設定ファイル（`config.toml`）

```toml
member_handle = "alice@example.com"
workspace = "~/src/project/.kapsaro"
ssh_identity = "~/.ssh/id_ed25519"
ssh_signing_method = "auto"
github_user = "alice-gh"
allow_expired_key = "no"
allow_non_member = "no"
```

### 環境変数一覧

| 環境変数 | 説明 | 既定値 |
| :--- | :--- | :--- |
| `KAPSARO_HOME` | 設定・キーストア・信頼ストアの保存先ディレクトリ | `~/.config/kapsaro/` |
| `KAPSARO_MEMBER_HANDLE` | 既定のメンバーハンドル | （未設定） |
| `KAPSARO_SSH_IDENTITY` | Ed25519 SSH 秘密鍵、またはエージェント署名で使う公開鍵ファイルのパス | `~/.ssh/id_ed25519` |
| `KAPSARO_SSH_SIGNING_METHOD` | SSH 署名方式（`auto`, `ssh-agent`, `ssh-keygen`） | `auto` |
| `KAPSARO_GITHUB_USER` | 新しく生成する公開鍵に関連付ける GitHub ログイン名の既定値 | （未設定） |
| `KAPSARO_WORKSPACE` | ワークスペースの明示的ルートパス | （自動検出） |
| `KAPSARO_STRICT_KEY_CHECKING` | 読み取り時のローカル信頼ストア照合を強制（`yes`, `no`） | `yes` |
| `KAPSARO_ALLOW_EXPIRED_KEY` | 期限切れ鍵による緊急復号を許可（`yes`, `no`） | `no` |
| `KAPSARO_ALLOW_NON_MEMBER` | 対応する読み取りコマンドで非メンバー署名の一時承認を許可。`run` は常に拒否 | `no` |
| `KAPSARO_PRIVATE_KEY` | CI/CD 環境用の可搬秘密鍵ドキュメント | （未設定） |
| `KAPSARO_KEY_PASSWORD` | `KAPSARO_PRIVATE_KEY` の復号パスフレーズ | （未設定） |

---

<a id="3-よく使う用語"></a>

## 12. 用語集

### ワークスペース

メンバーの公開鍵と暗号化ファイルを置くディレクトリで、通常は `.kapsaro/` です。Git 管理下では、カレントディレクトリからリポジトリのルートへ順にさかのぼり、最初に見つかった有効な `.kapsaro/`（`members/active/` と `secrets/` を持つもの）を使います。サブディレクトリにもワークスペースがある場合は、実行する場所によって使うワークスペースが変わります。Git 管理外では、カレントディレクトリ直下の `.kapsaro/` だけを自動検出します。別の場所のワークスペースは `-w` / `--workspace` で指定します。CI では、作業ディレクトリによって結果が変わらないように、`--workspace` で指定することを推奨します。

### `active` と `incoming`

ワークスペースの `incoming` にはレビュー待ちの鍵を、`active` には承認済み受信者の公開鍵を置きます。ローカルキーストアでも、そのメンバーが現在選択している鍵を active と呼びます。

### `rewrap`

メンバーや鍵の変更に合わせて暗号化ファイルの受信者を同期し、承認した incoming の鍵を active に昇格する操作です。受信者の削除時、kv-enc ファイルの受信者の kid の集合が変わるとき（受信者の追加や鍵の交換）、または `--rotate-key` 指定時には、内容の暗号化に使うコンテンツ鍵（MK）も生成し直して全内容を再暗号化します。

### ハイブリッド耐量子暗号の鍵

公開鍵暗号の部分に MLKEM768-X25519（X-Wing）、署名の部分に ML-DSA-65 と Ed25519 の複合署名を使う鍵です。鍵を作るときの既定で、`--no-pqc` を付けると X25519 と Ed25519 の従来の鍵を作ります。詳しくは[耐量子暗号](post_quantum_ja.md)を参照してください。

### メンバーハンドル

`alice@example.com` のように、メンバーを識別するために付ける名前です。メールアドレス形式でも実在するアドレスである必要はなく、外部で確認された本人情報を意味しません。

### `kid`（キー ID）

公開鍵から導出する識別子です。鍵更新中に複数世代の鍵を保持するとき、どの鍵かを区別します。

### ローカル信頼ストア

`~/.config/kapsaro/trust/` に保存する署名付きの記録です。`known_keys` は確認・承認した鍵の所有者を、`recipient_sets` はレビューした受信者の組み合わせを記録します。`member verify --approve` などで承認を保存し、同じ確認を繰り返す手間を減らします。現在のワークスペースでのアクセス許可は `members/active/` が定めます。
