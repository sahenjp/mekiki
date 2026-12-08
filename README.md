<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="mekiki" src="assets/logo-light.png" width="640">
  </picture>
</p>

# mekiki

[![CI](https://github.com/sahenjp/mekiki/actions/workflows/ci.yml/badge.svg)](https://github.com/sahenjp/mekiki/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/mekiki.svg)](https://crates.io/crates/mekiki)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

日本語 | [English](README.en.md)

AIコーディングエージェントは、ライブラリをインストールするとき時々間違えます。存在しないパッケージ名をでっち上げたり、本物の名前をタイプミスしたりします。そのような名前は悪意ある人が先に取っていて、インストールするとキー入力やAPIキーを盗まれることがあります。

**mekiki** は、インストールの前にその名前が実在するかをレジストリに問い合わせて確かめ、怪しければインストールを自動で止めるツールです。あなたのコードや秘密情報を外に送りません。名前は、品物の良し悪しを見抜く「目利き」から来ています。

CLI単体でも、MCPサーバーとして、Agent Skillとしても動きます。対応エコシステムは npm、crates (Rust)、PyPI、RubyGems、Go、Packagist、NuGet の7つです。

## AIエージェントに導入してもらう（コピペ用）

すでに Claude Code / Codex / Cursor などのAIコーディングエージェントを使っているなら、準備はいりません。下のプロンプトを丸ごとコピーして、そのままエージェントに貼り付けてください。インストールから動作確認、MCPサーバー登録、インストール自動ブロック (PreToolUseフック) の設定まで、エージェントが全部行います。

```text
mekiki (https://github.com/sahenjp/mekiki) をこの環境に導入してください。手順は次の通りです。

1. インストール (最初に成功した方法でOK):
   a. cargo binstall mekiki
   b. 失敗したら: cargo install mekiki
   c. それも失敗したら: https://github.com/sahenjp/mekiki/releases/latest から
      このOSとアーキテクチャ向けのバイナリをダウンロードし、PATH の通った場所に置く
2. mekiki doctor を実行して環境診断し、エラーがあれば内容を報告すること。
3. mekiki setup --client claude-code を実行し、表示された MCP 設定スニペットを
   あなたのクライアント設定ファイルに正しく反映すること (Codex なら --client codex、
   Cursor なら --client cursor)。
4. mekiki setup --hook を実行し、表示された PreToolUse フック設定も反映すること。
   これでパッケージインストールコマンドは実行前に自動検査される。
5. 最後に echo 'npm install lodahs' | mekiki hook を実行し、
   終了コード 2 でブロックされることを確認して報告すること。
```

## どんなときに役立つ？

**1. AIが偽パッケージを入れようとした瞬間に、自動で止める**

AIが `npm install lodahs` のようなコマンドを実行しようとすると、mekikiがその前に割り込んで、「この名前は人気の `lodash` に酷似したタイポスクワット (悪意ある偽物) の可能性が高い」と判定し、ブロックします。

```console
$ echo 'npm install lodahs' | mekiki hook
Blocked package installation:
- npm/lodahs: typosquatting_suspected
$ echo $?
2
```

一度 `mekiki setup --hook` で登録すれば、あとは何もしなくても毎回自動で検査されます。

**2. 候補のライブラリを実データで並べて比較する**

「Rustの非同期処理ならどれ?」と聞く代わりに、stars数・ライセンス・最新リリース・ダウンロード数・脆弱性の数などを、GitHubと各レジストリから取得した実データで並べて見られます。

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
```

**3. プロジェクトの依存をまるごと安全チェック**

`Cargo.lock` や `package-lock.json` などの依存ファイルを渡すと、載っている全パッケージを一括で検証します。CIに組み込めば、依存関係の安全チェックを自動化できます。

```console
$ mekiki audit Cargo.lock
```

## 30秒ではじめる

**Step 1: インストール**

```sh
cargo install mekiki
```

ビルドなしで済ませたい場合は、ビルド済みバイナリを取得できます。

```sh
cargo binstall mekiki
```

[GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) から Linux・macOS・Windows 用のバイナリを直接ダウンロードすることもできます。

**Step 2: いますぐ1コマンド試す**

```console
$ echo 'npm install lodahs' | mekiki hook
Blocked package installation:
- npm/lodahs: typosquatting_suspected
$ echo $?
2
```

`lodahs` は `lodash` のタイプミスをもじった名前で、実際にレジストリへ悪意あるパッケージとして登録されたことのある有名なタイポスクワットです。mekikiはこれを偽物と判定し、終了コード 2 でブロックしました。これが mekiki の基本動作です。

**Step 3: AIエージェントに接続する**

Claude Code / Codex / Cursor にMCPサーバーとして登録する設定スニペットを表示します。

```sh
mekiki setup --client claude-code
```

インストールの自動ブロックも有効にするには:

```sh
mekiki setup --hook
```

表示されたスニペットを設定ファイルに貼り付けるだけで、以後すべてのインストールコマンドが自動で検査されます。

## 主なコマンド

| コマンド | 何をしてくれる? | 例 |
|---|---|---|
| `hook` | インストールコマンドを検査し、偽物や実在しないパッケージを自動ブロック | `echo 'npm install lodahs' \| mekiki hook` |
| `verify` | パッケージやリポジトリが本物か、安全かを1回で確認 | `mekiki verify serde --ecosystem crates` |
| `audit` | 依存ファイルの全パッケージを一括検証 | `mekiki audit Cargo.lock` |
| `compare` | 複数のライブラリやリポジトリを表で比較 | `mekiki compare tokio-rs/tokio BurntSushi/rust-csv` |
| `discover` | 目的に合うOSS候補を検索して一覧化 | `mekiki discover "Rust async HTTP client"` |
| `inspect` | リポジトリをクローンせずに中身を確認 | `mekiki inspect tokio-rs/tokio` |
| `alternatives` | 更新が止まったライブラリの代替を探す | `mekiki alternatives BurntSushi/rust-csv --language Rust` |
| `update` | 新しいリリースを確認して自己更新 (SHA-256検証付き) | `mekiki update --check` |

`mekiki compare` の実際の出力イメージ:

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1298.3M | - | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.9M | - | 0 | 3.2 | - |
```

すべてのコマンドは `--json` を付けるとJSONで結果を返します。`mekiki doctor` で環境診断ができます。`mekiki update --check` で新しいリリースの有無を確認し、`mekiki update --yes` で自己更新できます (バイナリはSHA-256チェックサムを検証してから適用されます)。

## 安心して使える理由

- **秘密情報は外へ出しません。** 送信するクエリは200文字までに制限され、APIキー、トークン、ローカルファイルパス、メールアドレス、プライベートIPが含まれていたら送信をブロックします。
- **あなたのコードやローカルファイルの内容を送りません。** 送られるのはパッケージ名や検索語だけです。
- **信頼できないリポジトリをクローンしたり、コードを実行したりしません。** すべての確認は、レジストリとGitHubへの読み取り専用の問い合わせで完結します。
- **偽パッケージを自動で止めます。** 本物に似たタイプミスの名前 (タイポスクワッティング) も、AIがでっち上げた実在しない名前 (スロップスクワッティング) も、インストール前にブロックします。レジストリを差し替える不正な設定も検出します。
- **問い合わせ先は固定の許可リストのみ。** リダイレクトは無効で、受け取ったテキストはプロンプトインジェクションの除去と隔離をしてから使います。

脅威モデルと限界の詳細は [SECURITY.md](SECURITY.md) を参照してください。

## 詳しい設定・開発者向け

- **GitHub認証**: 環境変数 `GITHUB_TOKEN` または `GH_TOKEN` を設定するか、`gh auth login` を実行します。認証があると GraphQL で多くのメタデータを取得できます。なければ無認証のREST API (60リクエスト/時) にフォールバックします。
- **HTTPデーモン**: `mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800` で常駐できます。`/mcp` と `/healthz` を提供し、Bearerトークン (パーミッション 0600) で保護されます。
- **セルフホスト検索 (任意)**: `MEKIKI_SEARCH_URL` に SearXNG 互換の検索インスタンスのURLを設定すると、探索結果をさらに補強できます。設定しなくても、`discover` は GitHub と公式レジストリ (crates.io / npm / RubyGems) と Hacker News を並行して検索するため、追加セットアップなしでフル性能で動きます。
- **MCPサーバー**: `mekiki mcp` でstdio上のMCPサーバーを起動します。
- **Agent Skill**: `skills/mekiki` をハーネスのスキルディレクトリに置くと、選定手順のガイドが組み込まれます。

開発への参加は [CONTRIBUTING.md](CONTRIBUTING.md)、AIエージェント向けのプロジェクト案内は [llms.txt](llms.txt) と [AGENTS.md](AGENTS.md)、内部構造は [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)、JSON出力の契約は [docs/SCHEMA.md](docs/SCHEMA.md) を参照してください。

## クレジット

原案: StudioYebisu

## ライセンス

MIT ライセンス。詳細は [LICENSE](LICENSE) を参照してください。
