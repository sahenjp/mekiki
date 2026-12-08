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

mekiki はコーディングエージェント向けのゼロリーク OSS ファイアウォールであり、インストール前のゲートです。外向き DLP とプロンプトインジェクションの隔離で秘密情報を外に出さず、`mekiki hook` はタイポスクワッティングや実在しないパッケージ (スロップスクワッティング) を含むインストールコマンドを、シェルが処理する前に自動でブロックします。ライブラリの発見・比較・監査は GitHub、パッケージレジストリ、deps.dev、Hacker News にその場で問い合わせ、検証済みの事実をもとに行います。名前は品物の良し悪しを見分ける「目利き」に由来します。

MCP サーバー、CLI、Agent Skill (`skills/mekiki`) のどの形でも動きます。

## 何ができるか

| コマンド | MCP ツール | できること |
|---|---|---|
| `discover` | `oss_discover` | GitHub を並列検索し、HN と Web の結果で補って、関連性スコア付きの候補を一覧にします |
| `compare` | `oss_compare` | 最大 8 リポジトリを Stars / License / Release / Downloads / Transitive Deps / CVEs / OpenSSF Scorecard で並べて比較します。`--html` や `report` で単一 HTML の比較表も出力します |
| `inspect` | `oss_inspect` | クローンせずに、ツリー、マニフェスト、`CHANGELOG.md`、Issue を確認します |
| `verify` | `oss_verify` | 実在確認、レジストリとの紐づき、タイポスクワッティング / スロップスクワッティング検知、deprecated / yanked、CVE、Scorecard、インストールフックを一度に検証します |
| `alternatives` | `oss_alternatives` | 古い、重い、アーカイブ済みのライブラリの代わりに、保守されている候補を探します |
| `audit` | `oss_audit` | マニフェスト (`Cargo.toml` など) とロックファイル (`Cargo.lock`、`package-lock.json`、`requirements.txt`) の依存を一括検証します。`--limit` で検証件数を絞り、`--sarif` で SARIF 2.1.0 のレポートを書き出せます |
| `hook` | - | CLI 専用のゲート。インストールコマンドを解析してタイポスクワッティングと実在確認を行い、問題があれば exit code 2 でブロックします (`--strict`、`--fail-closed`、`--format claude-code`、`--json`) |

### 出力イメージ

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1298.3M | - | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.9M | - | 0 | 3.2 | - |
```

## インストール前の自動ブロック (mekiki hook)

`mekiki hook` は入力されたコマンド文字列 (または Claude Code が `PreToolUse` で渡す JSON ペイロード) を解析し、npm、crates、PyPI、RubyGems、Go、Packagist、NuGet の 7 エコシステムのインストールコマンドからパッケージ名を取り出して、その場でタイポスクワッティング検査と実在確認を行います。`npx`、`bunx`、`pnpm dlx`、`yarn dlx`、`npm exec`、`pipx`、`uvx`、`cargo binstall` 経由のインストールも解析対象で、カスタムレジストリの上書き (`custom_registry_override`) とリモート URL からのインストール (`unverified_remote_install`) も検出します。問題を検出したら exit code 2 でブロックします。コマンド自体は実行しません。

```console
$ echo 'npm install lodahs' | mekiki hook
Blocked package installation:
- npm/lodahs: typosquatting_suspected
```

ブロック時の終了コードは 2 で、コマンドは実行されません。

Claude Code では `PreToolUse` フックとして登録します。`mekiki setup --hook` が `~/.claude/settings.json` に貼り付けるスニペットを表示します。

```sh
mekiki setup --hook
```

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "mekiki hook --format claude-code"
          }
        ]
      }
    ]
  }
}
```

必要に応じて `--strict` (WARN 相当の兆候でもブロック) や `--fail-closed` (内部エラー時もブロック) を `command` に追加できます。

登録すると、エージェントがシェルコマンドを実行するたびに Claude Code が `mekiki hook` を呼び、ブロック時は `permissionDecision: "deny"` と理由がエージェントに返ります。既定では内部エラーのときも許可します (fail-open)。`--fail-closed` はエラー時もブロックに切り替え、`--strict` は WARN 相当の兆候でもブロックします。`--json` で機械可読な判定を取れ、`--command '<command>'` で stdin の代わりにコマンドを直接渡せます。

## インストール

crates.io からインストールできます。

```sh
cargo install mekiki
```

[cargo-binstall](https://github.com/cargo-bins/cargo-binstall) があればビルド済みバイナリを直接取得できます。

```sh
cargo binstall mekiki
```

[GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) からもダウンロードできます。Linux x86_64 / arm64、macOS arm64、Windows x86_64 用のアーカイブと `SHA256SUMS.txt` を公開し、すべての成果物に SLSA ビルド provenance を添付しています。

ソースからビルドする場合:

```sh
cargo install --git https://github.com/sahenjp/mekiki
# またはクローンしたディレクトリで
cargo install --path .
```

### GitHub API の認証

GitHub API を認証して使うには、環境変数 `GITHUB_TOKEN` か `GH_TOKEN` を設定するか、`gh auth login` を実行します。認証があると GraphQL のバッチ取得で多くのメタデータを取れます。設定がなければ無認証の REST API にフォールバックし、上限は 60 リクエスト/時です。

## 使い方

```sh
mekiki discover "Rust async HTTP client" --language Rust
mekiki compare tokio-rs/tokio BurntSushi/rust-csv
mekiki inspect tokio-rs/tokio
mekiki verify serde --ecosystem crates
mekiki audit Cargo.toml --sarif audit.sarif
mekiki audit Cargo.lock --limit 30
mekiki alternatives BurntSushi/rust-csv --language Rust
mekiki report tokio-rs/tokio BurntSushi/rust-csv --out report.html
mekiki setup --hook
echo 'npm install lodahs' | mekiki hook --strict
```

どのコマンドも `--json` を付けると JSON で結果を返します。`mekiki hook` の JSON 契約は [docs/SCHEMA.md](docs/SCHEMA.md) にあります。`mekiki doctor` で環境と接続先を診断できます。

## MCP サーバーと Agent Skill

`mekiki mcp` は標準入出力で MCP サーバーを起動します。`mekiki setup --client all` は Claude Code、Codex、Cursor、Claude Desktop に登録するための設定スニペットを表示します (`claude-code`、`codex`、`cursor`、`claude-desktop` を個別に指定できます)。

`skills/mekiki` を使っているハーネスのスキルディレクトリに置くか、同梱の `.claude-plugin/` からインストールすると、選定手順と照会のガイドが Agent Skill として組み込まれます。

## HTTP デーモンとセルフホスト検索

常駐させたいときは HTTP デーモンを使います。

```sh
mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800
```

デーモンは `/mcp` と `/healthz` を提供し、`/mcp` へのリクエストを Bearer トークンで保護します。トークンは Linux では `~/.config/mekiki/daemon.token`、macOS では `~/Library/Application Support/mekiki/daemon.token`、Windows では `%APPDATA%\mekiki\daemon.token` に保存され、Linux と macOS では権限 0600 になります。`MEKIKI_TOKEN_FILE` で保存先を変えられます。

`MEKIKI_SEARCH_URL` に RustXNG または SearXNG の URL を設定すると、セルフホストの検索で候補を補強できます。検索エンジンは `MEKIKI_SEARCH_ENGINES` で変更でき、既定値は `github,hackernews,reddit` です。この設定は任意です。mekiki は GitHub、HN Algolia、deps.dev、各レジストリだけで動作し、検索インスタンスに接続できないときは GitHub と Hacker News の結果だけで検索を続けます。

## 安全性とプライバシー

- 送信クエリは 200 文字までに制限し、秘密情報、トークン、ローカルパス、メールアドレス、プライベート IP を含む場合はブロックします。
- リクエスト先は固定の allowlist に限り、リダイレクトは無効です。
- 受信したテキストから HTML コメント、不可視 Unicode (Tag Block 文字を含む)、画像ビーコンを除去します。
- プロンプトインジェクションのパターンを見つけたらフラグを付けて隔離し、キャッシュに残す前に秘密情報の形をした文字列を消去します。
- プライバシープロファイルは `standard`、`self-hosted`、`strict`、`offline` の 4 種類で、MCP 呼び出しごとの `privacy` 指定はサーバーの設定より厳しくする方向にだけ有効です。

脅威モデルと残る限界の詳細は [SECURITY.md](SECURITY.md) にあります。

## 開発・コントリビューション

開発環境のセットアップ、検証コマンド、セキュリティ上の不変条件は [CONTRIBUTING.md](CONTRIBUTING.md) にまとめています。内部構造や新しいレジストリの追加手順は [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) を、JSON 出力の契約は [docs/SCHEMA.md](docs/SCHEMA.md) を参照してください。

## クレジット

原案・アイデア: StudioYebisu

## ライセンス

MIT ライセンスです。詳細は [LICENSE](LICENSE) を参照してください。
