<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="mekiki" src="assets/logo-light.png" width="640">
  </picture>
</p>

<p align="center"><b>AIが怪しいパッケージを入れる前に、見抜いて止める。</b></p>

<p align="center">
  <a href="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml"><img src="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/mekiki"><img src="https://img.shields.io/crates/v/mekiki.svg" alt="crates.io"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center">日本語 | <a href="README.en.md">English</a></p>

<p align="center">
  <a href="#aiエージェントに導入してもらうコピペ用">導入</a> ·
  <a href="#できること">できること</a> ·
  <a href="docs/USAGE.md">詳しい使い方</a> ·
  <a href="SECURITY.md">セキュリティ</a>
</p>

コーディングエージェントは、幻覚やタイポで実在しないパッケージを平気でインストールしようとします。mekiki（目利き）はその一手前で本物のレジストリと照合し、危険なものは自動でブロックします。あなたの秘密情報もローカルのコードも、外には送りません。

## 実際の動き

`lodahs` は lodash のタイポスクワットです。エージェントがこのコマンドを実行しても、`mekiki hook` が検査して exit 2 で止めます。エージェントはブロックの理由を受け取り、本物のパッケージを選び直します。

```console
$ echo 'npm install lodahs' | mekiki hook
Blocked package installation:
- npm/lodahs: typosquatting_suspected, known_vulnerabilities, low_scorecard, missing_license
$ echo $?
2
```

## AIエージェントに導入してもらう（コピペ用）

Claude Code / Codex / Cursor に、下のプロンプトを丸ごと貼り付けるだけです。インストールから動作確認、MCP登録、インストール自動ブロックまで、エージェントが全部行います。

```text
mekiki (https://github.com/sahenjp/mekiki) をこの環境に導入してください。
1. インストール: cargo binstall mekiki (失敗したら cargo install mekiki)
2. mekiki doctor を実行し、エラーがあれば報告する
3. mekiki setup --client claude-code と mekiki setup --hook の表示内容を設定に反映する
4. echo 'npm install lodahs' | mekiki hook が exit code 2 でブロックされることを確認して報告する
```

## できること

### 実行前に止める（`mekiki hook`）

`npm`、`npx`、`pip`、`uv`、`cargo`、`go`、`gem`、`composer`、`dotnet` のインストールコマンドを自動検査し、タイポスクワット・既知の脆弱性・レジストリ上の不正な上書きをブロックします。

### 実データで選ぶ（`compare` / `discover` / `inspect` / `alternatives`）

GitHub・公式レジストリ・deps.dev・HN を並列で集計し、最新の実データで候補を比較します。RustXNG がなくても単体で動作します。

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | CVEs | Scorecard |
|---|-----------|------:|------:|---------|--------|----------:|-----:|----------:|
| 1 | tokio-rs/tokio | 92.2 | 34008 | MIT | tokio-1.54.1 | 1312.6M | 0 | 6.9 |
| 2 | BurntSushi/rust-csv | 75.5 | 1969 | Unlicense | 1.4.0 | 315.8M | 0 | 3.2 |
```

### 依存をまとめて監査（`mekiki audit`）

`Cargo.lock`、`package-lock.json`、`pnpm-lock.yaml`、`yarn.lock`、`uv.lock`、`poetry.lock`、`requirements.txt`、`go.mod`、`composer.lock`、`Gemfile.lock` の固定バージョンを一括検査します。`--sarif` で CI コードスキャン向けの出力にも対応します。

## 手動でインストール・更新

- `cargo binstall mekiki`（ビルド済みバイナリ）
- `cargo install mekiki`（ソースからビルド）
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest)（Linux / macOS / Windows）
- `mekiki update --yes`（自己更新。ダウンロードしたバイナリを SHA-256 チェックサムで検証してから適用します）

## 安全性とドキュメント

- 秘密情報・トークン・ローカルパスは送信前にブロック。通信先はレジストリと GitHub などの公式 API に限定した読み取り専用です。
- 取り込んだテキストはプロンプトインジェクション対策としてサニタイズされ、不審な指示は隔離されます。
- トークンはキャッシュ・ログ・レポートに書き出されません。

詳しくは [docs/USAGE.md](docs/USAGE.md)、[SECURITY.md](SECURITY.md)、[CONTRIBUTING.md](CONTRIBUTING.md)、[AGENTS.md](AGENTS.md)、AI 向け要約の [llms.txt](llms.txt) を参照してください。

## クレジット・ライセンス

原案・アイデア: StudioYebisu

MIT ライセンス。詳細は [LICENSE](LICENSE) を参照してください。
