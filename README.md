<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="mekiki" src="assets/logo-light.png" width="640">
  </picture>
</p>

<p align="center"><b>AIが怪しいパッケージを導入する前に止める！</b></p>

<p align="center">
  <a href="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml"><img src="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/mekiki"><img src="https://img.shields.io/crates/v/mekiki.svg" alt="crates.io"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center">日本語 | <a href="README.en.md">English</a></p>

<h3 align="center">偽パッケージは入れなくていい！</h3>

<p align="center">AIエージェントのインストール前に実在と安全をmekikiがチェック！
  <br>あなたのコードや秘密情報を外に送らせません。</br></p>

<p align="center">
  <a href="#aiエージェントにそのまま導入してもらう">インストール</a> ·
  <a href="docs/USAGE.md">使い方</a> ·
  <a href="SECURITY.md">セキュリティ</a> ·
  <a href="https://github.com/sahenjp/mekiki/issues">不具合の報告</a>
</p>

<p align="center"><img src="docs/images/demo.svg" alt="mekikiがタイポスクワット (lodahs) のインストールをブロックする様子" width="680"></p>

## AIエージェントにそのまま導入してもらう

Claude Code、Codex、Cursor のいずれかに、以下のプロンプトを貼り付けてください。MCP の登録だけでは、インストールは自動でブロックされません。

```text
mekiki (https://github.com/sahenjp/mekiki) をこの環境に導入してください
1. インストール: cargo binstall mekiki (Fail時は cargo install mekiki)
2. mekiki doctor を実行、エラーがあれば報告してください
3. 使用中のクライアントに対応するコマンドを1つだけ実行し、既存の設定を残して MCP を登録してください。クライアントが不明なら先に確認してください。
   Claude Code: mekiki setup --client claude-code
   Codex: mekiki setup --client codex
   Cursor: mekiki setup --client cursor
4. Claude Code の場合のみ、mekiki setup --hook が表示する PreToolUse フックを追加してください。
5. echo 'npm install lodahs' | mekiki hook の終了コードが 2 になることを確認してください。これは CLI 単体のテストです。実際にパッケージをインストールしないでください。
```

## できること

<p align="center"><img src="docs/images/features.svg" alt="mekikiの主な機能: 実行前に止める、実データで選ぶ、秘密は出さない" width="100%"></p>

```console
$ echo 'npm install lodahs' | mekiki hook          # 偽パッケージをブロック
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv # 候補を実データで比較
$ mekiki audit Cargo.lock                           # 依存を一括監査
```

すべてのコマンドは [docs/USAGE.md](docs/USAGE.md) を参照。

## 更新
- `mekiki update --yes` で更新できます。

## 手動でインストール

- `cargo binstall mekiki` (Build Binary)
- `cargo install mekiki` (ソースからビルド)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)

## ドキュメント・開発

- 使い方: [docs/USAGE.md](docs/USAGE.md)
- セキュリティ: [SECURITY.md](SECURITY.md)
- 開発に参加: [CONTRIBUTING.md](CONTRIBUTING.md) / [AGENTS.md](AGENTS.md)
- AI 向け要約: [llms.txt](llms.txt)

## クレジット・ライセンス

原案・アイデア: StudioYebisu

MIT ライセンス。詳細は [LICENSE](LICENSE) を参照。
