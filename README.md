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

Claude Code / Codex / Cursor / Gemini CLI のいずれかに、下のプロンプトを丸ごとコピーして貼り付けてください。MCPの登録だけではインストールは自動でブロックされないため、フックもあわせて設定します。

```text
mekiki (https://github.com/sahenjp/mekiki) をこの環境に導入してください
1. インストール: cargo binstall mekiki (Fail時は cargo install mekiki)
2. mekiki doctor を実行、エラーがあれば報告してください
3. 使用中のクライアントを claude-code / codex / cursor / gemini-cli から1つ選んでください。不明なら先に確認してください
4. mekiki setup --client <クライアント> (MCP登録) と mekiki setup --client <クライアント> --hook (自動ブロック) の表示内容を、既存の設定を残したまま反映してください
5. echo 'npm install lodahs' | mekiki hook が exit code 2 でブロックされることを確認して報告してください。これはCLI単体の確認です。実際にパッケージをインストールしないでください
```

## できること

<p align="center"><img src="docs/images/features.svg" alt="mekikiの主な機能: 実行前に止める、実データで選ぶ、秘密は出さない" width="100%"></p>

```console
$ echo 'npm install lodahs' | mekiki hook          # 偽パッケージをブロック
$ mekiki scan-skill ./skills/example                # スキルの不正プロンプトを静的検査
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv # 候補を実データで比較
$ mekiki audit Cargo.lock                           # 依存を一括監査
```

すべてのコマンドは [docs/USAGE.md](docs/USAGE.md) を参照。

## 更新
- `mekiki update --yes` で更新できます。

## 手動でインストール

- `brew install sahenjp/tap/mekiki` (Homebrew)
- `cargo binstall mekiki` (Build Binary)
- `cargo install mekiki` (ソースからビルド)
- `docker run --rm -i ghcr.io/sahenjp/mekiki:latest --version` (GHCR コンテナ)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)

## ドキュメント・開発

- 使い方: [docs/USAGE.md](docs/USAGE.md)
- セキュリティ: [SECURITY.md](SECURITY.md)
- 開発に参加: [CONTRIBUTING.md](CONTRIBUTING.md) / [AGENTS.md](AGENTS.md)
- AI 向け要約: [llms.txt](llms.txt)

## クレジット・ライセンス

原案・アイデア: StudioYebisu

MIT ライセンス。詳細は [LICENSE](LICENSE) を参照。
