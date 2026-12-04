# mekiki

日本語 | [English](README.en.md)

`mekiki` v0.2.0 は、OSS の候補探索、比較、非クローン調査、スロップスクワッティング検証を行う MIT ライセンスの単一 Rust バイナリです。読み取り専用で動作し、パッケージを自動インストールしません。

名前の由来は 目利き (mekiki) で、古いパッケージやスロップスクワッティングの偽パッケージから本物の OSS を見分ける鋭い目を意味します。

## クイックスタート

```sh
cargo install --path .
mekiki mcp
mekiki discover --query "Rust async HTTP client"
mekiki compare owner/repo owner/other
mekiki inspect owner/repo
mekiki verify owner/repo
mekiki alternatives owner/repo --language Rust
mekiki report
```

永続 daemon は次のように起動します。

```sh
mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800
```

MCP は標準入力と標準出力を使います。daemon は `/mcp` と `/healthz` を提供し、インストールごとの Bearer トークンを Linux では `~/.config/mekiki/daemon.token`、macOS では `~/Library/Application Support/mekiki/daemon.token` に `0600` で保存します。`MEKIKI_TOKEN_FILE` で保存先を変更できます。Claude Code、Codex、Cursor、Claude Desktop などの MCP クライアントへの登録用に、`mekiki setup --client all` は貼り付け可能な設定スニペットを表示します（個別には `claude-code`、`codex`、`cursor`、`claude-desktop`）。ユーザー設定ファイルは編集しません。`skills/mekiki` をスキルディレクトリとして配置します。RustXNG または SearXNG は `MEKIKI_SEARCH_URL` で有効化できます。検索エンジンは `MEKIKI_SEARCH_ENGINES`（任意、既定値 `github,hackernews,reddit`）で上書きできます。

`mekiki report` と `mekiki compare --html report.html` は、依存を持たない自己完結型の HTML 比較レポートを出力します。探索では raw と core の GitHub 検索を並列実行し、HN と Web の slug を関連性で絞り込んで補完します。compare の表には Stars、License、Release、Downloads、Transitive Deps、CVEs、OpenSSF Scorecard を表示します。verify は npm 月間ダウンロード数と deprecated または yanked パッケージを検出し、inspect は利用可能な `CHANGELOG.md` を調査します。Scorecard の既定警告閾値は `min_scorecard_warn = 6.0` です。

## コマンドと安全性

5 つの MCP ツールは `oss_discover`、`oss_compare`、`oss_inspect`、`oss_verify`、`oss_alternatives` です。`oss_alternatives` はレガシー、アーカイブ済み、または肥大化したライブラリの保守されている代替を同じエコシステム内で提案します。GitHub、HN Algolia、任意の RustXNG または SearXNG、deps.dev、各レジストリの情報を組み合わせます。対象エコシステムは Cargo（crates.io）、npm（registry.npmjs.org）、PyPI（pypi.org）、RubyGems（rubygems.org）、Go（`go.mod` のモジュール抽出と deps.dev）です。脆弱性シグナルは deps.dev の `advisoryKeys` と OpenSSF Scorecard から取得し、OSV API を直接呼び出しません。`MEKIKI_SEARCH_URL` で検索 endpoint を指定できます。

GitHub には `GITHUB_TOKEN` または `GH_TOKEN` を設定するか、`gh auth login` を実行してください。未認証のフォールバックでは REST API の 60 requests/hour 制限が適用され、GraphQL は使えないため、メタデータが少なくなり、レート制限に達しやすくなります。MCP 呼び出しごとの `privacy` 指定は、サーバー設定より厳しくする場合だけ有効です。より緩いプロファイルへの変更はできません。

5 層のゼロ流出設計は、送信 DLP、受信プロンプトインジェクション除去、読み取り専用実行、localhost daemon 防御、`strict`・`self-hosted`・`standard`・`offline` のプライバシープロファイルで構成されます。詳細は [SECURITY.md](SECURITY.md) を参照してください。

```mermaid
flowchart LR
  A[CLI or MCP] --> B[mekiki Rust binary]
  B --> C[GitHub and HN]
  B --> D[deps.dev OSV Scorecard registries]
  B --> E[DLP and sanitizer]
  E --> F[shortlist report]
```

## ライセンス

MIT License。詳細は [LICENSE](LICENSE) を参照してください。
