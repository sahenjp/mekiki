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

<p align="center">パッケージ名をレジストリと照合し、送信するクエリに秘密情報が含まれていないか検査します。</p>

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
4. mekiki setup --client <client> (MCP登録) と mekiki setup --client <client> --hook (自動ブロック) の表示内容を、既存の設定を残したまま反映してください
5. echo 'npm install lodahs' | mekiki hook が exit code 2 でブロックされることを確認して報告してください。これはCLI単体の確認です。実際にパッケージをインストールしないでください
```

## できること

<p align="center"><img src="docs/images/features.svg" alt="mekikiの主な機能: 実行前に止める、実データで選ぶ、送信するクエリを検査" width="100%"></p>

```console
$ echo 'npm install lodahs' | mekiki hook           # 偽パッケージをブロック
$ mekiki scan-skill ./skills/example                 # スキルの不正プロンプトを静的検査
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv  # 候補を実データで比較
$ mekiki audit Cargo.lock                            # 上限まで依存を一括監査
```

パッケージ以外も同じ方針で検証します。

```console
$ mekiki paper 10.1038/s41586-020-2649-2   # 論文の撤回・正誤表・臨床試験を確認
$ mekiki paper 10.1038/s41586-020-2649-2 --refs  # 引用文献を芋づる式にたどる
$ mekiki scrutinize ./table1.xlsx          # 数式と保存された計算結果を照合
$ mekiki scrutinize ./paper.pdf --profile paper  # 論文PDFの統計・隠しテキスト・図の使い回しを検査
$ mekiki scrutinize ./panel.png --kind image  # ラスター画像内で再利用された領域を検出
$ mekiki scrutinize ./article.nxml --kind jats  # JATS XML の表と試薬ラベルを検査
$ mekiki scrutinize ./article.nxml --gencode transcripts.fa.gz  # 手元の転写産物とラベルを照合
$ mekiki scrutinize ./supplement --json    # ファイルや PDF をまたいで図を比較
$ mekiki scrutinize ./research/topic       # imozuru の調査ディレクトリを一括検査
$ mekiki model openai/whisper-large-v3     # モデルのpickle実行リスクと紐づく論文
$ mekiki advisory CVE-2021-44228           # 脆弱性IDを直接検証
```

補足資料のディレクトリでは、各ファイルの結果に加えて `cross_file.findings` と `files_skipped` を確認してください。JATS の表では件数と割合、推定値と信頼区間の整合性を調べます。`--gencode` は論文 1 件に対して手元の転写産物 FASTA を使うオプションです。図の一致が報告されたら、元のパネルを確認してください。

すべてのコマンドは [docs/USAGE.md](docs/USAGE.md) を参照。依存の検証は 15 エコシステム、監査は 25 形式のマニフェスト・ロックファイルに対応します。

## 推奨コンパニオン構成: RustXNG + RustCrawl

mekiki は追加サービスなしで単体動作します。さらに広い探索と本文抽出が必要な場合は、セルフホストの2つの Rust サービスを任意で組み合わせられます。

- [RustXNG](https://github.com/RustXNG/RustXNG): Web・コミュニティ・学術 (arxiv / openalex / crossref / pubmed) のメタ検索
- [RustCrawl](https://github.com/RustXNG/RustCrawl): 公開URL・論文ページ・PDF のサニタイズ済み Markdown 抽出

```sh
cargo install rustxng --locked && cargo install rustcrawl --locked
mekiki setup --stack
```

構成手順・セキュリティ上の扱い・導入チェックリストは [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md) にまとめてあります。

[imozuruとの連携](skills/mekiki/SKILL.md#optional-imozuru-handoff)は双方向です。`collect --extended` は調査ログから OSS 候補・論文・臨床試験・勧告・Hub 成果物を抜き出し、`export` は引用の芋づるや検証結果を元の調査ログに戻します。`mekiki scrutinize <topic_dir>` は、原文に無い引用や指示文の混ざった保存ページを含めてコーパス全体を監査します。変換処理はオフラインです。

## 更新

`mekiki update --yes` で CLI を更新できます。

## 手動でインストール

- `brew install sahenjp/tap/mekiki` (Homebrew)
- `cargo binstall mekiki` (ビルド済みバイナリ)
- `cargo install mekiki` (ソースからビルド)
- `docker run --rm -i ghcr.io/sahenjp/mekiki:latest --version` (GHCR コンテナ)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)

## ドキュメント・開発

- 使い方: [docs/USAGE.md](docs/USAGE.md)
- 推奨コンパニオン構成: [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md)
- セキュリティ: [SECURITY.md](SECURITY.md)
- 開発に参加: [CONTRIBUTING.md](CONTRIBUTING.md) / [AGENTS.md](AGENTS.md)
- AI 向け要約: [llms.txt](llms.txt)

## クレジット・ライセンス

原案・アイデア: StudioYebisu

MIT ライセンス。詳細は [LICENSE](LICENSE) を参照。
