<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="mekiki" src="assets/logo-light.png" width="640">
  </picture>
</p>

<p align="center"><b>パッケージ、論文、AIモデル、スキル、ネイティブバイナリまで。実行・引用する前に証拠で検証する読取専用の精査エンジン。</b></p>

<p align="center">
  <a href="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml"><img src="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/mekiki"><img src="https://img.shields.io/crates/v/mekiki.svg" alt="crates.io"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center">日本語 | <a href="README.en.md">English</a></p>

<h3 align="center">入れる前、読む前、動かす前に「目利き」する。</h3>

<p align="center">単なる偽パッケージ検知ツールではありません。OSS サプライチェーン防御、学術論文・図表・統計フォレンジック、ML モデル重み無実行検査、ELF / PE / Mach-O / WASM バイナリ解析、AI エージェントスキル静的検査を 1 本の Rust / C11 / SIMD / ASM バイナリと 11 個の読取専用 MCP ツールで完結させます。</p>

<p align="center">
  <a href="#aiエージェントにそのまま導入してもらう">インストール</a> ·
  <a href="#5つの精査領域">機能一覧</a> ·
  <a href="#実データ検証-公開論文バイナリモデル">実測デモ</a> ·
  <a href="docs/USAGE.md">使い方</a> ·
  <a href="SECURITY.md">セキュリティ</a> ·
  <a href="https://github.com/sahenjp/mekiki/issues">不具合の報告</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/forensics.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/forensics-light.svg">
    <img src="docs/images/forensics.svg" alt="mekikiによる撤回論文の照合、PDF図の再利用検出、Pickle無実行検査、ELFバイナリ解析" width="760">
  </picture>
</p>

## 5つの精査領域

| 領域 | 対象 | 主な検査 (すべて読取専用・実行なし) |
|---|---|---|
| **OSS サプライチェーン** | 15 エコシステム / 25 形式のロックファイル | インストール前フック (`hook`)、タイポ・コンボ・ホモグリフ検知、依存一括監査 (`audit`)、実データ比較 (`compare`)、非クローン調査 (`inspect`)、OSV 脆弱性照合 (`advisory`) |
| **学術論文・研究フォレンジック** | DOI / arXiv / PMID / NCT / PDF / JATS XML / XLSX / 画像 | 撤回・正誤表・懸念表明・臨床試験照合 (`paper`)、引用グラフ芋づる探索 (`--refs`/`--cites`)、回転・拡縮・反転を含む図の再利用検出、GRIM/GRIMMER/APA/区間整合、試薬・`--gencode` 照合、Excel 数式 vs キャッシュ値 |
| **AI モデル・重みファイル** | Hugging Face / Pickle / PyTorch ZIP / Safetensors / GGUF | Hub メタデータ・紐づく論文撤回確認 (`model`) に加え、ローカル `.pkl`/`.pt` の無実行バイトコード解析 (RCE 検知)、Safetensors 境界・重複・末尾ペイロード検証、GGUF `chat_template` の Jinja2 SSTI 検知 |
| **ネイティブバイナリ・WASM** | ELF (32/64) / PE / Mach-O (+Fat) / WebAssembly | NX/PIE/RELRO/ASLR/RWX ハードニング検査、セクション Shannon エントロピー・パッカー検知、末尾オーバーレイ・ポリグロット検知、SIMD/C11 単一バイト XOR 難読化 IOC 探索、WASI 危険インポート検査 |
| **AI スキル・プロンプト防御** | `SKILL.md` / `AGENTS.md` / 保存ページ / 出力全体 | 送信前 DLP (秘密情報・ローカルパス・私設 IP 遮断)、受信サニタイズ、HTML/CSS/Unicode/Base64 隠蔽プロンプトインジェクション検知 (`scan-skill`)、SHA-256 ピニング、SARIF 2.1.0 出力 |

基盤カーネルは Rust のランタイム判定 SIMD (x86_64 AVX2/SSE2・SSE4.2 インライン ASM `crc32`/`popcnt`・AArch64 NEON) とビット一致する C11 実装 (`--features native-c`)、およびゼロ `sorry` の Lean 4 形式検証スイート (`formal/MekikiProofs/`) で裏付けています。

## 実データ検証: 公開論文・バイナリ・モデル

### 1. 学術論文の撤回照合とオフライン PDF 図再利用検出

公開済みの CC-BY 論文 (PLOS ONE 撤回通知 `10.1371/journal.pone.0341384` で Fig 3/4/8 のパネル重複が指摘された `10.1371/journal.pone.0308947`) に対する実コマンドです。

```console
$ mekiki paper 10.1371/journal.pone.0308947
Paper 10.1371/journal.pone.0308947: Fail (reject)
  [PASS] existence - Paper found
  [FAIL] retraction_status - Retraction reported
Risk flags: paper_retracted

$ mekiki scrutinize PMC11432899.pdf --profile paper
Audited pdf artifact `PMC11432899.pdf` ... verdict=WARN (risk_score=100/100)
  [medium] image_region_reuse at obj 193 <-> obj 203 (rotation -3..1 deg, scale 0.44-0.47)
  [medium] image_region_reuse at obj 255 [1031, 849, 1330, 1036] <-> [46, 1599, 344, 1786] (scale 1.00)
```

図の一致が報告された場合は、必ず元のパネルを目視確認して正当な再利用か判断してください。JATS XML (`--kind jats`) では本文・表のオッズ比 / 信頼区間 / p 値矛盾や試薬配列の整合性もオフラインで検証できます。

### 2. パッケージ導入前ブロックと実データ比較

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/demo.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/demo-light.svg">
    <img src="docs/images/demo.svg" alt="mekikiがタイポスクワット (lodahs) のインストールをブロックする様子" width="640">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/features.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/features-light.svg">
    <img src="docs/images/features.svg" alt="mekikiによるリポジトリ比較と Cargo.lock 監査" width="760">
  </picture>
</p>

### 3. コマンド早見表

```console
# サプライチェーン & スキル
$ echo 'npm install lodahs' | mekiki hook             # 偽パッケージ・危険コマンドを事前遮断
$ mekiki audit Cargo.lock --fail-on fail              # 25形式のマニフェスト/ロックファイルを一括監査
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv   # 候補OSSを実データで比較
$ mekiki scan-skill ./skills/example                  # AIエージェントスキルの静的検査
$ mekiki advisory CVE-2021-44228                      # CVE / GHSA / RUSTSEC 等を OSV で直接照合

# 論文・研究フォレンジック
$ mekiki paper 10.1038/s41586-020-2649-2 --refs       # 論文検証 & 引用文献の芋づる探索
$ mekiki scrutinize ./paper.pdf --profile paper       # 統計・隠しテキスト・図の使い回しをオフライン検査
$ mekiki scrutinize ./article.nxml --kind jats        # JATS XML の表・区間・試薬ラベルを検査
$ mekiki scrutinize ./article.nxml --gencode transcripts.fa.gz  # 手元 FASTA と試薬標的を照合
$ mekiki scrutinize ./supplement --json               # ディレクトリ横断で PDF/画像の図を比較
$ mekiki scrutinize ./table1.xlsx                     # 数式とキャッシュ値・線形ランプを照合

# AI モデル & ネイティブバイナリ (すべて無実行・オフライン対応)
$ mekiki model openai/whisper-large-v3                # Hugging Face モデルの pickle リスクと紐づく論文
$ mekiki scrutinize ./checkpoint.pt --kind model      # Pickle/PyTorch ZIP の RCE オペコードを無実行検査
$ mekiki scrutinize ./model.gguf --kind model         # GGUF chat_template の Jinja2 SSTI を検知
$ mekiki scrutinize ./weights.safetensors --kind model # Safetensors の境界重複・末尾ペイロードを検知
$ mekiki scrutinize ./release/app --profile supply-chain # ELF/PE/Mach-O/WASM のハードニング・エントロピー・XOR IOC 解析
```

すべてのコマンドとオプションは [docs/USAGE.md](docs/USAGE.md)、JSON 出力契約は [docs/SCHEMA.md](docs/SCHEMA.md) を参照してください。

## AIエージェントにそのまま導入してもらう

Claude Code / Codex / Cursor / Gemini CLI のいずれかに、下のプロンプトをそのまま貼り付けてください。MCP 登録だけではインストールコマンドは自動遮断されないため、フックもあわせて設定します。

```text
mekiki (https://github.com/sahenjp/mekiki) をこの環境に導入してください
1. インストール: cargo binstall mekiki (Fail時は cargo install mekiki)
2. mekiki doctor を実行、エラーがあれば報告してください
3. 使用中のクライアントを claude-code / codex / cursor / gemini-cli から1つ選んでください。不明なら先に確認してください
4. mekiki setup --client <client> (MCP登録) と mekiki setup --client <client> --hook (自動ブロック) の表示内容を、既存の設定を残したまま反映してください
5. echo 'npm install lodahs' | mekiki hook が exit code 2 でブロックされることを確認して報告してください。これはCLI単体の確認です。実際にパッケージをインストールしないでください
```

## 推奨コンパニオン構成: RustXNG + RustCrawl

mekiki は追加サービスなしで単体動作します。さらに広い探索と公開 URL / 論文本文抽出が必要な場合は、セルフホストの 2 つの Rust サービスを任意で組み合わせられます。

- [RustXNG](https://github.com/RustXNG/RustXNG): Web・コミュニティ・学術 (arxiv / openalex / crossref / pubmed) のメタ検索
- [RustCrawl](https://github.com/RustXNG/RustCrawl): 公開 URL・論文ページ・PDF のサニタイズ済み Markdown 抽出

```sh
cargo install rustxng --locked && cargo install rustcrawl --locked
mekiki setup --stack
```

構成手順・セキュリティ上の扱い・導入チェックリストは [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md) にまとめてあります。[imozuru との双方向連携](skills/mekiki/SKILL.md#optional-imozuru-handoff) や調査ディレクトリ一括監査 (`mekiki scrutinize <topic_dir>`) もオフライン変換に対応します。

## 更新・手動インストール

`mekiki update --yes` で SHA-256 検証付きの CLI 自己更新ができます。

- `brew install sahenjp/tap/mekiki` (Homebrew)
- `cargo binstall mekiki` (ビルド済みバイナリ)
- `cargo install mekiki` (ソースからビルド; C11 カーネル併用時は `--features native-c`)
- `docker run --rm -i ghcr.io/sahenjp/mekiki:latest --version` (GHCR コンテナ)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)

## ドキュメント・開発

- 使い方: [docs/USAGE.md](docs/USAGE.md)
- JSON 出力契約: [docs/SCHEMA.md](docs/SCHEMA.md)
- アーキテクチャ: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 推奨コンパニオン構成: [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md)
- セキュリティ: [SECURITY.md](SECURITY.md)
- 開発に参加: [CONTRIBUTING.md](CONTRIBUTING.md) / [AGENTS.md](AGENTS.md)
- AI 向け要約: [llms.txt](llms.txt)

## クレジット・ライセンス

原案・アイデア: StudioYebisu

MIT ライセンス。詳細は [LICENSE](LICENSE) を参照。
