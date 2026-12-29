# mekiki 使い方リファレンス

README から移動した詳細リファレンスです。はじめての方はまず [README](../README.md) を参照してください。

## コマンド一覧

| コマンド | 何をしてくれる? | 例 |
|---|---|---|
| `hook` | インストールコマンドを検査し、偽物や実在しないパッケージを自動ブロック | `echo 'npm install lodahs' \| mekiki hook` |
| `verify` | パッケージやリポジトリの実在とリスクを確認 (`--pkg-version` でバージョン固定、`--genre` で対象種別を指定) | `mekiki verify serde --ecosystem crates` |
| `audit` | マニフェストやロックファイルの依存を `--limit` (既定 50 件) まで検証。CI 向けに `--sarif` も指定可能 | `mekiki audit Cargo.lock` |
| `paper` | 論文が引用可能な実体か、撤回・正誤表・懸念表明・臨床試験の登録まで確認 (`--refs` / `--cites` で引用を芋づる式にたどる) | `mekiki paper 10.1038/s41586-020-2649-2` |
| `scrutinize` | 手元のファイル・ディレクトリ・Imozuru の調査記録・URL から抽出した本文を検査 | `mekiki scrutinize ./table1.xlsx` |
| `model` | HuggingFace のモデル・データセットを検証 (pickle実行リスク、`trust_remote_code`、紐づく論文の撤回) | `mekiki model openai/whisper-large-v3` |
| `advisory` | CVE / GHSA / OSV の識別子を直接検証 | `mekiki advisory CVE-2021-44228` |
| `compare` | 複数のライブラリやリポジトリを表で比較 | `mekiki compare tokio-rs/tokio BurntSushi/rust-csv` |
| `discover` | 目的に合うOSS候補を検索して一覧化 | `mekiki discover "Rust async HTTP client"` |
| `inspect` | リポジトリをクローンせずに中身を確認 (エージェント向け指示ファイルの自動検査と予期せぬバイナリ混入の警告付き) | `mekiki inspect tokio-rs/tokio` |
| `scan-skill` | AIエージェントスキル (`SKILL.md` 等) をオフライン静的検査し、不正プロンプト・隠蔽文字・危険スクリプト・タイポスクワットを検出 (`--sarif`, `--fail-on`, `--verify-sha256`) | `mekiki scan-skill ./skills/example` |
| `alternatives` | 更新が止まったライブラリの代替を探す | `mekiki alternatives BurntSushi/rust-csv --language Rust` |
| `update` | 新しいリリースを確認して自己更新 (SHA-256検証付き) | `mekiki update --check` |
| `doctor` | 環境と接続を診断 (検索・抽出エンドポイントとカーネルバックエンドを含む) | `mekiki doctor` |
| `setup` | MCP / フック / 推奨コンパニオン構成の設定スニペットを表示 | `mekiki setup --client claude-code` |

機械処理用のレポートには `--json` を使います。`audit` は既定では終了コード 0 を返すため、CI でゲートする場合は `--fail-on fail` または `--fail-on warn` を使うか、`warned`、`failed`、`truncated_count` を確認してください。レジストリ外の依存は `unverified_source` の警告として報告されることがあります。テキスト形式の `mekiki hook --json` は、通常コマンドを含めすべての判定で `HookDecision` を出力します。ローカルキャッシュは `mekiki cache stats` で確認できます。

## `mekiki compare` の実際の出力

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1298.3M | - | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.9M | - | 0 | 3.2 | - |
```

## 論文・数値・モデル・脆弱性の検証

パッケージ検証と同じ「証拠をそろえて、無い情報は無いと言う」方針で、論文・数値・AIモデル・脆弱性を扱います。

### `mekiki paper`

論文を「引用できる実体」として検証します。DOI・arXiv ID・PubMed ID・NCT ID・タイトルのいずれかを受け付けます。

```console
$ mekiki paper 10.1038/s41586-020-2649-2
$ mekiki paper 1706.03762 --json
$ mekiki paper 10.1056/NEJMoa2034577 --url https://example.org/paper.pdf
```

確認する内容:

- 識別子の解決と書誌情報 (タイトル、著者、掲載誌、出版社、公開日)
- 撤回 (`is_retracted`)、撤回通知、正誤表、懸念表明 (expression of concern)、取り下げ
- 紐づく臨床試験の登録状況 (NCT ID、試験状態、スポンサー、開始・完了日)
- オープンアクセス可否、ライセンス、被引用数

`is_retracted` が `null` の場合は「撤回されていない」ではなく「どの情報源も撤回状態を報告していない」を意味します。この区別は意図的なもので、`null` を `false` として扱わないでください。

`--url` を付けると、設定済みの抽出エンドポイント経由で本文を取り込み、本文中の記述も検査対象になります。抽出自体が使えない場合は警告として報告され、代わりの情報源で埋め合わせることはありません。

#### `--refs` / `--cites` (引用の芋づる)

論文そのものではなく、その周辺の文献が必要なときは引用グラフをたどります。

```console
$ mekiki paper 10.1038/s41586-020-2649-2 --refs --limit 20
$ mekiki paper 10.1038/s41586-020-2649-2 --cites
```

- `--refs` はその論文が引用している文献、`--cites` はその論文を引用している文献を返します。MCP では同じ呼び出しが `oss_verify_paper` の `mode: "refs"` / `mode: "cites"` です。
- 対象は DOI、OpenAlex の work ID、タイトルのいずれかです。arXiv ID と PMID は自由文として扱われるため、種を確実にしたいときは先に DOI へ解決してください。タイトルからの解決は、検索の1件目が別の論文になることがあり、最も弱い種になります。
- `--refs` と `--cites` は同時に指定できません。また `--discover` / `--field` / `--text-file` / `--url` とも併用できません。
- `--limit` は一覧の上限です。範囲外の値はエラーではなく上下限に丸められます。
- 結果の `PaperCitationResult` には、`PaperSummary` の配列を格納する `papers` フィールドがあります。被引用数、著名な著者、定番の掲載誌は、主張が正しいことの証拠にはなりません。引用する文献は `mekiki paper` で個別に検証してください。
- `imozuru_bridge.py export --round 2` には、`papers` 配列を含む `PaperCitationResult` の JSON オブジェクト全体を渡します。

### `mekiki scrutinize`

手元のファイルと一般のディレクトリはオフラインで検査します。URL を指定すると、CLI は設定済みの RustCrawl で本文を抽出して検査します。埋め込み画像や文書構造を調べるには手元の PDF を指定してください。

```console
$ mekiki scrutinize ./table1.xlsx
$ mekiki scrutinize ./results.pdf --sarif scrutiny.sarif
$ mekiki scrutinize ./paper.pdf --profile paper
$ mekiki scrutinize ./panel.png --kind image
$ mekiki scrutinize ./article.nxml --kind jats --profile paper
$ mekiki scrutinize ./article.nxml --gencode transcripts.fa.gz --json
$ mekiki scrutinize ./supplement --json --sarif figures.sarif --fail-on high
$ mekiki scrutinize ./checkpoint.pt --kind model
$ mekiki scrutinize ./model.gguf --kind model
$ mekiki scrutinize ./release/app --kind binary --profile supply-chain
$ mekiki scrutinize https://arxiv.org/abs/1706.03762
$ mekiki scrutinize ./analysis.py --kind code
```

#### 所見の読み方

- **統計**。検定結果の再計算と割合の丸めを確認します。GRIM と GRIMMER は、個々のリッカート項目への回答など、整数尺度の観測値を前提とします。不一致を解釈する前に尺度、標本数、丸め方を確認してください。連続値では前提が成り立たないことがあります。
- **区間**。OR・HR・RR・IRR を信頼区間や、該当する場合は報告された p 値と照合します。AUC と C-index では推定値が区間内にあるか、境界を超えていないかを調べます。I2 は Q と自由度、F1 は適合率と再現率と照合します。
- **JATS XML**。`.xml` と `.nxml` の論文では、表の件数と割合、比の推定値と信頼区間・p 値の整合性を調べます。試薬の検査ではプライマーペア、二本鎖、標的ラベルの矛盾を報告します。手元の論文 1 件に限り、`--gencode PATH` で GENCODE の転写産物 FASTA (非圧縮または `.gz`) とも照合できます。
- **図と PDF**。ラスター画像内や PDF の埋め込み画像間で、回転・拡大縮小・反転を含む領域の再利用を探します。正当な再利用かどうかは元のパネルで確認してください。PDF ではアクション、埋め込みファイル、増分更新、隠れた文字や覆われた文字、グラフの線の再利用も調べます。
- **データとコード**。CSV/TSV の列のパターン、XLSX の非表示シート、数式、キャッシュ値、外部参照を確認します。コードや生成文では合成データの疑い、指示文や秘密情報の混入を調べます。識別子は `extracted_refs` からたどれます。
- **ML モデル重み (`--kind model`)**。Python やネイティブコードを実行せずに Pickle (proto 0-5) と PyTorch ZIP (`.pt`/`.pth`/`.ckpt`) のオペコードを静的解析して RCE コール (`os.system`、`subprocess`、`eval` 等) や ZIP パストラバーサルを検知します。Safetensors のテンソル境界外・重複・末尾ペイロード、GGUF `tokenizer.chat_template` の Jinja2 SSTI 脱出ガジェットも検査します。
- **ネイティブバイナリ・WASM (`--kind binary`)**。ELF (32/64)、PE/COFF、Mach-O (単体・Fat)、WebAssembly を無実行で解析します。NX/PIE/RELRO/ASLR/RWX ハードニング、セクション Shannon エントロピーとパッカー名、末尾オーバーレイ・ポリグロット、単一バイト XOR 難読化 IOC、WASI 危険インポート、埋め込み秘密情報・プロンプトインジェクションを調べます。`--kind auto` は拡張子に加えて先頭マジックバイトでも自動判定します。

#### ディレクトリと出力

一般のディレクトリでは `CorpusReport` を返します。ファイル内の所見は `files`、ラスター画像や PDF をまたぐ一致は `cross_file.findings`、検査できなかった項目は `files_skipped` で確認します。シンボリックリンクとドットで始まる名前は対象外です。上限は候補 2,000 件、深さ 6、1 ファイル 16 MiB、比較 1 回あたり図 400 点です。Imozuru の目印があれば、次の専用モードが優先されます。

`--profile general` (既定) は全件を残します。`--profile paper` は `secret_exposure` だけを除きます。`--profile supply-chain` は指示文の混入、秘密情報、バイナリ・ML モデル成果物の所見、および一部の PDF の安全性・検査未完了に関する所見を残します。除外件数は規則ごとに `suppressed_findings` に記録されます。除外で警告や失敗が `Pass` に変わることはありません。

JSON の所見には `rule_id`、`category`、`severity` (`Info`、`Low`、`Medium`、`High`、`Critical`)、`location`、`detail`、`evidence`、`remediation` が含まれます。`--fail-on` (既定 `high`) 以上の所見が残れば終了コードは 2 です。終了コードが 0 でも判定と検査対象外のファイルを確認してください。`--sarif` は SARIF 2.1.0 を出力し、所見ごとのハッシュを `partialFingerprints["mekikiForensic/v1"]` に記録します。ハッシュの入力と対応拡張子は [SCHEMA.md](SCHEMA.md) を参照してください。

MCP の `oss_scrutinize_artifact` はインラインの `content` (最大 700 KiB) のみを受け付けます。XML には `kind: "jats"`、エンコードしたラスター画像・バイナリ・ML モデルには `kind: "image_base64"` / `"binary_base64"` / `"model_base64"` を使います。この検査でパス、URL、`--gencode` を指定できるのは CLI だけです。

#### `imozuru` の調査ディレクトリを一括検査

`mekiki scrutinize <topic_dir>` は、`imozuru` が作った調査ディレクトリ (`map.md`、`sources/`、`extracts.json`、`digest.json`、`queries.jsonl`、`fetch-log.jsonl`) を1つの成果物として扱い、ファイル単体ではなくコーパス全体を検査します。ディレクトリに `sources/`、`map.md`、`extracts.json`、`digest.json` のいずれかがあれば自動でこのモードに入るため、`--kind` は要りません。

```console
$ mekiki scrutinize ~/research/search-methods --json
$ mekiki scrutinize ./research/cognitive-load-dataviz --sarif corpus.sarif
```

検査する内容:

- `extracts.json` と `digest.json` の引用を、`sources/` 内の指定行とその前後で探します。空白を正規化し、省略記号で区切った断片を順番に照合します。`quote_mismatches` を原文と照らし合わせてください。
- `sources/` で検査したファイルと指示文の混入などの所見は `source_reports` で確認します。このモードはファイルの種別を独自に判定します。画像をファイル間で比較する場合は一般のディレクトリを使ってください。
- コーパスから回収した識別子 (DOI、PMID、arXiv ID、NCT ID、CVE、GHSA、`owner/repo`) のうち、論文・勧告・臨床試験はプライバシープロファイルが許す範囲でオンライン照合します (各種類5件まで)。回収した `owner/repo` は一覧に載るだけで取得はしないため、必要なものは `mekiki verify` にかけてください。
- 判定はファイル単位とコーパス全体の両方で出ます。1ファイルでも `Warn` なら全体は少なくとも `Warn` です。撤回された文献が1件混ざれば、そのコーパスを根拠に使える範囲は変わります。
- 引用の一致が示すのは「その抜き書きが原文に在る」ことだけです。周囲の文が引用の言うとおりかは機械では確かめられません。合格を「読み方が正しい証明」と書かないでください。

結果は `ImozuruAuditReport` として返ります。`verdict`、`recommended_action`、`files_scanned`、`quotes_checked`、`quotes_matched`、`quote_mismatches`、`source_reports`、`extracted_refs`、`verified_papers`、`verified_advisories`、`verified_trials`、`warnings`、`summary` を持ちます。引用の不一致が1件でもあれば `Fail`、警告が1件でもあれば少なくとも `Warn` です。

- 引用の不一致があるか、`--fail-on` (既定 `high`) 以上の所見があれば終了コードは 2 です。CI にそのまま置けます。
- `--sarif` を付けると `mekiki-imozuru` というドライバ名の SARIF 2.1.0 も書き出し、不一致は `imozuru_quote_mismatch` として `error` で並びます。
- `offline` ではオンライン照合を行いません。照合していない識別子は未確認として扱ってください。
- シンボリックリンクは拒否されます。走査は深さ・ファイル数・1ファイルのサイズ・合計サイズで上限があり、上限に当たった場合は黙って打ち切らずに報告します。

`imozuru` 側の `report.py` と `digest.py` も同じ照合を行いますが、こちらは同じバイト列に対する独立した二重チェックに加えて、それらのスクリプトが見ないネットワーク側の証拠まで確認します。パスを読まない MCP の `oss_scrutinize_artifact` では使えず、CLI 専用です。

### `mekiki model`

HuggingFace のモデル・データセットを、インストール可能な成果物として検証します。

```console
$ mekiki model openai/whisper-large-v3
$ mekiki model sentence-transformers/all-MiniLM-L6-v2 --json
```

確認する内容:

- 実在、ゲーティング、ライセンス、パイプラインタグ、タグ
- 重み形式: `safetensors` / `gguf` の有無
- 実行リスクのあるファイル: `.bin` / `.pkl` / `.pickle` / `.pt` / `.pth` / `.ckpt`
- `trust_remote_code` で読み込み時に実行されるカスタムコード
- 成果物が宣言している論文の撤回状態

pickle しか無い成果物は危険フラグとして報告されますが、即時の失敗にはなりません。サンドボックスで読み込めば安全な場合があるため、判断は呼び出し側に委ねられます。

### `mekiki advisory`

CVE / GHSA / OSV の識別子を、パッケージ照会とは独立に直接検証します。

```console
$ mekiki advisory CVE-2021-44228
$ mekiki advisory GHSA-jfh8-c2jp-5v3q --json
```

確認する内容: 別名 (CVE と GHSA の対応)、公開日・更新日、取り下げ (withdrawn)、深刻度ベクトル、影響パッケージ、修正済みバージョン。

未知の識別子は `Fail` と `advisory_unknown` になります。取り下げられた勧告は `Pass` ではなく `Warn` です。「後で取り下げられた」を「最初から存在しなかった」と読み替えないための扱いです。

### `mekiki verify --pkg-version` と `--genre`

- `--pkg-version <version>`: 検証を特定のリリースに固定します。指定したバージョンを deps.dev への照会に使います。
- `--genre <oss|paper|model|dataset|advisory|auto>`: 対象が何であるかを指定します。既定は `auto` で、対象から種別を推定します。明示すると、その種別の処理経路に振り分けられます。パッケージ・論文・AI成果物・脆弱性勧告を1つの入口で扱えるのはこのためです。
- `--ecosystem` / `--repo` / `--pkg-version` は `--genre oss` のときだけ有効です。ほかの種別と組み合わせるとエラーになり、黙って無視されることはありません。

```console
$ mekiki verify serde --ecosystem crates --pkg-version 1.0.100
$ mekiki verify tokio-rs/tokio --genre oss
$ mekiki verify 10.1038/s41586-020-2649-2 --genre paper
$ mekiki verify openai/whisper-large-v3 --genre model
$ mekiki verify CVE-2021-44228 --genre advisory
```

## AI論文スクリーニングの進め方

論文と数値を扱うときの推奨手順です。各段階で、確認できなかった項目を確認できた項目と混ぜないことが要点です。

1. **同定**: `mekiki paper <identifier>` で書誌情報を確定します。撤回・正誤表・懸念表明・取り下げを先に読みます。ここで撤回が見つかった場合、以降の数値検査は参考情報に格下げされます。周辺の文献まで要るときは、この段階で `--refs` / `--cites` により引用をたどります。
2. **本文の取得**: `--url` か `mekiki scrutinize <url>` で本文を取り込みます。抽出できなかった場合は「本文は未確認」として記録し、要旨だけから数値の妥当性を推定しないでください。
3. **数値の再計算**。表や補足資料を `mekiki scrutinize` で検査します。GRIM と GRIMMER では整数尺度であることを確認し、検定結果の不一致では検定方法と丸めの前提を確認します。
4. **コードと付随物**: 解析コードや補足の表計算を `mekiki scrutinize` にかけ、`extracted_refs` から `owner/repo`、DOI、臨床試験 ID を取り出します。取り出した識別子は `mekiki verify` / `mekiki advisory` / `mekiki paper` にそのまま渡せます。
5. **登録の照合**: 臨床試験が関わる場合は NCT ID の登録内容 (状態、スポンサー、対象、期間) と論文の記述を突き合わせます。
6. **根拠の報告**。各レポートの `recommended_action` に加え、論文は `status` と `risk_flags`、成果物は `verdict` と `findings` を示します。未確認の項目は別記し、`null` は不明として扱います。

## `imozuru` との双方向連携

[`imozuru`](https://github.com/sahenjp/imozuru) は、知らない分野を原文までたどる調査スキルです。`skills/mekiki/scripts/imozuru_bridge.py` は両者の記録を相互に変換します。標準入力と標準出力だけで動き、ネットワークには一切触れません。

```sh
bridge="skills/mekiki/scripts/imozuru_bridge.py"
python3 "$bridge" collect < "$TOPIC/queries.jsonl"
python3 "$bridge" collect --extended < "$TOPIC/queries.jsonl"
python3 "$bridge" collect --text < "$TOPIC/map.md"
mekiki paper "10.1038/s41586-020-2649-2" --cites --json |
  python3 "$bridge" export --round 2 |
  python3 "$IMOZURU_SKILL/scripts/digest.py" add "$TOPIC" --round 2 --by mekiki
```

**`collect` と `collect --extended`** は、`imozuru` の `queries.jsonl` と `fetch-log.jsonl` から識別子を抜き出します。`collect` が返すのは `repos`、`arxiv_ids`、`dois` の3つだけで、これは変わりません。`--extended` を付けると、その3つに加えて `nct_ids`、`cve_ids`、`ghsa_ids`、`hf_models`、`hf_datasets` も返します。臨床試験・勧告・Hub 成果物まで記録済みのコーパスを、二度手間なしで検証にかけられます。`--text` を付けると、Markdown や抽出済みテキストからリンクだけを拾います。

**`export`** は、mekiki の結果オブジェクト1つを `imozuru` の検索記録1件に変換します。`--round` は必須で、`--query` を省くと文書の `query`、`target`、`id` から取ります。対応する文書は次のとおりです。

- `discover` (`candidates`、`web_hits`、`hn_mentions`) と `inspect` (`issues`、`slug`)
- `PaperDiscoverResult` と `PaperCitationResult` (`papers`)。DOI、arXiv ID、ランディングページの順に使えるものを出力します
- `PaperVerifyReport` (`paper`、`clinical_trials`、`forensics.extracted_refs`)
- `ModelVerifyReport` (`artifact.id` をモデルまたはデータセットのURLとして、加えて `linked_papers`)
- `AdvisoryVerifyReport` (`advisory.references` と OSV のレコードURL)
- `UrlScrutinyReport` (`document.url` と `forensics.extracted_refs`)
- 素の `ArtifactScrutinyReport` (`extracted_refs`)

出力は `round`、`by`、`method`、`query`、`hits` を持つ JSON です。得られた `hits` は未検証の手がかりであり、安全性の証拠ではありません。外部へ出す前に、元のレポートと `risk_flags` をそのまま残してください。空の `hits` は正常な結果ですが、コマンド自体の失敗は空の検索とは別物です。

## AIエージェントへの接続 (MCP / Agent Skill / フック)

- `mekiki setup --client claude-code` (ほかに `codex` / `cursor` / `gemini-cli` / `claude-desktop` / `all`): MCPサーバー登録用の設定スニペットを表示します。表示された内容をクライアントの設定ファイルに貼り付けてください。
- `mekiki setup --hook` (`--client claude-code` / `codex` / `cursor` / `gemini-cli` / `all`): インストール自動ブロック用フック設定スニペットを表示します (`mekiki hook --format <claude-code|codex|cursor|gemini-cli>`)。
- `mekiki setup --stack`: 推奨コンパニオン構成 (RustXNG + RustCrawl) の環境変数とMCP `env` ブロックをまとめて表示します。詳細は [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md) を参照してください。
- `mekiki mcp`: stdio 上のMCPサーバーを直接起動します。
- Agent Skill: `skills/mekiki` をハーネスのスキルディレクトリに置くと、選定手順のガイドが組み込まれます。

## GitHub 認証

環境変数 `GITHUB_TOKEN` または `GH_TOKEN` を設定するか、`gh auth login` を実行します。認証があると GraphQL で多くのメタデータを取得できます。なければ無認証のREST API (60リクエスト/時) にフォールバックします。

## HTTP デーモン

`mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800` でローカルデーモンを起動します。`/mcp` にはインストールごとの Bearer トークン (Unix では `0600`) が必要です。稼働確認用の `/healthz` はトークンなしで利用できます。

トークンファイルのパス:

- Linux: `~/.config/mekiki/daemon.token`
- macOS: `~/Library/Application Support/mekiki/daemon.token`
- Windows: `%APPDATA%\mekiki\daemon.token`
- 環境変数 `MEKIKI_TOKEN_FILE` で上書きできます

## セルフホスト検索と抽出 (任意)

`MEKIKI_SEARCH_URL` に RustXNG (SearXNG 互換) のURLを設定すると、探索結果をさらに補強できます。設定しなくても、`discover` は GitHub と公式レジストリと Hacker News を並行して検索するため、追加セットアップなしでフル性能で動きます。

`MEKIKI_CRAWL_URL` に RustCrawl のURLを設定すると、公開URL・論文ページ・PDF をサニタイズ済み Markdown として取り込めるようになり、`mekiki scrutinize <url>` と `mekiki paper <target> --url <url>` が本文まで対象にできます。

```sh
export MEKIKI_SEARCH_URL=http://127.0.0.1:29483   # RustXNG
export MEKIKI_CRAWL_URL=http://127.0.0.1:8080     # RustCrawl
```

`RUSTXNG_URL` / `RUSTCRAWL_URL` も別名として受け付けます。どちらもループバックのみで、プライバシープロファイルが `standard` か `self-hosted` のときだけ有効になります。`strict` と `offline` では設定しても使われません。MCPのツール引数からは指定できません。CLIには `--crawl-url <url>` もありますが、これはプロセス設定の上書きであり、MCP経由では公開されません。

構成手順・確認手順・導入チェックリストは [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md) にまとめてあります。

## カスタムTLSルート (任意)

mekiki のHTTPS通信は、組み込みのWebPKIルートとOSの証明書ストアの両方を信頼し、Unixでは `SSL_CERT_FILE` も尊重します。TLS検知プロキシ配下やエンタープライズ環境では、`--ca-bundle <path>` (または環境変数 `MEKIKI_CA_BUNDLE`、フラグ指定が優先) に1つ以上のCA証明書を含むPEMファイルを指定してください。バンドルは2 MiBまでで、空のファイルや不正なファイルはエラーで拒否されます。この設定は `mekiki update` を含むすべての外向き接続に適用されます。ローカル設定専用であり、MCPツールの引数としては公開されません。

## フックの信頼済みレジストリ個別許可とローカルポリシー (任意)

`mekiki hook` は既定で、`--index-url` や `--find-links` (`-f`)、`PIP_INDEX_URL` / `PIP_FIND_LINKS` などのレジストリ上書きを `custom_registry_override` としてブロックします。PyTorch の CUDA ホイール (`https://download.pytorch.org/whl/cu124`) や PyG の拡張パッケージ (`https://data.pyg.org/whl/`) のように、公式配布元が既定のレジストリと異なる場合は、ポリシーファイルで配布元と対象パッケージを限定して許可できます。また `pip install -r <file>` や `uv pip install -r <file>` などの `-r` / `--requirement` 指定時は、存在する通常ファイルを検査してパッケージや埋め込みURL・インデックス上書きも検証します。

カスタムポリシーは **部分TOMLの重ね書き** に対応しています。組み込みの `config/default_policy.toml` 全体を再記述する必要はなく、変更したい項目（たとえば `[[hook.trusted_registries]]` のみ）だけを書けば未指定の項目は既定値が維持されます。配列は既定の配列全体を置き換え、未知のキーはエラーになります。読み込み優先順位は次のとおりです（カレントディレクトリの設定は自動読み込みしません）。

1. グローバルオプション `--policy <path>`
2. 環境変数 `MEKIKI_POLICY=<path>`（空文字は無視）
3. ユーザー設定ディレクトリの `policy.toml`（Linux: `~/.config/mekiki/policy.toml`、macOS: `~/Library/Application Support/mekiki/policy.toml`、Windows: `%APPDATA%\mekiki\policy.toml`。存在する場合のみ自動読み込み、シンボリックリンクと256 KiB超は拒否）

```sh
mekiki --policy ./mekiki-policy.toml hook --command 'pip install torch --index-url https://download.pytorch.org/whl/cu124'
# または
MEKIKI_POLICY=./mekiki-policy.toml mekiki hook --command 'pip install torch --index-url https://download.pytorch.org/whl/cu124'
```

`~/.config/mekiki/policy.toml` 等へ追加する最小エントリ例:

```toml
[[hook.trusted_registries]]
ecosystem = "pypi"
url_prefix = "https://download.pytorch.org/whl/"
packages = ["torch", "torchvision", "torchaudio"]

[[hook.trusted_registries]]
ecosystem = "pypi"
url_prefix = "https://data.pyg.org/whl/"
packages = ["torch-geometric"]
```

動作のルール:

- `ecosystem` は対象のエコシステム名、`url_prefix` はユーザー情報を含まない `https://` のURLプレフィックス、`packages` は空でないパッケージ名の配列です。
- URLはホストとポートが完全一致し、パス境界で判定されます。たとえば `https://download.pytorch.org/whl/` は `/whl/cu124` を許可しますが、`/whl-evil/cu124` や酷似ホストは許可しません。
- コマンド内のすべての上書きURLが登録済みで、抽出されたすべての対象パッケージが `packages` に含まれる場合だけ許可されます。未登録の配布元、列挙外のパッケージ、対象パッケージを抽出できないコマンドは `custom_registry_override` のままブロックされます。
- `pip config set` や `npm config set` による永続的なレジストリ書き換え、`--userconfig` や `--globalconfig` による設定ファイル指定は、この例外では許可されません。
- この設定が緩めるのはレジストリ上書きの判定だけです。タイポスクワット検出、レジストリ実在確認、リモートURLインストール (`unverified_remote_install`) のブロックなど、ほかの検査はすべてそのまま実行されます。
- ポリシーファイルはローカル設定専用であり、MCPツールの引数からは指定できません。

## 関連ドキュメント

- [SECURITY.md](../SECURITY.md) - 脅威モデルと限界
- [ARCHITECTURE.md](ARCHITECTURE.md) - 内部構造
- [SCHEMA.md](SCHEMA.md) - JSON出力の契約
- [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md) - 推奨コンパニオン構成の導入手順
- [HOMEBREW.md](HOMEBREW.md) - Homebrew tap の設定・導入手順
- [llms.txt](../llms.txt) / [AGENTS.md](../AGENTS.md) - AIエージェント向けの案内
