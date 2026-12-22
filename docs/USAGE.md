# mekiki 使い方リファレンス

README から移動した詳細リファレンスです。はじめての方はまず [README](../README.md) を参照してください。

## コマンド一覧

| コマンド | 何をしてくれる? | 例 |
|---|---|---|
| `hook` | インストールコマンドを検査し、偽物や実在しないパッケージを自動ブロック | `echo 'npm install lodahs' \| mekiki hook` |
| `verify` | パッケージやリポジトリが本物か、安全かを1回で確認 | `mekiki verify serde --ecosystem crates` |
| `audit` | 依存ファイルの全パッケージを一括検証 (`--sarif` でCIコードスキャン向け出力) | `mekiki audit Cargo.lock` |
| `compare` | 複数のライブラリやリポジトリを表で比較 | `mekiki compare tokio-rs/tokio BurntSushi/rust-csv` |
| `discover` | 目的に合うOSS候補を検索して一覧化 | `mekiki discover "Rust async HTTP client"` |
| `inspect` | リポジトリをクローンせずに中身を確認 (エージェント向け指示ファイルの自動検査と予期せぬバイナリ混入の警告付き) | `mekiki inspect tokio-rs/tokio` |
| `scan-skill` | AIエージェントスキル (`SKILL.md` 等) をオフライン静的検査し、不正プロンプト・隠蔽文字・危険スクリプト・タイポスクワットを検出 (`--sarif`, `--fail-on`, `--verify-sha256`) | `mekiki scan-skill ./skills/example` |
| `alternatives` | 更新が止まったライブラリの代替を探す | `mekiki alternatives BurntSushi/rust-csv --language Rust` |
| `update` | 新しいリリースを確認して自己更新 (SHA-256検証付き) | `mekiki update --check` |
| `doctor` | 環境と接続を診断 | `mekiki doctor` |
| `setup` | MCP / フック設定スニペットを表示 | `mekiki setup --client claude-code` |

すべてのコマンドは `--json` を付けるとJSONで結果を返します。ローカルキャッシュは `mekiki cache stats` で確認できます。

## `mekiki compare` の実際の出力

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1298.3M | - | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.9M | - | 0 | 3.2 | - |
```

## AIエージェントへの接続 (MCP / Agent Skill / フック)

- `mekiki setup --client claude-code` (ほかに `codex` / `cursor` / `gemini-cli` / `claude-desktop` / `all`): MCPサーバー登録用の設定スニペットを表示します。表示された内容をクライアントの設定ファイルに貼り付けてください。
- `mekiki setup --hook` (`--client claude-code` / `codex` / `cursor` / `gemini-cli` / `all`): インストール自動ブロック用フック設定スニペットを表示します (`mekiki hook --format <claude-code|codex|cursor|gemini-cli>`)。
- `mekiki mcp`: stdio 上のMCPサーバーを直接起動します。
- Agent Skill: `skills/mekiki` をハーネスのスキルディレクトリに置くと、選定手順のガイドが組み込まれます。

## GitHub 認証

環境変数 `GITHUB_TOKEN` または `GH_TOKEN` を設定するか、`gh auth login` を実行します。認証があると GraphQL で多くのメタデータを取得できます。なければ無認証のREST API (60リクエスト/時) にフォールバックします。

## HTTP デーモン

`mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800` で常駐できます。`/mcp` と `/healthz` を提供し、インストールごとに生成される Bearer トークン (パーミッション 0600) で保護されます。

トークンファイルのパス:

- Linux: `~/.config/mekiki/daemon.token`
- macOS: `~/Library/Application Support/mekiki/daemon.token`
- Windows: `%APPDATA%\mekiki\daemon.token`
- 環境変数 `MEKIKI_TOKEN_FILE` で上書きできます

## セルフホスト検索 (任意)

`MEKIKI_SEARCH_URL` に SearXNG 互換の検索インスタンスのURLを設定すると、探索結果をさらに補強できます。設定しなくても、`discover` は GitHub と公式レジストリ (crates.io / npm / RubyGems) と Hacker News を並行して検索するため、追加セットアップなしでフル性能で動きます。

## カスタムTLSルート (任意)

mekiki のHTTPS通信は、組み込みのWebPKIルートとOSの証明書ストアの両方を信頼し、Unixでは `SSL_CERT_FILE` も尊重します。TLS検知プロキシ配下やエンタープライズ環境では、`--ca-bundle <パス>` (または環境変数 `MEKIKI_CA_BUNDLE`、フラグ指定が優先) に1つ以上のCA証明書を含むPEMファイルを指定してください。バンドルは2 MiBまでで、空のファイルや不正なファイルはエラーで拒否されます。この設定は `mekiki update` を含むすべての外向き接続に適用されます。ローカル設定専用であり、MCPツールの引数としては公開されません。

## フックの信頼済みレジストリ個別許可とローカルポリシー (任意)

`mekiki hook` は既定で、`--index-url` や `--find-links` (`-f`)、`PIP_INDEX_URL` / `PIP_FIND_LINKS` などのレジストリ上書きを `custom_registry_override` としてブロックします。PyTorch の CUDA ホイール (`https://download.pytorch.org/whl/cu124`) や PyG の拡張パッケージ (`https://data.pyg.org/whl/`) のように、公式配布元が既定のレジストリと異なる場合は、ポリシーファイルで配布元と対象パッケージを限定して許可できます。また `pip install -r <file>` や `uv pip install -r <file>` などの `-r` / `--requirement` 指定時は、存在する通常ファイルを検査してパッケージや埋め込みURL・インデックス上書きも検証します。

カスタムポリシーは **部分TOMLの重ね書き** に対応しています。組み込みの `config/default_policy.toml` 全体を再記述する必要はなく、変更したい項目（たとえば `[[hook.trusted_registries]]` のみ）だけを書けば未指定項目は既定値が維持されます（未知キーはエラーになります）。読み込み優先順位は次のとおりです（カレントディレクトリの設定は自動読み込みしません）。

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
- [HOMEBREW.md](HOMEBREW.md) - Homebrew tap の設定・導入手順
- [llms.txt](../llms.txt) / [AGENTS.md](../AGENTS.md) - AIエージェント向けの案内
