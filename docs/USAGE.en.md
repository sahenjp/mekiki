# mekiki Usage Reference

Detailed reference moved over from the README. If you are new here, start with the [README](../README.en.md).

## Commands

| Command | What it does | Example |
|---|---|---|
| `hook` | Checks install commands and automatically blocks fake or nonexistent packages | `echo 'npm install lodahs' \| mekiki hook` |
| `verify` | Confirms in one shot that a package or repository is real and safe (`--pkg-version` pins a release, `--genre` names the target class) | `mekiki verify serde --ecosystem crates` |
| `audit` | Verifies every dependency in a dependency file at once (`--sarif` for CI code scanning) | `mekiki audit Cargo.lock` |
| `paper` | Verifies a paper as a citable object, including retraction, errata, expression of concern, and trial registration (`--refs` / `--cites` snowball the citation graph) | `mekiki paper 10.1038/s41586-020-2649-2` |
| `scrutinize` | Recomputes and checks statistics, spreadsheets, PDFs, code, and LLM output offline, or audits a whole `imozuru` topic directory | `mekiki scrutinize ./table1.xlsx` |
| `model` | Verifies a HuggingFace model or dataset (pickle risk, `trust_remote_code`, linked paper retraction) | `mekiki model openai/whisper-large-v3` |
| `advisory` | Verifies a CVE, GHSA, or OSV identifier directly | `mekiki advisory CVE-2021-44228` |
| `compare` | Compares several libraries or repositories in a table | `mekiki compare tokio-rs/tokio BurntSushi/rust-csv` |
| `discover` | Searches for OSS candidates that fit your needs | `mekiki discover "Rust async HTTP client"` |
| `inspect` | Looks inside a repository without cloning it (auto-scans agent instruction files and flags unexpected binary artifacts) | `mekiki inspect tokio-rs/tokio` |
| `scan-skill` | Offline static scan of AI agent skills (`SKILL.md`, scripts) for prompt injection, smuggling, risky code, and typosquatted installs (`--sarif`, `--fail-on`, `--verify-sha256`) | `mekiki scan-skill ./skills/example` |
| `alternatives` | Finds maintained replacements for stale libraries | `mekiki alternatives BurntSushi/rust-csv --language Rust` |
| `update` | Checks for a newer release and self-updates (SHA-256 verified) | `mekiki update --check` |
| `doctor` | Runs environment and connectivity diagnostics, including the search and crawl endpoints and the active compute backend | `mekiki doctor` |
| `setup` | Prints MCP, hook, and recommended companion stack setup snippets | `mekiki setup --client claude-code` |

Every command returns JSON with `--json`. Inspect the local cache with `mekiki cache stats`.

## Actual output of `mekiki compare`

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1298.3M | - | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.9M | - | 0 | 3.2 | - |
```

## Verifying papers, numbers, models, and advisories

The same discipline that governs package verification applies here: gather the evidence, and say so when evidence is missing instead of filling the gap.

### `mekiki paper`

Verifies a paper as a citable object. Accepts a DOI, an arXiv ID, a PubMed ID, an NCT ID, or a title.

```console
$ mekiki paper 10.1038/s41586-020-2649-2
$ mekiki paper 1706.03762 --json
$ mekiki paper 10.1056/NEJMoa2034577 --url https://example.org/paper.pdf
```

What it checks:

- identifier resolution and bibliographic metadata (title, authors, venue, publisher, publication date)
- retraction (`is_retracted`), retraction notices, errata, expression of concern, and withdrawal
- linked clinical trial registration (NCT ID, overall status, sponsor, start and completion dates)
- open access, license, and citation count

`is_retracted: null` means no consulted source reported retraction state. It does not mean "not retracted". Treat `null` and `false` as different answers.

`--url` additionally extracts the full text through the configured crawl endpoint and scrutinizes the extracted body. When extraction is unavailable the report says so as a warning; it never substitutes a different source to fill the gap.

#### `--refs` and `--cites` (citation snowballing)

When you need the literature around a paper rather than the paper itself, walk the citation graph.

```console
$ mekiki paper 10.1038/s41586-020-2649-2 --refs --limit 20
$ mekiki paper 10.1038/s41586-020-2649-2 --cites
```

- `--refs` lists the works the seed cites. `--cites` lists the works that cite the seed. Over MCP the same calls are `oss_verify_paper` with `mode: "refs"` or `mode: "cites"`.
- The target is a DOI, an OpenAlex work ID, or a title. An arXiv ID or PMID is read as free text, so resolve it to a DOI first when the seed has to be exact. A free-text title is the weakest seed, because the first search hit can be a different work.
- `--refs` and `--cites` are mutually exclusive, and neither combines with `--discover`, `--field`, `--text-file`, or `--url`.
- `--limit` caps the list. Out-of-range values are clamped rather than rejected.
- The result is an array of `PaperSummary`. A high citation count, a famous author, or a prestigious venue is not evidence that the claim holds. Verify anything you intend to cite with `mekiki paper`.
- Feed the resulting list to `imozuru_bridge.py export` to record the walk in the research log.

### `mekiki scrutinize`

Deterministic offline scrutiny of a stats block, spreadsheet, PDF, code file, or LLM output. It makes no network call, and the same input always produces the same report.

```console
$ mekiki scrutinize ./table1.xlsx
$ mekiki scrutinize ./results.pdf --sarif scrutiny.sarif
$ mekiki scrutinize ./paper.pdf --profile paper
$ mekiki scrutinize https://arxiv.org/abs/1706.03762
$ mekiki scrutinize ./analysis.py --kind code
```

What it checks, by family:

- reported means, dispersions, and test statistics are recomputed from the reported ingredients and compared against the printed values (GRIM, GRIMMER, statcheck-style)
- XLSX hidden sheets, formula and cached-value disagreements, and external references
- OR, HR, RR, and AUC against their confidence intervals and p-values, I2 against Q, and F1 against precision and recall
- PDF object and stream structure, incremental updates, embedded files, and launch actions, plus hidden text, covered text, and reused plot lines
- identifiers recoverable from code and generated text (DOI, arXiv ID, NCT ID, CVE, GHSA, `owner/repo`)
- injected instructions inside LLM output, reported as findings rather than followed

`--profile paper` leaves out credential findings, and `--profile supply-chain` keeps only injection, secret, active-content, and hidden-text findings. The report always lists what a profile suppressed. The default, `general`, reports everything.

Every finding carries a `rule_id`, a `category`, a `severity` (`info`, `low`, `medium`, `high`, `critical`), a `location`, structured `evidence`, and a `remediation`. With `--sarif` the result is also emitted as SARIF 2.1.0, and `partialFingerprints.artifact` pins each finding to the exact SHA-256 of the bytes examined.

#### Auditing an `imozuru` topic directory

`mekiki scrutinize <topic_dir>` treats a directory written by `imozuru` (`map.md`, `sources/`, `extracts.json`, `digest.json`, `queries.jsonl`, `fetch-log.jsonl`) as one artifact and checks the whole corpus instead of a single file. A directory holding any of `sources/`, `map.md`, `extracts.json`, or `digest.json` selects this mode automatically, so `--kind` is not needed.

```console
$ mekiki scrutinize ~/research/search-methods --json
$ mekiki scrutinize ./research/cognitive-load-dataviz --sarif corpus.sarif
```

What it checks:

- Every quote in `extracts.json` and `digest.json` is compared mechanically against the file and line it cites under `sources/`. A quote that is not present verbatim becomes a finding, because a paraphrase presented as an excerpt is no longer evidence.
- Every file under `sources/` gets the same deterministic forensics as `mekiki scrutinize` on that file alone, including the prompt-injection scan. A saved page that carries instructions is reported as a finding and never followed.
- Papers, advisories, and clinical trials recovered from the corpus are cross-verified online where the privacy profile allows it, up to five of each. The recovered `owner/repo` slugs are listed but not fetched, so run `mekiki verify` on the ones that matter.
- Verdicts appear per file and for the corpus as a whole. One `Warn` file makes the corpus `Warn`, and a single retracted reference changes what the corpus may be used to support.
- Quote matching proves the excerpt exists, nothing more. Whether the surrounding argument is honest is not mechanically checkable, so do not present a clean pass as proof that the reading is right.

The result is an `ImozuruAuditReport` carrying `verdict`, `recommended_action`, `files_scanned`, `quotes_checked`, `quotes_matched`, `quote_mismatches`, `source_reports`, `extracted_refs`, `verified_papers`, `verified_advisories`, `verified_trials`, `warnings`, and `summary`. A single quote mismatch is `Fail`; a single warning is `Warn`.

- The exit code is 2 when any quote fails to match, or when a finding meets the `--fail-on` threshold (default `high`), so the check drops straight into CI.
- `--sarif` writes SARIF 2.1.0 under a `mekiki-imozuru` driver, where a failed quote appears as `imozuru_quote_mismatch` at `error`.
- Under the `offline` privacy profile the online cross-verification is skipped and the report says so in `warnings`, rather than implying the identifiers were checked.
- Symlinks are refused. Depth, file count, per-file size, and total size are capped, and a cap that applies is reported instead of silently narrowing the verdict.

`imozuru`'s own `report.py` and `digest.py` run the same comparison. This audit is an independent second pass over the same bytes plus the network-side evidence those scripts never consult. It is CLI-only: `oss_scrutinize_artifact` never reads filesystem paths.

### `mekiki model`

Verifies a HuggingFace model or dataset as an installable artifact.

```console
$ mekiki model openai/whisper-large-v3
$ mekiki model sentence-transformers/all-MiniLM-L6-v2 --json
```

What it checks:

- existence, gating, license, pipeline tag, and tags
- weight format: `safetensors` / `gguf` presence
- executable-on-load files: `.bin`, `.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`
- custom code that runs under `trust_remote_code`
- the retraction state of any paper the artifact declares

A pickle-only artifact is reported as a risk flag rather than an automatic failure, because loading it in a sandbox can still be safe. The caller decides.

### `mekiki advisory`

Verifies a CVE, GHSA, or OSV identifier directly, independently of any package lookup.

```console
$ mekiki advisory CVE-2021-44228
$ mekiki advisory GHSA-jfh8-c2jp-5v3q --json
```

What it checks: aliases (the CVE and GHSA cross-reference), published and modified dates, withdrawal state, severity vectors, affected packages, and fixed versions.

An unknown identifier yields `Fail` with `advisory_unknown`. A withdrawn advisory yields `Warn`, not `Pass`, so a caller cannot read "was later withdrawn" as "was never real".

### `mekiki verify --pkg-version` and `--genre`

- `--pkg-version <version>` pins verification to a specific release. Registry and deps.dev evidence resolve for that version, so "latest is fine but we ship an old one" is handled correctly.
- `--genre <oss|paper|model|dataset|advisory|auto>` selects what kind of thing the target is. The default is `auto`, which infers the genre from the target. An explicit `oss`, `paper`, `model`, `dataset`, or `advisory` routes the call to the matching pipeline, which is how a single entry point covers packages, literature, AI artifacts, and security advisories.
- `--ecosystem`, `--repo`, and `--pkg-version` only apply to `--genre oss`; combining them with another genre is an error rather than a silently ignored flag.

```console
$ mekiki verify serde --ecosystem crates --pkg-version 1.0.100
$ mekiki verify tokio-rs/tokio --genre oss
$ mekiki verify 10.1038/s41586-020-2649-2 --genre paper
$ mekiki verify openai/whisper-large-v3 --genre model
$ mekiki verify CVE-2021-44228 --genre advisory
```

## AI paper scrutiny workflow

A recommended sequence when papers and numbers are the subject. The rule at every stage is the same: never blend what was verified into what was not.

1. **Identify**: run `mekiki paper <identifier>` and settle the bibliographic record. Read retraction, errata, expression of concern, and withdrawal first. If the paper is retracted, every later numeric check is demoted to background information. When the surrounding literature matters, walk citations from this stage with `--refs` and `--cites`.
2. **Acquire the body**: use `--url` or `mekiki scrutinize <url>`. If extraction fails, record "body not checked" and do not infer numeric validity from the abstract alone.
3. **Recompute the numbers**: run `mekiki scrutinize` over tables, stats blocks, and supplementary material. A GRIM, GRIMMER, or statcheck mismatch means the printed values cannot all hold at once.
4. **Check code and attachments**: scrutinize analysis code and supplementary spreadsheets, then take the `extracted_refs` identifiers (`owner/repo`, DOI, trial IDs) and feed them straight into `mekiki verify`, `mekiki advisory`, or `mekiki paper`.
5. **Cross-check registration**: when a clinical trial is involved, compare the NCT record (status, sponsor, conditions, dates) against what the paper states.
6. **Report**: separate the verdict (`Pass`, `Warn`, `Fail`), `recommended_action` (`install`, `review_warnings`, `reject`), `risk_flags`, and the list of unchecked items. `null` means unknown, never "no problem".

## Bidirectional `imozuru` interoperability

[`imozuru`](https://github.com/sahenjp/imozuru) is a research skill that follows a field down to its original sources. `skills/mekiki/scripts/imozuru_bridge.py` converts between the two sets of records. It works only on stdin and stdout and never contacts a service.

```sh
bridge="skills/mekiki/scripts/imozuru_bridge.py"
python3 "$bridge" collect < "$TOPIC/queries.jsonl"
python3 "$bridge" collect --extended < "$TOPIC/queries.jsonl"
python3 "$bridge" collect --text < "$TOPIC/map.md"
mekiki paper "10.1038/s41586-020-2649-2" --cites --json |
  python3 "$bridge" export --round 2 |
  python3 "$IMOZURU_SKILL/scripts/digest.py" add "$TOPIC" --round 2 --by mekiki
```

**`collect` and `collect --extended`** pull identifiers out of `imozuru`'s `queries.jsonl` and `fetch-log.jsonl`. `collect` returns exactly `repos`, `arxiv_ids`, and `dois`, and that does not change. `--extended` returns those three plus `nct_ids`, `cve_ids`, `ghsa_ids`, `hf_models`, and `hf_datasets`, so a corpus that already recorded trials, advisories, or Hub artifacts can be gated in one pass instead of two. Add `--text` to read links out of Markdown or extracted plain text.

**`export`** turns one mekiki result object into one `imozuru` query record. `--round` is required. When `--query` is omitted, the query is taken from the document's `query`, `target`, or `id`. Accepted documents:

- `discover` (`candidates`, `web_hits`, `hn_mentions`) and `inspect` (`issues`, `slug`)
- `PaperDiscoverResult` and `PaperCitationResult` (`papers`), emitting the DOI, then the arXiv identifier, then the landing page, whichever the entry carries
- `PaperVerifyReport` (`paper`, `clinical_trials`, `forensics.extracted_refs`)
- `ModelVerifyReport` (`artifact.id` as a model or dataset URL, plus `linked_papers`)
- `AdvisoryVerifyReport` (`advisory.references` plus the OSV record URL)
- `UrlScrutinyReport` (`document.url` plus `forensics.extracted_refs`)
- a bare `ArtifactScrutinyReport` (`extracted_refs`)

The output carries `round`, `by`, `method`, `query`, and `hits`. The hits are unverified leads, not evidence of safety: keep the original reports and their `risk_flags` alongside them. Empty hits are a valid result, but a failed command is not an empty search.

## Connecting AI agents (MCP / Agent Skill / hook)

- `mekiki setup --client claude-code` (also `codex` / `cursor` / `gemini-cli` / `claude-desktop` / `all`): prints the MCP server registration snippet. Paste it into your client configuration file.
- `mekiki setup --hook` (also `--client codex` / `cursor` / `gemini-cli` / `all`): prints the automatic install blocking (PreToolUse hook) snippet.
- `mekiki setup --stack`: prints the environment and MCP `env` configuration for the recommended companion stack (RustXNG + RustCrawl). See [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md).
- `mekiki mcp`: starts the MCP server over stdio directly.
- Agent Skill: drop `skills/mekiki` into your harness's skills directory to load the built-in selection workflow guide.

## GitHub authentication

Set `GITHUB_TOKEN` or `GH_TOKEN`, or run `gh auth login`. With credentials, mekiki fetches more metadata over GraphQL; without them it falls back to unauthenticated REST (60 requests per hour).

## HTTP daemon

`mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800` runs a persistent daemon serving `/mcp` and `/healthz`, protected by a per-install Bearer token (mode 0600).

Token file paths:

- Linux: `~/.config/mekiki/daemon.token`
- macOS: `~/Library/Application Support/mekiki/daemon.token`
- Windows: `%APPDATA%\mekiki\daemon.token`
- Override with the `MEKIKI_TOKEN_FILE` environment variable

## Self-hosted search and extraction (optional)

Point `MEKIKI_SEARCH_URL` at a RustXNG (SearXNG-compatible) instance to reinforce discovery even further. Without it, `discover` still runs at full strength: it searches GitHub, the official registries, and Hacker News in parallel, with no extra setup required.

Point `MEKIKI_CRAWL_URL` at a RustCrawl instance to enable sanitized Markdown extraction of public URLs, paper landing pages, and PDFs, which lets `mekiki scrutinize <url>` and `mekiki paper <target> --url <url>` reach the document body.

```sh
export MEKIKI_SEARCH_URL=http://127.0.0.1:29483   # RustXNG
export MEKIKI_CRAWL_URL=http://127.0.0.1:8080     # RustCrawl
```

`RUSTXNG_URL` and `RUSTCRAWL_URL` are accepted as aliases. Both default to loopback and take effect only under the `standard` or `self-hosted` privacy profile; `strict` and `offline` ignore them even when they are set. Neither can be supplied as an MCP tool argument. The CLI also accepts `--crawl-url <url>` as a process-level override, which is likewise not exposed over MCP.

Installation, verification steps, and an adoption checklist live in [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md).

## Custom TLS roots (optional)

mekiki builds its HTTPS trust from both the built-in WebPKI root set and the operating system's native certificate store, and respects `SSL_CERT_FILE` on Unix. Behind a TLS-intercepting proxy or in an enterprise environment, point `--ca-bundle <path>` (or the `MEKIKI_CA_BUNDLE` environment variable, which the flag overrides) at a PEM file with one or more CA certificates. The bundle is capped at 2 MiB, invalid or empty files are rejected with an error, and the setting applies to every outbound connection including `mekiki update`. It is a local configuration knob only and is never exposed as an MCP tool argument.

## Hook trusted registries (optional)

By default, `mekiki hook` blocks registry overrides such as `--index-url` or `PIP_EXTRA_INDEX_URL` as `custom_registry_override`. When an official distribution origin differs from the default registry, for example PyTorch CUDA wheels (`https://download.pytorch.org/whl/cu124`) or PyG extension packages (`https://data.pyg.org/whl/`), a policy file can allow it, scoped to that origin and to specific packages.

A custom policy is a partial TOML overlay that merges onto the embedded `config/default_policy.toml`. You do not need to restate the whole default file: write only the keys you want to change (for example just the `[[hook.trusted_registries]]` entries) and every key you omit keeps its default value. Arrays replace the default array rather than appending to it, and unknown keys are an error, so a typo fails loudly instead of being ignored.

The load order is:

1. the global `--policy <path>` option
2. the `MEKIKI_POLICY=<path>` environment variable (an empty value is ignored)
3. `policy.toml` in the user configuration directory (Linux `~/.config/mekiki/policy.toml`, macOS `~/Library/Application Support/mekiki/policy.toml`, Windows `%APPDATA%\mekiki\policy.toml`), loaded automatically only when it exists, refusing symlinks and files over 256 KiB

A policy file is never loaded automatically from the current working directory.

```sh
mekiki --policy ./mekiki-policy.toml hook --command 'pip install torch --index-url https://download.pytorch.org/whl/cu124'
# or
MEKIKI_POLICY=./mekiki-policy.toml mekiki hook --command 'pip install torch --index-url https://download.pytorch.org/whl/cu124'
```

Example entries to add to the policy:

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

Rules of operation:

- `ecosystem` is the target ecosystem name, `url_prefix` is an `https://` URL prefix without user information, and `packages` is a non-empty array of package names.
- URL matching requires the same host and port and is path-boundary aware. For example, `https://download.pytorch.org/whl/` covers `/whl/cu124` but not `/whl-evil/cu124` or a look-alike host.
- An override is allowed only when every override URL in the command is registered and every extracted target package is listed in `packages`. Unregistered origins, unlisted packages, and commands with no extractable target package stay blocked as `custom_registry_override`.
- Persistent registry poisoning through `pip config set` or `npm config set`, and config-file flags such as `--userconfig` or `--globalconfig`, are never allowed by this exception.
- The exception only relaxes the registry-override verdict. Every other check still runs, including typosquat detection, registry existence, and the remote-URL install block (`unverified_remote_install`).
- The policy file is a local configuration knob only and is never exposed as an MCP tool argument.

## Related documentation

- [SECURITY.md](../SECURITY.md) - threat model and residual limits
- [ARCHITECTURE.md](ARCHITECTURE.md) - internals
- [SCHEMA.md](SCHEMA.md) - JSON output contract
- [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md) - recommended companion stack guide
- [llms.txt](../llms.txt) / [AGENTS.md](../AGENTS.md) - AI-friendly project guides
