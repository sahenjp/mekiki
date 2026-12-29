# Changelog

## [Unreleased]

### Added

- Offline zero-execution native binary forensics (`mekiki scrutinize --kind binary` and MCP `binary_base64`, JSON contract v1.6.0) for ELF (32/64), PE/COFF, Mach-O (single and universal/Fat), and WebAssembly (`.wasm`): checks NX/PIE/RELRO/ASLR/RWX hardening, per-section Shannon entropy and packer names, trailing overlay/polyglot payloads, WASI sensitive host imports, embedded secrets/prompt injection, and single-byte XOR-obfuscated IOC probing.
- Offline zero-execution ML model artifact forensics (`mekiki scrutinize --kind model` and MCP `model_base64`, JSON contract v1.6.0) for Python Pickle (protocols 0-5), PyTorch ZIP checkpoints (`.pt`/`.pth`/`.ckpt`), Safetensors (header bounds, tensor overlap, trailing payloads, metadata screening), and GGUF v2/v3 (Jinja2 `tokenizer.chat_template` SSTI/sandbox-escape detection and metadata screening). Single-file `--kind auto` detects binaries and models by extension or header magic bytes; generic directory corpus scans include supported binary and model extensions.
- Expanded Rust SIMD/inline ASM and bit-exact C11 compute kernels (`src/kernels.rs`, `native/mekiki_kernels.{h,c}`): hardware-dispatched x86_64 SSE4.2 inline-ASM Castagnoli `crc32c`, AVX2/SSE2/NEON `count_ascii_printable`, 4-way unrolled `byte_histogram256` and `shannon_entropy_bits`, and zero-allocation SIMD `xor_find_bytes`, plus a Lean 4 formal proof of fixed-width XOR involution (`xorNat_involutive`).
- `scrutinize` detects reused raster regions within images, in PDFs and across files, including rotated, scaled, mirrored and partially overlapping panels. Generic directory scans report per-file findings, cross-file matches and skipped files. SARIF retains file origins.
- JATS XML checks cover prose, table counts, percentages, ratios and confidence intervals, plus reagent consistency. `--gencode` accepts a local transcript FASTA for one article. MCP accepts inline `jats` and `image_base64`. The JSON contract (v1.5.0) separates statistical, reagent and formula counts.
- CLI and MCP scrutiny profiles (`general`, `paper`, `supply-chain`) count suppressed findings by rule and preserve a warning floor. Interval checks account for printed precision in ratios, p-values, AUC, C-index, I2 and F1.
- PDF checks track graphics state, page fonts, hidden and covered text, repeated plot lines and embedded figures. Extracted text receives statistical checks. Compressed objects and escaped PDF names are recognized.

### Fixed

- Bounded PDF and image decoding, JATS grid and XLSX expansion, reagent processing and pairwise column checks. Report incomplete coverage and encrypted PDFs. Preserve row alignment and distinguish conditional statistical signals from contradictions.
- Reduced false positives for PDF navigation, masks, linearized documents, quoted model output and citation placeholders. Figure matching checks visible pixels and refits geometry. Evaluation now groups related papers and separates processing failures.
- Audits surface non-registry dependencies as warnings, resolve more npm, Yarn and pnpm aliases and encode SARIF URIs. Refined look-alike detection, language aliases, relevance scoring and numeric precision under cancellation.

### Security and verification

- Reject unknown privacy profiles, bound policy settings, validate allowlisted HTTPS ports and restrict companion clients to loopback without proxies. Hardened CA file checks, secret redaction, encoded-input screening and prompt-injection sanitization. Both cache tiers are bounded, with hashed keys, private Unix permissions and SQLite no-follow protection.
- The install hook bounds shell parsing, recognizes more wrappers, heredocs, registry overrides and downloads piped to interpreters, and blocks unresolved command or verb expansions. Unparsed targets warn by default and block in strict or fail-closed mode. Skill scans cover hidden directories, bytecode caches, Markdown code, lifecycle hooks and bundled requirements.
- The updater bounds redirects and archive expansion and syncs verified replacements before renaming. The Python bridge disables proxies and redirects for daemon requests, bounds JSON parsing and separates CLI options from forwarded arguments. Imozuru export handles model and dataset links.
- Pinned workflow actions, gated releases on version alignment, restricted automated merges to checked revisions and corrected changelog extraction around fenced examples. CI checks native C parity and Lean proofs.
- Hardened MCP stdio and HTTP transports with bounded queues, panic isolation, pre-auth body rejection, connection/header/body timeouts, strict IPv6 Host checks, forced shutdown deadlines, strict JSON-RPC 2.0 validation, and unknown-argument rejection. Added `audit --fail-on`, fail-closed hook config/requirements errors, version-pinned registry lookups, NuGet external-page and sentinel-date handling, Crossref `updated-by` retraction parsing, DOI conflict guards, typed HTTP 404 matching, and Imozuru JATS/image/PMID parity.
- Lean 4 models now cover privacy and verdict total orders, worst-status joins, the profile warning floor, fixed-count percentage rounding and signed interval ordering.

## 2026.12.10

### Added

- Multi-genre verification and scrutiny across scientific papers, AI models/datasets, security advisories, artifacts, and 15 OSS ecosystems (JSON output contract v1.4.0, 11 read-only MCP tools).
- Scientific paper verification and citation snowballing (`mekiki paper` / `oss_verify_paper`): cross-checks DOI, arXiv, PMID, and title queries across Crossref, OpenAlex, arXiv, Europe PMC, and ClinicalTrials.gov v2 for retractions, withdrawals, corrections, expressions of concern, and clinical trial registry existence, plus OpenAlex backward/forward citation chains (`--refs`, `--cites`).
- Offline deterministic forensic auditing (`mekiki scrutinize` / `oss_scrutinize_artifact` with `openWorldHint: false`): GRIM and GRIMMER consistency tests, APA test-statistic p-value recomputation (`t`, `F`, `chi2`, `r`, `z`), percentage closure, Benford advisory checks, CSV/TSV and zip-bomb-guarded `.xlsx` formula vs cached-value and linear-ramp/cloned-column detection, PDF `/XObject` image reuse, white-rectangle occlusion unmasking, incremental `%%EOF` and `/JavaScript`/`/Launch` threat checks, RNG-to-output code synthesis detection, LLM leakage scanning, identifier extraction, and SARIF 2.1.0 export.
- AI model/dataset verification (`mekiki model` / `oss_verify_model`) via HuggingFace Hub checking unsafe pickle weight files (`.bin`, `.pkl`, `.pt`), `trust_remote_code` scripts, `.safetensors` presence, license, and retraction state of linked arXiv papers.
- Universal security advisory verification (`mekiki advisory` / `oss_verify_advisory`) via OSV.dev across CVE, GHSA, RUSTSEC, PYSEC, GO, and HSEC identifiers.
- Seven additional package ecosystems and 11 manifest/lockfile formats (15 ecosystems and 25 manifest formats total): Haskell (`hackage`, `*.cabal`, `cabal.project.freeze`), JVM (`maven`, `pom.xml`), Elixir (`hex`, `mix.exs`, `mix.lock`), Dart/Flutter (`pub`, `pubspec.yaml`, `pubspec.lock`), C/C++ (`conan`, `vcpkg`, `conanfile.txt`, `vcpkg.json`), OCaml (`opam`, `*.opam`), and Zig (`build.zig.zon`), with expanded typosquatting dictionaries and `mekiki hook` command recognition.
- Native `imozuru` topic-directory corpus auditing (`mekiki scrutinize <topic_dir>`) combining verbatim quote verification across `extracts.json` and `digest.json`, per-source forensics and prompt-injection checks, and online identifier cross-verification, plus bidirectional `skills/mekiki/scripts/imozuru_bridge.py` exchange (`export` and `collect --extended`).
- Recommended optional self-hosted companion integration for RustXNG (`MEKIKI_SEARCH_URL` / `RUSTXNG_URL`) and RustCrawl (`MEKIKI_CRAWL_URL` / `RUSTCRAWL_URL`), with `mekiki setup --stack`, `mekiki doctor` readiness probes, and `docs/RUSTXNG_RUSTCRAWL.md`.
- Runtime-dispatched x86_64 AVX2/SSE2/inline-ASM `popcnt` and AArch64 NEON compute kernels (`src/kernels.rs`) with bit-exact scalar Rust fallbacks and optional `--features native-c` C11 kernels (`native/mekiki_kernels.{h,c}`), plus a zero-dependency Lean 4 formal verification suite (`formal/MekikiProofs/`, 54 theorems, zero `sorry`).
- CLI `--pkg-version` and `--genre` flags on `mekiki verify` and `--crawl-url` global flag.
- Non-clone unexpected binary detection in `inspect` / `oss_inspect`: scans the already-fetched recursive repository tree (no extra network requests or binary downloads) for committed executable/native binary paths (`.exe`, `.dll`, `.pyd`, `.so`, versioned `.so.*`, `.dylib`, `.msi`, `.jar`, `.scr`, `.vbs`), exposing additive optional `unexpected_binaries` (capped at 50), `unexpected_binaries_omitted`, and `tree_truncated` fields on `RepoInspect` and warning output in CLI text mode as an advisory review signal (issue #31).

### Fixed

- Hardened `mekiki hook`: bounded `eval` recursion depth (`indirection_depth_exceeded`), blocked unresolved shell expansions (`${IFS}`), scanned `pip install -e/--editable` targets, ignored trailing `#` shell comments, added missing value-taking flags (`--trusted-host` with TLS-bypass flag, `--timeout`, `--retries`, `--proxy`, `-tags`, `--tag`, `--working-dir`), and fixed cross-ecosystem target deduplication.
- Fixed IPv6 ULA/link-local/loopback detection and `pkg@version` email false positives in `src/security/dlp.rs`, trailing-byte Base64 trimming in `src/security/prompt_guard.rs`, extensionless shebang script scanning and `.git` skip warnings in `src/skill_scan.rs`, and JSON-safe secret scrubbing in `src/cache.rs`.
- Fixed warm cache reuse in offline mode across registries, `deps.dev`, Hacker News, RustXNG, and RustCrawl; normalized non-deps.dev ecosystems to `github` for OpenSSF Scorecard cache reuse.
- Fixed audit classification of local `path`/`git`/`workspace:`/`file:` and virtual Composer dependencies, `Gemfile.lock` platform suffixes, PyPI all-file yank detection, Packagist multi-license preservation and path-segment validation, compound SPDX copyleft detection, HTML vs Markdown license parity, `oss_compare` single-`repo` shorthand, and `mekiki update` atomic `create_new` staging.

## 2026.12.9

### Added

- AI agent skill scanner (`mekiki scan-skill` / `oss_scan_skill`): added offline static scanning (`src/skill_scan.rs`) for `SKILL.md` frontmatter (with elevated severity for always-loaded descriptions), helper scripts (`.py`, `.sh`, `.js`, `.ts`, `.ps1`, `.rb`, `.pl`), unexpected dotfiles and binary artifacts, offline install-command typosquatting checks, deterministic SHA-256 pinning digests (`--verify-sha256`), `--fail-on` thresholds, and SARIF 2.1.0 output (`--sarif`). The CLI refuses symlinks and enforces file, depth, and byte caps; the MCP tool accepts inline content only with `openWorldHint: false`.
- Upgraded inbound prompt-injection guard (`src/security/prompt_guard.rs` and `src/security/sanitize.rs`): scans raw input before stripping obfuscation layers so directives hidden inside HTML comments, CSS-hidden HTML blocks, ANSI/OSC escape sequences, Unicode Tag Block smuggling (`U+E0000..U+E007F`), bidi controls, homoglyphs/fullwidth ASCII, and Base64 payloads are detected as structured findings across English and Japanese rules. Also strips `iframe`, `object`, `embed`, `svg`, `template`, `noscript`, `form`, `meta`, `link`, hidden HTML elements, and dangerous `javascript:`/`data:`/`vbscript:` reference links.
- Automatic agent instruction file scanning in `inspect` / `oss_inspect`: fetches recursive repository trees and auto-scans up to 5 detected instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`, `.mcp.json`, `mcp.json`, `.claude-plugin/plugin.json`), reporting additive `skill_files` and `skill_scan` fields.
- Hardened `mekiki hook` against supply-chain and shell bypasses: catches scp-style (`git@host:owner/repo`) and shorthand (`github:`, `gitlab:`, `bitbucket:`) git remotes, case-insensitive remote schemes (`HTTPS://`), `pip install -i <url>`, combined short shell flags (`bash -lc`, `sh -ec`, `ksh`, `ash`, `fish`), indirection depth exhaustion (`indirection_depth_exceeded`), `GOPROXY`/`GOSUMDB`/`GOPRIVATE` registry overrides, `LD_PRELOAD`/`BASH_ENV` hijack env vars, array-form argv quoting, and remote pipe-to-shell execution (`curl|sh`, `wget|bash`, `base64 -d|sh`, `eval $(curl ...)`).
- GHCR container distribution (`ghcr.io/sahenjp/mekiki`): added multi-stage `Dockerfile`, `.dockerignore`, `packaging/docker/Dockerfile.release`, and a `container` job in `.github/workflows/release.yml` publishing `linux/amd64` and `linux/arm64` distroless nonroot images with SLSA build provenance.

## 2026.12.8

### Added

- Partial policy TOML overlay and user config auto-discovery: `--policy`, `MEKIKI_POLICY`, and the per-user config file (`~/.config/mekiki/policy.toml` on Linux, `~/Library/Application Support/mekiki/policy.toml` on macOS, `%APPDATA%\mekiki\policy.toml` on Windows) now merge specified keys onto `config/default_policy.toml` instead of requiring a full copy, while rejecting unknown keys, symlinks (on auto-loaded user files), and files over 256 KiB.
- Expanded `mekiki hook --format` and `mekiki setup`: added `codex`, `cursor` (`beforeShellExecution`), and `gemini-cli` (`BeforeTool`) hook output formats alongside `claude-code` and `text`, added `gemini-cli` MCP setup snippets, and extended `mekiki setup --hook` to respect `--client` (`claude-code`, `codex`, `cursor`, `gemini-cli`, or `all`).
- Requirements file verification in `mekiki hook`: `-r` / `--requirement` paths in `pip`, `python -m pip`, `uv pip`, and `uv add` commands are inspected on disk (regular files up to 2 MiB, nested `-r` up to depth 4, refusing symlinks), extracting up to 50 PyPI packages and blocking embedded remote URLs or registry overrides.
- `scripts/render_homebrew_formula.py` renders the Homebrew formula from release checksums, and `docs/HOMEBREW.md` describes how to set up the tap.
- `scripts/update_typosquat_dicts.py` checks the popular-package dictionaries for empty, padded, or duplicate entries and merges new names from official registry APIs.

### Changed

- The Homebrew formula template declares the macOS Apple Silicon requirement with a plain `depends_on arch: :arm64`.
- `scrub_secrets` now redacts `http(s)://user:password@` URL userinfo credentials, and `mekiki hook` scrubs block messages before emission.

### Fixed

- Per-target verification errors in `mekiki hook` (such as DLP rejection on one target) now block only that target instead of failing the entire hook open.
- `mekiki hook` now treats `--find-links` / `-f` and `PIP_FIND_LINKS` as `custom_registry_override` checks alongside `--index-url` and `--extra-index-url`.

## 2026.12.7

### Added

- `mekiki hook` trusted registries: the shared policy file selected with `--policy <path>` or `MEKIKI_POLICY=<path>` now accepts `[[hook.trusted_registries]]` entries with `ecosystem`, an HTTPS `url_prefix` without user information, and a non-empty `packages` array. Matching registry overrides are allowed only for the listed package names; unregistered origins, unlisted packages, persistent registry poisoning, and config-file override flags stay blocked as `custom_registry_override`, and no other hook check is relaxed. Official wheel hosts such as PyTorch CUDA builds (`https://download.pytorch.org/whl/cu124`) and PyG extensions (`https://data.pyg.org/whl/`) can therefore be enabled without opening the door to arbitrary hosts (issue #20).

### Changed

- Updated `rusqlite` to 0.44.

### Fixed

- Switched the `pr-review.yml` and `labeler.yml` workflows from `pull_request_target` to `pull_request` because GitHub's December 2026 default Actions event policy blocks `pull_request_target` in public repositories, which made both workflows fail at startup with zero jobs.

## 2026.12.6

### Fixed

- `mekiki hook` now strips shell redirections such as `2>&1`, `2>/dev/null`, `> file`, `&>`, `>|`, and `|&` cleanly instead of treating redirection operators or target filenames as package names (issue #19).

## 2026.12.5

### Fixed

- DLP private-IP detection no longer misfires on package versions: `mekiki audit Cargo.lock` failed on versions such as `chacha20 0.10.2` because the old regex matched 2- or 3-octet substrings like `10.2`. IPv4 detection now scans maximal digit-and-dot runs and only flags complete four-octet addresses in private, loopback, link-local, CGNAT, or benchmarking ranges; real private addresses inside URLs, CIDR notation, and IPv4-mapped IPv6 forms are still blocked (issue #17).

### Added

- Custom CA bundle and native certificate roots: `--ca-bundle <path>` / `MEKIKI_CA_BUNDLE` loads a PEM bundle (capped at 2 MiB, invalid or empty files rejected) into every outbound client, including `mekiki update` downloads, and TLS roots now also load the operating system certificate store and respect `SSL_CERT_FILE` via `rustls-tls-native-roots`. The setting is a local configuration knob and is never exposed as an MCP tool argument (issue #16).

### Changed

- CodeQL Rust analysis uses `build-mode: none`; GitHub CodeQL does not support `autobuild` for Rust.

## 2026.12.4

### Changed

- Switched to Semver-compatible CalVer versioning (`YYYY.M.PATCH`, for example `2026.12.4`). The date fields carry the release date, and the patch field bumps within a month: `v2026.12.4` -> `v2027.1.0`. The JSON output contract in `docs/SCHEMA.md` keeps its own independent version and additive, non-breaking compatibility policy.
- Red Team A/B security and accuracy hardening: adversarial review passes over the verification pipeline, the hook parser, the DLP layer, and inbound sanitization tightened thresholds, closed parsing gaps, and removed false verdicts without loosening any block.

### Added

- RustXNG-free registry discovery: `discover` and `oss_discover` now query the official crates.io, npm, and RubyGems search endpoints in parallel with GitHub and Hacker News, so full-strength discovery works standalone with no self-hosted search backend configured.
- AI-friendly MCP: the server sends `instructions` on `initialize`, annotates every tool with a read-only `annotations` block in `tools/list`, and `VerifyReport` gains a `recommended_action` field telling the agent what to do next (block the install, review the warnings, or proceed).
- `mekiki update`: CLI-only self-update. `--check` reports the latest available release, `--yes` downloads and applies it after verifying the published SHA-256 checksum. There is no update path over MCP.
- `llms.txt`: an LLM-friendly project index at the repository root for coding agents.
- Public `AGENTS.md`: neutral contributor and coding-agent guidelines covering project layout, required verification commands, security invariants, versioning, and docs sync.
- `mekiki hook` hardening: recursive shell indirection analysis for `$(...)`, backticks, `sh -c`, `eval`, `{...}` and `(...)` groups, `command`, `exec`, and `xargs` wrappers; raw-token checks for `@https://` and `npm:`-style alias specifiers; case-insensitive environment-variable handling; blocking of `npm config set` and `pip config set` registry-poisoning commands; and parsing of `bun i`, `pnpm i`, `yarn global add`, `deno add` (npm specifiers), `pip3.x`, and `python3.x -m pip` install forms.
- Version-pinned lockfile verification through deps.dev, with Cargo renamed dependencies and workspace/target-scoped dependencies resolved to their canonical crates.io names.
- Expanded lockfile support in `mekiki audit` and `oss_audit`: `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `composer.json`, `composer.lock`, and `Gemfile.lock` alongside the existing manifest and lockfile formats.
- Truncation reporting: when an audit is capped by `limit`, the report exposes `truncated_count` with the number of unverified remaining packages.
- Slash-containing package names are routed to registries that use path-shaped names (Packagist `vendor/package`, Go module paths) instead of being rejected.
- Combosquatting detection: package names that embed popular brands or well-known names in compound form are flagged alongside typosquats.
- Unicode homoglyph detection: package names using look-alike Unicode characters (for example Cyrillic letters in Latin-looking names) are flagged before installation.
- Go, Packagist, and NuGet registry entries now report the oldest published version's `created_at` as the package creation date, improving slopsquatting age checks on those ecosystems.
- Automatic pruning of expired rows from the local SQLite cache, so the cache no longer grows without bound.
- The MCP stdio transport enforces a 1 MiB line cap and rejects oversized lines instead of buffering them.
- DLP hardening: hex-encoded secret detection, Basic authentication credential patterns, IPv6 unique-local addresses, and IPv4 CGNAT ranges are blocked in outbound queries.
- The Python bridge (`skills/mekiki/scripts/mekiki_bridge.py`) supports the `audit` subcommand in both daemon and CLI fallback modes.

## 2026.12.3

### Security

- Updated `serde_json` to 1.0.157, which addresses the advisories RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

### Added

- `mekiki hook`: a CLI-only pre-install gate. It parses a shell command line, a Claude Code `PreToolUse` stdin payload, or a command passed with `--command`, extracts package names from install commands across npm, crates, PyPI, RubyGems, Go, Packagist, and NuGet, and blocks the command with exit code 2 before it runs when a package is a typosquat look-alike or missing from its registry. Installs through `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `pipx`, `uvx`, and `cargo binstall` are intercepted as well, and custom registry overrides (`custom_registry_override`) and remote URL installs (`unverified_remote_install`) are flagged and blocked. `--strict` blocks on warning-grade signals, `--fail-closed` blocks on internal errors instead of failing open, `--json` prints the `HookDecision` document, and `--format claude-code` prints the `hookSpecificOutput` deny envelope (exit 0) for Claude Code.
- `mekiki setup --hook`: prints a ready-to-paste `PreToolUse` hook snippet for `~/.claude/settings.json` with `"command": "mekiki hook --format claude-code"`, wiring `mekiki hook` into Claude Code.
- Expanded the typosquatting detection in `src/typosquat.rs`: curated popular-package dictionaries for all seven ecosystems, name normalization (separator folding, lowercase), and OSA (Optimal String Alignment, restricted Damerau-Levenshtein) distance with adjacent transposition cost 1 under length-scaled thresholds, so single transpositions and one- or two-edit look-alikes of popular packages are caught.
- `mekiki audit` and `oss_audit` now accept lockfiles and requirement files: `Cargo.lock`, `package-lock.json`, and `requirements.txt` alongside the existing manifests, with `[tool.poetry.dependencies]` support in `pyproject.toml`. Over MCP, `oss_audit` takes either `manifest_type` plus `manifest_content` (up to 256 KiB) or an inline `packages` list of up to 100 `{ecosystem, package}` pairs, and the optional `limit` argument caps the pass (1 to 100 over MCP, 1 to 200 for `mekiki audit --limit`, default 50 on both surfaces).

## 2026.12.2

### Added

- `mekiki audit` and `oss_audit`: verify every direct dependency in a manifest in one pass, with per-package `PASS` / `WARN` / `FAIL` results and a SARIF 2.1.0 log via `--sarif` for CI code scanning.
- Go (proxy.golang.org), Packagist, and NuGet registry support.
- Typosquatting detection in `verify`: look-alike names are flagged against popular packages in the same registry before installation.
- `docs/SCHEMA.md`: the versioned JSON output contract for CLI `--json` and all MCP tools, including the SARIF mapping and the semantic-versioning compatibility policy.
- Homebrew formula template (`packaging/homebrew/mekiki.rb.tmpl`) and an opt-in release job that publishes the rendered formula to the tap configured in `vars.HOMEBREW_TAP_REPO`.

## 2026.12.1

### Added

- CI automation: `dependency-review`, `release-drafter`, and `labeler` for pull requests and releases.
- CI runs the Rust suite (fmt check, clippy, tests, release build) on Linux, macOS, and Windows, with `Swatinem/rust-cache`, and builds and tests the Python bridge on all three platforms.
- CI validates `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` and blocks version drift against `Cargo.toml`.
- Community foundations: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1), `.github/dependabot.yml`, `.github/CODEOWNERS`, a pull request template, and structured bug report and feature request issue forms.
- `docs/ARCHITECTURE.md`: entrypoints, engine workflows, upstream clients, the SQLite cache, the security boundary, scoring, verification, and registry extension.
- `SECURITY.md` gained the Windows daemon token path, a supported versions table, and a Private Vulnerability Reporting link.
- `Cargo.toml` metadata now declares the MSRV (`rust-version = "1.89"`) and `[package.metadata.binstall]`.

### Changed

- Grouped Dependabot cargo minor/patch and GitHub Actions update PRs to reduce dependency update noise.
- Updated `.claude-plugin/marketplace.json` to the official Claude Code marketplace schema with a `$schema` declaration, owner metadata, and a structured `plugins` array.
- `compare` and scoring now require matching repository URLs in registry matching, fetch OpenSSF Scorecard for non-registry repositories (for example C, C++, and Zig), and fall back to registry license metadata when GitHub reports `NOASSERTION` or `NONE`.

### Fixed

- Made `cache_lifecycle` test expiry expectations deterministic.
- `verify` distinguishes GitHub API lookup failures (rate limit, network errors) from confirmed missing repositories, reporting `WARN` instead of a false `FAIL` or `target_missing`.
- Hardened registry parsing and deps.dev signal extraction, and tightened verification checks for package status, scorecard, and advisory evaluation.
- Fixed Python bridge `verify` behavior and Windows support, stdio transport flushing, and SSRF/DLP hardening for the safe HTTP client.
- Credited StudioYebisu for the original project concept in both READMEs.

### Security

- Release publishing now runs with least-privilege per-job permissions and produces SLSA build provenance (`actions/attest-build-provenance`) covering every archive and `SHA256SUMS.txt`.
- Hardened inbound sanitization with fixed-point HTML and script stripping against nested payloads, plus reference-style Markdown image beacon stripping.
- Made system-prompt detection phrases adversary-specific to reduce false positives on LLM library READMEs.
- Changed the default `allowlist_tokens` in `config/default_policy.toml` to empty.
- Hardened daemon token handling with fail-closed token path resolution (no shared temp-dir fallback) and Unix `O_NOFOLLOW` token file opening.
- JSON-RPC 2.0 batch handling rejects empty or oversized batches (over 32 items) with `-32600`.

## 2026.12.0

- Updated `rusqlite` to use patched SQLite bindings and replaced `chrono` timestamp handling with stdlib UTC date parsing.
- `mekiki setup --client all|claude-code|codex|cursor|claude-desktop` now prints ready-to-paste MCP setup snippets. It never edits client configuration files.
- Discovery runs raw and core GitHub searches in parallel, backfills HN and web slugs, and applies relevance-gated scoring.
- `compare` reports Stars, License, Release, Downloads, Transitive Deps, CVEs, and OpenSSF Scorecard in its evidence table; `compare --html <path>` writes a self-contained report.
- `verify` reports npm monthly downloads and detects deprecated or yanked packages.
- `inspect` auto-inspects `CHANGELOG.md` when available.
- The default OpenSSF Scorecard warning threshold is `min_scorecard_warn = 6.0`.
- Added the `oss_alternatives` MCP tool and `mekiki alternatives` CLI command for maintained replacements of legacy, archived, or bloated libraries.
- Added `cache stats|clear` and `doctor` CLI subcommands.
- Expanded registry coverage to RubyGems and Go (`go.mod` module extraction with deps.dev lookups).
- Updated the Python bridge with `alternatives` and `compare --html` support.

## 0.1.0

- Initial public release of the `mekiki` single Rust binary.
- Added stdio MCP mode, localhost Streamable HTTP daemon mode, and direct CLI commands.
- Added `oss_discover`, `oss_compare`, `oss_inspect`, and `oss_verify` workflows.
- Added outbound DLP, inbound prompt-injection sanitization, read-only enforcement, daemon hardening, and privacy profiles.
- Added the `mekiki` skill, scoring rubric, query guidance, and zero-dependency Python bridge.
- Added GitHub token authentication with unauthenticated REST fallback, platform-specific daemon token paths, deps.dev vulnerability signals, and privacy override enforcement.
