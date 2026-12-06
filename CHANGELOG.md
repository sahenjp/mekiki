# Changelog

## [Unreleased]

## 0.3.0

### Added

- Added the `mekiki audit` CLI command and `oss_audit` MCP tool: one-pass verification of every direct dependency in a manifest (such as `Cargo.toml`, `package.json`, `go.mod`), with per-package `PASS` / `WARN` / `FAIL` results and an overall worst-case status. `mekiki audit <manifest> --sarif <path>` writes a SARIF 2.1.0 log for CI code scanning. Over MCP the manifest text is passed inline; the tool never reads filesystem paths.
- Expanded registry coverage with the Go module proxy (proxy.golang.org), Packagist (repo.packagist.org), and NuGet (api.nuget.org).
- Added typosquatting detection to `verify`: package names are compared against popular names in the same registry, so look-alike names are flagged before installation.
- Added `docs/SCHEMA.md`, the versioned JSON output contract (v1.0.0) for CLI `--json` and all six MCP tools, including the SARIF 2.1.0 mapping and the semantic-versioning compatibility policy.
- Added a Homebrew formula template (`packaging/homebrew/mekiki.rb.tmpl`) and an opt-in release job that renders `Formula/mekiki.rb` from the published checksums and pushes it to the tap configured in `vars.HOMEBREW_TAP_REPO`; the job is skipped cleanly when the variable is unset.

## 0.2.1

### Added

- Added GitHub Actions automation for dependency review, release drafting, and pull request labeling via `dependency-review`, `release-drafter`, and `labeler`.
- CI now runs the Rust suite (`cargo clippy`, `cargo test`) on Linux, macOS, and Windows, with `cargo fmt --check` and the release build on Linux, plus `Swatinem/rust-cache` for faster runs.
- CI now compiles and tests the Python bridge on Linux, macOS, and Windows using `python` so the same steps work on every OS.
- CI now validates `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` syntax and enforces version alignment with `Cargo.toml`.
- Release artifacts are now attested with SLSA build provenance via `actions/attest-build-provenance`, covering every archive and `SHA256SUMS.txt`, with job-scoped token permissions.
- Added community and governance foundations: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1), `.github/dependabot.yml` (weekly cargo and GitHub Actions updates), `.github/CODEOWNERS`, a pull request template, and structured bug report and feature request issue forms.
- Added `docs/ARCHITECTURE.md`, a full architecture reference covering entrypoints, engine workflows, upstream clients, the SQLite cache, the five-layer security boundary, scoring, verification, and how to add a new registry.
- Documented the Windows daemon token path (`%APPDATA%\mekiki\daemon.token`) in `SECURITY.md` and the skill guide.
- Added a supported versions table and a GitHub Private Vulnerability Reporting link to `SECURITY.md`.
- Packaging metadata now includes `rust-version = "1.89"` (MSRV) and `[package.metadata.binstall]` in `Cargo.toml`.

### Changed

- Grouped Dependabot cargo minor/patch and GitHub Actions update PRs to reduce dependency update noise.
- Updated `.claude-plugin/marketplace.json` to the official Claude Code marketplace schema with a `$schema` declaration, owner metadata, and a structured `plugins` array.
- `compare` and scoring now require matching repository URLs in registry matching, fetch OpenSSF Scorecard for non-registry repositories (for example C, C++, and Zig), and fall back to registry license metadata when GitHub reports `NOASSERTION` or `NONE`.

### Fixed

- Fixed a flaky `cache_lifecycle` test by making cache expiry expectations deterministic.
- `verify` now distinguishes GitHub API lookup failures (rate limit or network errors) from confirmed missing repositories, reporting `WARN` instead of a false `FAIL` or `target_missing`.
- Hardened registry parsing and deps.dev signal extraction, and tightened verification checks for package status, scorecard, and advisory evaluation.
- Fixed Python bridge `verify` behavior and Windows support, stdio transport flushing, and SSRF/DLP hardening for the safe HTTP client.
- Credited StudioYebisu for the original project concept in both READMEs.

### Security

- Release publishing now requires the least-privilege permissions per job (`build` gets `contents: read`; `publish` gets `contents`, `id-token`, and `attestations` write) and produces verifiable build provenance for every release artifact.
- CI hygiene now blocks version drift between the crate, the plugin manifest, and the marketplace manifest.
- Hardened inbound sanitization with fixed-point HTML and script stripping against nested payloads, plus reference-style Markdown image beacon stripping.
- Made system-prompt detection phrases adversary-specific to reduce false positives on LLM library READMEs.
- Changed the default `allowlist_tokens` in `config/default_policy.toml` to empty.
- Hardened daemon token handling with fail-closed token path resolution (no shared temp-dir fallback) and Unix `O_NOFOLLOW` token file opening.
- JSON-RPC 2.0 batch handling now rejects empty or oversized batches with `-32600` (maximum 32 items).

## 0.2.0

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
