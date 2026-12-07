# Changelog

## [Unreleased]

## 0.4.0

### Security

- Updated `serde_json` to 1.0.157, which addresses the advisories RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

### Added

- `mekiki hook`: a CLI-only pre-install gate. It parses a shell command line, a Claude Code `PreToolUse` stdin payload, or a command passed with `--command`, extracts package names from install commands across npm, crates, PyPI, RubyGems, Go, Packagist, and NuGet, and blocks the command with exit code 2 before it runs when a package is a typosquat look-alike or missing from its registry. Installs through `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `pipx`, `uvx`, and `cargo binstall` are intercepted as well, and custom registry overrides (`custom_registry_override`) and remote URL installs (`unverified_remote_install`) are flagged and blocked. `--strict` blocks on warning-grade signals, `--fail-closed` blocks on internal errors instead of failing open, `--json` prints the `HookDecision` document, and `--format claude-code` prints the `hookSpecificOutput` deny envelope (exit 0) for Claude Code.
- `mekiki setup --hook`: prints a ready-to-paste `PreToolUse` hook snippet for `~/.claude/settings.json` with `"command": "mekiki hook --format claude-code"`, wiring `mekiki hook` into Claude Code.
- Expanded the typosquatting detection in `src/typosquat.rs`: curated popular-package dictionaries for all seven ecosystems, name normalization (separator folding, lowercase), and OSA (Optimal String Alignment, restricted Damerau-Levenshtein) distance with adjacent transposition cost 1 under length-scaled thresholds, so single transpositions and one- or two-edit look-alikes of popular packages are caught.
- `mekiki audit` and `oss_audit` now accept lockfiles and requirement files: `Cargo.lock`, `package-lock.json`, and `requirements.txt` alongside the existing manifests, with `[tool.poetry.dependencies]` support in `pyproject.toml`. Over MCP, `oss_audit` takes either `manifest_type` plus `manifest_content` (up to 256 KiB) or an inline `packages` list of up to 100 `{ecosystem, package}` pairs, and the optional `limit` argument caps the pass (1 to 100 over MCP, 1 to 200 for `mekiki audit --limit`, default 50 on both surfaces).

## 0.3.0

### Added

- `mekiki audit` and `oss_audit`: verify every direct dependency in a manifest in one pass, with per-package `PASS` / `WARN` / `FAIL` results and a SARIF 2.1.0 log via `--sarif` for CI code scanning.
- Go (proxy.golang.org), Packagist, and NuGet registry support.
- Typosquatting detection in `verify`: look-alike names are flagged against popular packages in the same registry before installation.
- `docs/SCHEMA.md`: the versioned JSON output contract for CLI `--json` and all MCP tools, including the SARIF mapping and the semantic-versioning compatibility policy.
- Homebrew formula template (`packaging/homebrew/mekiki.rb.tmpl`) and an opt-in release job that publishes the rendered formula to the tap configured in `vars.HOMEBREW_TAP_REPO`.

## 0.2.1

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
