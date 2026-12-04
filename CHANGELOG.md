# Changelog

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
