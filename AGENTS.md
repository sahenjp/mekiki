# AGENTS.md

Guidelines for AI coding agents and human contributors working on `mekiki`, a read-only OSS discovery and supply-chain verification tool written in Rust. For the security model see [SECURITY.md](SECURITY.md), for internals see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and for the machine-readable output contract see [docs/SCHEMA.md](docs/SCHEMA.md).

## Project layout

| Path | Role |
|---|---|
| `src/cli.rs` | CLI entrypoint and subcommand dispatch |
| `src/hook.rs` | Pre-install gate (`mekiki hook`): command parsing, package extraction, allow or deny decision |
| `src/audit.rs` | Manifest and lockfile parsing, audit report types, SARIF rendering |
| `src/typosquat.rs` | Look-alike detection: OSA edit distance, combosquatting, Unicode homoglyphs |
| `src/update.rs` | CLI-only self-update with SHA-256 checksum verification |
| `src/engine/` | Shared core workflows: `discover`, `alternatives`, `compare`, `verify`, `inspect`, `audit`, `doctor` |
| `src/clients/` | Upstream clients: GitHub, registries, deps.dev, Hacker News, optional self-hosted search |
| `src/mcp/` | MCP server: stdio transport and hardened localhost HTTP daemon |
| `src/security/` | Outbound DLP, inbound prompt-injection sanitization, `SafeHttpClient` |
| `skills/mekiki/` | Agent Skill guide, references, and the zero-dependency Python bridge |

## Required local verification

Run all of these before opening a pull request. CI runs the same suite on Linux, macOS, and Windows.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny --all-features --config deny.toml check licenses advisories bans
python -m unittest discover -s tests -p "test_*.py" -v
```

Hygiene check (must stay clean): no absolute home-directory paths and no Unicode en or em dashes (`U+2013`, `U+2014`) in any file.

```sh
grep -rnIP '[/]home[/]|[\x{2013}\x{2014}]' . --exclude-dir=target --exclude-dir=.git
```

CI additionally validates `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` and blocks version drift against `Cargo.toml`.

## Security invariants

Any change must preserve these invariants. Violations are release blockers.

- All network access goes through `SafeHttpClient` (`src/security/net.rs`): hardcoded host allowlist, redirects disabled, response and timeout caps. Never construct a raw HTTP client.
- All user-supplied input is validated through the DLP helpers (`src/security/dlp.rs`) before any network activity.
- All untrusted upstream text passes through `clean` (`src/security/sanitize.rs`) before it enters a result struct, report, or cache entry.
- `mekiki update` stays CLI-only. Releases are applied only after their SHA-256 checksum verifies.
- The MCP surface stays read-only and sandboxed: `oss_audit` never takes filesystem paths (inline manifest text or package lists only), and per-call `privacy` arguments may only tighten, never relax, the configured profile.
- The tool never installs packages, never clones or executes untrusted repositories, and never fabricates counts, dates, licenses, or CVE status; unknown values are `null` or warnings.

## Versioning

- CalVer `YYYY.M.PATCH` (for example `2026.12.4`), SemVer-compatible. The date fields carry the release date; the patch field bumps within a month.
- Keep `Cargo.toml`, `.claude-plugin/plugin.json`, and `.claude-plugin/marketplace.json` on the same version. CI fails on drift.
- MSRV: Rust 1.89 (`rust-version` in `Cargo.toml`).
- The JSON output contract in `docs/SCHEMA.md` has its own independent SemVer and additive, non-breaking compatibility policy.

## Docs sync

Behavior changes are documented in the same pull request. When a release changes user-visible behavior, update:

- `README.md` and `README.en.md` (keep both in sync)
- `CHANGELOG.md`
- `docs/SCHEMA.md` when the JSON output changes
- `SECURITY.md` when the threat model or security controls change
- `skills/mekiki/SKILL.md` when the selection workflow changes
