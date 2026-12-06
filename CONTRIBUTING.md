# Contributing to mekiki

Thanks for your interest in improving mekiki. This guide covers the short path from idea to merged pull request.

Issues and pull requests in Japanese are also welcome. Japanese or English, whichever you prefer.

## Prerequisites

- Rust 1.89 or newer (the crate uses edition 2024). Verify with `rustc --version`.
- Python 3.10 or newer if you touch the bridge script or its tests.
- A GitHub token (`GITHUB_TOKEN` or `gh auth login`) for anything beyond rate-limited unauthenticated testing.

## Local verification

Run these before opening a pull request. CI runs the same checks on Linux, macOS, and Windows.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny --all-features --config deny.toml check licenses advisories bans
python -m unittest discover -s tests -p "test_*.py" -v
```

For a quick end-to-end check, try:

```sh
cargo run -- discover "structured logging Rust" --json
cargo run -- verify serde --ecosystem crates --json
cargo run -- doctor
```

## Security invariants

Every change must preserve the five security layers described in [SECURITY.md](SECURITY.md). Three of them constrain most contributions:

1. Read-only against target repositories. No shell execution, no package installation, and no file writes outside the local cache, the daemon token file, or an explicit user-requested report output (`--html` / `report --out`).
2. Outbound DLP. Queries and arguments are validated before any network call; secrets, local paths, and private IPs never leave the process. New network calls must go through `SafeHttpClient` so the host allowlist applies.
3. Inbound sanitization. Every byte from an upstream service passes through prompt-injection screening before it reaches a report or an MCP response.

If your change adds a new outbound host, a new input surface, or a new data source, call that out in the pull request description.

## Commit style

Use Conventional Commits: `fix:`, `feat:`, `docs:`, `ci:`, `refactor:`, `test:`, `chore:`, followed by a lowercase imperative summary, for example `feat: add packagist registry lookups`. Commits that close an issue reference it in the body (`Closes #12`).

## Documentation sync

If your change affects user-visible behavior, update all three in the same pull request:

- `README.md` (Japanese, primary)
- `README.en.md` (English mirror)
- `CHANGELOG.md` under `## [Unreleased]`

Keep the two READMEs structurally parallel so neither drifts.

## Adding a new package registry

Registries live in `src/clients/registries.rs`. To add one:

1. Add the registry host to the allowlist in `src/security/net.rs` (`HOSTS`).
2. Extend `normalize_ecosystem` with the new ecosystem names, and add a parser for the registry response that fills `RegistryInfo`.
3. Wire the ecosystem into `infer_ecosystem` in `src/engine.rs` where language-to-registry inference happens, if the mapping is reliable.
4. Add or extend tests in `tests/core_tests.rs` and `tests/engine_tests.rs` using recorded response shapes, not live network calls.
5. Document the new ecosystem in both READMEs, the `oss_verify` tool description in `src/mcp/mod.rs` if it joins the verify enum, and `docs/ARCHITECTURE.md`.

For a broader walkthrough of the codebase, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
