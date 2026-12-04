# mekiki

[日本語](README.md) | English

`mekiki` v0.2.0 is a MIT-licensed single Rust binary for OSS discovery, comparison, non-clone inspection, and anti-slopsquatting verification. It is read-only and never installs packages automatically.

The name comes from 目利き (mekiki): a sharp eye for judging real OSS apart from stale or slopsquatted packages.

## Quick start

```sh
cargo install --path .
mekiki mcp
mekiki discover --query "Rust async HTTP client"
mekiki compare owner/repo owner/other
mekiki inspect owner/repo
mekiki verify owner/repo
mekiki alternatives owner/repo --language Rust
mekiki report
```

Run the persistent daemon with:

```sh
mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800
```

MCP uses stdio. The daemon exposes `/mcp` and `/healthz` and stores a per-install Bearer token at `~/.config/mekiki/daemon.token` on Linux and other Unix systems, or `~/Library/Application Support/mekiki/daemon.token` on macOS, with mode `0600`. Set `MEKIKI_TOKEN_FILE` to choose another location. Register `mekiki mcp` as an MCP server in Claude Code, Codex, Cursor, or another MCP host. `mekiki setup --client all` prints ready-to-paste snippets for Claude Code, Codex, Cursor, and Claude Desktop (or use `claude-code`, `codex`, `cursor`, or `claude-desktop` individually); it does not edit client configuration files. Install `skills/mekiki` as the selection skill. RustXNG or SearXNG can be enabled with `MEKIKI_SEARCH_URL`. Override the search engines with optional `MEKIKI_SEARCH_ENGINES`; the default is `github,hackernews,reddit`.

`mekiki report` and `mekiki compare --html report.html` write a self-contained HTML comparison report with no external dependencies. Discovery runs raw and core GitHub searches in parallel, then backfills HN and web slugs with relevance-gated scoring. Compare reports include Stars, License, Release, Downloads, Transitive Deps, CVEs, and OpenSSF Scorecard. Verify reports include npm monthly downloads and deprecated or yanked package detection. Inspect reads `CHANGELOG.md` when available. The default Scorecard warning threshold is `min_scorecard_warn = 6.0`.

## Commands and security

The five MCP tools are `oss_discover`, `oss_compare`, `oss_inspect`, `oss_verify`, and `oss_alternatives`. `oss_alternatives` suggests maintained replacements for legacy, archived, or bloated libraries within the same ecosystem. They combine GitHub, HN Algolia, optional search, deps.dev, and package registry metadata. Supported ecosystems are Cargo (crates.io), npm (registry.npmjs.org), PyPI (pypi.org), RubyGems (rubygems.org), and Go (`go.mod` module extraction plus deps.dev). Vulnerability signals come from deps.dev `advisoryKeys` and OpenSSF Scorecard; the service does not call the OSV API directly.

For GitHub authentication, set `GITHUB_TOKEN` or `GH_TOKEN`, or run `gh auth login`. Without credentials, the fallback is limited to 60 unauthenticated REST requests per hour. GraphQL is unavailable in that mode, so metadata is reduced and rate-limit failures are more likely. Per-call MCP `privacy` overrides can only tighten the server's configured privacy profile; they cannot relax it.

The five-layer zero-exfiltration design covers outbound DLP, inbound prompt-injection sanitization, strict read-only execution, localhost daemon hardening, and the `strict`, `self-hosted`, `standard`, and `offline` privacy profiles. See [SECURITY.md](SECURITY.md).

```mermaid
flowchart LR
  A[CLI or MCP] --> B[mekiki Rust binary]
  B --> C[GitHub and HN]
  B --> D[deps.dev OSV Scorecard registries]
  B --> E[DLP and sanitizer]
  E --> F[shortlist report]
```

## License

MIT License. See [LICENSE](LICENSE).
