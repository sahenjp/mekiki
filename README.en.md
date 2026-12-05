# mekiki

[日本語](README.md) | English

When coding agents pick libraries from memory, they suggest stale repositories or packages that do not exist at all (slopsquatting). mekiki (目利き, a connoisseur's eye) fetches live evidence from GitHub, package registries (crates.io, npm, PyPI, RubyGems, and Go via `go.mod`), deps.dev, and Hacker News in a single shot, so agents and developers can choose OSS on verified facts. It ships as a single binary that works as an MCP server, a CLI, and an Agent Skill (`skills/mekiki`).

## What it does

| Command | MCP tool | What you get |
|---|---|---|
| `discover` | `oss_discover` | Parallel GitHub search, backfilled with HN and web hits, scored for relevance |
| `compare` | `oss_compare` | Side-by-side comparison of up to 8 repos (Stars / License / Release / Downloads / Transitive Deps / CVEs / OpenSSF Scorecard); `--html` and `report` also write a single-file HTML table |
| `inspect` | `oss_inspect` | Tree, manifests, `CHANGELOG.md`, and issues without cloning |
| `verify` | `oss_verify` | One-shot check for existence, registry backlink, age and downloads (slopsquatting detection), deprecated / yanked status, CVEs, Scorecard, and install hooks |
| `alternatives` | `oss_alternatives` | Maintained replacements for legacy, heavy, or archived libraries |

## Example output

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1297M | 0 | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.6M | 0 | 0 | 3.2 | - |
```

## Install

Grab a prebuilt binary from [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest): Linux x86_64 and arm64, macOS arm64, and Windows x86_64, each with a `SHA256SUMS.txt`.

Or build from source with a Rust toolchain:

```sh
cargo install --git https://github.com/sahenjp/mekiki
# or, from a clone:
cargo install --path .
```

For GitHub authentication, set `GITHUB_TOKEN` or `GH_TOKEN`, or run `gh auth login`. With credentials, mekiki batches metadata over GraphQL. Without them, it falls back to unauthenticated REST limited to 60 requests per hour, with reduced metadata.

## Quick start

```sh
mekiki discover "Rust async HTTP client" --language Rust
mekiki compare tokio-rs/tokio BurntSushi/rust-csv
mekiki inspect tokio-rs/tokio
mekiki verify serde --ecosystem crates
mekiki alternatives BurntSushi/rust-csv --language Rust
mekiki report tokio-rs/tokio BurntSushi/rust-csv --out report.html
```

Every command accepts `--json` for machine-readable output. Run `mekiki doctor` to check your environment and connectivity.

## MCP server and Agent Skill

`mekiki mcp` runs the MCP server over stdio. `mekiki setup --client all` prints ready-to-paste config snippets for Claude Code, Codex, Cursor, and Claude Desktop (individually: `claude-code`, `codex`, `cursor`, `claude-desktop`).

To use the Agent Skill, drop `skills/mekiki` into your harness's skills directory, or install it via the bundled `.claude-plugin/`.

For a persistent daemon:

```sh
mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800
```

The daemon serves `/mcp` and `/healthz` behind a Bearer token stored with mode `0600` at `~/.config/mekiki/daemon.token` on Linux and other Unix systems, and at `~/Library/Application Support/mekiki/daemon.token` on macOS. Set `MEKIKI_TOKEN_FILE` to choose another location.

To boost discovery with a self-hosted search, point `MEKIKI_SEARCH_URL` at a RustXNG or SearXNG instance. Engines default to `github,hackernews,reddit` and can be changed with `MEKIKI_SEARCH_ENGINES`.

## Security and privacy

- Outbound DLP blocks secrets, tokens, local paths, emails, and private IPs, and caps queries at 200 characters. Requests go to a fixed host allowlist with redirects disabled.
- Inbound sanitization strips HTML comments, invisible Unicode (including Tag Block characters), and image beacons, and flags and quarantines prompt-injection patterns. Secret-shaped strings are scrubbed before anything is cached.
- Privacy profiles: `standard`, `self-hosted`, `strict`, and `offline`. Per-call MCP `privacy` overrides can only tighten the server's profile, never relax it.
- See [SECURITY.md](SECURITY.md) for the full threat model and residual limits.

## License

MIT. See [LICENSE](LICENSE).
