<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="mekiki" src="assets/logo-light.png" width="640">
  </picture>
</p>

# mekiki

[![CI](https://github.com/sahenjp/mekiki/actions/workflows/ci.yml/badge.svg)](https://github.com/sahenjp/mekiki/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/mekiki.svg)](https://crates.io/crates/mekiki)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[日本語](README.md) | English

mekiki is a zero-leakage OSS firewall and a pre-install gate for coding agents. Outbound DLP and prompt-injection quarantine keep secrets in, and `mekiki hook` blocks install commands that carry typosquatted or nonexistent (slopsquatted) packages before the shell ever sees them. Discovery, comparison, and auditing run against GitHub, package registries, deps.dev, and Hacker News live, so agents pick libraries on verified facts instead of memory. The name comes from the Japanese word "目利き" (a connoisseur's eye for judging quality).

It works as an MCP server, a CLI, or an Agent Skill (`skills/mekiki`).

## What it does

| Command | MCP tool | What you get |
|---|---|---|
| `discover` | `oss_discover` | Parallel GitHub search, backfilled with HN and web hits, scored for relevance |
| `compare` | `oss_compare` | Side-by-side comparison of up to 8 repos (Stars / License / Release / Downloads / Transitive Deps / CVEs / OpenSSF Scorecard); `--html` and `report` also write a single-file HTML table |
| `inspect` | `oss_inspect` | Tree, manifests, `CHANGELOG.md`, and issues without cloning |
| `verify` | `oss_verify` | One-shot check for existence, registry backlink, typosquatting and slopsquatting detection, deprecated / yanked status, CVEs, Scorecard, and install hooks |
| `alternatives` | `oss_alternatives` | Maintained replacements for legacy, heavy, or archived libraries |
| `audit` | `oss_audit` | Verifies every dependency in a manifest (`Cargo.toml` and friends) or lockfile (`Cargo.lock`, `package-lock.json`, `requirements.txt`) in one pass; `--limit` caps the pass and `--sarif` writes a SARIF 2.1.0 report |
| `hook` | - | CLI-only gate: parses install commands, runs typosquatting and existence checks, and blocks with exit code 2 when a check trips (`--strict`, `--fail-closed`, `--format claude-code`, `--json`) |

### Example output

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1298.3M | - | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.9M | - | 0 | 3.2 | - |
```

## Pre-install gate (mekiki hook)

`mekiki hook` reads one command line from stdin (or the JSON payload Claude Code pipes to a `PreToolUse` hook), extracts package names from install commands across seven ecosystems (npm, crates, PyPI, RubyGems, Go, Packagist, NuGet), and runs typosquatting and existence checks on the spot. It also parses installs through `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `pipx`, `uvx`, and `cargo binstall`, and flags custom registry overrides (`custom_registry_override`) and remote URL installs (`unverified_remote_install`). When a check trips, it blocks the command with exit code 2. It never executes the command itself.

```console
$ echo 'npm install lodahs' | mekiki hook
Blocked package installation:
- npm/lodahs: typosquatting_suspected
```

A block exits with code 2 and the command does not run.

Under Claude Code, register it as a `PreToolUse` hook. `mekiki setup --hook` prints the snippet to paste into `~/.claude/settings.json`:

```sh
mekiki setup --hook
```

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "mekiki hook --format claude-code"
          }
        ]
      }
    ]
  }
}
```

You can optionally append `--strict` (also blocks on warning-grade signals) or `--fail-closed` (also blocks on internal errors) to the `command`.

Once registered, Claude Code calls `mekiki hook` for every shell command the agent runs; a block returns `permissionDecision: "deny"` and the reason to the agent. The hook fails open by default: an internal error lets the command through. `--fail-closed` flips errors to a block, and `--strict` also blocks on warning-grade signals. `--json` prints the machine-readable decision, and `--command '<command>'` passes the command as an argument instead of stdin.

## Install

Install from crates.io:

```sh
cargo install mekiki
```

With [cargo-binstall](https://github.com/cargo-bins/cargo-binstall) you get the prebuilt binary directly:

```sh
cargo binstall mekiki
```

Prebuilt archives are also on [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest): Linux x86_64 and arm64, macOS arm64, and Windows x86_64, each published with `SHA256SUMS.txt` and SLSA build provenance.

To build from source:

```sh
cargo install --git https://github.com/sahenjp/mekiki
# or, from a clone:
cargo install --path .
```

### GitHub API authentication

Set `GITHUB_TOKEN` or `GH_TOKEN`, or run `gh auth login`. With credentials, mekiki batches metadata over GraphQL. Without them, it falls back to unauthenticated REST limited to 60 requests per hour, with reduced metadata.

## Usage

```sh
mekiki discover "Rust async HTTP client" --language Rust
mekiki compare tokio-rs/tokio BurntSushi/rust-csv
mekiki inspect tokio-rs/tokio
mekiki verify serde --ecosystem crates
mekiki audit Cargo.toml --sarif audit.sarif
mekiki audit Cargo.lock --limit 30
mekiki alternatives BurntSushi/rust-csv --language Rust
mekiki report tokio-rs/tokio BurntSushi/rust-csv --out report.html
mekiki setup --hook
echo 'npm install lodahs' | mekiki hook --strict
```

Every command accepts `--json` for machine-readable output; the `mekiki hook` JSON contract is in [docs/SCHEMA.md](docs/SCHEMA.md). Run `mekiki doctor` to check your environment and connectivity.

## MCP server and Agent Skill

`mekiki mcp` runs the MCP server over stdio. `mekiki setup --client all` prints ready-to-paste config snippets for Claude Code, Codex, Cursor, and Claude Desktop (individually: `claude-code`, `codex`, `cursor`, `claude-desktop`).

Drop `skills/mekiki` into your harness's skills directory, or install it via the bundled `.claude-plugin/`, to load the selection workflow and lookup guide as an Agent Skill.

## HTTP daemon and self-hosted search

For a persistent daemon:

```sh
mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800
```

The daemon serves `/mcp` and `/healthz`, protecting `/mcp` requests with a Bearer token stored at `~/.config/mekiki/daemon.token` on Linux and other Unix systems, `~/Library/Application Support/mekiki/daemon.token` on macOS, and `%APPDATA%\mekiki\daemon.token` on Windows. On Linux and macOS it is written with mode `0600`. Set `MEKIKI_TOKEN_FILE` to change the location.

To supplement discovery with self-hosted search, point `MEKIKI_SEARCH_URL` at a RustXNG or SearXNG instance. Engines default to `github,hackernews,reddit` and can be changed with `MEKIKI_SEARCH_ENGINES`. The setting is optional: mekiki runs on GitHub, HN Algolia, deps.dev, and the registries alone, and falls back to GitHub and Hacker News hits when the search instance is unreachable.

## Security and privacy

- Outbound queries are capped at 200 characters and blocked if they contain secrets, tokens, local paths, email addresses, or private IPs.
- Outbound requests go only to a fixed host allowlist with redirects disabled.
- Inbound text is sanitized to strip HTML comments, invisible Unicode (including Tag Block characters), and image beacons.
- Prompt-injection patterns are flagged and quarantined, and secret-shaped strings are scrubbed before anything is written to the cache.
- Privacy profiles support `standard`, `self-hosted`, `strict`, and `offline`; per-call MCP `privacy` overrides can only tighten the server's configured profile, never relax it.

See [SECURITY.md](SECURITY.md) for the full threat model and residual limits.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, verification commands, and security invariants. For internals and registry-extension guidance, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); for the JSON output contract, see [docs/SCHEMA.md](docs/SCHEMA.md).

## Credits

Original concept and idea by StudioYebisu.

## License

MIT. See [LICENSE](LICENSE).
