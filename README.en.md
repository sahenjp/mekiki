<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="mekiki" src="assets/logo-light.png" width="640">
  </picture>
</p>

<p align="center"><b>Catch fake and risky packages before your AI agent installs them.</b></p>

<p align="center">
  <a href="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml"><img src="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/mekiki"><img src="https://img.shields.io/crates/v/mekiki.svg" alt="crates.io"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center"><a href="README.md">日本語</a> | English</p>

<p align="center">
  <a href="#let-your-ai-agent-install-it">Install</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="docs/USAGE.en.md">Usage</a> ·
  <a href="SECURITY.md">Security</a>
</p>

Coding agents hallucinate and mistype package names, then install whatever comes back. mekiki checks every package against the live registries before the install runs, blocks the risky ones automatically, and never leaks your secrets or your local code.

## What it looks like

`lodahs` is a typosquat of lodash. When your agent tries to install it, `mekiki hook` inspects the command and stops it with exit code 2. The agent sees why it was blocked and picks the real package instead.

```console
$ echo 'npm install lodahs' | mekiki hook
Blocked package installation:
- npm/lodahs: typosquatting_suspected, known_vulnerabilities, low_scorecard, missing_license
$ echo $?
2
```

## Let your AI agent install it

Using Claude Code, Codex, or Cursor? Paste the prompt below straight into your agent. It installs mekiki, verifies it, registers the MCP server, and wires up automatic install blocking.

```text
Install mekiki (https://github.com/sahenjp/mekiki) into this environment.
1. Install: cargo binstall mekiki (or cargo install mekiki if it fails)
2. Run mekiki doctor and report any errors it finds
3. Apply the config printed by mekiki setup --client claude-code and mekiki setup --hook
4. Confirm echo 'npm install lodahs' | mekiki hook is blocked with exit code 2 and report
```

## What it does

### Stop bad installs before they run (`mekiki hook`)

Inspects install commands from `npm`, `npx`, `pip`, `uv`, `cargo`, `go`, `gem`, `composer`, and `dotnet`, and blocks typosquats, known vulnerabilities, and illegitimate registry takeovers.

### Pick on real facts (`compare` / `discover` / `inspect` / `alternatives`)

Aggregates GitHub, the official registries, deps.dev, and Hacker News in parallel, so you compare candidates on fresh, real data. Works standalone, no RustXNG required.

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | CVEs | Scorecard |
|---|-----------|------:|------:|---------|--------|----------:|-----:|----------:|
| 1 | tokio-rs/tokio | 92.2 | 34008 | MIT | tokio-1.54.1 | 1312.6M | 0 | 6.9 |
| 2 | BurntSushi/rust-csv | 75.5 | 1969 | Unlicense | 1.4.0 | 315.8M | 0 | 3.2 |
```

### Audit your whole dependency tree (`mekiki audit`)

Checks the pinned versions in `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `requirements.txt`, `go.mod`, `composer.lock`, and `Gemfile.lock` in one pass. `--sarif` output is supported for CI code scanning.

## Install & update manually

- `cargo binstall mekiki` (prebuilt binary)
- `cargo install mekiki` (build from source)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)
- `mekiki update --yes` (self-update; the downloaded binary is verified against the release SHA-256 checksum before it is applied)

## Safety & docs

- Secrets, tokens, and local paths are blocked before anything is sent. All traffic is read-only, to an allowlist of official registry and GitHub APIs.
- Text fetched from the outside world is sanitized against prompt injection, and anything suspicious is quarantined.
- Tokens are never written to caches, logs, or reports.

For the details, see [docs/USAGE.en.md](docs/USAGE.en.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), and the AI-friendly summary in [llms.txt](llms.txt).

## Credits & license

Original concept and idea by StudioYebisu.

MIT. See [LICENSE](LICENSE) for details.
