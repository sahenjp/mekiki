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

<h3 align="center">Stop worrying about hallucinated packages.</h3>

<p align="center">Checks packages live before install, with zero secret leakage.</p>

<p align="center">
  <a href="#install-with-your-ai-agent-copy--paste">Install</a> ·
  <a href="docs/USAGE.en.md">Usage</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="https://github.com/sahenjp/mekiki/issues">Report a bug</a>
</p>

<p align="center"><img src="docs/images/demo.en.svg" alt="mekiki blocking a typosquat (lodahs) install attempt" width="680"></p>

## Install with your AI agent (copy & paste)

Paste the prompt below into Claude Code, Codex, or Cursor. Registering the MCP server alone does not automatically block installs.

```text
Install mekiki (https://github.com/sahenjp/mekiki) into this environment.
1. Install: cargo binstall mekiki (or cargo install mekiki if it fails)
2. Run mekiki doctor and report any errors it finds
3. Run only the command for your current client and use its output to register the MCP server without overwriting existing settings. If unsure which client is in use, ask first.
   Claude Code: mekiki setup --client claude-code
   Codex: mekiki setup --client codex
   Cursor: mekiki setup --client cursor
4. For Claude Code only, add the PreToolUse hook printed by mekiki setup --hook.
5. Confirm that echo 'npm install lodahs' | mekiki hook exits with code 2. This tests the CLI only. Do not actually install the package.
```

## What it does

<p align="center"><img src="docs/images/features.en.svg" alt="mekiki core features: stop bad installs, pick on real facts, zero leakage" width="100%"></p>

```console
$ echo 'npm install lodahs' | mekiki hook          # block fake packages
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv # compare candidates on real data
$ mekiki audit Cargo.lock                           # audit every dependency
```

All other commands (verify / discover / inspect / alternatives / doctor and more) and every option live in [docs/USAGE.en.md](docs/USAGE.en.md). Run `mekiki update --yes` to self-update.

## Manual install

- `cargo binstall mekiki` (prebuilt binary)
- `cargo install mekiki` (build from source)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)

## Docs & contributing

- Usage: [docs/USAGE.en.md](docs/USAGE.en.md)
- Security: [SECURITY.md](SECURITY.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) / [AGENTS.md](AGENTS.md)
- AI-friendly summary: [llms.txt](llms.txt)

## Credits & License

Original concept and idea by StudioYebisu.

MIT. See [LICENSE](LICENSE) for details.
