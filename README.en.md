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

Using Claude Code, Codex, Cursor, or Gemini CLI? Copy the prompt below and paste it straight into your agent. Registering the MCP server alone does not block installs automatically, so the prompt also sets up the hook.

```text
Install mekiki (https://github.com/sahenjp/mekiki) into this environment.
1. Install: cargo binstall mekiki (or cargo install mekiki if it fails)
2. Run mekiki doctor and report any errors it finds
3. Pick the client you are running in: claude-code, codex, cursor, or gemini-cli. If unsure, ask first
4. Apply the config printed by mekiki setup --client <client> (MCP server) and mekiki setup --client <client> --hook (automatic blocking), keeping existing settings
5. Confirm echo 'npm install lodahs' | mekiki hook is blocked with exit code 2 and report. This checks the CLI only. Do not actually install the package
```

## What it does

<p align="center"><img src="docs/images/features.en.svg" alt="mekiki core features: stop bad installs, pick on real facts, zero leakage" width="100%"></p>

```console
$ echo 'npm install lodahs' | mekiki hook          # block fake packages
$ mekiki scan-skill ./skills/example                # scan agent skills for prompt injection
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv # compare candidates on real data
$ mekiki audit Cargo.lock                           # audit every dependency
```

All other commands (verify / discover / inspect / alternatives / doctor and more) and every option live in [docs/USAGE.en.md](docs/USAGE.en.md). Run `mekiki update --yes` to self-update.

## Manual install

- `brew install sahenjp/tap/mekiki` (Homebrew)
- `cargo binstall mekiki` (prebuilt binary)
- `cargo install mekiki` (build from source)
- `docker run --rm -i ghcr.io/sahenjp/mekiki:latest --version` (GHCR container)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)

## Docs & contributing

- Usage: [docs/USAGE.en.md](docs/USAGE.en.md)
- Security: [SECURITY.md](SECURITY.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) / [AGENTS.md](AGENTS.md)
- AI-friendly summary: [llms.txt](llms.txt)

## Credits & License

Original concept and idea by StudioYebisu.

MIT. See [LICENSE](LICENSE) for details.
