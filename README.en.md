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

<p align="center">Checks package names against live registries and filters outgoing queries for secrets.</p>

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

<p align="center"><img src="docs/images/features.en.svg" alt="mekiki core features: stop bad installs, pick on real facts, filter outgoing queries" width="100%"></p>

```console
$ echo 'npm install lodahs' | mekiki hook          # block fake packages
$ mekiki scan-skill ./skills/example                # scan agent skills for prompt injection
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv # compare candidates on real data
$ mekiki audit Cargo.lock                           # audit dependencies up to the limit
```

Beyond packages, the same discipline covers papers, numbers, models, and advisories:

```console
$ mekiki paper 10.1038/s41586-020-2649-2   # retractions, errata, trial registration
$ mekiki paper 10.1038/s41586-020-2649-2 --refs  # snowball the citation graph
$ mekiki scrutinize ./table1.xlsx          # check formulas against cached values
$ mekiki scrutinize ./paper.pdf --profile paper  # statistics, hidden text, reused plots
$ mekiki scrutinize ./panel.png --kind image  # look for reused regions in a raster figure
$ mekiki scrutinize ./article.nxml --kind jats  # check JATS XML tables and reagent labels
$ mekiki scrutinize ./article.nxml --gencode transcripts.fa.gz  # check labels against local transcripts
$ mekiki scrutinize ./supplement --json    # compare figures across files and PDFs
$ mekiki scrutinize ./research/topic       # audit a whole imozuru topic directory
$ mekiki model openai/whisper-large-v3     # pickle risk and linked paper status
$ mekiki advisory CVE-2021-44228           # verify an advisory ID directly
```

For a directory of supplementary files, review `cross_file.findings` and `files_skipped` alongside each file's results. JATS table checks compare counts with percentages and estimates with confidence intervals. The optional `--gencode` check takes a local transcript FASTA for one article. A figure match is a reason to review the original panels.

All other commands (verify / discover / inspect / alternatives / doctor and more) and every option live in [docs/USAGE.en.md](docs/USAGE.en.md). Verification covers 15 ecosystems; auditing covers 25 manifest and lockfile formats.

## Recommended companion stack: RustXNG + RustCrawl

mekiki runs standalone with no external services. When you want wider discovery and full-text extraction, pair it with two optional self-hosted Rust services:

- [RustXNG](https://github.com/RustXNG/RustXNG): metasearch across web, community, and academic engines (arxiv / openalex / crossref / pubmed)
- [RustCrawl](https://github.com/RustXNG/RustCrawl): sanitized Markdown extraction of public URLs, paper pages, and PDFs

```sh
cargo install rustxng --locked && cargo install rustcrawl --locked
mekiki setup --stack
```

Setup, security properties, and an adoption checklist are in [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md).

The [imozuru bridge](skills/mekiki/SKILL.md#optional-imozuru-handoff) works in both directions. `collect --extended` pulls repositories, papers, clinical trials, advisories, and Hub artifacts out of a research log, `export` writes citation snowballs and verification results back into it, and `mekiki scrutinize <topic_dir>` audits a whole corpus for quotes that do not match their sources and saved pages that carry instructions. Conversion runs offline.

## Update

Run `mekiki update --yes` to update the CLI.

## Manual install

- `brew install sahenjp/tap/mekiki` (Homebrew)
- `cargo binstall mekiki` (prebuilt binary)
- `cargo install mekiki` (build from source)
- `docker run --rm -i ghcr.io/sahenjp/mekiki:latest --version` (GHCR container)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)

## Docs & contributing

- Usage: [docs/USAGE.en.md](docs/USAGE.en.md)
- Companion stack: [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md)
- Security: [SECURITY.md](SECURITY.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) / [AGENTS.md](AGENTS.md)
- AI-friendly summary: [llms.txt](llms.txt)

## Credits & License

Original concept and idea by StudioYebisu.

MIT. See [LICENSE](LICENSE) for details.
