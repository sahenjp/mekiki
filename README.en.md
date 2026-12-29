<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="mekiki" src="assets/logo-light.png" width="640">
  </picture>
</p>

<p align="center"><b>Read-only verification and forensic scrutiny for packages, papers, AI models, agent skills, advisories, and native binaries.</b></p>

<p align="center">
  <a href="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml"><img src="https://github.com/sahenjp/mekiki/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/mekiki"><img src="https://img.shields.io/crates/v/mekiki.svg" alt="crates.io"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center"><a href="README.md">日本語</a> | English</p>

<h3 align="center">Verify before you install, load, execute, or cite.</h3>

<p align="center">More than an anti-slopsquatting package gate. One standalone Rust / C11 / SIMD / ASM binary and 11 read-only MCP tools covering OSS supply-chain defense, scientific paper and figure forensics, zero-execution ML weight auditing, ELF / PE / Mach-O / WASM binary inspection, and AI agent skill scanning.</p>

<p align="center">
  <a href="#install-with-your-ai-agent-copy--paste">Install</a> ·
  <a href="#five-verification-domains">Capabilities</a> ·
  <a href="#real-world-showcase-papers-models-and-binaries">Showcase</a> ·
  <a href="docs/USAGE.en.md">Usage</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="https://github.com/sahenjp/mekiki/issues">Report a bug</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/forensics.en.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/forensics-light.en.svg">
    <img src="docs/images/forensics.en.svg" alt="mekiki verifying a retracted paper, detecting reused PDF figure regions, scanning a Pickle checkpoint without Python execution, and auditing an ELF binary" width="760">
  </picture>
</p>

## Five verification domains

| Domain | Targets | Core checks (read-only, zero execution) |
|---|---|---|
| **OSS supply chain** | 15 ecosystems / 25 manifest & lockfile formats | Pre-install firewall hook (`hook`), typosquat / combosquat / homoglyph detection, bulk dependency audit (`audit`), real-data comparison (`compare`), non-clone repo inspection (`inspect`), OSV advisories (`advisory`) |
| **Scientific papers & forensics** | DOI / arXiv / PMID / NCT / PDF / JATS XML / XLSX / images | Retractions, errata, expressions of concern, and clinical trials (`paper`), citation snowballing (`--refs`/`--cites`), rotated/scaled/mirrored figure reuse, GRIM/GRIMMER/APA/interval closure, reagent & `--gencode` verification, XLSX formula vs cached values |
| **AI models & weights** | Hugging Face / Pickle / PyTorch ZIP / Safetensors / GGUF | Hub metadata & linked paper retraction checks (`model`), plus offline zero-execution Pickle/PyTorch bytecode RCE scanning, Safetensors offset overlap & trailing-payload checks, and GGUF `chat_template` Jinja2 SSTI detection |
| **Native binaries & WASM** | ELF (32/64) / PE / Mach-O (+Fat) / WebAssembly | NX / PIE / RELRO / ASLR / RWX hardening checks, per-section Shannon entropy & packer detection, trailing overlay & polyglot detection, SIMD/C11 single-byte XOR IOC probing, WASI sensitive host import auditing |
| **Agent skills & security** | `SKILL.md` / `AGENTS.md` / saved pages / all outputs | Outbound DLP (secrets, local paths, private IPs), inbound sanitization, hidden HTML/CSS/Unicode/Base64 prompt-injection scanning (`scan-skill`), deterministic SHA-256 pinning, SARIF 2.1.0 export |

Compute kernels pair runtime-dispatched Rust SIMD (x86_64 AVX2/SSE2, SSE4.2 inline ASM `crc32`/`popcnt`, AArch64 NEON) with bit-exact C11 implementations (`--features native-c`) and a zero-`sorry` Lean 4 formal verification suite (`formal/MekikiProofs/`).

## Real-world showcase: papers, models, and binaries

### 1. Paper retraction verification + offline PDF figure reuse

Reproducible against a public CC-BY open-access paper (`10.1371/journal.pone.0308947`, officially retracted in `10.1371/journal.pone.0341384` for panel overlap across Figs 3, 4, and 8):

```console
$ mekiki paper 10.1371/journal.pone.0308947
Paper 10.1371/journal.pone.0308947: Fail (reject)
  [PASS] existence - Paper found
  [FAIL] retraction_status - Retraction reported
Risk flags: paper_retracted

$ mekiki scrutinize PMC11432899.pdf --profile paper
Audited pdf artifact `PMC11432899.pdf` ... verdict=WARN (risk_score=100/100)
  [medium] image_region_reuse at obj 193 <-> obj 203 (rotation -3..1 deg, scale 0.44-0.47)
  [medium] image_region_reuse at obj 255 [1031, 849, 1330, 1036] <-> [46, 1599, 344, 1786] (scale 1.00)
```

A figure match is always a cue to inspect the original panels directly. JATS XML (`--kind jats`) also verifies ratio/CI/p-value table consistency and oligonucleotide reagent labels offline.

### 2. Pre-install package defense & real-data comparison

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/demo.en.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/demo-light.en.svg">
    <img src="docs/images/demo.en.svg" alt="mekiki blocking a typosquat (lodahs) install attempt" width="640">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/features.en.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/features-light.en.svg">
    <img src="docs/images/features.en.svg" alt="mekiki repository comparison table and Cargo.lock audit" width="760">
  </picture>
</p>

### 3. Command quick reference

```console
# Supply chain & agent skills
$ echo 'npm install lodahs' | mekiki hook             # block fake or risky installs before execution
$ mekiki audit Cargo.lock --fail-on fail              # audit 25 manifest/lockfile formats
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv   # compare OSS candidates on live metrics
$ mekiki scan-skill ./skills/example                  # offline static scan of AI agent skills
$ mekiki advisory CVE-2021-44228                      # verify CVE / GHSA / RUSTSEC IDs via OSV

# Scientific papers & research forensics
$ mekiki paper 10.1038/s41586-020-2649-2 --refs       # verify status & snowball citation graphs
$ mekiki scrutinize ./paper.pdf --profile paper       # offline statistics, hidden text & figure reuse
$ mekiki scrutinize ./article.nxml --kind jats        # JATS XML table closure & reagent forensics
$ mekiki scrutinize ./article.nxml --gencode transcripts.fa.gz  # cross-check labels against local FASTA
$ mekiki scrutinize ./supplement --json               # cross-file figure comparison across a directory
$ mekiki scrutinize ./table1.xlsx                     # XLSX formula vs cached values & linear ramps

# AI models & native binaries (offline, zero execution)
$ mekiki model openai/whisper-large-v3                # Hugging Face pickle risk & linked paper status
$ mekiki scrutinize ./checkpoint.pt --kind model      # static Pickle/PyTorch bytecode RCE scanner
$ mekiki scrutinize ./model.gguf --kind model         # GGUF chat_template Jinja2 SSTI detector
$ mekiki scrutinize ./weights.safetensors --kind model # Safetensors offset overlap & trailing payload audit
$ mekiki scrutinize ./release/app --profile supply-chain # ELF/PE/Mach-O/WASM hardening, entropy & XOR IOC probe
```

Every command and flag lives in [docs/USAGE.en.md](docs/USAGE.en.md), and the machine-readable JSON contract lives in [docs/SCHEMA.md](docs/SCHEMA.md).

## Install with your AI agent (copy & paste)

Using Claude Code, Codex, Cursor, or Gemini CLI? Paste the prompt below straight into your agent. Registering the MCP server alone does not block installs automatically, so the prompt configures the pre-install hook as well.

```text
Install mekiki (https://github.com/sahenjp/mekiki) into this environment.
1. Install: cargo binstall mekiki (or cargo install mekiki if it fails)
2. Run mekiki doctor and report any errors it finds
3. Pick the client you are running in: claude-code, codex, cursor, or gemini-cli. If unsure, ask first
4. Apply the config printed by mekiki setup --client <client> (MCP server) and mekiki setup --client <client> --hook (automatic blocking), keeping existing settings
5. Confirm echo 'npm install lodahs' | mekiki hook is blocked with exit code 2 and report. This checks the CLI only. Do not actually install the package
```

## Recommended companion stack: RustXNG + RustCrawl

mekiki runs standalone with no external services. When you want wider discovery and full-text extraction, pair it with two optional self-hosted Rust services:

- [RustXNG](https://github.com/RustXNG/RustXNG): metasearch across web, community, and academic engines (arxiv / openalex / crossref / pubmed)
- [RustCrawl](https://github.com/RustXNG/RustCrawl): sanitized Markdown extraction of public URLs, paper pages, and PDFs

```sh
cargo install rustxng --locked && cargo install rustcrawl --locked
mekiki setup --stack
```

Setup, security properties, and an adoption checklist are in [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md). Bidirectional [imozuru handoff](skills/mekiki/SKILL.md#optional-imozuru-handoff) and corpus auditing (`mekiki scrutinize <topic_dir>`) run offline.

## Update & manual install

Run `mekiki update --yes` to verify SHA-256 checksums and self-update the CLI.

- `brew install sahenjp/tap/mekiki` (Homebrew)
- `cargo binstall mekiki` (prebuilt binary)
- `cargo install mekiki` (build from source; add `--features native-c` for C11 kernels)
- `docker run --rm -i ghcr.io/sahenjp/mekiki:latest --version` (GHCR container)
- [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest) (Linux / macOS / Windows)

## Docs & contributing

- Usage: [docs/USAGE.en.md](docs/USAGE.en.md)
- JSON output contract: [docs/SCHEMA.md](docs/SCHEMA.md)
- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Companion stack: [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md)
- Security: [SECURITY.md](SECURITY.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) / [AGENTS.md](AGENTS.md)
- AI-friendly summary: [llms.txt](llms.txt)

## Credits & License

Original concept and idea by StudioYebisu.

MIT. See [LICENSE](LICENSE) for details.
