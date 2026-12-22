# mekiki Usage Reference

Detailed reference moved over from the README. If you are new here, start with the [README](../README.en.md).

## Commands

| Command | What it does | Example |
|---|---|---|
| `hook` | Checks install commands and automatically blocks fake or nonexistent packages | `echo 'npm install lodahs' \| mekiki hook` |
| `verify` | Confirms in one shot that a package or repository is real and safe | `mekiki verify serde --ecosystem crates` |
| `audit` | Verifies every dependency in a dependency file at once (`--sarif` for CI code scanning) | `mekiki audit Cargo.lock` |
| `compare` | Compares several libraries or repositories in a table | `mekiki compare tokio-rs/tokio BurntSushi/rust-csv` |
| `discover` | Searches for OSS candidates that fit your needs | `mekiki discover "Rust async HTTP client"` |
| `inspect` | Looks inside a repository without cloning it (auto-scans agent instruction files and flags unexpected binary artifacts) | `mekiki inspect tokio-rs/tokio` |
| `scan-skill` | Offline static scan of AI agent skills (`SKILL.md`, scripts) for prompt injection, smuggling, risky code, and typosquatted installs (`--sarif`, `--fail-on`, `--verify-sha256`) | `mekiki scan-skill ./skills/example` |
| `alternatives` | Finds maintained replacements for stale libraries | `mekiki alternatives BurntSushi/rust-csv --language Rust` |
| `update` | Checks for a newer release and self-updates (SHA-256 verified) | `mekiki update --check` |
| `doctor` | Runs environment and connectivity diagnostics | `mekiki doctor` |
| `setup` | Prints MCP / hook setup snippets | `mekiki setup --client claude-code` |

Every command returns JSON with `--json`. Inspect the local cache with `mekiki cache stats`.

## Actual output of `mekiki compare`

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1298.3M | - | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.9M | - | 0 | 3.2 | - |
```

## Connecting AI agents (MCP / Agent Skill / hook)

- `mekiki setup --client claude-code` (also `codex` / `cursor` / `all`): prints the MCP server registration snippet. Paste it into your client configuration file.
- `mekiki setup --hook`: prints the automatic install blocking (PreToolUse hook) snippet.
- `mekiki mcp`: starts the MCP server over stdio directly.
- Agent Skill: drop `skills/mekiki` into your harness's skills directory to load the built-in selection workflow guide.

## GitHub authentication

Set `GITHUB_TOKEN` or `GH_TOKEN`, or run `gh auth login`. With credentials, mekiki fetches more metadata over GraphQL; without them it falls back to unauthenticated REST (60 requests per hour).

## HTTP daemon

`mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800` runs a persistent daemon serving `/mcp` and `/healthz`, protected by a per-install Bearer token (mode 0600).

Token file paths:

- Linux: `~/.config/mekiki/daemon.token`
- macOS: `~/Library/Application Support/mekiki/daemon.token`
- Windows: `%APPDATA%\mekiki\daemon.token`
- Override with the `MEKIKI_TOKEN_FILE` environment variable

## Self-hosted search (optional)

Point `MEKIKI_SEARCH_URL` at a SearXNG-compatible instance to reinforce discovery even further. Without it, `discover` still runs at full strength: it searches GitHub, the official registries (crates.io, npm, and RubyGems), and Hacker News in parallel, with no extra setup required.

## Custom TLS roots (optional)

mekiki builds its HTTPS trust from both the built-in WebPKI root set and the operating system's native certificate store, and respects `SSL_CERT_FILE` on Unix. Behind a TLS-intercepting proxy or in an enterprise environment, point `--ca-bundle <path>` (or the `MEKIKI_CA_BUNDLE` environment variable, which the flag overrides) at a PEM file with one or more CA certificates. The bundle is capped at 2 MiB, invalid or empty files are rejected with an error, and the setting applies to every outbound connection including `mekiki update`. It is a local configuration knob only and is never exposed as an MCP tool argument.

## Hook trusted registries (optional)

By default, `mekiki hook` blocks registry overrides such as `--index-url` or `PIP_EXTRA_INDEX_URL` as `custom_registry_override`. When an official distribution origin differs from the default registry, for example PyTorch CUDA wheels (`https://download.pytorch.org/whl/cu124`) or PyG extension packages (`https://data.pyg.org/whl/`), a policy file can allow it, scoped to that origin and to specific packages.

A custom policy replaces the whole embedded default policy. Copy `config/default_policy.toml` and replace `trusted_registries = []` with the required `[[hook.trusted_registries]]` entries, keeping the complete TOML file intact. Files missing `[dlp]`, `[scoring]`, or `[risk]` fail to load. Select the file with the global `--policy <path>` option or with `MEKIKI_POLICY=<path>`; `--policy` takes precedence. No per-user `hook.toml` is loaded automatically.

```sh
mekiki --policy ./mekiki-policy.toml hook --command 'pip install torch --index-url https://download.pytorch.org/whl/cu124'
# or
MEKIKI_POLICY=./mekiki-policy.toml mekiki hook --command 'pip install torch --index-url https://download.pytorch.org/whl/cu124'
```

Example entries to add to the policy:

```toml
[[hook.trusted_registries]]
ecosystem = "pypi"
url_prefix = "https://download.pytorch.org/whl/"
packages = ["torch", "torchvision", "torchaudio"]

[[hook.trusted_registries]]
ecosystem = "pypi"
url_prefix = "https://data.pyg.org/whl/"
packages = ["torch-geometric"]
```

Rules of operation:

- `ecosystem` is the target ecosystem name, `url_prefix` is an `https://` URL prefix without user information, and `packages` is a non-empty array of package names.
- URL matching requires the same host and port and is path-boundary aware. For example, `https://download.pytorch.org/whl/` covers `/whl/cu124` but not `/whl-evil/cu124` or a look-alike host.
- An override is allowed only when every override URL in the command is registered and every extracted target package is listed in `packages`. Unregistered origins, unlisted packages, and commands with no extractable target package stay blocked as `custom_registry_override`.
- Persistent registry poisoning through `pip config set` or `npm config set`, and config-file flags such as `--userconfig` or `--globalconfig`, are never allowed by this exception.
- The exception only relaxes the registry-override verdict. Every other check still runs, including typosquat detection, registry existence, and the remote-URL install block (`unverified_remote_install`).
- The policy file is a local configuration knob only and is never exposed as an MCP tool argument.

## Related documentation

- [SECURITY.md](../SECURITY.md) - threat model and residual limits
- [ARCHITECTURE.md](ARCHITECTURE.md) - internals
- [SCHEMA.md](SCHEMA.md) - JSON output contract
- [llms.txt](../llms.txt) / [AGENTS.md](../AGENTS.md) - AI-friendly project guides
