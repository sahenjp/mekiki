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

AI coding agents sometimes get package installs wrong: they invent package names that do not exist, or mistype real ones. Those names are often already registered by attackers, and installing them can hand over your API keys or even your keystrokes.

**mekiki** checks every name against the real package registry before anything is installed, and automatically stops the install when something looks wrong. It never sends your code or secrets anywhere. The name comes from the Japanese word "mekiki" (目利き), a connoisseur's eye for judging quality.

It works as a standalone CLI, as an MCP server, and as an Agent Skill. It supports seven ecosystems: npm, crates (Rust), PyPI, RubyGems, Go, Packagist, and NuGet.

## Let your AI agent install it (copy & paste)

Already using an AI coding agent such as Claude Code, Codex, or Cursor? No setup needed on your side. Copy the prompt below and paste it straight into your agent. It will install mekiki, verify the installation, register the MCP server, and wire up automatic install blocking (the PreToolUse hook) for you.

```text
Install mekiki (https://github.com/sahenjp/mekiki) into this environment, as follows.

1. Install (stop at the first method that succeeds):
   a. cargo binstall mekiki
   b. If that fails: cargo install mekiki
   c. If that also fails: download the binary for this OS and architecture from
      https://github.com/sahenjp/mekiki/releases/latest and place it on the PATH
2. Run mekiki doctor and report any errors it finds.
3. Run mekiki setup --client claude-code and apply the printed MCP config snippet
   to your client configuration file (use --client codex for Codex, or
   --client cursor for Cursor).
4. Run mekiki setup --hook and apply the printed PreToolUse hook config as well.
   From then on, package install commands are checked before they run.
5. Finally run echo 'npm install lodahs' | mekiki hook and confirm that it is
   blocked with exit code 2, then report the result.
```

## When does it help?

**1. It automatically blocks fake packages the moment an AI tries to install them**

When an AI tries to run something like `npm install lodahs`, mekiki steps in first, judges the name to be a likely typosquat (a malicious look-alike of the popular `lodash`), and blocks the install:

```console
$ echo 'npm install lodahs' | mekiki hook
Blocked package installation:
- npm/lodahs: typosquatting_suspected
$ echo $?
2
```

Register it once with `mekiki setup --hook` and every install command is checked automatically from then on.

**2. It compares candidate libraries side by side with real data**

Instead of asking "which async library should I use in Rust?", you can see candidates lined up with real numbers: stars, license, latest release, download counts, and vulnerability counts, all fetched live from GitHub and the registries.

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
```

**3. It checks a whole project's dependencies at once**

Hand it a dependency file such as `Cargo.lock` or `package-lock.json` and it verifies every package listed in it. Wire it into CI and your dependency safety check runs itself.

```console
$ mekiki audit Cargo.lock
```

## Get started in 30 seconds

**Step 1: Install**

```sh
cargo install mekiki
```

To skip the build, grab a prebuilt binary:

```sh
cargo binstall mekiki
```

You can also download binaries for Linux, macOS, and Windows directly from [GitHub Releases](https://github.com/sahenjp/mekiki/releases/latest).

**Step 2: Try one command right now**

```console
$ echo 'npm install lodahs' | mekiki hook
Blocked package installation:
- npm/lodahs: typosquatting_suspected
$ echo $?
2
```

`lodahs` is a well-known typosquat: a malicious look-alike of `lodash` that has actually been registered on the registry. mekiki identified it as fake and blocked it with exit code 2. That is the core of what mekiki does.

**Step 3: Connect it to your AI agent**

Print the config snippet that registers mekiki as an MCP server in Claude Code, Codex, or Cursor:

```sh
mekiki setup --client claude-code
```

To also enable automatic blocking of installs:

```sh
mekiki setup --hook
```

Paste the printed snippet into your config file, and every install command gets checked from then on.

## Commands

| Command | What it does | Example |
|---|---|---|
| `hook` | Checks install commands and automatically blocks fake or nonexistent packages | `echo 'npm install lodahs' \| mekiki hook` |
| `verify` | Confirms in one shot that a package or repository is real and safe | `mekiki verify serde --ecosystem crates` |
| `audit` | Verifies every dependency in a dependency file at once | `mekiki audit Cargo.lock` |
| `compare` | Compares several libraries or repositories in a table | `mekiki compare tokio-rs/tokio BurntSushi/rust-csv` |
| `discover` | Searches for OSS candidates that fit your needs | `mekiki discover "Rust async HTTP client"` |
| `inspect` | Looks inside a repository without cloning it | `mekiki inspect tokio-rs/tokio` |
| `alternatives` | Finds maintained replacements for stale libraries | `mekiki alternatives BurntSushi/rust-csv --language Rust` |
| `update` | Checks for a newer release and self-updates (SHA-256 verified) | `mekiki update --check` |

Actual output of `mekiki compare`:

```console
$ mekiki compare tokio-rs/tokio BurntSushi/rust-csv
# OSS comparison (profile: production-safe, privacy: Standard)

| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |
|---|---|---:|---:|---|---|---:|---:|---:|---:|---|
| 1 | tokio-rs/tokio | 92.2 | 33943 | MIT | tokio-1.54.1 | 1298.3M | - | 0 | 6.9 | - |
| 2 | BurntSushi/rust-csv | 75.5 | 1968 | Unlicense | 1.4.0 | 312.9M | - | 0 | 3.2 | - |
```

Every command returns JSON with `--json`, and `mekiki doctor` diagnoses your environment and connectivity. Use `mekiki update --check` to see whether a newer release is available and `mekiki update --yes` to self-update (the downloaded binary is verified against its SHA-256 checksum before it is applied).

## Built-in safety

- **Never sends your secrets out.** Outbound queries are capped at 200 characters, and anything containing API keys, tokens, local file paths, email addresses, or private IPs is blocked from being sent.
- **Never sends your code or local file contents.** Only package names and search terms leave your machine.
- **Never clones or runs untrusted repositories.** Every check is a read-only query against package registries and GitHub.
- **Blocks fake packages automatically.** Both typo look-alikes of popular packages (typosquatting) and invented names that do not exist (slopsquatting) are blocked before installation. Rogue custom-registry overrides are detected too.
- **Talks only to a fixed allowlist.** Redirects are disabled, and fetched text is stripped of and quarantined against prompt injection before use.

The full threat model and residual limits are documented in [SECURITY.md](SECURITY.md).

## Advanced and contributing

- **GitHub authentication**: set `GITHUB_TOKEN` or `GH_TOKEN`, or run `gh auth login`. With credentials, mekiki fetches more metadata over GraphQL; without them it falls back to unauthenticated REST (60 requests per hour).
- **HTTP daemon**: `mekiki serve --host 127.0.0.1 --port 18790 --idle-timeout 1800` runs a persistent daemon serving `/mcp` and `/healthz`, protected by a Bearer token (mode 0600).
- **Self-hosted search (optional)**: point `MEKIKI_SEARCH_URL` at a SearXNG-compatible instance to reinforce discovery even further. Without it, `discover` still runs at full strength: it searches GitHub, the official registries (crates.io, npm, and RubyGems), and Hacker News in parallel, with no extra setup required.
- **MCP server**: `mekiki mcp` starts the MCP server over stdio.
- **Agent Skill**: drop `skills/mekiki` into your harness's skills directory to load the built-in selection workflow guide.

To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md). For an LLM-friendly project index see [llms.txt](llms.txt), and for contributor and coding-agent guidelines see [AGENTS.md](AGENTS.md). For internals see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and for the JSON output contract see [docs/SCHEMA.md](docs/SCHEMA.md).

## Credits

Original concept by StudioYebisu.

## License

MIT. See [LICENSE](LICENSE) for details.
