# Architecture

This document describes what each module in the `mekiki` codebase does, how data flows from a user query to a verified recommendation, and where to extend. Paths refer to files under `src/` unless noted. Behavior descriptions match the code as of `0.3.0`. The machine-readable output contract for every command and MCP tool is specified in [SCHEMA.md](SCHEMA.md).

## Overview

`mekiki` is a single Rust binary with three surfaces that all share one core:

- a CLI (`src/cli.rs`)
- an MCP server over stdio (`src/mcp/stdio.rs`)
- a hardened localhost HTTP daemon (`src/mcp/http.rs`)

plus a zero-dependency Python bridge (`skills/mekiki/scripts/mekiki_bridge.py`) for harnesses that have no MCP client. Every surface funnels into the same `Engine` (`src/engine/`), so validation, caching, and security policy behave identically regardless of entrypoint.

```
            CLI (clap)            MCP stdio (JSON-RPC)
                 |                          |
                 v                          v
   src/cli.rs ----------+--------> src/mcp/mod.rs
                        |                  |
                        v                  v
                  src/engine/ (Engine)
                    /       |        |      \
                   v        v        v       v
           clients/github  registries.rs  depsdev.rs   hn.rs   rustxng.rs
                   \        |        /       |        /
                    v       v       v        v       v
                 src/security/* (DLP, sanitization, safe HTTP)
                              |
                              v
                     src/cache.rs (SQLite)
                              |
                              v
                  src/scoring.rs + src/verify.rs + src/audit.rs + src/report.rs
```

## Entrypoints

### CLI (`src/cli.rs`, `src/main.rs`)

`main.rs` is a four-line tokio shim into `mekiki::cli::run()`. The CLI parses global flags (`--privacy`, `--policy`, `--search-url`, `--json`) and subcommands:

| Command | Purpose |
| --- | --- |
| `mcp` | Run the stdio MCP server |
| `serve` | Run the localhost daemon (default port 18790, idle timeout 1800 s, host 127.0.0.1) |
| `discover` | Scored multi-source search |
| `alternatives` | Maintained replacements for a target |
| `compare` | Side-by-side repository comparison, `--html` writes a report |
| `report` | Comparison straight to an HTML file |
| `inspect` | Deep read-only look at one repository |
| `verify` | Anti-slopsquatting gate for a package or repository |
| `audit` | Verify every direct dependency in a manifest file, optional SARIF 2.1.0 output |
| `setup` | Print ready-to-paste MCP client snippets |
| `cache stats\|clear` | Local cache management |
| `doctor` | Environment and connectivity diagnostics |

Configuration comes from environment variables in `RuntimeConfig::from_env` (`src/config.rs`): `MEKIKI_PRIVACY` (strict, self-hosted, standard, offline), `MEKIKI_POLICY` (policy TOML override, default embedded `config/default_policy.toml`), `MEKIKI_SEARCH_URL` / `RUSTXNG_URL` / `SEARXNG_URL` (optional self-hosted search), `MEKIKI_CACHE` (cache location), and `MEKIKI_ALLOW_UNAUTH_GITHUB`.

### MCP stdio (`src/mcp/stdio.rs`)

Line-delimited JSON-RPC 2.0 on stdin/stdout. A dedicated reader thread feeds an async channel; a dedicated writer thread serializes responses and explicitly flushes stdout after every line, keeping protocol traffic clean of diagnostics (those go to stderr only). `src/mcp/mod.rs` implements `initialize`, `ping`, `tools/list`, and `tools/call` for six tools:

- `oss_discover` - scored discovery across GitHub, HN, and optional self-hosted web search
- `oss_compare` - compare 1 to 8 repositories
- `oss_inspect` - non-clone inspection of one repository
- `oss_verify` - final anti-slopsquatting and fact-verification gate
- `oss_alternatives` - maintained replacements for a legacy or bloated target
- `oss_audit` - batch verification of every direct dependency in a manifest; the manifest text is passed inline because the MCP surface never reads filesystem paths

Every tool accepts an optional per-call `privacy` argument. The server ranks profiles (standard 0, self-hosted 1, strict 2, offline 3) and refuses any call that would relax the configured profile; tightening creates a scoped `Engine` view over the same cache. Errors and tool results pass through `scrub_secrets` before leaving the process.

### HTTP daemon (`src/mcp/http.rs`)

An axum server that reuses the same JSON-RPC handler over HTTP. Hardening is layered:

- binds to `127.0.0.1` by default
- checks the `Host` header against an allowlist
- rejects every browser `Origin`
- requires a per-install Bearer token, generated as 32 random bytes and stored at `dirs::config_dir()/mekiki/daemon.token` (Linux `~/.config/mekiki/daemon.token`, macOS `~/Library/Application Support/mekiki/daemon.token`, Windows `%APPDATA%\mekiki\daemon.token`), mode `0600` on Unix, symlinked token files refused, path overridable with `MEKIKI_TOKEN_FILE`
- exits after `--idle-timeout` of inactivity

### Python bridge (`skills/mekiki/scripts/mekiki_bridge.py`)

A standard-library-only script for harnesses without MCP. It reads the daemon token from the same platform paths, probes `MEKIKI_DAEMON_URL` (default `http://127.0.0.1:18790`, localhost enforced unless `MEKIKI_ALLOW_REMOTE_DAEMON=1`), and calls the daemon. If the daemon is unhealthy, it falls back to invoking the `mekiki` binary directly (found via `MEKIKI_BIN` or standard lookup), mirroring all five subcommands plus `compare --html`. Transport failures are reported as unverified evidence rather than swallowed.

## The Engine (`src/engine/`)

The engine is a module directory: `mod.rs` defines `Engine` (a `RuntimeConfig` plus an `Arc<Cache>`) and ecosystem inference, `discover.rs` implements `discover` and `alternatives`, `compare.rs` implements `compare` and the Markdown summary, and `verify.rs` implements `verify`, `inspect`, `audit`, and `doctor`. All user input is validated through the DLP layer before any network activity.

### `discover` (`src/engine/discover.rs`)

1. Validates the query (`validate_query`) and optional language against the DLP policy; clamps `limit` to 1..30 (default 10) and computes an upstream fetch size of `min(limit * 2, 100)`.
2. Runs GitHub repo search, HN search, and self-hosted web search in parallel with `tokio::join!`. Failures in optional sources become warnings, not errors.
3. Unless offline, backfills `RepoDetails` for slugs extracted from web and HN hits, skipping archived and fork repositories.
4. Deduplicates by slug, scores each candidate with `score_repo` against the chosen profile, sorts by total score, truncates to the limit.
5. Returns candidates, raw HN mentions, raw web hits, and warnings, so callers can keep evidence attached to conclusions.

### `compare` (`src/engine/compare.rs`)

Accepts 1 to 8 strict `owner/repo` slugs. Fetches all repositories with `batch_compare_repos`, then for each one spawns a task that infers the ecosystem and package name from repository manifests, fetches deps.dev signals and registry metadata in parallel, scores the pair, and emits a `CompareItem` in stable input order. The result is sorted by score and includes a Markdown summary table (`compare_markdown`).

### `alternatives` (`src/engine/discover.rs`)

Takes a repository slug or a descriptive name. If the target is a slug, it fetches the target summary first, derives one or more search queries from the target's language and description (with a filler-word vocabulary), and runs the same parallel discovery pipeline as `discover` while filtering out archived repositories, forks, and the target itself. `limit` clamps to 1..20 (default 8). Returns derived queries, the target summary, candidates, and mentions.

### `inspect` (`src/engine/verify.rs`)

Validates the slug, an optional issue topic query, and up to 20 repository-relative file paths (each validated by `validate_repo_file_path` plus DLP). Offline mode rejects the call. `inspect_repo` returns the file tree, requested file contents, keyword-filtered issues, releases, detected manifests, an install-hook flag, and a prompt-injection flag. It never clones or builds the repository.

### `verify` (`src/engine/verify.rs`)

The final gate. Input is a package name or `owner/repo` slug plus an ecosystem hint (`github`, `crates`, `npm`, `pypi`, `rubygems`, `go`, or `auto`):

1. Classifies the target as repository or package, resolves an optional explicit `repo` cross-check.
2. Fetches repo details when a repository is known; infers the ecosystem from the primary language when the hint is `auto`.
3. When the target is a package with no known ecosystem, probes crates, npm, PyPI, and RubyGems in parallel and picks the registry where the package exists.
4. When only a registry entry is known, resolves the repository from the registry's `repo_url` backlink, then fetches details and deps.dev signals for that repository.
5. Hands everything to `evaluate_verification` in `src/verify.rs` (below).

### `audit`

The engine workflow lives in `src/engine/verify.rs`; manifest parsing and the report types live in `src/audit.rs`. The input is one dependency manifest: on the CLI a local file path (`Cargo.toml`, `package.json`, `requirements.txt`, `pyproject.toml`, `Gemfile`, `go.mod`, `composer.json`, and .NET project files); over MCP (`oss_audit`) the manifest text itself, because the MCP surface never reads filesystem paths.

1. Parses the manifest and extracts the direct dependencies (name plus version requirement where the format records one). Unreadable or unparsable manifests fail fast with a plain error, before any network activity.
2. Resolves each dependency to its registry ecosystem and runs the same evidence pipeline as `verify` (registry existence, typosquatting and slopsquatting checks, package status, CVEs, Scorecard, hooks), producing one `VerifyReport` per package.
3. Emits an `AuditReport`: per-package `PASS` / `WARN` / `FAIL` status, an overall status equal to the worst package, and a deduplicated union of risk flags. The JSON shape is specified in [SCHEMA.md](SCHEMA.md).
4. `mekiki audit <manifest> --sarif <path>` additionally renders the result as a SARIF 2.1.0 log (see Reports below) for CI code scanning.

### `doctor` (`src/engine/verify.rs`)

Reports the binary version, whether a GitHub token is present, the active privacy profile, cache entry counts, and whether the configured search URL answers `/readyz`. It is read-only and safe to run anywhere.

## Upstream clients (`src/clients/`)

All clients go through `SafeHttpClient` (`src/security/net.rs`), never a raw reqwest client. All fetched text passes through inbound sanitization (`clean`) before entering result structs, and cached payloads are secret-scrubbed. The GitHub client is split across `src/clients/github/`: `mod.rs` (types, language hints, manifest package-name inference), `graphql.rs` (GraphQL queries used when a token is available), `rest.rs` (search, batch comparison, and the unauthenticated fallback), and `inspect.rs` (`inspect_repo`).

| Client | Upstream | Role |
| --- | --- | --- |
| `github/` | api.github.com, raw.githubusercontent.com | Raw and "core" repo searches run in parallel; `batch_compare_repos` uses GraphQL when a token is available and falls back to unauthenticated REST (60 req/h) otherwise; `inspect_repo` fetches trees, files, issues, releases |
| `registries.rs` | crates.io, registry.npmjs.org, api.npmjs.org, pypi.org, rubygems.org, proxy.golang.org, repo.packagist.org, api.nuget.org | Registry existence, latest version, creation date, download counts, repo backlink, license, deprecated or yanked status, install hooks across crates, npm, PyPI, RubyGems, Go modules, PHP (Packagist), and .NET (NuGet); `normalize_ecosystem` also accepts go, packagist, nuget, and maven aliases |
| `depsdev.rs` | api.deps.dev | Transitive dependency count, OpenSSF Scorecard score and per-check scores, OSV advisory count and IDs, earliest publish date |
| `hn.rs` | hn.algolia.com | Community discussion signals, with filler-word filtering so marketing adjectives do not pollute queries |
| `rustxng.rs` | self-hosted SearXNG (opt-in) | Web search fallback that only activates when `MEKIKI_SEARCH_URL` is set and the privacy profile is `standard` or `self-hosted`; extracts repo slugs from hits; default engines `github,hackernews,reddit`, overridable via `MEKIKI_SEARCH_ENGINES` |

Repository slug parsing (`github_repo_slug` in `clients/mod.rs`) accepts `owner/repo`, `github:` shorthand, `git+https://` URLs, and `git@github.com:` SCP-style remotes, and rejects non-GitHub hosts.

## Cache (`src/cache.rs`)

A single SQLite database at `dirs::cache_dir()/mekiki/cache.db` (override with `MEKIKI_CACHE`), opened in WAL mode with a 5 s busy timeout. One table, `entries`, stores `key`, `namespace`, `payload`, `etag`, `created_at`, `expires_at`.

- Keys that look like slugs are stored verbatim; everything else is SHA-256 hashed, so the cache never stores a query verbatim.
- Reads distinguish `get_fresh` (respects `expires_at`) from `get_stale` (any entry), which lets conditional requests reuse stored bodies.
- `put` scrubs secrets from the payload before writing, so a token that leaked into a response body never lands on disk.
- `get_etag` supports conditional revalidation: clients store ETags alongside payloads and send `If-None-Match` on the next fetch through `SafeHttpClient::get_text_conditional`, which returns `NotModified` for 304 responses and `Modified` with the fresh body and new ETag otherwise.
- TTLs are namespace-specific and set by each client (search results live shorter than registry metadata). `touch` extends an entry, `clear` wipes the table, `stats` reports total and fresh counts.

## Security boundary

Five layers wrap every request. The first four are enforced in code paths shared by all entrypoints; the fifth is deployment policy.

```
   untrusted input (query, args)
              |
   [1] Outbound DLP (security/dlp.rs)
       - validate_query / validate_safe_arg (max 200 chars, policy-driven)
       - blocks secrets, tokens, local paths, emails, private IPs,
         high-entropy strings
       - strict owner/repo slug + file path validation
              |
   [2] Network boundary (security/net.rs)
       - hardcoded host allowlist, redirects disabled
       - 4 MiB response cap, 5 s connect / 15 s total timeouts
       - GitHub auth header scoped to api.github.com
              |
   [3] Inbound sanitization (security/sanitize.rs)
       - strips HTML comments, script/style blocks, zero-width and
         bidi controls, Unicode Tag Block (U+E0000..U+E007F),
         Markdown image beacons
       - flags override-like text -> prompt_injection_suspected
              |
   [4] Read-only core (engine/, cache.rs)
       - no shell, no package install, no arbitrary file IO
       - scrub_secrets on every outbound report, log, and cache write
              |
   [5] Daemon + privacy profiles (mcp/http.rs, config.rs)
       - 127.0.0.1 bind, Host allowlist, Origin rejection
       - Bearer token file (0600), idle shutdown
       - strict / self-hosted / standard / offline modes
              |
        verified evidence out
```

Privacy profiles stack: `offline` allows no network at all, `strict` disables optional sources, `self-hosted` routes web search through a private instance, and `standard` enables everything configured. The MCP layer refuses per-call overrides that would relax the configured profile.

## Scoring (`src/scoring.rs`)

`score_repo` produces a `ScoredCandidate` with a per-dimension `ScoreBreakdown` and risk flags. Five dimensions:

- **maintenance**: recency of pushes and releases, staleness thresholds from policy (`stale_days_warn`, with a maturity override by stars)
- **adoption**: stars, forks, downloads, and HN traction
- **community**: open vs closed issue ratios, merged PR counts
- **readiness**: releases, license presence and clarity, install-hook signals
- **fit**: query-to-repo relevance, gated so irrelevant matches cannot win on popularity alone

Weights come from `config/default_policy.toml` per profile: `production-safe` (default), `fast-modern`, and `minimal-deps`. Copyleft licenses are flagged against `copyleft_spdx`.

## Verification pipeline (`src/verify.rs`)

`evaluate_verification` turns collected evidence into a list of named `VerifyCheck` entries, each `PASS`, `WARN`, or `FAIL`, plus risk flags and a summary line. The overall report status is the worst check. Checks include:

- registry existence and identity for the resolved ecosystem
- repository backlink: does the registry entry point back to the repository, and does the repository manifest name match
- typosquatting: the requested package name is compared against popular package names in the same registry, and a close non-exact match raises a warning or failure so look-alike names are rejected before installation
- slopsquatting: package age vs download count against `slopsquat_max_age_days` / `slopsquat_min_downloads`
- package status: deprecated or yanked
- known vulnerabilities: OSV advisory count and IDs from deps.dev
- OpenSSF Scorecard against `min_scorecard_warn` (default 6.0)
- license presence and copyleft flags
- install hooks present in the repository
- prompt-injection suspicion on inspected text

A production recommendation requires `PASS`; every `WARN` must be explained; `FAIL` rejects the candidate. The engine never fabricates counts, dates, licenses, or CVE status; missing evidence produces a warning, not an invented value.

## Reports (`src/report.rs`, `src/audit.rs`)

`compare_markdown` renders a compact evidence table (stars, license, release, downloads, transitive deps, CVEs, scorecard). `render_compare_html` / `write_compare_html` produce a self-contained HTML file with escaped untrusted text, suitable for sharing without a server. `mekiki audit --sarif` renders an `AuditReport` as a SARIF 2.1.0 log for CI code scanning: `FAIL` checks map to `error`, `WARN` checks to `warning`, and `PASS` checks are omitted; the full mapping is part of the output contract in [SCHEMA.md](SCHEMA.md).

## Adding a new ecosystem or registry

1. **Allowlist the host** in `HOSTS` in `src/security/net.rs`. Without this, requests fail closed.
2. **Add a registry parser** in `src/clients/registries.rs`: extend `normalize_ecosystem`, write a response parser that fills `RegistryInfo`, and dispatch it from `lookup`. Mirror the existing parsers' defensive parsing: missing fields become `None`, never a panic.
3. **Cover the mapping** in `src/clients/depsdev.rs` (`system_name`) if deps.dev supports the ecosystem.
4. **Wire inference** in `src/engine/mod.rs` (`infer_ecosystem`, `normalize_verify_ecosystem`) and the `oss_verify` ecosystem enum in `src/mcp/mod.rs` and the CLI flag help.
5. **Tests**: add recorded-response parsing tests in `tests/core_tests.rs` and engine-level tests in `tests/engine_tests.rs`. CI has no network mocking; tests must not depend on live services.
6. **Docs**: update both READMEs, the `oss_verify` tool description, the skill guide, and this file.

Invariants for any new code path: every new network call goes through `SafeHttpClient`; every new user-supplied string is validated with the DLP helpers; every new untrusted response is sanitized with `clean`; every new cache write relies on `put` so secret scrubbing stays automatic.
