# Architecture

This document describes what each module in the `mekiki` codebase does, how data flows from a user query to a verified recommendation, and where to extend. Paths refer to files under `src/` unless noted. Behavior descriptions match the current `main` branch. The machine-readable output contract for every command and MCP tool is specified in [SCHEMA.md](SCHEMA.md). Releases are versioned with CalVer (`YYYY.M.PATCH`, for example `2026.12.4`), while the JSON output contract keeps its own independent SemVer and additive, non-breaking compatibility policy (see [SCHEMA.md](SCHEMA.md)).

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
           clients/github  registries.rs  depsdev.rs   hn.rs
           clients/scholar.rs  clients/huggingface.rs  clients/osv.rs
           clients/rustxng.rs  clients/rustcrawl.rs
                   \        |        /       |        /
                    v       v       v        v       v
                 src/security/* (DLP, sanitization, safe HTTP)
                              |
                              v
                     src/cache.rs (SQLite)
                              |
                              v
      src/scoring.rs + src/verify.rs + src/audit.rs + src/report.rs
                              |
                              v
                  src/forensics/* + src/kernels.rs
```

Two properties hold across the whole diagram. Every arrow into `src/security/*` is mandatory: there is no path from an engine workflow to a socket that skips the allowlist, DLP, and sanitizer. And `src/kernels.rs` is a leaf: it accelerates byte classification and moment computation, and every accelerated routine has a pure-Rust twin that produces bit-identical output, so no result depends on which backend ran.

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
| `verify` | Anti-slopsquatting gate for a package or repository, `--pkg-version` pins a release, `--genre` selects the target class |
| `audit` | Verify every dependency in a manifest or lockfile, optional SARIF 2.1.0 output |
| `paper` | Verify a paper as a citable object: identity, retraction, errata, expression of concern, linked clinical trials |
| `scrutinize` | Offline forensic scrutiny of a stats block, spreadsheet, PDF, code file, or LLM output |
| `model` | Verify a HuggingFace model or dataset: pickle risk, `trust_remote_code`, linked paper retraction |
| `advisory` | Verify a CVE, GHSA, or OSV advisory identifier directly |
| `hook` | Pre-install gate: parse a shell command or a Claude Code `PreToolUse` payload, verify extracted package names, deny with exit code 2 |
| `setup` | Print ready-to-paste MCP client snippets, a `PreToolUse` hook snippet via `--hook`, and the companion stack configuration via `--stack` |
| `cache stats\|clear` | Local cache management |
| `update` | CLI-only self-update: `--check` reports the latest release, `--yes` applies it after verifying the published SHA-256 checksum (`src/update.rs`) |
| `doctor` | Environment and connectivity diagnostics |

Configuration comes from environment variables in `RuntimeConfig::from_env` (`src/config.rs`): `MEKIKI_PRIVACY` (strict, self-hosted, standard, offline), `MEKIKI_POLICY` (policy TOML overlay, merged onto the embedded `config/default_policy.toml`), `MEKIKI_SEARCH_URL` / `RUSTXNG_URL` / `SEARXNG_URL` (optional self-hosted metasearch), `MEKIKI_CRAWL_URL` / `RUSTCRAWL_URL` (optional self-hosted extractor), `MEKIKI_SEARCH_ENGINES` (engine selection for the search backend), `MEKIKI_CA_BUNDLE` (custom TLS roots), `MEKIKI_CACHE` (cache location), and `MEKIKI_ALLOW_UNAUTH_GITHUB`. Both companion URLs are accepted only for loopback hosts and only under the `standard` or `self-hosted` privacy profile; see [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md).

### MCP stdio (`src/mcp/stdio.rs`)

Line-delimited JSON-RPC 2.0 on stdin/stdout. A dedicated reader thread feeds an async channel; a dedicated writer thread serializes responses and explicitly flushes stdout after every line, keeping protocol traffic clean of diagnostics (those go to stderr only). The reader enforces a 1 MiB cap per JSON-RPC line and rejects oversized lines instead of buffering them. `src/mcp/mod.rs` implements `initialize`, `ping`, `tools/list`, and `tools/call` for eleven tools:

- `oss_discover` - scored discovery across GitHub, the official registry search endpoints, HN, and optional self-hosted web and academic search
- `oss_compare` - compare 1 to 8 repositories
- `oss_inspect` - non-clone inspection of one repository
- `oss_verify` - final anti-slopsquatting and fact-verification gate
- `oss_alternatives` - maintained replacements for a legacy or bloated target
- `oss_audit` - batch verification of dependencies supplied either as inline manifest text (`manifest_type` plus `manifest_content`) or as an inline `packages` list of `{ecosystem, package}` pairs; the MCP surface never reads filesystem paths
- `oss_scan_skill` - offline static scan of inline AI agent skill content (`skill_content` or `files`) for prompt injection, smuggling, risky helper scripts, and typosquatted install commands; makes zero network or filesystem calls (`openWorldHint: false`)
- `oss_verify_paper` - paper and clinical-trial verification from structured scholarly metadata
- `oss_scrutinize_artifact` - deterministic offline forensic scrutiny of inline content, with no open-ended retrieval (`openWorldHint: false`)
- `oss_verify_model` - HuggingFace model and dataset verification
- `oss_verify_advisory` - direct CVE, GHSA, and OSV advisory verification

The server is AI-friendly by construction: `initialize` returns an `instructions` field describing the intended selection workflow, and every entry in `tools/list` carries an `annotations` block with the read-only hint set, so harnesses can enforce least privilege. Every tool is annotated `readOnlyHint: true`; the six tools that accept inline content and never fetch on the caller's behalf (`oss_audit`, `oss_scan_skill`, `oss_scrutinize_artifact`, `oss_verify_paper`, `oss_verify_model`, `oss_verify_advisory`) also set `openWorldHint: false`.

Every tool accepts an optional per-call `privacy` argument. The server ranks profiles (standard 0, self-hosted 1, strict 2, offline 3) and refuses any call that would relax the configured profile; tightening creates a scoped `Engine` view over the same cache. Errors and tool results pass through `scrub_secrets` before leaving the process.

### HTTP daemon (`src/mcp/http.rs`)

An axum server that reuses the same JSON-RPC handler over HTTP. Hardening is layered:

- binds to `127.0.0.1` by default
- checks the `Host` header against an allowlist
- rejects every browser `Origin`
- requires a per-install Bearer token, generated as 32 random bytes and stored at `dirs::config_dir()/mekiki/daemon.token` (Linux `~/.config/mekiki/daemon.token`, macOS `~/Library/Application Support/mekiki/daemon.token`, Windows `%APPDATA%\mekiki\daemon.token`), mode `0600` on Unix, symlinked token files refused, path overridable with `MEKIKI_TOKEN_FILE`
- exits after `--idle-timeout` of inactivity

### Python bridge (`skills/mekiki/scripts/mekiki_bridge.py`)

A standard-library-only script for harnesses without MCP. It reads the daemon token from the same platform paths, probes `MEKIKI_DAEMON_URL` (default `http://127.0.0.1:18790`, localhost enforced unless `MEKIKI_ALLOW_REMOTE_DAEMON=1`), and calls the daemon. If the daemon is unhealthy, it falls back to invoking the `mekiki` binary directly (found via `MEKIKI_BIN` or standard lookup), mirroring all five subcommands plus `compare --html` and `audit`. Transport failures are reported as unverified evidence rather than swallowed.

### Pre-install hook (`src/hook.rs`)

`mekiki hook` is the CLI-only enforcement surface: a gate that sits between a coding agent and the shell. It reads the command from stdin, either as a raw shell command line or as the JSON document Claude Code pipes to a `PreToolUse` hook (the `tool_input.command` field is extracted when present), or from the `--command <command>` flag. A small tokenizer splits shell segments on newlines, `;`, `|`, and `&&`, then recognizes install commands for seven ecosystems: `npm install`, `npm i`, and `npm add`, plus the runners `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, and `npm exec`, whose arguments are treated as npm packages (npm); `pnpm add`, `pnpm i`, `yarn add`, `yarn global add`, `bun add`, and `bun i` (npm); `python -m pip install` and other `python3.x -m pip` forms, `uv pip install`, `uv add`, `poetry add`, `pipx install`, and `deno add` with npm specifiers (PyPI and npm per syntax); `uvx` (PyPI); `cargo add`, `cargo install`, and `cargo binstall` (crates); `gem install` and `bundle add` (RubyGems); `go get` and `go install` (Go); `composer require` (Packagist); and `dotnet add package` (NuGet). Version specifiers, scoped package suffixes, and value-taking flags are stripped so only real package names are extracted. Every extracted package name is checked against the typosquatting detector (`src/typosquat.rs`, below) and probed on its registry. The tokenizer also resolves shell indirection recursively: `$(...)` substitutions, backticks, `sh -c`, `eval`, `command`, `exec`, and `xargs` wrappers, and `{...}` / `(...)` groups are unwrapped so an install cannot hide inside them, and raw tokens such as `@https://...` URLs and `npm:` alias specifiers are checked as installs. Registry-poisoning commands (`npm config set` and `pip config set` writing a custom registry, with environment variables matched case-insensitively) are flagged as well.

The evaluation classifies each package verdict: severe findings (`typosquatting_suspected`, `target_missing`, `slopsquat_suspect`, `deprecated_or_yanked`, `known_vulnerabilities`) block, registry overrides and remote URL installs surface as the `custom_registry_override` and `unverified_remote_install` risk flags, and warning-grade findings block only under `--strict`.

- **Allow**: exit code 0.
- **Deny**: exit code 2 with a multi-line block message on stderr (`Blocked package installation:` followed by one `- <ecosystem>/<package>: <flags>` line per blocked package). With `--json`, stdout instead carries the `HookDecision` document specified in [SCHEMA.md](SCHEMA.md) and the exit code stays 2. With `--format claude-code`, stdout carries the `hookSpecificOutput` envelope with `hookEventName: "PreToolUse"` and `permissionDecision: "deny"` plus the block message in `permissionDecisionReason`, which Claude Code surfaces to the agent, and the process exits 0 because Claude Code reads the decision from the envelope.

The failure policy is explicit. By default the hook fails open, so an unreadable payload, a malformed hook JSON document, or a registry error cannot break an agent's normal workflow: it exits 0 and prints a plain-text warning on stderr. `--fail-closed` flips internal errors to a deny (exit 2, or the deny envelope under `--format claude-code`). `--strict` also denies on warning-grade signals, such as a close-name match that sits just under the deny threshold, not only on high-confidence blocks. The hook never executes the parsed command; it only reads it. `mekiki setup --hook` prints the ready-to-paste `PreToolUse` registration snippet for `~/.claude/settings.json`.

## The Engine (`src/engine/`)

The engine is a module directory: `mod.rs` defines `Engine` (a `RuntimeConfig` plus an `Arc<Cache>`) and ecosystem inference, `discover.rs` implements `discover` and `alternatives`, `compare.rs` implements `compare` and the Markdown summary, `verify.rs` implements `verify`, `inspect`, `audit`, `paper`, `model`, `advisory`, and `doctor`, and `scrutinize.rs` implements artifact scrutiny and URL extraction. All user input is validated through the DLP layer before any network activity.

### `discover` (`src/engine/discover.rs`)

1. Validates the query (`validate_query`) and optional language against the DLP policy; clamps `limit` to 1..30 (default 10) and computes an upstream fetch size of `min(limit * 2, 100)`.
2. Runs GitHub repo search, official registry search (crates.io, npm, and RubyGems search endpoints), HN search, and self-hosted web search in parallel with `tokio::join!`. The registry search runs unconditionally, so discovery works standalone at full strength with no `MEKIKI_SEARCH_URL` configured; failures in optional sources become warnings, not errors.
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

The final gate. Input is a package name or `owner/repo` slug plus an ecosystem hint (one of the 15 keys in [SCHEMA.md](SCHEMA.md#ecosystem-keys), or `auto`). `--pkg-version` pins the evidence to a specific release. `--genre` selects which pipeline runs: `auto` (the default, inferred from the target), `oss` for packages and repositories, `paper`, `model`, `dataset`, or `advisory`. `--ecosystem`, `--repo`, and `--pkg-version` are rejected unless the genre is `oss`, so a flag cannot be silently ignored:

1. Classifies the target as repository or package, resolves an optional explicit `repo` cross-check.
2. Fetches repo details when a repository is known; infers the ecosystem from the primary language and manifests when the hint is `auto`.
3. When the target is a package with no known ecosystem, probes the registries in parallel and picks the one where the package exists.
4. When only a registry entry is known, resolves the repository from the registry's `repo_url` backlink, then fetches details and deps.dev signals for that repository.
5. Hands everything to `evaluate_verification` in `src/verify.rs` (below).

### `audit`

The engine workflow lives in `src/engine/verify.rs`; manifest parsing and the report types live in `src/audit.rs`. The input is one dependency manifest or lockfile out of the 25 supported formats. On the CLI that is a local file path; over MCP (`oss_audit`) it is the manifest text itself plus an optional `manifest_type` argument, because the MCP surface never reads filesystem paths. The full format table is in [SCHEMA.md](SCHEMA.md#audit-manifest-and-lockfile-formats); the formats cover `crates`, `npm`, `pypi`, `packagist`, `rubygems`, `go`, `hackage`, `maven`, `hex`, `pub`, `vcpkg`, `conan`, `opam`, and repository-only `github` dependencies resolved from vendored URLs.

1. Parses the manifest and extracts the dependencies (name plus version requirement where the format records one). Unreadable or unparsable manifests fail fast with a plain error, before any network activity. Lockfile parsing also lives in `src/audit.rs`: `Cargo.lock` contributes every `[[package]]` name, resolving renamed dependencies and workspace/target-scoped entries to their canonical crates.io names; `package-lock.json` contributes every entry under `packages` (falling back to the `dependencies` map in lockfileVersion 1); and `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `composer.json` / `composer.lock`, `Gemfile.lock`, `requirements.txt`, `cabal.project.freeze`, `*.cabal`, `pom.xml`, `mix.exs`, `mix.lock`, `pubspec.yaml`, `pubspec.lock`, `vcpkg.json`, `conanfile.txt`, and `build.zig.zon` are parsed with format-appropriate extraction, requirements line by line with the same specifier stripping as `pyproject.toml` dependencies, ignoring comments and blanks. `pyproject.toml` parsing covers both `[project.dependencies]` and the legacy `[tool.poetry.dependencies]` table. `build.zig.zon` resolves each vendored `.url` to its `owner/repo` slug and reports it under the `github` ecosystem, because that is where those dependencies actually live and can be verified. Names are deduplicated per (ecosystem, package) pair, in file order.
2. Resolves each dependency to its registry ecosystem and runs the same evidence pipeline as `verify` (registry existence, typosquatting and slopsquatting checks, package status, CVEs, Scorecard, hooks), producing one `VerifyReport` per package. Names containing `/` are routed to the registries that use path-shaped names (Packagist `vendor/package`, Go module paths) instead of being rejected. When a target carries an explicit version, registry and deps.dev evidence is resolved for that version (version-pinned verification).
3. Emits an `AuditReport`: per-package `Pass` / `Warn` / `Fail` status, `total` / `passed` / `warned` / `failed` counts, a `truncated_count` reporting how many packages remained unverified when the cap hit, and one full `VerifyReport` per audited package in `results`. The JSON shape is specified in [SCHEMA.md](SCHEMA.md).
4. Because a lockfile can hold hundreds of transitive entries, the audit is capped: `--limit` on the CLI accepts 1 to 200 (default 50), and the `limit` argument on `oss_audit` accepts 1 to 100 (default 50 for manifest audits, `min(packages.len(), 100)` for an inline `packages` audit). Packages are verified in file order.
5. `mekiki audit <manifest> --sarif <path>` additionally renders the result as a SARIF 2.1.0 log (see Reports below) for CI code scanning.

### `scrutinize` (`src/engine/scrutinize.rs`)

Artifact scrutiny is the only workflow whose conclusions are recomputed rather than looked up. The engine classifies the artifact, hands raw bytes to the right forensic family in `src/forensics/`, and assembles an `ArtifactScrutinyReport`.

1. Classifies the input as `stats`, `spreadsheet`, `pdf`, `code`, or `llm`, either from an explicit `artifact_kind` or from content and extension.
2. Computes a SHA-256 digest over the exact bytes scrutinized, so a finding can be pinned and re-checked later without re-fetching anything.
3. Runs the matching forensic family, collecting `ForensicFinding` entries with a stable `rule_id`, a `category`, a severity, a `location`, structured `evidence`, and a `remediation`.
4. Recovers identifiers (`dois`, `arxiv_ids`, `nct_ids`, `pmids`, `cve_ids`, `ghsa_ids`, `github_slugs`) so a caller can chain into `paper`, `advisory`, or `verify` without re-parsing the artifact.
5. Derives `verdict` from the worst finding severity, `risk_score` as a saturated 0..100 aggregate, and `recommended_action` as a total function of the verdict.

URL input is delegated to `src/clients/rustcrawl.rs`, which is the only path that turns a URL into text. Extraction output is capped; when the cap applies the report says so (`truncated: true`) instead of pretending the artifact ended there. When no crawl endpoint is configured, a URL input degrades to a warning and the report states that extraction was unavailable. Nothing is invented to fill the gap.

### `doctor` (`src/engine/verify.rs`)

Reports the binary version, whether a GitHub token is present, the active privacy profile, cache entry counts, whether the configured search endpoint answers `/readyz`, whether the configured crawl endpoint answers its readiness probe, and the active compute backend (`kernel_backend`). It is read-only and safe to run anywhere. The three fields added in contract 1.4.0 (`crawl_url_configured`, `crawl_url_ready`, `kernel_backend`) are documented in [SCHEMA.md](SCHEMA.md#doctor).

### Self-update (`src/update.rs`)

`mekiki update` is the only write-capable command, and it is CLI-only: no MCP tool can trigger it. `--check` queries the latest GitHub release and prints the comparison against the running version. `--yes` downloads the release archive for the current platform, verifies the binary against the SHA-256 checksum published in the release's `SHA256SUMS.txt`, and only then replaces the installed binary. A checksum mismatch aborts the update without touching the existing installation.

## Forensics (`src/forensics/`)

Deterministic, offline analysis. No family makes a network call, and none of them depends on wall-clock time, floating-point ordering, or hash-map iteration order, so the same bytes always produce the same report.

| Module | Family | What it does |
| --- | --- | --- |
| `stats.rs` | `statistics` | Recomputes reported descriptive statistics from the reported ingredients and compares against the printed values: granularity-based integer consistency (GRIM), its dispersion-aware variant (GRIMMER), and recomputed test statistics (statcheck-style). A mismatch indicates the numbers as printed cannot all be true |
| `closure.rs` | `statistics` | Checks reported ratios, AUCs, I2, and F1 against the intervals or components printed next to them, treating each value as the range its rounding allows |
| `spreadsheet.rs` | `spreadsheet` | Parses XLSX workbooks, enumerates sheets and cell ranges, recomputes declared aggregates, and flags hidden sheets, formula and cached-value disagreements, and embedded external references |
| `pdf.rs` | `pdf` | Structural inspection of PDF bytes: object streams, incremental updates, embedded files, and actions, plus a content scan that tracks graphics state to find hidden text, covered text, and reused plot lines and feeds the extracted text to the statistics checks, and extraction caps that bound decompression so a crafted document cannot exhaust memory |
| `code_llm.rs` | `code`, `llm` | Recovers verifiable identifiers from code and generated text, and applies the prompt guard to LLM output so injected directives are reported as findings rather than followed |

Every family shares `ForensicFinding` and `ForensicSeverity` (`info`, `low`, `medium`, `high`, `critical`) from `src/forensics/mod.rs`, which keeps SARIF rendering and severity-to-verdict mapping in one place.

## Compute kernels (`src/kernels.rs`, `native/`)

`src/kernels.rs` is an optional acceleration layer with three tiers: a C11 implementation in `native/mekiki_kernels.c` (compiled by `build.rs` when a C toolchain is present), an inline-ASM/SIMD dispatch path chosen at startup from CPU feature detection (`avx2` on x86_64, `neon` on aarch64), and a pure-Rust fallback. `active_backend()` reports which tier is live, and that value is surfaced as `DoctorReport.kernel_backend`.

The kernels cover byte classification (`ByteClasses`: NUL, ESC, control, non-ASCII) and vector moments (`VecMoments`: length, mean, sample variance, standard deviation, min, max). These are the hot loops behind artifact scanning. The contract is bit-exactness: every accelerated routine must produce output identical to the Rust fallback for every input, including NaN and empty-vector cases, so a build without a C compiler is not a degraded build. A backend mismatch is a bug, not a configuration difference.

## Formal verification (`formal/MekikiProofs/`)

A zero-dependency Lean 4 project that states and proves the invariants the Rust code relies on but cannot express in its type system. It has no mathlib dependency, so it builds from a clean toolchain without a package download.

| Module | What it proves |
| --- | --- |
| `PrivacyLattice.lean` | The privacy profiles form a total order (`Standard < SelfHosted < Strict < Offline`), and a per-call override can only move up that order, never down |
| `VerifyLattice.lean` | The `Pass < Warn < Fail` severity order is a total order, and the report-level status is the least upper bound of its checks, so a report can never be better than its worst check |
| `GrimSoundness.lean` | The GRIM consistency predicate is sound: a set of values it accepts is realizable at the declared granularity, which is what licenses a mismatch to be reported as an inconsistency |
| `ClosureAndBounds.lean` | Bounds and closure properties for the score and risk aggregates, including the saturation behavior of the 0..100 risk score |

The proofs document the reasoning; the Rust implementation remains the executable authority. They are checked with `lake build` in `formal/MekikiProofs/` and are not part of the crate build.

## Upstream clients (`src/clients/`)

All clients go through `SafeHttpClient` (`src/security/net.rs`), never a raw reqwest client. All fetched text passes through inbound sanitization (`clean`) before entering result structs, and cached payloads are secret-scrubbed. The GitHub client is split across `src/clients/github/`: `mod.rs` (types, language hints, manifest package-name inference), `graphql.rs` (GraphQL queries used when a token is available), `rest.rs` (search, batch comparison, and the unauthenticated fallback), and `inspect.rs` (`inspect_repo`).

| Client | Upstream | Role |
| --- | --- | --- |
| `github/` | api.github.com, raw.githubusercontent.com | Raw and "core" repo searches run in parallel; `batch_compare_repos` uses GraphQL when a token is available and falls back to unauthenticated REST (60 req/h) otherwise; `inspect_repo` fetches trees, files, issues, releases |
| `registries.rs` | crates.io, registry.npmjs.org, api.npmjs.org, pypi.org, rubygems.org, proxy.golang.org, repo.packagist.org, api.nuget.org, hackage.haskell.org, search.maven.org, hex.pm, pub.dev plus the Conan, vcpkg, and opam repositories | Registry existence, latest version, creation date, download counts, repo backlink, license, deprecated or yanked status, and install hooks across all 15 ecosystems. The crates.io, npm, and RubyGems search endpoints also feed `discover` with standalone registry search. `normalize_ecosystem` accepts the 15 canonical keys plus common aliases |
| `depsdev.rs` | api.deps.dev | Transitive dependency count, OpenSSF Scorecard score and per-check scores, OSV advisory count and IDs, earliest publish date |
| `hn.rs` | hn.algolia.com | Community discussion signals, with filler-word filtering so marketing adjectives do not pollute queries |
| `rustxng.rs` | self-hosted RustXNG or SearXNG (opt-in) | Web, community, and academic search that only activates when `MEKIKI_SEARCH_URL` is set and the privacy profile is `standard` or `self-hosted`; extracts repo slugs from hits; engine set from `MEKIKI_SEARCH_ENGINES`, defaulting to `github,hackernews,reddit`, with `arxiv`, `openalex`, `crossref`, and `pubmed` available for literature questions |
| `rustcrawl.rs` | self-hosted RustCrawl (opt-in) | Adaptive extraction of a public URL, paper landing page, or PDF into sanitized Markdown for `scrutinize` and `paper --url`; activates only when `MEKIKI_CRAWL_URL` is set, only for loopback hosts under a permissive privacy profile, and caps its response so an extraction cannot dominate a report or a cache entry |
| `scholar.rs` | api.crossref.org, api.openalex.org, export.arxiv.org, www.ebi.ac.uk, clinicaltrials.gov | Paper resolution and metadata (DOI, arXiv, PubMed), venue and license, citation counts, retraction, errata, expression-of-concern and withdrawal notices, and linked clinical trial records |
| `huggingface.rs` | huggingface.co | Model and dataset metadata, gating, license, pipeline tag, declared arXiv IDs, and file-level weight inventory: `safetensors`/`gguf` presence, unsafe pickle files (`.bin`, `.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`), and custom code files that execute under `trust_remote_code` |
| `osv.rs` | api.osv.dev | Direct advisory lookup by CVE, GHSA, or OSV identifier: aliases, published and modified dates, withdrawal state, severity vectors, affected packages, and fixed versions |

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

`evaluate_verification` turns collected evidence into a list of named `VerifyCheck` entries, each `Pass`, `Warn`, or `Fail`, plus risk flags and a summary line. The overall report status is the worst check. Each `VerifyReport` also carries a `recommended_action` string (specified in [SCHEMA.md](SCHEMA.md)): an advisory next step for a calling agent, derived from the worst status and risk flags (block the install, review the warnings, or proceed). It is advisory text for the caller; mekiki never acts on it. Checks include:

- registry existence and identity for the resolved ecosystem
- repository backlink: does the registry entry point back to the repository, and does the repository manifest name match
- typosquatting: the requested package name is compared against a curated popular-package dictionary for the same registry (`src/typosquat.rs`, below), and a close non-exact match raises a warning or failure so look-alike names are rejected before installation
- slopsquatting: package age vs download count against `slopsquat_max_age_days` / `slopsquat_min_downloads`
- package status: deprecated or yanked
- known vulnerabilities: OSV advisory count and IDs from deps.dev
- OpenSSF Scorecard against `min_scorecard_warn` (default 6.0)
- license presence and copyleft flags
- install hooks present in the repository
- prompt-injection suspicion on inspected text

A production recommendation requires `Pass`; every `Warn` must be explained; `Fail` rejects the candidate. The engine never fabricates counts, dates, licenses, or CVE status; missing evidence produces a warning, not an invented value.

## Typosquatting detection (`src/typosquat.rs`)

The look-alike check used by `verify`, `audit`, and `hook` lives in `src/typosquat.rs`. It pairs curated dictionaries of popular package names per ecosystem (npm, crates, PyPI, RubyGems, Go, Packagist, NuGet) with three comparisons:

- normalization: both names are lowercased and separator variants (`-`, `_`, `.`) are folded, so `ReACT-router` and `react_router` compare equal;
- OSA (Optimal String Alignment, the restricted Damerau-Levenshtein) distance with adjacent transposition cost 1, under a length-scaled threshold (1 for short names, 2 for names of 7 characters or more), so one- and two-edit look-alikes and single transpositions of popular packages are caught;
- separatorless and reversed-hyphen-part matching, so separator-only variants and swapped compound names are caught even when the edit distance sits at the threshold boundary.

Two further look-alike classes are checked alongside the distance metrics: combosquatting (a popular name embedded inside a longer compound name) and Unicode homoglyphs (look-alike characters, for example Cyrillic letters inside a Latin-looking name), both flagged before installation. An exact match against the popular name never trips the check, and names shorter than 4 characters are skipped to keep the false-positive rate low. The dictionaries are embedded in the binary, so the check needs no network access and runs well inside `hook`'s latency budget. Registry probes add the second half of the gate: a name that clears the dictionary but does not exist on its registry is reported as a separate reason.

## Reports (`src/report.rs`, `src/audit.rs`)

`compare_markdown` renders a compact evidence table (stars, license, release, downloads, transitive deps, CVEs, scorecard). `render_compare_html` / `write_compare_html` produce a self-contained HTML file with escaped untrusted text, suitable for sharing without a server. `mekiki audit --sarif` renders an `AuditReport` as a SARIF 2.1.0 log for CI code scanning: exactly one result per package whose worst check is `WARN` or `FAIL` (`Warn` maps to `warning`, `Fail` to `error`, `Pass` packages are omitted), with `ruleId` set to `mekiki/<worst check>`, `partialFingerprints.package` set to `<ecosystem>/<target>`, and `artifactLocation.uri` set to `report.source`. `mekiki scrutinize --sarif` renders an `ArtifactScrutinyReport` in the same way, with `ruleId` set to `mekiki/forensics/<rule>`, severity mapped from the finding severity, and `partialFingerprints.artifact` set to the report's `sha256`, so a finding stays attached to the exact bytes that produced it. Both full mappings are part of the output contract in [SCHEMA.md](SCHEMA.md).

## Adding a new ecosystem or registry

1. **Allowlist the host** in `HOSTS` in `src/security/net.rs`. Without this, requests fail closed.
2. **Add a registry parser** in `src/clients/registries.rs`: extend `normalize_ecosystem`, write a response parser that fills `RegistryInfo`, and dispatch it from `lookup`. Mirror the existing parsers' defensive parsing: missing fields become `None`, never a panic.
3. **Cover the mapping** in `src/clients/depsdev.rs` (`system_name`) if deps.dev supports the ecosystem.
4. **Wire inference** in `src/engine/mod.rs` (`infer_ecosystem`, `normalize_verify_ecosystem`) and the `oss_verify` ecosystem enum in `src/mcp/mod.rs` and the CLI flag help.
5. **Tests**: add recorded-response parsing tests in `tests/core_tests.rs` and engine-level tests in `tests/engine_tests.rs`. CI has no network mocking; tests must not depend on live services.
6. **Docs**: update both READMEs, the `oss_verify` tool description, the skill guide, and this file.

Invariants for any new code path: every new network call goes through `SafeHttpClient`; every new user-supplied string is validated with the DLP helpers; every new untrusted response is sanitized with `clean`; every new cache write relies on `put` so secret scrubbing stays automatic.
