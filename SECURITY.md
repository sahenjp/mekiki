# Security model

`mekiki` is a read-only OSS discovery and verification tool. Its controls are defense in depth and do not make untrusted text safe to execute.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2026.12.x | Yes       |
| Older releases | No    |

Versions follow CalVer (`YYYY.M.PATCH`, for example `2026.12.4`). Security fixes are released for the latest `2026.12.x` release only; older releases receive no backports.

## Seven layers

1. **Outbound DLP** blocks secrets, tokens, local paths, emails, and private IPs. Queries are limited to 200 characters. Repository slugs require strict `owner/repo` validation. Requests use a hardcoded host allowlist, disable redirects, and scope GitHub authentication to `api.github.com`.
2. **Inbound prompt-injection sanitization** (`src/security/prompt_guard.rs` and `src/security/sanitize.rs`) scans raw untrusted text before stripping obfuscation layers, so hidden directives inside HTML comments, CSS-hidden HTML blocks, ANSI/OSC escapes, Unicode Tag Block smuggling (`U+E0000..U+E007F`), bidi controls, homoglyphs/fullwidth ASCII, and Base64 blobs are detected and reported as structured findings (EN and JP rules). HTML comments, `script`/`style`/`iframe`/`object`/`embed`/`svg`/`template`/`noscript`/`form` blocks, hidden HTML elements, ANSI escapes, invisible Unicode, and Markdown image beacons (plus dangerous `javascript:`/`data:`/`vbscript:` reference links) are stripped, and override-like text is quarantined with `prompt_injection_suspected`.
3. **Agent skill supply-chain scanning** (`src/skill_scan.rs`) inspects `SKILL.md` frontmatter (with elevated severity for always-loaded descriptions), helper scripts (`.py`, `.sh`, `.js`, `.ts`, `.ps1`, `.rb`, `.pl`), unexpected dotfiles/binaries, offline install-command typosquatting, and deterministic SHA-256 pinning digests without executing code. `mekiki scan-skill <path>` refuses symlinks and enforces file count, depth, and byte caps; the MCP tool `oss_scan_skill` accepts inline content only and makes zero network or filesystem calls.
4. **Strict read-only operation** permits no arbitrary file reads or writes, shell execution, or automatic package installation. Tokens are never written to caches, logs, or reports.
5. **Localhost daemon hardening** binds to `127.0.0.1`, checks the `Host` header against an allowlist, rejects every browser `Origin`, uses a per-install Bearer token with `0600` permissions, and exits after `--idle-timeout`.
6. **Privacy profiles** provide `strict`, `self-hosted`, `standard`, and `offline` modes.
7. **Formal verification of core invariants** (`formal/MekikiProofs/`) machine-checks the properties the security controls rely on: that privacy profiles form a total order and a per-call override can only tighten, that the severity lattice never lets a report look better than its worst check, and that the GRIM consistency predicate is sound. See [Formal verification of core invariants](#formal-verification-of-core-invariants).

## Allowlisted hosts

There is one allowlist, in `HOSTS` in `src/security/net.rs`. Every outbound request must match an entry; anything else fails closed. The list is grouped by purpose.

| Purpose | Hosts |
| --- | --- |
| Source code | `api.github.com`, `raw.githubusercontent.com` |
| Registries | `crates.io`, `registry.npmjs.org`, `api.npmjs.org`, `pypi.org`, `rubygems.org`, `proxy.golang.org`, `repo.packagist.org`, `api.nuget.org`, `hackage.haskell.org`, `search.maven.org`, `hex.pm`, `pub.dev` |
| Dependency and score signals | `api.deps.dev`, `api.osv.dev` |
| Community | `hn.algolia.com` |
| Scholarly literature and trials | `api.crossref.org`, `api.openalex.org`, `export.arxiv.org`, `www.ebi.ac.uk`, `clinicaltrials.gov` |
| AI artifacts | `huggingface.co` |

The scholarly, advisory, and registry entries (`hackage.haskell.org`, `search.maven.org`, `hex.pm`, `pub.dev`, `api.crossref.org`, `api.openalex.org`, `export.arxiv.org`, `www.ebi.ac.uk`, `clinicaltrials.gov`, `huggingface.co`, `api.osv.dev`) exist so that paper verification, model verification, advisory verification, and the four additional ecosystems need no exception mechanism. They are first-class allowlist entries, subject to the same DLP, sanitization, response caps, and timeouts as `api.github.com`. Adding a host is a code change that requires review; there is no runtime or configuration path that extends the list.

## Self-hosted companion origins (opt-in)

Two optional self-hosted services, RustXNG (metasearch) and RustCrawl (extraction), can be reached through `SafeHttpClient`. Both are strictly opt-in and both fail closed.

- `MEKIKI_SEARCH_URL` or `RUSTXNG_URL` enables a search origin. `SEARXNG_URL` is a backwards-compatible alias.
- `MEKIKI_CRAWL_URL` or `RUSTCRAWL_URL` enables an extraction origin.

The rules are enforced in the client, not in documentation:

- An unset variable means the origin does not exist for that process. Nothing is contacted, and no public fallback instance is used when the local service is down; an unreachable companion becomes a `warnings` entry.
- Only loopback hosts are accepted. A public host, a non-HTTP scheme, or a URL carrying embedded credentials is rejected rather than normalized.
- The privacy profile gates the variables. `strict` and `offline` never use either origin, even when configured; `self-hosted` and `standard` do. A per-call MCP `privacy` argument can only tighten the configured profile, so no caller can re-enable a companion the profile disabled.
- These origins are additive, not a relaxation: they do not permit any other host, and request bodies still pass the DLP check.
- Neither URL is an MCP tool argument. A remote caller cannot redirect search or extraction traffic.
- Extracted Markdown and search snippets are untrusted text and pass through the same inbound sanitizer as any other upstream body, with extraction output capped so a single response cannot dominate a report or a cache entry.

Configuration and verification steps are in [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md).

## Offline artifact scrutiny

`mekiki scrutinize` and the MCP tool `oss_scrutinize_artifact` examine quantitative artifacts (stats blocks, XLSX workbooks, PDFs, code, LLM output) by recomputing what they report. The analysis is deterministic and offline.

- Over MCP the tool sets `openWorldHint: false` and accepts inline content (`artifact_content`) or a URL (`artifact_url`). It never reads a filesystem path, so the read-only surface gains no local file capability. On the CLI, path input is ordinary process behavior and refuses symlinks.
- A URL is admitted only if it already passes the outbound allowlist and the active privacy profile. The extractor cannot widen either.
- Decompression is bounded. PDF stream expansion, archive members, and worksheet expansion all carry size and count caps, so a crafted document cannot be used to exhaust memory or CPU. When a cap applies the report records it rather than silently truncating.
- Every artifact is digested with SHA-256 over the exact bytes examined, and that digest is the SARIF `partialFingerprints.artifact` value, so a finding stays pinned to the bytes that produced it.
- A scrutiny profile may narrow the findings but never hides that it did: suppressed rules are counted in the report, and a suppressed high-severity finding cannot produce `Pass`.
- No forensic family makes a network call, consumes wall-clock time, or depends on hash iteration order, so the same bytes always produce the same report.
- Extracted instructions inside LLM output are reported as findings. They are never followed.

## Formal verification of core invariants

`formal/MekikiProofs/` is a zero-dependency Lean 4 project that machine-checks the invariants the Rust implementation relies on but cannot express in its type system. It is checked with `lake build` and is not part of the crate build, so it adds no dependency to the shipped binary.

| Module | Invariant |
| --- | --- |
| `PrivacyLattice.lean` | Privacy profiles form a total order and a per-call override can only move toward more privacy, never less |
| `VerifyLattice.lean` | `Pass < Warn < Fail` is a total order and the report status is the least upper bound of its checks |
| `GrimSoundness.lean` | The GRIM consistency predicate is sound, which is what licenses reporting a mismatch as an inconsistency rather than a guess |
| `ClosureAndBounds.lean` | Bounds and closure of the score and risk aggregates, including 0..100 saturation |

The proofs document the reasoning; the Rust code remains the executable authority. They are a cross-check, not a replacement for the tests that run against the real binary.

## TLS trust roots

All HTTPS requests use rustls with both the built-in WebPKI root set and the operating system's native certificate store (`SSL_CERT_FILE` is respected on Unix). A custom CA bundle can be pinned with `--ca-bundle` or `MEKIKI_CA_BUNDLE`, pointing at a PEM file (capped at 2 MiB; empty or invalid bundles are rejected) that is added as additional root certificates for every outbound client, including `mekiki update` downloads. This is a local configuration knob only: it is never exposed as an MCP tool argument, so the read-only MCP surface gains no filesystem or trust-store capability.

## Hook trusted registries and local policy

`mekiki hook` blocks registry overrides (`custom_registry_override`, including `--index-url`, `--extra-index-url`, `--find-links` / `-f`, and `PIP_FIND_LINKS`) by default. Users can override default policy settings or carve out narrowly scoped registry exceptions through a partial or complete TOML overlay loaded from `--policy <path>`, `MEKIKI_POLICY=<path>`, or, when neither is set, the per-user config file (`~/.config/mekiki/policy.toml` on Linux, `~/Library/Application Support/mekiki/policy.toml` on macOS, or `%APPDATA%\mekiki\policy.toml` on Windows) if present. Specified keys merge onto the embedded `config/default_policy.toml` (with arrays replacing defaults) and unknown fields are rejected. Auto-loaded user policy files refuse symlinks, non-regular files, and files over 256 KiB, and `mekiki` never auto-loads a policy file from the current working directory.

Each `[[hook.trusted_registries]]` entry has an `ecosystem`, an `https://` `url_prefix` without user information, and a non-empty `packages` array. URL matching requires the same host and port and is path-boundary aware. An override is allowed only when every override URL is registered and every extracted target package is listed. Unregistered origins, unlisted packages, missing targets, persistent registry poisoning (`pip config set` or `npm config set`), and config-file flags such as `--userconfig` or `--globalconfig` stay blocked. The exception relaxes only the registry-override verdict; typosquat, registry-existence, and remote-URL install checks still run. The policy file is a local configuration knob only and is never exposed as an MCP tool argument, so no remote caller can widen the hook's trust set. For Python `-r` / `--requirement` installs, `mekiki hook` inspects regular requirement files up to 2 MiB (nested `-r` up to depth 4, refusing symlinks) and blocks embedded remote URLs or registry overrides while scrubbing any URL userinfo credentials from block messages.

## GitHub authentication and daemon token

GitHub authentication can use `GITHUB_TOKEN` or `GH_TOKEN`, or the active credentials from `gh auth login`. Without credentials, mekiki falls back to unauthenticated REST requests, limited to 60 requests per hour. GraphQL is unavailable in that fallback, so returned metadata is reduced and rate-limit failures are more likely.

The daemon stores its token at `~/.config/mekiki/daemon.token` on Linux and other Unix systems, at `~/Library/Application Support/mekiki/daemon.token` on macOS, or at `%APPDATA%\mekiki\daemon.token` on Windows. Set `MEKIKI_TOKEN_FILE` to choose a different file. Keep the file readable only by the account running the daemon.

## Self-update and agent-facing surfaces

`mekiki update` is CLI-only. `--check` reports the latest available release and `--yes` downloads and applies it, but only after the downloaded binary is verified against the release's SHA-256 checksum. There is no update path over MCP, so no remote caller can ever trigger a binary replacement.

The MCP server sends `instructions` on `initialize` and marks all eleven tools with read-only `annotations` (`readOnlyHint`) in `tools/list`, so agent harnesses can enforce least privilege. The tools that accept inline content and never fetch on the caller's behalf (`oss_audit`, `oss_scan_skill`, `oss_scrutinize_artifact`, `oss_verify_paper`, `oss_verify_model`, `oss_verify_advisory`) additionally set `openWorldHint: false`. Verification reports carry a `recommended_action` field that is a total function of the status (`install`, `review_warnings`, or `reject`). It is advisory text for the calling agent; mekiki never acts on it itself.

`discover` and `oss_discover` search GitHub, the official registry search endpoints, and Hacker News in parallel. Registry search traffic is subject to the same host allowlist, DLP, and sanitization controls as every other request. An optional self-hosted search backend (`MEKIKI_SEARCH_URL`) adds web, community, and academic results but is never required. The Python bridge supports the `audit` subcommand in both daemon and CLI fallback modes, inheriting the same token and localhost rules.

## Residual limits

The host agent or harness still controls tools such as Bash. A novel natural-language prompt injection can influence an agent unless the harness requires approval and uses read-only subagents for untrusted evidence. Review tool permissions and the final report before acting on it.

On macOS, an unsigned binary may be blocked by Gatekeeper. Use a trusted Homebrew package or build locally from the public source and review the checksum and source before execution.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Private Vulnerability Reporting at https://github.com/sahenjp/mekiki/security/advisories/new. Include reproduction steps and the affected version. Do not include credentials or private data in a report.

Expect an acknowledgment within a few days. Once a fix is released, credit is given to reporters who want it.
