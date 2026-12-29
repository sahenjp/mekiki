# Security model

`mekiki` is a read-only OSS discovery and verification tool. Its controls are defense in depth and do not make untrusted text safe to execute.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2026.12.x | Yes       |
| Older releases | No    |

Versions follow CalVer (`YYYY.M.PATCH`, for example `2026.12.4`). Security fixes are released for the latest `2026.12.x` release only; older releases receive no backports.

## Seven layers

1. **Outbound DLP** blocks secrets, tokens, local paths, emails, and private IPs. The default query limit is 200 characters. Policy can set it to 1 through 8,192. Repository slugs require strict `owner/repo` validation. Public API requests use a hardcoded host allowlist, disable redirects and scope GitHub authentication to `api.github.com`.
2. **Inbound prompt-injection sanitization** (`src/security/prompt_guard.rs` and `src/security/sanitize.rs`) scans raw untrusted text before stripping obfuscation layers, so hidden directives inside HTML comments, CSS-hidden HTML blocks, ANSI/OSC escapes, Unicode Tag Block smuggling (`U+E0000..U+E007F`), bidi controls, homoglyphs/fullwidth ASCII, and Base64 blobs are detected and reported as structured findings (EN and JP rules). HTML comments, `script`/`style`/`iframe`/`object`/`embed`/`svg`/`template`/`noscript`/`form` blocks, hidden HTML elements, ANSI escapes, invisible Unicode, and Markdown image beacons (plus dangerous `javascript:`/`data:`/`vbscript:` reference links) are stripped, and override-like text is quarantined with `prompt_injection_suspected`.
3. **Agent skill supply-chain scanning** (`src/skill_scan.rs`) inspects `SKILL.md` frontmatter (with elevated severity for always-loaded descriptions), helper scripts (`.py`, `.sh`, `.js`, `.ts`, `.ps1`, `.rb`, `.pl`), unexpected dotfiles/binaries, offline install-command typosquatting, and deterministic SHA-256 pinning digests without executing code. `mekiki scan-skill <path>` refuses symlinks and enforces file count, depth, and byte caps; the MCP tool `oss_scan_skill` accepts inline content only and makes zero network or filesystem calls.
4. **Read-only tools** cannot execute a shell or install packages. The local cache hashes keys and scrubs payloads. On Unix the managed `mekiki` cache directory uses `0700` and database files use `0600`. SQLite opens the database with `SQLITE_OPEN_NOFOLLOW`. Existing custom parent directories keep their permissions.
5. **Localhost daemon hardening** binds to `127.0.0.1`, checks the `Host` header against an allowlist, rejects every browser `Origin`, and exits after `--idle-timeout`. The `/mcp` endpoint requires a per-install Bearer token (mode `0600` on Unix) and limits requests to 1 MiB and batches to 32 items. The `/healthz` probe requires no token.
6. **Privacy profiles** include `strict`, `self-hosted`, `standard` and `offline`. Unset or blank `MEKIKI_PRIVACY` selects `standard`. An unknown nonblank or non-UTF-8 value fails configuration.
7. **Formal verification of core invariants** (`formal/MekikiProofs/`) machine-checks the properties the security controls rely on: that privacy profiles form a total order and a per-call override can only tighten, that the severity lattice never lets a report look better than its worst check, and that the GRIM consistency predicate is sound. See [Formal verification of core invariants](#formal-verification-of-core-invariants).

## Allowlisted hosts

For direct public API calls, `SafeHttpClient` requires HTTPS on port 443 and a host in `HOSTS` in `src/security/net.rs`. It disables redirects and caps responses at 4 MiB. Configured companion origins and CLI release downloads have separate rules below.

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

- Without a configured origin, the companion is disabled. The CLI also accepts `--search-url` and `--crawl-url`. Unreachable companions have no public fallback instance.
- The scheme, loopback host and effective port must match a configured HTTP(S) origin. Credentials in the URL are rejected. A separate client uses `.no_proxy()` to bypass system proxies and disables redirects.
- The privacy profile gates the variables. `strict` and `offline` never use either origin, even when configured; `self-hosted` and `standard` do. A per-call MCP `privacy` argument can only tighten the configured profile, so no caller can re-enable a companion the profile disabled.
- The companion receives the search terms or target URL. RustCrawl resolves hostnames and controls its own egress. Configure its DNS and network restrictions accordingly.
- Neither URL is an MCP tool argument. A remote caller cannot redirect search or extraction traffic.
- Extracted Markdown and search snippets are untrusted text and pass through the same inbound sanitizer as any other upstream body, with extraction output capped so a single response cannot dominate a report or a cache entry.

Configuration and verification steps are in [docs/RUSTXNG_RUSTCRAWL.md](docs/RUSTXNG_RUSTCRAWL.md).

## Artifact scrutiny

`oss_scrutinize_artifact` is offline (`openWorldHint: false`). It accepts inline `content` up to 700 KiB, including the encoded bytes for `kind` values `image_base64`, `pdf_base64` and `xlsx_base64`. Labels cannot specify paths. The tool neither fetches URLs nor executes embedded instructions.

The CLI reads regular files up to 16 MiB and refuses symlinks. Generic directory scans run offline. Imozuru topic directories can trigger identifier lookups unless privacy is `offline`. CLI URL scrutiny (`mekiki scrutinize https://example.org/article`) forwards a screened public HTTP(S) target to the configured RustCrawl service. Screening applies outbound DLP and rejects credentials, `localhost`, names ending in `.localhost` or `.internal`, and private or loopback IP literals. Only the extracted text is scrutinized. The CLI can also read a local GENCODE transcript FASTA for one JATS article.

### Resource limits

- Generic directory traversal selects up to 2,000 files through depth 6. Review `files_skipped` for coverage gaps.
- PDF parsing limits nesting to 64, objects to 100,000, decoded content to 32 MiB and rectangle coverage tests to 5 million. An encrypted PDF can leave content unexamined.
- Raster analysis requires sides of 48 to 20,000 pixels and at most 16,777,216 pixels. PDF extraction considers up to 200 images per document. Comparison uses at most 400 figures per batch and limits keypoints and candidate regions.
- JATS tables have a 16 MiB shared grid budget, at most 5,000 rows and 200 columns per table, and spans capped at 100. Reagent collection limits context to 16 MiB and 20,000 rows. GENCODE limits individual lines and sequences to 64 MiB each.
- XLSX limits include 4,096 archive entries, 16 MiB of expanded archive data and a 50:1 compression ratio for entries larger than 4 KiB. Pairwise numeric comparisons cover up to 256 columns.

These bounds limit individual operations. Check parsing errors, incomplete-analysis findings and skips before relying on a report. SARIF uses `partialFingerprints["mekikiForensic/v1"]` to hash finding details and their origin. The [schema](docs/SCHEMA.md) specifies the inputs for artifacts, directory files and Imozuru quote mismatches.

### Scrutiny profiles

`general` retains all findings. `paper` suppresses only `secret_exposure`. `supply-chain` keeps prompt injection, exposed secrets, selected PDF active content and hidden text, encrypted PDF warnings, incomplete or truncated JATS checks and missing XLSX worksheet findings. This filter applies after analysis. It can omit scientific and resource-limit findings.

`suppressed_findings` counts dropped entries by rule ID and is omitted when empty. The score is recomputed from retained findings. A previous `Warn` or `Fail` verdict, or suppression of any finding at `Low` or above, sets a floor of `Warn` even when no findings remain. The CLI severity threshold checks retained findings. An Imozuru quote mismatch independently triggers exit 2.

## Formal verification of core invariants

`formal/MekikiProofs/` is a zero-dependency Lean 4 project that machine-checks the invariants the Rust implementation relies on but cannot express in its type system. It is checked with `lake build` and is not part of the crate build, so it adds no dependency to the shipped binary.

| Module | Invariant |
| --- | --- |
| `PrivacyLattice.lean` | Total privacy order and monotonic tightening. The effective profile cannot relax either input |
| `VerifyLattice.lean` | Total order `Pass < Warn < Fail`, worst status as join, and a profile floor of `Warn` for suppressed high severity while preserving a retained `Fail` |
| `GrimSoundness.lean` | Soundness and completeness of GRIM for integer totals under the modeled rounding bounds |
| `ClosureAndBounds.lean` | Fixed-`k` percentage closure, ordered signed intervals for nonnegative half-widths, monotone natural-number clamping at 100, and Hamming distance symmetry and zero self-distance |

These are proofs about Lean models. Floating-point weighted scoring, GRIMMER, the full closure heuristics and figure reuse are covered by Rust tests and remain outside the Lean proofs.

## TLS trust roots

All HTTPS requests use rustls with both the built-in WebPKI root set and the operating system's native certificate store (`SSL_CERT_FILE` is respected on Unix). A custom CA bundle can be added with `--ca-bundle` or `MEKIKI_CA_BUNDLE`, pointing at a PEM file (capped at 2 MiB; empty or invalid bundles are rejected) that is added as additional root certificates for every outbound client, including `mekiki update` downloads. This is a local configuration knob only: it is never exposed as an MCP tool argument, so the read-only MCP surface gains no filesystem or trust-store capability.

## Hook trusted registries and local policy

`mekiki hook` blocks registry overrides (`custom_registry_override`, including `--index-url`, `--extra-index-url`, `--find-links` / `-f`, and `PIP_FIND_LINKS`) by default. Users can override default policy settings or carve out narrowly scoped registry exceptions through a partial or complete TOML overlay loaded from `--policy <path>`, `MEKIKI_POLICY=<path>`, or, when neither is set, the per-user config file (`~/.config/mekiki/policy.toml` on Linux, `~/Library/Application Support/mekiki/policy.toml` on macOS, or `%APPDATA%\mekiki\policy.toml` on Windows) if present. Specified keys merge onto the embedded `config/default_policy.toml` (with arrays replacing defaults) and unknown fields are rejected. Auto-loaded user policy files refuse symlinks, non-regular files, and files over 256 KiB, and `mekiki` never auto-loads a policy file from the current working directory.

Each `[[hook.trusted_registries]]` entry has an `ecosystem`, an `https://` `url_prefix` without user information, and a non-empty `packages` array. URL matching requires the same host and port and is path-boundary aware. An override is allowed only when every override URL is registered and every extracted target package is listed. Unregistered origins, unlisted packages, missing targets, persistent registry poisoning (`pip config set` or `npm config set`), and config-file flags such as `--userconfig` or `--globalconfig` stay blocked. The exception relaxes only the registry-override verdict; typosquat, registry-existence, and remote-URL install checks still run. The policy file is a local configuration knob only and is never exposed as an MCP tool argument, so no remote caller can widen the hook's trust set. For Python `-r` / `--requirement` installs, `mekiki hook` inspects regular requirement files up to 2 MiB (nested `-r` up to depth 4, refusing symlinks) and blocks embedded remote URLs or registry overrides while scrubbing any URL userinfo credentials from block messages.

## GitHub authentication and daemon token

GitHub authentication can use `GITHUB_TOKEN` or `GH_TOKEN`, or the active credentials from `gh auth login`. Without credentials, mekiki falls back to unauthenticated REST requests, limited to 60 requests per hour. GraphQL is unavailable in that fallback, so returned metadata is reduced and rate-limit failures are more likely.

The daemon stores its token at `~/.config/mekiki/daemon.token` on Linux and other Unix systems, at `~/Library/Application Support/mekiki/daemon.token` on macOS, or at `%APPDATA%\mekiki\daemon.token` on Windows. Set `MEKIKI_TOKEN_FILE` to choose a different file. Keep the file readable only by the account running the daemon.

## Self-update and agent-facing surfaces

`mekiki update` is CLI-only. Release metadata uses `SafeHttpClient`. For `--yes`, a dedicated HTTPS-only client downloads the archive and `SHA256SUMS.txt` from GitHub. It rejects redirects once the previous URL count reaches five and restricts destinations to `github.com`, `objects.githubusercontent.com` and `release-assets.githubusercontent.com`. Downloads are capped at 32 MiB each. The archive SHA-256 must match the published entry before extraction. The tar stream has a 64 MiB decompression budget. Only a verified update can replace the executable. MCP cannot initiate an update.

The MCP server sends workflow `instructions` on `initialize`. All eleven tools set `readOnlyHint: true`. Only `oss_scan_skill` and `oss_scrutinize_artifact` set `openWorldHint: false`. The other tools can contact upstreams, including registry checks during inline audits. A verification report's `recommended_action` is advisory.

`discover` and `oss_discover` search GitHub, the official registry search endpoints, and Hacker News in parallel. Registry search traffic is subject to the same host allowlist, DLP, and sanitization controls as every other request. An optional self-hosted search backend (`MEKIKI_SEARCH_URL`) adds web, community, and academic results but is never required. The Python bridge sends daemon requests without proxies or redirects. It accepts only local daemon hosts unless `MEKIKI_ALLOW_REMOTE_DAEMON=1` is set. It runs `audit` and `scrutinize` through the CLI so paths stay local.

## Residual limits

The host agent or harness still controls tools such as Bash. A novel natural-language prompt injection can influence an agent unless the harness requires approval and uses read-only subagents for untrusted evidence. Review tool permissions and the final report before acting on it.

On macOS, an unsigned binary may be blocked by Gatekeeper. Use a trusted Homebrew package or build locally from the public source and review the checksum and source before execution.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Private Vulnerability Reporting at https://github.com/sahenjp/mekiki/security/advisories/new. Include reproduction steps and the affected version. Do not include credentials or private data in a report.

Expect an acknowledgment within a few days. Once a fix is released, credit is given to reporters who want it.
