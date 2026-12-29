# JSON output contract (v1.6.0)

This document is the stability contract for machine-readable output produced by `mekiki`: CLI `--json` output and the JSON returned by the MCP tools `oss_discover`, `oss_compare`, `oss_inspect`, `oss_verify`, `oss_alternatives`, `oss_audit`, `oss_scan_skill`, `oss_verify_paper`, `oss_scrutinize_artifact`, `oss_verify_model`, and `oss_verify_advisory`. Consumers should be able to build against this document without reading the source.

The contract has its own version, independent of the crate version. Current contract version: **1.6.0** (additive, non-breaking over 1.5.0). Version 1.6.0 adds offline native binary (`binary` / `binary_base64`: ELF, PE, Mach-O, WebAssembly) and local ML model artifact (`model` / `model_base64`: Pickle, PyTorch ZIP, Safetensors, GGUF) scrutiny kinds, including corpus directory support. Version 1.5.0 covers scrutiny profiles, `suppressed_findings`, optional `reagents_checked` and `formulas_checked` counters, JATS and raster inputs, and the generic directory `CorpusReport`. Version 1.4.0 added four tool documents (`paper` / `oss_verify_paper`, `scrutinize` / `oss_scrutinize_artifact`, `model` / `oss_verify_model`, `advisory` / `oss_verify_advisory`), three additive `DoctorReport` fields, and the widened ecosystem and manifest coverage described below. The compatibility policy is defined in [Compatibility policy](#compatibility-policy).

The `mekiki` release itself is versioned with CalVer (`YYYY.M.PATCH`, for example `2026.12.4`). That is independent of this contract version: the contract keeps its own SemVer and continues to follow the additive, non-breaking discipline defined in [Compatibility policy](#compatibility-policy).

## Transport

### CLI

Report commands with `--json` normally print one JSON document on stdout. Diagnostics go to stderr. A completed report can accompany a nonzero exit code. See the command-specific rules below, including the silent allow paths for `hook`.

CLI output with report files:

- `mekiki compare --html <path> --json`: the JSON document is the standard `CompareResult`; the HTML path is reported on stderr only.
- `mekiki report <repos> --out <path> --json`: the JSON document is the standard `CompareResult` plus one extra string field, `report_path`, holding the written HTML path.
- `mekiki audit <manifest> --sarif <path> --json` writes SARIF separately and prints the standard `AuditReport`.

### MCP

Tools are called through `tools/call` and return the same documents as the CLI. A successful call returns:

```json
{
  "content": [{ "type": "text", "text": "<pretty-printed document>" }],
  "structuredContent": { "...": "the document itself" },
  "isError": false
}
```

A failed call returns `"isError": true` with a plain-text, secret-scrubbed message and no document. Error text is not part of this contract and may change between versions.

The `initialize` response includes workflow `instructions`. All eleven entries in `tools/list` advertise `readOnlyHint: true`. Only the two local-only tools, `oss_scan_skill` and `oss_scrutinize_artifact`, set `openWorldHint: false`. The other nine may contact upstreams. These annotations describe tools, not report fields.

## Conventions

- Object keys are `snake_case`.
- Fields are present unless marked optional. Fields marked **nullable** hold JSON `null` when the value is unknown; they are never omitted.
- Fields marked **optional** may be absent entirely in some contexts (only CLI additions and forward-compatible additions).
- Dates are RFC 3339 UTC strings when known, `null` when not.
- Numbers are never fabricated. Unknown counts, dates, licenses, and CVE statuses appear as `null` (`number | null` for nullable numeric fields such as `closed_issues`, `merged_prs`, `points`, and `num_comments` when unavailable from upstream REST/HN responses) or in `warnings`, never as zero or empty placeholders.
- Untrusted upstream text (READMEs, issues, release notes, search snippets) is sanitized before it enters any document, and `prompt_injection_suspected` flags appear alongside the content that triggered them.
- Every MCP tool accepts an optional per-call `privacy` argument (`strict`, `self-hosted`, `standard`, `offline`), which may only tighten the configured profile.

## Common types

### VerifyStatus

Used by `VerifyReport.status`, `VerifyCheck.status`, and `BlockedPackage.status`:

| Value | Meaning |
|---|---|
| `Pass` | Check passed |
| `Warn` | Passed with reservations; must be explained before production use |
| `Fail` | Rejected; do not use in production |

Severity is ordered `Pass` < `Warn` < `Fail`. A report-level status is always the worst status among its checks or packages.

### `recommended_action`

`recommended_action` is derived from `status` alone, with no other field influencing it. The `Warn` and `Fail` values are global; the `Pass` value names the affirmative action that applies to that document family.

| `status` | `VerifyReport` | `PaperVerifyReport` | `ModelVerifyReport` | `AdvisoryVerifyReport` | `ArtifactScrutinyReport` | `ScanSkillReport` |
|---|---|---|---|---|---|---|
| `Pass` | `install` | `cite_or_use` | `use` | `reference` | `accept` | `allow` |
| `Warn` | `review_warnings` | `review_warnings` | `review_warnings` | `review_warnings` | `review_findings` | `review_warnings` |
| `Fail` | `reject` | `reject` | `reject` | `reject` | `reject` | `reject` |

The asymmetry is deliberate. "Warn" and "Fail" are safety verdicts and read identically everywhere, so a consumer can key on those two strings regardless of which tool produced the document. The `Pass` value is an affordance, not a verdict: installing a package, citing a paper, loading a model, consulting an advisory, and accepting an artifact are different actions, and flattening them into one string would force a caller to guess which action was meant.

Risk flags are reported separately in `risk_flags`; they are evidence for the caller, not an input that changes the action string.

### VerifyCheck

| Field | Type | Notes |
|---|---|---|
| `name` | string | Stable check identifier, e.g. `existence` |
| `status` | Status | |
| `detail` | string | Human-readable evidence for the verdict |

### VerifyReport

| Field | Type | Notes |
|---|---|---|
| `target` | string | Package name or `owner/repo` slug as resolved |
| `ecosystem` | string | Resolved ecosystem key (see [Ecosystem keys](#ecosystem-keys)) |
| `resolved_repo` | string, nullable | `owner/repo` when a repository could be resolved |
| `status` | Status | Worst of `checks` |
| `checks` | array of VerifyCheck | Named checks, the stable unit of verification |
| `risk_flags` | array of string | e.g. `copyleft_license`, `install_hooks` |
| `summary` | string | One-line human summary |
| `recommended_action` | string, optional | One-line advisory next step for a calling agent. Derived from `status` alone, as specified in [`recommended_action`](#recommended_action). Advisory text only; consumers decide whether and how to act on it |

Example:

```json
{
  "target": "serde",
  "ecosystem": "crates",
  "resolved_repo": "serde-rs/serde",
  "status": "Pass",
  "checks": [
    { "name": "existence", "status": "Pass", "detail": "exists on crates.io" },
    { "name": "repository_backlink", "status": "Pass", "detail": "registry points to serde-rs/serde" }
  ],
  "risk_flags": [],
  "summary": "serde (crates): 2 checks passed"
}
```

### RepoSummary

| Field | Type | Notes |
|---|---|---|
| `slug` | string | `owner/repo` |
| `name` | string | |
| `description` | string, nullable | |
| `url` | string | |
| `stars` | number | |
| `forks` | number | |
| `archived` | boolean | |
| `is_fork` | boolean | |
| `created_at` | string, nullable | |
| `updated_at` | string, nullable | |
| `pushed_at` | string, nullable | |
| `language` | string, nullable | |
| `license_spdx` | string, nullable | e.g. `MIT`, `NOASSERTION` |
| `license_name` | string, nullable | |
| `topics` | array of string | |
| `latest_release` | string, nullable | Tag or name of the latest release |
| `latest_release_published_at` | string, nullable | |
| `open_issues` | number | |
| `closed_issues` | number, nullable | `null` when unavailable from upstream REST responses |
| `merged_prs` | number, nullable | `null` when unavailable from upstream REST responses |
| `prompt_injection_suspected` | boolean | True when fetched text contained injection-like patterns |

### ScoredCandidate

| Field | Type | Notes |
|---|---|---|
| `summary` | RepoSummary | |
| `total_score` | number | Adjusted score in 0..100, calculated below |
| `breakdown.maintenance` | number | |
| `breakdown.adoption` | number | |
| `breakdown.community` | number | |
| `breakdown.readiness` | number | |
| `breakdown.fit` | number | |
| `risk_flags` | array of string | |

Each dimension scores 0..5. Divide the weighted sum by the sum of the profile weights, multiply by 20 and round to two decimal places (zero total weight gives 0). Two adjustments follow in order.

1. For `minimal-deps` with more than 50 known transitive dependencies, subtract `min(15, 0.1 * (count - 50))`, flooring the result at zero.
2. If the trimmed query differs from the repository slug (ASCII case-insensitive), has at least two core terms and `fit < 3.5`, multiply by `0.50 + 0.50 * (fit / 5)` and round again to two decimals.

Core terms are lowercase alphanumeric tokens of at least two UTF-8 bytes. The filter removes search filler and language tokens matching the repository or inferred query language. If that removes every term, the original tokens are used.

### RegistryInfo

| Field | Type | Notes |
|---|---|---|
| `ecosystem` | string | Registry ecosystem key |
| `package` | string | |
| `exists` | boolean | |
| `latest_version` | string, nullable | |
| `created_at` | string, nullable | Package creation date |
| `downloads_total` | number, nullable | All-time downloads where the registry reports them |
| `downloads_recent` | number, nullable | Recent-window downloads where the registry reports them |
| `repo_url` | string, nullable | Registry backlink to the source repository |
| `license` | string, nullable | |
| `deprecated_or_yanked` | string, nullable | Reason or marker when deprecated or yanked |
| `install_hooks` | array of string | Detected install-time hooks (e.g. `postinstall`) |
| `fetch_attempted` | boolean | False when the registry was not queried at all |

### DepsDevSignal

| Field | Type | Notes |
|---|---|---|
| `package` | string | |
| `ecosystem` | string | deps.dev system name |
| `transitive_deps` | number, nullable | |
| `osc_score` | number, nullable | OpenSSF Scorecard score |
| `osc_checks` | array of [string, number] | Per-check `[name, score]` pairs |
| `vuln_count` | number | OSV advisory count |
| `advisory_ids` | array of string | OSV advisory IDs |
| `advisories_checked` | boolean | False when advisories could not be fetched |
| `earliest_published_at` | string, nullable | |

### HnMention

| Field | Type | Notes |
|---|---|---|
| `title` | string | |
| `url` | string, nullable | |
| `points` | number, nullable | `null` when unavailable from upstream HN responses |
| `num_comments` | number, nullable | `null` when unavailable from upstream HN responses |
| `created_at` | string, nullable | |

### SearchHit

Only present when a self-hosted search backend is configured.

| Field | Type | Notes |
|---|---|---|
| `title` | string | |
| `url` | string | |
| `snippet` | string | Sanitized |
| `engine` | string | |
| `extracted_slug` | string, nullable | `owner/repo` when the hit maps to GitHub |

### RepoDetails

`RepoDetails` carries the shared repository evidence used by `discover` backfill, `compare`, and the embedded `detail` of a `CompareItem`. It deliberately does not carry agent-skill fields: `skill_files` and `skill_scan` exist only on [`RepoInspect`](#inspect--oss_inspect), the document produced by `inspect`, because only that workflow auto-fetches and scans agent instruction files.

| Field | Type | Notes |
|---|---|---|
| `summary` | RepoSummary | |
| `readme` | string, nullable | Sanitized README excerpt |
| `releases` | array of ReleaseNote | Latest releases |
| `manifests` | array of string | Manifest file names detected in the tree |
| `commit_count` | number, nullable | |
| `install_hook_present` | boolean | |
| `prompt_injection_suspected` | boolean | |
| `manifest_package` | string, nullable | Package name inferred from the manifest |

ReleaseNote: `tag` (string), `name` (string, nullable), `published_at` (string, nullable), `body` (string, nullable), `prompt_injection_suspected` (boolean).

## Tool output documents

### `discover` / `oss_discover`

Sources run in parallel: GitHub repository search, the official registry search endpoints (crates.io, npm, and RubyGems), Hacker News, and, when configured, self-hosted web search. The registry search runs unconditionally, so `discover` works standalone at full strength with no self-hosted backend; registry hits are folded into `candidates` like any other source.

| Field | Type | Notes |
|---|---|---|
| `query` | string | The validated query |
| `privacy` | string | `Standard`, `SelfHosted`, `Strict`, or `Offline` |
| `profile` | string | Scoring profile used |
| `candidates` | array of ScoredCandidate | Sorted by descending score |
| `hn_mentions` | array of HnMention | Raw community evidence |
| `web_hits` | array of SearchHit | Raw self-hosted search evidence |
| `warnings` | array of string | Degradations, e.g. an unreachable optional source |

### `compare` / `oss_compare`

| Field | Type | Notes |
|---|---|---|
| `profile` | string | |
| `privacy` | string | |
| `items` | array of CompareItem | Sorted by descending score |
| `warnings` | array of string | |
| `summary_markdown` | string | Markdown evidence table |

CompareItem: `detail` (RepoDetails), `ecosystem` (string, nullable), `package` (string), `deps` (DepsDevSignal, nullable), `registry` (RegistryInfo, nullable), `scored` (ScoredCandidate).

With `mekiki report`, add `report_path` (string, optional): the written HTML path.

### `inspect` / `oss_inspect`

| Field | Type | Notes |
|---|---|---|
| `slug` | string | |
| `tree` | array of TreeEntry | Repository tree at HEAD |
| `files` | object | Requested path to sanitized file content |
| `issues` | array of IssueItem | Keyword-filtered issues and pull requests |
| `releases` | array of ReleaseNote | |
| `manifests` | array of string | |
| `install_hook_present` | boolean | |
| `prompt_injection_suspected` | boolean | |
| `tree_truncated` | boolean, optional | `true` when the GitHub recursive tree response was truncated (omitted when `false`) |
| `unexpected_binaries` | array of string, optional | Up to 50 sanitized paths of committed executable/native binary artifacts (`.exe`, `.dll`, `.pyd`, `.so`, versioned `.so.*`, `.dylib`, `.msi`, `.jar`, `.scr`, `.vbs`) detected in the tree without downloading files (omitted when empty; advisory review signal, not an automatic fail) |
| `unexpected_binaries_omitted` | number, optional | Count of additional matching binary paths beyond the 50-item cap (omitted when `0`) |
| `skill_files` | array of string, optional | Detected agent skill/instruction file paths (omitted when empty) |
| `skill_scan` | SkillScanReport, optional | Offline static scan result over auto-fetched agent instruction files (omitted when none) |

TreeEntry: `path` (string), `mode` (string), `type` (string), `size` (number, nullable), `sha` (string, nullable).

IssueItem: `number` (number), `title` (string), `body` (string, nullable), `state` (string), `url` (string, nullable), `is_pull_request` (boolean), `created_at` (string, nullable).

### `verify` / `oss_verify`

The document is a single [VerifyReport](#verifyreport).

Input (`VerifyParams`):

| Field | Type | Notes |
|---|---|---|
| `target` | string | Package name or `owner/repo` slug |
| `ecosystem` | string, optional | Ecosystem hint; inferred when omitted |
| `repo` | string, optional | Explicit `owner/repo` cross-check |
| `version` | string, optional | Pins the check to a specific version of the package. When set, registry and deps.dev evidence is resolved for that version (version-pinned verification); when omitted, the latest version is checked as before.

### `alternatives` / `oss_alternatives`

| Field | Type | Notes |
|---|---|---|
| `target` | string | |
| `target_summary` | RepoSummary, nullable | Null when the target was a descriptive name, not a slug |
| `derived_queries` | array of string | Queries derived from the target |
| `privacy` | string | |
| `profile` | string | |
| `candidates` | array of ScoredCandidate | |
| `hn_mentions` | array of HnMention | |
| `web_hits` | array of SearchHit | |
| `warnings` | array of string | |

### `audit` / `oss_audit`

Audits a batch of dependencies in one pass, verifying each package with the same pipeline as `verify`.

On the CLI, `mekiki audit <manifest>` reads a manifest or lockfile. Accepted formats are the 25 listed in [Audit manifest and lockfile formats](#audit-manifest-and-lockfile-formats). The optional `--limit` flag caps how many packages are verified, in file order. It defaults to 50 and is clamped to 1..200.

Over MCP, `oss_audit` never reads a filesystem path. The call supplies one of:

- `manifest_type` (any of the 25 format names listed in [Audit manifest and lockfile formats](#audit-manifest-and-lockfile-formats)) plus `manifest_content` (the manifest or lockfile text inline, maximum 256 KiB), or
- `packages`, an array of `{ "ecosystem": "...", "package": "...", "version": "..." }` objects with at most 100 entries. `ecosystem` and `package` are required; `version` is optional and pins the verification to that specific release (version-pinned verification through deps.dev).

The optional `limit` argument accepts 1 to 100. It defaults to 50 for manifest audits and to `min(packages.len(), 100)` for an inline `packages` audit.

| Field | Type | Notes |
|---|---|---|
| `source` | string | What was audited, as given: the CLI path as typed, the `manifest_type` value over MCP, or `packages` for an inline package list |
| `total` | number | Number of packages audited |
| `passed` | number | Packages whose worst check was `Pass` |
| `warned` | number | Packages whose worst check was `Warn` |
| `failed` | number | Packages whose worst check was `Fail`, or that could not be verified |
| `truncated_count` | number | Entries omitted by the limit. Zero does not guarantee every source was verifiable |
| `results` | array of VerifyReport | One full verification report per audited package |

Manifest parsing collects non-registry dependencies (such as Git, path, URL or custom-registry sources) in `ParsedManifest.unverified_sources`. This is internal. The JSON report appends these as `results` entries within the limit, with `target` set to a `kind:name` label, `ecosystem: "unverified-source"`, `status: "Warn"` and the `unverified_source` check and risk flag. They contribute to `warned`. Excess markers contribute to `truncated_count`.

By default, a successful `audit` command exits 0 even when results include warnings or failures. Pass `--fail-on fail` or `--fail-on warn` on the CLI to exit 1 when matching verdicts (or truncated packages under `warn`) are present.

The inline `packages` entries are `AuditTarget` objects: `ecosystem` (string), `package` (string), and an optional `version` (string) that pins the verification to a specific release.

If the manifest cannot be read or parsed, the CLI exits non-zero with a plain-text error and the MCP call returns `isError: true`; no partial document is emitted.

#### Audit manifest and lockfile formats

`mekiki audit` and `oss_audit` accept 25 manifest and lockfile formats. The `manifest_type` argument takes the literal file name for named formats, and the file name as written for the two wildcard families. Packages are extracted in file order and deduplicated by `(ecosystem, package, version)`.

| Format | Kind | Ecosystem |
|---|---|---|
| `Cargo.toml` | manifest | `crates` |
| `Cargo.lock` | lockfile | `crates` |
| `package.json` | manifest | `npm` |
| `package-lock.json` | lockfile | `npm` |
| `pnpm-lock.yaml` | lockfile | `npm` |
| `yarn.lock` | lockfile | `npm` |
| `pyproject.toml` | manifest | `pypi` |
| `requirements.txt` | manifest | `pypi` |
| `uv.lock` | lockfile | `pypi` |
| `poetry.lock` | lockfile | `pypi` |
| `composer.json` | manifest | `packagist` |
| `composer.lock` | lockfile | `packagist` |
| `Gemfile.lock` | lockfile | `rubygems` |
| `go.mod` | manifest | `go` |
| `cabal.project.freeze` | freeze file | `hackage` |
| `*.cabal` | manifest | `hackage` |
| `pom.xml` | manifest | `maven` |
| `mix.exs` | manifest | `hex` |
| `mix.lock` | lockfile | `hex` |
| `pubspec.yaml` | manifest | `pub` |
| `pubspec.lock` | lockfile | `pub` |
| `vcpkg.json` | manifest | `vcpkg` |
| `conanfile.txt` | manifest | `conan` |
| `build.zig.zon` | manifest | `github` (resolved from each vendored `.url`) |
| `*.opam` | manifest | `opam` |

An unverified source marker means that registry verification was unavailable for that dependency. Review the original source before accepting it.

### `scan-skill` / `oss_scan_skill`

Performs an offline static scan of an AI agent skill (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, helper scripts) for prompt injection, hidden Unicode/HTML/ANSI smuggling, Base64-encoded payloads, exfiltration instructions, remote exec setup steps, risky script constructs, unexpected dotfiles/binaries, and typosquatted install commands.

On the CLI, `mekiki scan-skill <path>` scans a regular file or directory (refusing symlinks, depth <= 5, <= 100 directories, <= 100 files, <= 512 KiB/file, <= 4 MiB total). Optional flags: `--sarif <path>` (SARIF 2.1.0), `--fail-on <low|medium|high|critical>` (default `high`, exits `2` on threshold hit), and `--verify-sha256 <hex>` (exits `2` on digest mismatch).

Over MCP, `oss_scan_skill` never reads filesystem paths and sets `openWorldHint: false`. Supply either `skill_content` (max 256 KiB) or `files` (max 50 `{ "path": "...", "content": "..." }` entries, max 256 KiB each and 1 MiB total), plus optional `source`.

| Field | Type | Notes |
|---|---|---|
| `source` | string | Source path or inline label |
| `verdict` | string | `Pass`, `Warn`, or `Fail` |
| `risk_score` | number | Saturated 0..100 score |
| `recommended_action` | string | `allow`, `review_warnings`, or `reject` |
| `sha256` | string | Deterministic SHA-256 digest over sorted `(path, content)` pairs |
| `files_scanned` | number | Number of scanned files |
| `obfuscation_indicators` | array of string | Detected smuggling/obfuscation classes |
| `frontmatter_warnings` | array of string | Missing/oversized `SKILL.md` frontmatter fields |
| `extracted_commands` | array of string | Extracted install/shell commands (secret-scrubbed, capped at 30) |
| `typosquat_warnings` | array of object | `{ ecosystem, package, resembles, kind, file }` |
| `findings` | array of object | `{ rule_id, category, severity, file, line, excerpt, remediation }` |
| `summary` | string | One-line human summary |

### `paper` / `oss_verify_paper`

Verifies a scientific paper as a citable object: identity, publication venue, retraction and errata status, expression of concern, withdrawal, and any linked clinical trial records. Input is a DOI, an arXiv ID, a PubMed ID, an NCT ID, or a free-text title.

Input (`PaperVerifyParams`):

| Field | Type | Notes |
|---|---|---|
| `target` | string | DOI, arXiv ID, PMID, NCT ID, or title |
| `mode` | string, optional | `verify` (default), `discover`, `refs`, or `cites` |
| `text` | string, optional | Inline manuscript or extracted text to scrutinize alongside the metadata |
| `url` | string, optional | Page or PDF to extract through the configured crawl endpoint |

`mode` selects the document returned: `verify` yields `PaperVerifyReport`, `discover` yields `PaperDiscoverResult`, and `refs` / `cites` yield `PaperCitationResult`. `text` and `url` only apply to `mode: "verify"`; `field` only applies to `mode: "discover"`; `refs` and `cites` accept `target` and `limit` only. An argument outside the selected mode is rejected rather than ignored.

On the CLI the same inputs are `--text-file <path>` and `--url <url>`. Both are rejected for `--discover`, which performs literature search rather than verification, and both are rejected for `--refs` and `--cites`.

`PaperVerifyReport`:

| Field | Type | Notes |
|---|---|---|
| `target` | string | The target as given |
| `status` | VerifyStatus | Worst of the checks and of the embedded forensics |
| `recommended_action` | string | `cite_or_use`, `review_warnings`, or `reject` |
| `checks` | array of VerifyCheck | Named checks, including resolution, retraction, errata, and trial consistency |
| `risk_flags` | array of string | e.g. `retracted`, `expression_of_concern`, `venue_unknown` |
| `paper` | PaperSummary, nullable | Null when nothing resolved |
| `clinical_trials` | array of ClinicalTrialInfo | One entry per linked trial |
| `crawled_url` | string, nullable | The URL actually extracted, when full text was requested |
| `forensics` | ArtifactScrutinyReport, nullable | Forensic result over the supplied text or extracted body |
| `reproducible_checks` | array of string | Checks a reader can re-run independently, stated as reproducible evidence |
| `summary` | string | One-line human summary |

`PaperSummary`:

| Field | Type | Notes |
|---|---|---|
| `id` | string | Canonical identifier |
| `doi` | string, nullable | |
| `arxiv_id` | string, nullable | |
| `pmid` | string, nullable | |
| `title` | string | Sanitized |
| `authors` | array of string | Sanitized, capped |
| `published_at` | string, nullable | |
| `venue` | string, nullable | Journal or conference name |
| `publisher` | string, nullable | |
| `url` | string, nullable | Landing page |
| `pdf_url` | string, nullable | |
| `open_access` | boolean, nullable | |
| `cited_by_count` | number, nullable | |
| `license` | string, nullable | |
| `topics` | array of string | |
| `abstract_excerpt` | string, nullable | Sanitized excerpt, capped |
| `is_retracted` | boolean, nullable | `null` means the source did not report retraction state |
| `retraction_notices` | array of string | Sanitized notice references |
| `correction_notices` | array of string | Sanitized errata references |
| `expression_of_concern` | boolean | |
| `withdrawn` | boolean | |
| `clinical_trial_ids` | array of string | NCT IDs referenced by the paper |
| `sources_checked` | array of string | Which scholarly sources answered |
| `prompt_injection_suspected` | boolean | True when fetched text contained injection-like patterns |

`ClinicalTrialInfo`:

| Field | Type | Notes |
|---|---|---|
| `nct_id` | string | Registry identifier |
| `exists` | boolean | |
| `title` | string, nullable | Sanitized |
| `overall_status` | string, nullable | Registry-reported status, verbatim |
| `conditions` | array of string | |
| `sponsor` | string, nullable | |
| `start_date` | string, nullable | |
| `completion_date` | string, nullable | |
| `prompt_injection_suspected` | boolean | |

`is_retracted` is nullable on purpose. `null` means no consulted source reported retraction state, which is weaker than `false` and must not be presented as "not retracted".

### `paper --discover` / `PaperDiscoverResult`

A literature discovery result set, used when a question is literature-shaped rather than repository-shaped. `oss_verify_paper` covers verification; `mekiki paper <query> --discover` covers search.

| Field | Type | Notes |
|---|---|---|
| `query` | string | The validated query |
| `field` | string, nullable | Optional field or discipline filter applied to the query |
| `privacy` | string | Active profile |
| `papers` | array of PaperSummary | Sorted by descending relevance |
| `web_hits` | array of SearchHit | Self-hosted search evidence when a search endpoint is configured |
| `warnings` | array of string | Degradations, such as an unavailable academic source |

### `paper --refs` / `paper --cites` / `PaperCitationResult`

Citation snowballing. One call walks the citation graph in one direction from a single seed instead of searching by phrase, which is how a field is traced when its vocabulary is still unknown.

Citation parameters for `oss_verify_paper`

| Field | Type | Notes |
|---|---|---|
| `target` | string | DOI, OpenAlex work ID, or title. An arXiv ID or PMID is treated as free text |
| `mode` | string | `refs` for works the seed cites or `cites` for works that cite the seed. The result names this field `direction` |
| `limit` | number, optional | Cap on the returned list, clamped into range rather than refused |

`PaperCitationResult`:

| Field | Type | Notes |
|---|---|---|
| `target` | string | The seed as given |
| `direction` | string | `refs` or `cites` |
| `privacy` | string | Active profile |
| `papers` | array of PaperSummary | Same record type as `paper` and `paper --discover` |
| `warnings` | array of string | Degradations, such as an unavailable scholarly source |
| `summary` | string | One-line human summary |

On the CLI, `--refs` and `--cites` are mutually exclusive and cannot be combined with `--discover`, `--field`, `--text-file`, or `--url`. Over MCP the equivalent calls are `oss_verify_paper` with `mode: "refs"` or `mode: "cites"`.

A citation list is a lead list. Membership says nothing about a paper's retraction state or its claims: pass each entry you intend to rely on back through `mode: "verify"`.

### `scrutinize` / `oss_scrutinize_artifact`

The CLI checks for directories first (see below). A local file is limited to 16 MiB. `--kind auto` selects by extension and header magic bytes (ELF, PE, Mach-O, WASM, GGUF, Safetensors, Pickle, PyTorch ZIP), falling back to text. Explicit file kinds are `text`, `jats`, `csv`, `xlsx`, `pdf`, `image`, `binary`, `model` and `code`. Only a single local JATS article supports `--gencode PATH` for an additional check against a GENCODE transcript FASTA (plain or `.gz`).

URL scrutiny is CLI-only. `mekiki scrutinize https://example.org/article --json` (or `--kind url`) uses RustCrawl and returns `UrlScrutinyReport`. It checks extracted text, without scanning the original PDF bytes.

Over MCP, `oss_scrutinize_artifact` takes inline content only. The server handles `privacy` separately from `InlineArtifactParams`. The tool accepts no URL or filesystem path and makes no network request.

| Field | Type | Notes |
|---|---|---|
| `kind` | string | Required. `text`, `jats`, `csv`, `code`, `xlsx_base64`, `pdf_base64`, `image_base64`, `binary_base64` or `model_base64` |
| `content` | string | Required. Inline text, XML, CSV/TSV or code, or base64 for the binary/model/document kinds. Maximum 700 KiB in UTF-8 before base64 decoding |
| `source` | string, optional | Report label, default `inline` |
| `filename` | string, optional | Code filename hint, defaulting to the source label |
| `profile` | string, optional | `general` (default), `paper` or `supply-chain` |
| `privacy` | string, optional | Standard per-call privacy restriction |

If supplied, each label must be nonempty and at most 255 bytes, without path separators, colons or control characters. The labels `.` and `..` are rejected.

The result is an `ArtifactScrutinyReport`:

| Field | Type | Notes |
|---|---|---|
| `source` | string | Cleaned basename, relative file label, directory label, URL or inline label |
| `artifact_kind` | string | `text`, `jats`, `csv`, `xlsx`, `pdf`, `image`, `binary`, `model`, `code` or `corpus` (directory aggregate) |
| `sha256` | string | SHA-256 of the examined bytes, or of the directory listing defined in the SARIF section for `corpus` |
| `verdict` | VerifyStatus | `Pass`, `Warn`, or `Fail` |
| `recommended_action` | string | `accept`, `review_findings`, or `reject` |
| `risk_score` | number | Saturated 0..100 |
| `checks_run` | array of string | Which forensic families actually executed |
| `findings` | array of ForensicFinding | One entry per detected issue |
| `extracted_refs` | ExtractedRefs | Identifiers recovered from the artifact |
| `stats_checked` | number | Statistical claims checked, including JATS table checks. Zero for image, code, CSV and XLSX reports |
| `reagents_checked` | number, optional | Oligonucleotide occurrences examined in JATS, including zero when none were found |
| `formulas_checked` | number, optional | Formula cells counted in XLSX, including zero for a workbook without formulas |
| `summary` | string | One-line human summary |
| `profile` | string | Profile the findings were narrowed to |
| `suppressed_findings` | object, optional | Count per `rule_id` that the profile left out; absent when nothing was suppressed |

The `general` profile keeps all findings. `paper` drops `secret_exposure`. `supply-chain` retains prompt injection, exposed secrets, binary and model artifact findings, and selected PDF safety and incomplete-analysis rules. The score uses retained findings (Info 0, Low 5, Medium 15, High 35, Critical 60, capped at 100). High or Critical gives `Fail`, Low or Medium gives `Warn`, otherwise `Pass`. Filtering an existing non-pass report cannot produce `Pass`. In that case the minimum is `Warn` even if the remaining score is zero. Counts of suppressed rules appear separately.

The optional CLI flag `--fail-on low|medium|high|critical` defaults to `high`. Exit 2 requires a retained finding at or above the threshold or an Imozuru quote mismatch. A warning alone, including a warning about coverage, need not trigger it.

`ForensicFinding`:

| Field | Type | Notes |
|---|---|---|
| `rule_id` | string | Stable rule identifier, for example `stat_decision_error`, `stat_grim_inconsistency`, `column_linear_ramp`, or `pdf_active_javascript` |
| `category` | string | `stats_closure`, `spreadsheet`, `pdf_xray`, `code_synthesis`, `llm_leakage`, `prompt_injection`, `jats`, `image_forensics`, `reagent_forensics`, `binary` or `model`. Imozuru quote mismatches use `quote_integrity` in SARIF |
| `severity` | string | `Info`, `Low`, `Medium`, `High` or `Critical` (PascalCase in JSON) |
| `location` | string | Where the finding applies, such as a table and line |
| `detail` | string | Human-readable evidence |
| `evidence` | value | Structured evidence object, shape varies per rule |
| `remediation` | string | What would resolve the finding |

`ExtractedRefs`:

| Field | Type | Notes |
|---|---|---|
| `dois` | array of string | |
| `arxiv_ids` | array of string | |
| `nct_ids` | array of string | |
| `pmids` | array of string | |
| `cve_ids` | array of string | |
| `ghsa_ids` | array of string | |
| `github_slugs` | array of string | `owner/repo` references recovered from the artifact |

`UrlScrutinyReport` is the shape returned when the input was a URL. It extracts, scrutinizes, and then follows the identifiers it recovered, so one call can cover a whole chain.

| Field | Type | Notes |
|---|---|---|
| `url` | string | The validated URL |
| `status` | VerifyStatus | Worst of the extraction, forensics, and downstream verifications |
| `recommended_action` | string | `accept`, `review_warnings`, or `reject` |
| `document` | CrawlDocument, nullable | Extracted title, content, language, links, and hash; null when extraction failed |
| `forensics` | ArtifactScrutinyReport, nullable | Forensics over the extracted text |
| `verified_papers` | array of PaperVerifyReport | Papers named by the extracted identifiers |
| `verified_advisories` | array of AdvisoryVerifyReport | Advisories named by the extracted identifiers |
| `verified_trials` | array of ClinicalTrialInfo | Trials named by the extracted identifiers |
| `warnings` | array of string | Degradations, such as an unavailable crawl endpoint |
| `summary` | string | One-line human summary |

`CrawlDocument` contains `url`, `content`, `links` (up to 128 strings), `spa_hint` and `prompt_injection_suspected` (booleans), nullable strings `title`, `lang`, `xxh64`, `simhash64`, and nullable numeric `elapsed_ms`. The extraction request is capped at 128 KiB without a truncation flag or page count. The engine attempts up to three paper, three advisory and three trial lookups from the extracted references. When extraction fails, the CLI prints the report with null `document` and `forensics` and exits 1.

#### Generic directory / `CorpusReport`

Any top-level entry named `sources`, `map.md`, `extracts.json` or `digest.json` selects Imozuru mode first. Otherwise a local directory selects generic offline scrutiny even with an explicit `--kind`. Both directory modes are CLI-only.

| Field | Type | Notes |
|---|---|---|
| `directory` | string | Cleaned directory name |
| `verdict` | VerifyStatus | Worst of the file and cross-file verdicts, with a warning floor for incomplete coverage as described below |
| `recommended_action` | string | `accept`, `review_findings` or `reject` |
| `files_examined` | number | Number of successful file reports |
| `files_skipped` | array of SkippedFile | Each object has `file` (relative label) and `reason` (string) |
| `figures_compared` | number | Figures included in comparison, including extracted PDF images |
| `files` | array of ArtifactScrutinyReport | Per-file results, including within-file figure matches |
| `cross_file` | ArtifactScrutinyReport | Kind `corpus`. Includes cross-file figure matches and comparison limit findings |
| `summary` | string | Human-readable counts and verdict |

Traversal uses sorted entries, ignores dot-prefixed names and skips symlinks. The root has depth 0. Limits are depth 6, 2,000 candidate files, 16 MiB per file and 400 figures per comparison batch. Extensions are case-insensitive:

- PDF and data: `.pdf`, `.xlsx`, `.csv`, `.tsv`.
- JATS articles: `.xml`, `.nxml`.
- Figures: `.png`, `.jpg`, `.jpeg`, `.tif`, `.tiff`, `.gif`, `.bmp`, `.webp`.
- Binaries and WebAssembly: `.wasm`, `.elf`, `.so`, `.dll`, `.exe`, `.dylib`.
- ML model artifacts: `.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`, `.safetensors`, `.gguf`.
- Code and text: `.py`, `.r`, `.jl`, `.txt`, `.md`.

Unreadable directories, traversal limits and skipped supported files raise an otherwise passing verdict to `Warn`, except for images smaller than 48 pixels on either side and non-article XML. Unsupported extensions alone do not raise the verdict. An empty directory or one containing only unsupported files, small images or non-article XML yields an error. SARIF and the severity threshold use a merged report that includes both file and cross-file findings.

#### `imozuru` topic directory / `ImozuruAuditReport`

When the target of `mekiki scrutinize` is a local directory holding any of `sources/`, `map.md`, `extracts.json`, or `digest.json`, Imozuru mode takes over automatically and the result is `ImozuruAuditReport` instead of a single-artifact report. `--kind` is not needed, `--sarif` still writes a SARIF log, and `--fail-on` still sets the exit-code threshold. This mode is CLI-only, because `oss_scrutinize_artifact` never reads filesystem paths.

| Field | Type | Notes |
|---|---|---|
| `topic_dir` | string | The directory as given |
| `verdict` | VerifyStatus | Worst file, paper and advisory verdict. A quote mismatch or missing trial gives `Fail`. Warnings and suspected trial injection give at least `Warn` |
| `recommended_action` | string | `accept`, `review_warnings`, or `reject` |
| `files_scanned` | number | Files examined under `sources/` |
| `quotes_checked` | number | Quotes checked against the cited range and up to two surrounding lines on each side |
| `quotes_matched` | number | Quotes matched after normalizing whitespace and checking ellipsis-separated fragments in order |
| `quote_mismatches` | array of QuoteMismatch | One entry per quote that did not match |
| `source_reports` | array of ArtifactScrutinyReport | One report per examined source file |
| `extracted_refs` | ExtractedRefs | Identifiers merged across the corpus, capped per kind |
| `verified_papers` | array of PaperVerifyReport | Papers named by the recovered identifiers |
| `verified_advisories` | array of AdvisoryVerifyReport | Advisories named by the recovered identifiers |
| `verified_trials` | array of ClinicalTrialInfo | Trials named by the recovered identifiers |
| `warnings` | array of string | Degradations, such as an unavailable scholarly source or an empty corpus |
| `summary` | string | One-line human summary with the counts |

`QuoteMismatch`:

| Field | Type | Notes |
|---|---|---|
| `location` | string | Where the quote was declared, such as the `extracts.json` claim |
| `file` | string | The cited file under `sources/` |
| `line` | number | The cited line |
| `end` | number, nullable | End line when the quote spanned several lines |
| `text` | string | The declared quote, truncated for the report |
| `reason` | string | Why the comparison did not succeed |

Per-file evidence reuses the existing records instead of introducing parallel ones: each source file is an `ArtifactScrutinyReport`, and online cross-verification reuses `PaperVerifyReport`, `AdvisoryVerifyReport`, and `ClinicalTrialInfo`. Under `offline`, cross-verification is skipped. Empty verification arrays do not confirm any identifiers. Symlinks are refused, and scanning is capped by depth, file count, per-file size, and total size; a cap that applies is reported instead of silently truncating the verdict.

The corpus document keeps the same envelope conventions as the rest of this contract: fields are additive within 1.x, and consumers must tolerate unknown fields and unknown enum-like values.

#### SARIF 2.1.0 output for `scrutinize --sarif`

`mekiki scrutinize <artifact> --sarif <file>` writes a SARIF 2.1.0 log alongside the normal output, using the severity mapping below.

An Imozuru audit writes a separate driver, `mekiki-imozuru`, with the same 2.1.0 envelope. Forensic findings keep their `rule_id`, and a quote that did not match is reported as `imozuru_quote_mismatch` at `level: error`. Every result carries a `partialFingerprints` entry under `mekikiForensic/v1`, and the run `properties` carry `topicDir`, `verdict`, `recommendedAction`, `filesScanned`, `quotesChecked`, `quotesMatched`, `quoteMismatchCount`, and `extractedRefs`.

| SARIF field | Value |
|---|---|
| `ruleId` | The forensic `rule_id`, or `imozuru_quote_mismatch` |
| `level` | `error` for `high` and `critical` and for quote mismatches, `warning` for `medium`, `note` for `info` and `low` |
| `message.text` | `[<severity>][<category>] <location>: <detail>` for findings, `[high][quote_integrity] <location> (<file>/<line>): <reason>` for quote mismatches |
| `locations[0].physicalLocation.artifactLocation.uri` | Single artifact source, relative file label for directory findings, directory label for cross-file findings, or `sources/<file>` for Imozuru (topic directory for a mismatch without a file) |
| `partialFingerprints["mekikiForensic/v1"]` | Lowercase hexadecimal SHA-256 of the UTF-8 text below, with literal pipe separators |

| Result | Fingerprint input |
|---|---|
| Single artifact | `sha256\|rule_id\|location\|detail` |
| Generic directory, per file | `source_digest\|rule_id\|source_file: location\|detail` |
| Generic directory, cross-file | `cross_file.sha256\|rule_id\|location\|detail` |
| Imozuru source | `sha256\|rule_id\|location\|detail\|severity` (lowercase severity) |
| Imozuru quote mismatch | `topic_dir\|location\|file\|line\|reason` |

The generic merge records `source_file` and `source_digest` in each per-file finding's evidence. It strips the file prefix for line-number parsing only. The cross-file digest hashes the ordered concatenation of each examined file's `<sha256>  <source>\n` (two spaces and a newline).

### `model` / `oss_verify_model`

Verifies a HuggingFace model or dataset as an installable artifact: existence, gating, license, weight format, unsafe pickle files, `trust_remote_code` custom code, and the retraction state of any paper the artifact links to.

| Field | Type | Notes |
|---|---|---|
| `id` | string | Hub id as verified (`owner/name`) |
| `kind` | string | `model` or `dataset` |
| `status` | VerifyStatus | Worst of the checks |
| `recommended_action` | string | `use`, `review_warnings`, or `reject` |
| `checks` | array of VerifyCheck | Named checks |
| `risk_flags` | array of string | e.g. `unsafe_pickle`, `trust_remote_code`, `linked_paper_retracted` |
| `artifact` | HfArtifactInfo, nullable | Null when the artifact does not exist |
| `linked_papers` | array of PaperSummary | Papers declared by the artifact |
| `summary` | string | One-line human summary |

`HfArtifactInfo`:

| Field | Type | Notes |
|---|---|---|
| `kind` | string | `model` or `dataset` |
| `id` | string | Hub id |
| `exists` | boolean | |
| `author` | string, nullable | |
| `last_modified` | string, nullable | |
| `downloads` | number, nullable | |
| `likes` | number, nullable | |
| `gated` | string, nullable | Gating mode as reported by the hub |
| `private` | boolean | |
| `license` | string, nullable | |
| `library_name` | string, nullable | |
| `pipeline_tag` | string, nullable | |
| `tags` | array of string | |
| `arxiv_ids` | array of string | |
| `safetensors_present` | boolean | |
| `unsafe_pickle_files` | array of string | `.bin`, `.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt` paths |
| `custom_code_files` | array of string | Files that execute on load under `trust_remote_code` |
| `total_files` | number | |
| `prompt_injection_suspected` | boolean | |
| `fetch_attempted` | boolean | False when the hub was not queried |

An artifact with `unsafe_pickle_files` and no `safetensors_present` is the classic remote code execution path. It is reported as a risk flag rather than a hard failure, because a pickle-only artifact can still be safe when loaded in a sandbox; the caller decides.

### `advisory` / `oss_verify_advisory`

Verifies a security advisory identifier directly, independently of any package lookup. Input is a CVE, GHSA, or OSV identifier.

| Field | Type | Notes |
|---|---|---|
| `id` | string | Identifier as given |
| `status` | VerifyStatus | Worst of the checks |
| `recommended_action` | string | `reference`, `review_warnings`, or `reject` |
| `checks` | array of VerifyCheck | Named checks |
| `risk_flags` | array of string | e.g. `advisory_withdrawn`, `advisory_unknown`, `no_fixed_version` |
| `advisory` | OsvAdvisory, nullable | Null when the identifier does not resolve |
| `summary` | string | One-line human summary |

`OsvAdvisory`:

| Field | Type | Notes |
|---|---|---|
| `id` | string | Canonical OSV identifier |
| `exists` | boolean | |
| `aliases` | array of string | Cross-references, such as the matching CVE |
| `summary` | string, nullable | Sanitized |
| `details` | string, nullable | Sanitized |
| `published` | string, nullable | |
| `modified` | string, nullable | |
| `withdrawn` | string, nullable | Withdrawal timestamp when the advisory was withdrawn |
| `severity` | array of string | Severity vectors as published |
| `affected_packages` | array of string | `<ecosystem>:<name>` entries |
| `fixed_versions` | array of string | Versions that carry a fix |
| `references` | array of string | Sanitized reference URLs |
| `prompt_injection_suspected` | boolean | |

An unknown identifier yields `status: Fail` with an `advisory_unknown` risk flag. A withdrawn advisory yields `Warn`, not `Pass`, so a caller cannot treat "was later withdrawn" as "was never real".

### `doctor`

`mekiki doctor` reports local environment and connectivity state. It is read-only, makes no writes, and is safe to run anywhere.

| Field | Type | Notes |
|---|---|---|
| `version` | string | Running binary version |
| `github_token_present` | boolean | Whether `GITHUB_TOKEN` / `GH_TOKEN` or `gh auth login` credentials were found |
| `privacy` | string | Active profile |
| `cache_stats` | object | `entries` (total count) and `fresh_entries` (unexpired count) |
| `search_url_configured` | boolean | Whether a search endpoint is configured |
| `search_url_ready` | boolean, nullable | Whether the endpoint answered its readiness probe; `null` when not configured |
| `crawl_url_configured` | boolean | Whether a crawl endpoint is configured |
| `crawl_url_ready` | boolean, nullable | Whether the crawl endpoint answered its readiness probe; `null` when not configured |
| `kernel_backend` | string | Active compute backend name: `avx2`, `sse2`, `neon`, or `scalar` |

`crawl_url_configured`, `crawl_url_ready`, and `kernel_backend` are the additive 1.4.0 fields. `kernel_backend` names whichever backend was selected at startup; the pure-Rust fallback is always available, so the value is diagnostic rather than a capability gate. Companion endpoints and their setup are documented in [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md).

### `hook` (CLI only)

`mekiki hook` has no MCP tool. It reads the command to inspect either from stdin (one shell command line, or the hook JSON document for Claude Code / Codex / Gemini CLI / Cursor, extracting `tool_input.command`, `tool_input.cmd`, `tool_input.args`, or `command`) or from the `--command <command>` CLI flag, which takes precedence over stdin. It extracts package names from install commands across npm, crates, PyPI, RubyGems, Go, Packagist, and NuGet, including the wrapper runners `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `pipx`, `uvx`, and `cargo binstall`, and verifies them. For `pip` / `uv` `-r` / `--requirement` installs, existing regular requirement files up to 2 MiB are inspected (up to 50 packages and nested `-r` depth 4, refusing symlinks); absent files are skipped. Symlinks and oversized files produce warnings by default and block under `--fail-closed`.

Exit-code contract:

| Outcome | Default (`text`) or `--json` | `--format claude-code` / `codex` / `cursor` / `gemini-cli` |
|---|---|---|
| Allowed | exit `0`. Evaluated commands emit `HookDecision` with `--json` | exit `0`; `cursor` emits `{"permission":"allow"}` and `gemini-cli` emits `{"decision":"allow"}` |
| Blocked | exit `2`; stderr carries a multi-line block message, or with `--json` stdout carries the `HookDecision` document | exit `0`; stdout carries the client-specific deny envelope |
| Internal error or malformed hook JSON | exit `0` (fail-open) with a plain-text warning on stderr, no document | exit `0`; machine formats emit allow on fail-open or the client deny envelope under `--fail-closed` |

In text mode with `--json`, evaluated installs emit one `HookDecision` on stdout whether allowed or blocked. No JSON is emitted for input errors or early allows, including an absent command or a plan with neither targets nor policy blocks. Client formats use their own envelopes.

| Field | Type | Notes |
|---|---|---|
| `allowed` | boolean | False when a package or policy check blocked the command |
| `blocked` | array of BlockedPackage | Package and policy blocks, empty when allowed |
| `warnings` | array of string | Warning-grade findings that did not block on their own |
| `checked` | array of VerifyReport | One full verification report per extracted package |

BlockedPackage:

| Field | Type | Notes |
|---|---|---|
| `ecosystem` | string | Ecosystem key (see [Ecosystem keys](#ecosystem-keys)) |
| `package` | string | Name as written in the command |
| `status` | VerifyStatus | Worst check status for the package |
| `risk_flags` | array of string, open set | e.g. `typosquatting_suspected`, `target_missing`, `custom_registry_override`, `unverified_remote_install`. Look-alike detection also covers combosquatting (popular names embedded in compound names) and Unicode homoglyph look-alikes, reported through the same open set |
| `summary` | string | One-line human evidence for the verdict |

With `--strict`, warning-grade signals (such as a close-name match under the deny threshold) deny as well. On an internal error the hook fails open by default: it exits 0 and prints a plain-text warning on stderr. With `--fail-closed`, an internal error is treated as a block instead: exit 2 in the default and `--json` formats, or the client deny envelope with exit 0 under machine `--format` modes.

The default block message on stderr is multi-line, starting with `Blocked package installation:` followed by one `- <ecosystem>/<package>: <flags>` line per blocked package (secret-scrubbed, including URL userinfo credentials). Under machine formats the same text is carried in the client's reason field.

### `hook --format <claude-code|codex|cursor|gemini-cli>`

With `--format claude-code` or `--format codex`, stdout carries the `PreToolUse` hook envelope instead of human-readable text:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Blocked package installation:\n- npm/lodahs: typosquatting_suspected"
  }
}
```

`permissionDecision` is `deny` (blocked; the process still exits `0`, as Claude Code and Codex read the decision from the envelope) or `allow` (exit code `0`).

With `--format cursor`, stdout carries `{"permission":"allow"}` on allow or `{"permission":"deny","user_message":"...","agent_message":"..."}` on deny (exit code `0`).

With `--format gemini-cli` (or `gemini`), stdout carries `{"decision":"allow"}` on allow or `{"decision":"deny","reason":"...","systemMessage":"..."}` on deny (exit code `0`).

## SARIF 2.1.0 output for `audit --sarif`

`mekiki audit <manifest> --sarif <file>` (CLI only) writes a SARIF 2.1.0 log for CI code scanning integration, alongside the normal text or JSON output.

- Top level: `"$schema"` (`https://json.schemastore.org/sarif-2.1.0.json`), `"version": "2.1.0"`, and a single entry in `"runs"`.
- `runs[0].tool.driver`: `"name": "mekiki"`, the binary `"version"`, `"informationUri": "https://github.com/sahenjp/mekiki"`, and a `"rules"` array with one entry per distinct `ruleId` appearing in the results (`id`, `shortDescription.text`).
- `runs[0].results`: exactly one entry per package whose status is not `Pass`, in package order. Each result names the package's worst check: the first `Fail` check, otherwise the first `Warn` check. Packages with status `Pass` are omitted.

When `truncated_count` is positive, `runs[0].invocations[0].toolExecutionNotifications` includes a warning with the omitted count.

Status mapping:

| Package status | SARIF `level` | Emitted |
|---|---|---|
| `Fail` | `error` | yes |
| `Warn` | `warning` | yes |
| `Pass` | n/a | no |

Each result carries:

| SARIF field | Value |
|---|---|
| `ruleId` | `mekiki/<check>`, the worst check name of the package |
| `level` | Per the mapping table, from the package status |
| `message.text` | `<target> (<ecosystem>): <worst check detail>` |
| `locations[0].physicalLocation.artifactLocation.uri` | URI derived from `report.source` with normalized separators and percent encoding |
| `partialFingerprints.package` | `"<ecosystem>/<target>"` |

## Ecosystem keys

Ecosystem identifiers used across documents. There are 15 supported keys. Audit warnings may also carry the synthetic marker `unverified-source`.

| Key | Registry or system | Package name shape |
|---|---|---|
| `crates` | crates.io | `name` |
| `npm` | registry.npmjs.org | `name` or `@scope/name` |
| `pypi` | pypi.org | `name` |
| `rubygems` | rubygems.org | `name` |
| `go` | proxy.golang.org | module path, for example `example.com/mod` |
| `packagist` | repo.packagist.org | `vendor/package` |
| `nuget` | api.nuget.org | `Name` |
| `hackage` | hackage.haskell.org | `name` |
| `maven` | search.maven.org | `group:artifact` |
| `hex` | hex.pm | `name` |
| `pub` | pub.dev | `name` |
| `conan` | Conan Center | `name/version` |
| `vcpkg` | vcpkg registry | `port` |
| `opam` | opam repository | `name` |
| `github` | GitHub repository only | `owner/repo` |

`github` is the repository-only key: it is used when a target is a repository rather than a registry package, and by manifests such as `build.zig.zon` whose dependencies are resolved to repository slugs. `discover`, `alternatives`, and `compare` may also report an inferred ecosystem for a repository, and it comes from this same set. Names containing `/` are routed to the registries whose naming scheme is path-shaped (`packagist`, `go`) rather than rejected.

## Compatibility policy

The JSON contract follows semantic versioning, independent of the crate version:

- **Non-breaking (minor bump)**: adding new optional or nullable fields, new check names, new `warnings` values, new `risk_flags` values, and new top-level tool documents. Consumers must tolerate unknown fields and unknown enum-like string values (tolerant reader); `warnings` and `risk_flags` entries are open sets.
- **Breaking (major bump)**: removing or renaming fields, changing field types, changing field semantics, reordering semantics that consumers rely on, removing enum values, or removing a tool document.
- The `Pass` / `Warn` / `Fail` status enum, the `structuredContent` MCP envelope, and the field tables above are part of the contract and stable within a major version.
- The SARIF output follows the SARIF 2.1.0 specification; the mapping table above is covered by the same policy.
