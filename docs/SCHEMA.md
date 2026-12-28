# JSON output contract (v1.5.0)

This document is the stability contract for machine-readable output produced by `mekiki`: CLI `--json` output and the JSON returned by the MCP tools `oss_discover`, `oss_compare`, `oss_inspect`, `oss_verify`, `oss_alternatives`, `oss_audit`, `oss_scan_skill`, `oss_verify_paper`, `oss_scrutinize_artifact`, `oss_verify_model`, and `oss_verify_advisory`. Consumers should be able to build against this document without reading the source.

The contract has its own version, independent of the crate version. Current contract version: **1.5.0** (additive, non-breaking over 1.4.0). Version 1.5.0 adds the `profile` input and the `profile` and `suppressed_findings` fields of `ArtifactScrutinyReport`. Version 1.4.0 added four tool documents (`paper` / `oss_verify_paper`, `scrutinize` / `oss_scrutinize_artifact`, `model` / `oss_verify_model`, `advisory` / `oss_verify_advisory`), three additive `DoctorReport` fields, and the widened ecosystem and manifest coverage described below. The compatibility policy is defined in [Compatibility policy](#compatibility-policy).

The `mekiki` release itself is versioned with CalVer (`YYYY.M.PATCH`, for example `2026.12.4`). That is independent of this contract version: the contract keeps its own SemVer and continues to follow the additive, non-breaking discipline defined in [Compatibility policy](#compatibility-policy).

## Transport

### CLI

Every command accepts `--json` and then prints a single pretty-printed JSON document to stdout. Human-rendered output goes to stdout without `--json`, and progress notes (such as a written HTML report path) go to stderr, never into the JSON document. On error, the CLI prints a plain-text error message, exits non-zero, and prints no partial JSON.

Two CLI-specific additions to the shared documents:

- `mekiki compare --html <path> --json`: the JSON document is the standard `CompareResult`; the HTML path is reported on stderr only.
- `mekiki report <repos> --out <path> --json`: the JSON document is the standard `CompareResult` plus one extra string field, `report_path`, holding the written HTML path.
- `mekiki audit <manifest> --sarif <path> --json`: the JSON document is the standard `AuditReport`; the SARIF path is reported on stderr only.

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

The `initialize` response carries an `instructions` field: a short text describing the intended selection workflow (discover, compare, inspect, verify, scan skills), so a connecting agent knows how the tools are meant to be combined. Every entry in `tools/list` carries an `annotations` object with `readOnlyHint: true`; all eleven tools are read-only. `oss_audit`, `oss_scan_skill`, `oss_scrutinize_artifact`, `oss_verify_paper`, `oss_verify_model`, and `oss_verify_advisory` additionally set `openWorldHint: false`, because each accepts inline content and performs no open-ended retrieval on the caller's behalf. Both fields are advisory metadata for the harness, not part of the per-call document contract.

## Conventions

- Object keys are `snake_case`.
- Every field listed in the tables below is always present in the document. Fields marked **nullable** hold JSON `null` when the value is unknown; they are never omitted.
- Fields marked **optional** may be absent entirely in some contexts (only CLI additions and forward-compatible additions).
- Dates are RFC 3339 UTC strings when known, `null` when not.
- Numbers are never fabricated. Unknown counts, dates, licenses, and CVE statuses appear as `null` or in `warnings`, never as zero or empty placeholders.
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
| `Warn` | `review_warnings` | `review_warnings` | `review_warnings` | `review_warnings` | `review_warnings` | `review_warnings` |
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
| `closed_issues` | number | |
| `merged_prs` | number | |
| `prompt_injection_suspected` | boolean | True when fetched text contained injection-like patterns |

### ScoredCandidate

| Field | Type | Notes |
|---|---|---|
| `summary` | RepoSummary | |
| `total_score` | number | Weighted sum of the breakdown |
| `breakdown.maintenance` | number | |
| `breakdown.adoption` | number | |
| `breakdown.community` | number | |
| `breakdown.readiness` | number | |
| `breakdown.fit` | number | |
| `risk_flags` | array of string | |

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
| `points` | number | |
| `num_comments` | number | |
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

On the CLI, `mekiki audit <manifest>` reads a manifest or lockfile file. Accepted formats are the 25 listed in [Audit manifest and lockfile formats](#audit-manifest-and-lockfile-formats). The optional `--limit` flag caps how many packages are verified, in file order; it accepts 1 to 200 and defaults to 50.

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
| `truncated_count` | number | Number of packages that remained unverified because the audit hit the `limit` cap; `0` when everything in the source was verified |
| `results` | array of VerifyReport | One full verification report per audited package |

The inline `packages` entries are `AuditTarget` objects: `ecosystem` (string), `package` (string), and an optional `version` (string) that pins the verification to a specific release.

If the manifest cannot be read or parsed, the CLI exits non-zero with a plain-text error and the MCP call returns `isError: true`; no partial document is emitted.

#### Audit manifest and lockfile formats

`mekiki audit` and `oss_audit` accept 25 manifest and lockfile formats. The `manifest_type` argument takes the literal file name for named formats, and the file name as written for the two wildcard families. Packages are extracted in file order and deduplicated per `(ecosystem, package)` pair.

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

A format whose dependencies cannot be resolved to a known registry is still listed with a `Fail` status and an explanatory check detail. It is never dropped silently, because a silent drop would make an audit look cleaner than it is.

### `scan-skill` / `oss_scan_skill`

Performs an offline static scan of an AI agent skill (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, helper scripts) for prompt injection, hidden Unicode/HTML/ANSI smuggling, Base64-encoded payloads, exfiltration instructions, remote exec setup steps, risky script constructs, unexpected dotfiles/binaries, and typosquatted install commands.

On the CLI, `mekiki scan-skill <path>` scans a regular file or directory (refusing symlinks, depth <= 5, <= 100 files, <= 512 KiB/file, <= 4 MiB total). Optional flags: `--sarif <path>` (SARIF 2.1.0), `--fail-on <low|medium|high|critical>` (default `high`, exits `2` on threshold hit), and `--verify-sha256 <hex>` (exits `2` on digest mismatch).

Over MCP, `oss_scan_skill` never reads filesystem paths and sets `openWorldHint: false`. Supply either `skill_content` (max 256 KiB) or `files` (max 50 `{ "path": "...", "content": "..." }` entries, max 1 MiB total), plus optional `source`.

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

Input (`PaperCitationParams`):

| Field | Type | Notes |
|---|---|---|
| `target` | string | DOI, OpenAlex work ID, or title. An arXiv ID or PMID is treated as free text |
| `direction` | string, optional | `refs` (default) for works the seed cites, `cites` for works that cite the seed. The MCP argument `mode` is accepted as an alias |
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

Deterministic, offline forensic scrutiny of a quantitative artifact: a stats block, a spreadsheet, a PDF, a code file, or text produced by an LLM. Recomputed statistics are compared against the reported values, so a mismatch is arithmetic, not opinion.

On the CLI, `mekiki scrutinize <path>` reads a local file. `mekiki scrutinize <url>` additionally extracts the page or PDF through the configured crawl endpoint.

Over MCP, `oss_scrutinize_artifact` never reads filesystem paths and sets `openWorldHint: false`. It takes one of two input shapes.

`InlineArtifactParams`:

| Field | Type | Notes |
|---|---|---|
| `kind` | string | `text`, `csv`, `xlsx_base64`, `pdf_base64`, or `code` |
| `content` | string | Inline text/CSV/code or base64-encoded XLSX/PDF bytes |
| `source` | string, optional | Label used in the report's `source` field |
| `filename` | string, optional | File name hint used for format detection |
| `profile` | string, optional | `general` (default), `paper`, or `supply-chain`; any other value is an error |

`UrlScrutinyParams`:

| Field | Type | Notes |
|---|---|---|
| `url` | string | A public URL that must pass the allowlist and privacy policy |
| `max_bytes` | number, optional | Upper bound on extracted bytes, subject to the built-in cap |
| `profile` | string, optional | Same values as above |

The result is an `ArtifactScrutinyReport`:

| Field | Type | Notes |
|---|---|---|
| `source` | string | Path as given, URL, or inline label |
| `artifact_kind` | string | `text`, `csv`, `xlsx`, `pdf`, or `code` |
| `sha256` | string | Deterministic digest of the scrutinized bytes |
| `verdict` | VerifyStatus | `Pass`, `Warn`, or `Fail` |
| `recommended_action` | string | `accept`, `review_findings`, or `reject` |
| `risk_score` | number | Saturated 0..100 |
| `checks_run` | array of string | Which forensic families actually executed |
| `findings` | array of ForensicFinding | One entry per detected issue |
| `extracted_refs` | ExtractedRefs | Identifiers recovered from the artifact |
| `stats_checked` | number | Number of recomputed statistics |
| `summary` | string | One-line human summary |
| `profile` | string | Profile the findings were narrowed to |
| `suppressed_findings` | object, optional | Count per `rule_id` that the profile left out; absent when nothing was suppressed |

The verdict covers the findings that remain. If the profile suppressed a high or critical finding, the verdict is at least `Warn`. `--fail-on` looks only at the remaining findings.

`ForensicFinding`:

| Field | Type | Notes |
|---|---|---|
| `rule_id` | string | Stable rule identifier, for example `stat_decision_error`, `grim_inconsistent`, `column_linear_ramp`, or `pdf_active_javascript` |
| `category` | string | `stats_closure`, `spreadsheet`, `pdf_xray`, `code_synthesis`, `llm_leakage`, `prompt_injection`, or `quote_integrity` |
| `severity` | string | `info`, `low`, `medium`, `high`, or `critical` |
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
| `url` | string | The URL as given |
| `status` | VerifyStatus | Worst of the extraction, forensics, and downstream verifications |
| `recommended_action` | string | `accept`, `review_warnings`, or `reject` |
| `document` | CrawlDocument, nullable | Extracted title, content, language, links, and hash; null when extraction failed |
| `forensics` | ArtifactScrutinyReport, nullable | Forensics over the extracted text |
| `verified_papers` | array of PaperVerifyReport | Papers named by the extracted identifiers |
| `verified_advisories` | array of AdvisoryVerifyReport | Advisories named by the extracted identifiers |
| `verified_trials` | array of ClinicalTrialInfo | Trials named by the extracted identifiers |
| `warnings` | array of string | Degradations, such as an unavailable crawl endpoint |
| `summary` | string | One-line human summary |

Extraction is capped. When a cap applies the report says so instead of pretending the document ended there, and the verdict is computed over what was actually extracted.

#### `imozuru` topic directory / `ImozuruAuditReport`

When the target of `mekiki scrutinize` is a local directory holding any of `sources/`, `map.md`, `extracts.json`, or `digest.json`, the corpus mode takes over automatically and the result is `ImozuruAuditReport` instead of a single-artifact report. `--kind` is not needed, `--sarif` still writes a SARIF log, and `--fail-on` still sets the exit-code threshold. This mode is CLI-only, because `oss_scrutinize_artifact` never reads filesystem paths.

| Field | Type | Notes |
|---|---|---|
| `topic_dir` | string | The directory as given |
| `verdict` | VerifyStatus | `Fail` when any quote mismatch exists, `Warn` when any per-file verdict, paper, advisory, trial, or warning is `Warn` |
| `recommended_action` | string | `accept`, `review_warnings`, or `reject` |
| `files_scanned` | number | Files examined under `sources/` |
| `quotes_checked` | number | Quotes compared against the cited source line |
| `quotes_matched` | number | Quotes found verbatim |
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

Per-file evidence reuses the existing records instead of introducing parallel ones: each source file is an `ArtifactScrutinyReport`, and online cross-verification reuses `PaperVerifyReport`, `AdvisoryVerifyReport`, and `ClinicalTrialInfo`. Cross-verification is skipped under the `offline` privacy profile, and the report says so through `warnings` rather than implying the identifiers were checked. Symlinks are refused, and scanning is capped by depth, file count, per-file size, and total size; a cap that applies is reported instead of silently truncating the verdict.

The corpus document keeps the same envelope conventions as the rest of this contract: fields are additive within 1.x, and consumers must tolerate unknown fields and unknown enum-like values.

#### SARIF 2.1.0 output for `scrutinize --sarif`

`mekiki scrutinize <artifact> --sarif <file>` writes a SARIF 2.1.0 log alongside the normal output, following the same structure and status mapping as `audit --sarif` above.

A corpus audit writes a separate driver, `mekiki-imozuru`, with the same 2.1.0 envelope. Forensic findings keep their `rule_id`, and a quote that did not match is reported as `imozuru_quote_mismatch` at `level: error`. Every result carries a `partialFingerprints` entry under `mekikiForensic/v1`, and the run `properties` carry `topicDir`, `verdict`, `recommendedAction`, `filesScanned`, `quotesChecked`, `quotesMatched`, `quoteMismatchCount`, and `extractedRefs`.

| SARIF field | Value |
|---|---|
| `ruleId` | The forensic `rule_id`, or `imozuru_quote_mismatch` |
| `level` | `error` for `high` and `critical` and for quote mismatches, `warning` for `medium`, `note` for `info` and `low` |
| `message.text` | `[<severity>][<category>] <location>: <detail>` |
| `locations[0].physicalLocation.artifactLocation.uri` | `report.source` (single artifact) or `sources/<file>` (corpus mode) |
| `partialFingerprints.mekikiForensic/v1` | Digest of the artifact/file hash, rule, location, detail, and severity, so an unchanged finding stays stable across runs |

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
| `cache_stats` | object | `total` (number) and `fresh` (number) cache entries |
| `search_url_configured` | boolean | Whether a search endpoint is configured |
| `search_url_ready` | boolean, nullable | Whether the endpoint answered its readiness probe; `null` when not configured |
| `crawl_url_configured` | boolean | Whether a crawl endpoint is configured |
| `crawl_url_ready` | boolean, nullable | Whether the crawl endpoint answered its readiness probe; `null` when not configured |
| `kernel_backend` | string | Active compute backend name: `avx2`, `sse2`, `neon`, or `scalar` |

`crawl_url_configured`, `crawl_url_ready`, and `kernel_backend` are the additive 1.4.0 fields. `kernel_backend` names whichever backend was selected at startup; the pure-Rust fallback is always available, so the value is diagnostic rather than a capability gate. Companion endpoints and their setup are documented in [RUSTXNG_RUSTCRAWL.md](RUSTXNG_RUSTCRAWL.md).

### `hook` (CLI only)

`mekiki hook` has no MCP tool. It reads the command to inspect either from stdin (one shell command line, or the hook JSON document for Claude Code / Codex / Gemini CLI / Cursor, extracting `tool_input.command`, `tool_input.cmd`, `tool_input.args`, or `command`) or from the `--command <command>` CLI flag, which takes precedence over stdin. It extracts package names from install commands across npm, crates, PyPI, RubyGems, Go, Packagist, and NuGet, including the wrapper runners `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `pipx`, `uvx`, and `cargo binstall`, and verifies them. For `pip` / `uv` `-r` / `--requirement` installs, existing regular requirement files up to 2 MiB are inspected (up to 50 packages and nested `-r` depth 4, refusing symlinks); missing files warn in fail-open mode or skip when absent on disk, while symlinks/oversized files block under `--fail-closed`.

Exit-code contract:

| Outcome | Default (`text`) or `--json` | `--format claude-code` / `codex` / `cursor` / `gemini-cli` |
|---|---|---|
| Allowed | exit `0` | exit `0`; `cursor` emits `{"permission":"allow"}` and `gemini-cli` emits `{"decision":"allow"}` |
| Blocked | exit `2`; stderr carries a multi-line block message, or with `--json` stdout carries the `HookDecision` document | exit `0`; stdout carries the client-specific deny envelope |
| Internal error or malformed hook JSON | exit `0` (fail-open) with a plain-text warning on stderr, no document | exit `0`; machine formats emit allow on fail-open or the client deny envelope under `--fail-closed` |

With `--json`, stdout carries one `HookDecision` document:

| Field | Type | Notes |
|---|---|---|
| `allowed` | boolean | False when at least one package was blocked |
| `blocked` | array of BlockedPackage | The packages that triggered the block; empty when allowed |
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
| `locations[0].physicalLocation.artifactLocation.uri` | `report.source`, the audit source as given |
| `partialFingerprints.package` | `"<ecosystem>/<target>"` |

## Ecosystem keys

Ecosystem identifiers used across documents. There are 15 keys, and every document that carries an `ecosystem` field draws from this closed set.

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
