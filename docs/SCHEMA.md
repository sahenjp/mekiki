# JSON output contract (v1.0.0)

This document is the stability contract for machine-readable output produced by `mekiki`: CLI `--json` output and the JSON returned by the MCP tools `oss_discover`, `oss_compare`, `oss_inspect`, `oss_verify`, `oss_alternatives`, and `oss_audit`. Consumers should be able to build against this document without reading the source.

The contract has its own version, independent of the crate version. Current contract version: **1.0.0**. The compatibility policy is defined in [Compatibility policy](#compatibility-policy).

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

## Conventions

- Object keys are `snake_case`.
- Every field listed in the tables below is always present in the document. Fields marked **nullable** hold JSON `null` when the value is unknown; they are never omitted.
- Fields marked **optional** may be absent entirely in some contexts (only CLI additions and forward-compatible additions).
- Dates are RFC 3339 UTC strings when known, `null` when not.
- Numbers are never fabricated. Unknown counts, dates, licenses, and CVE statuses appear as `null` or in `warnings`, never as zero or empty placeholders.
- Untrusted upstream text (READMEs, issues, release notes, search snippets) is sanitized before it enters any document, and `prompt_injection_suspected` flags appear alongside the content that triggered them.
- Every MCP tool accepts an optional per-call `privacy` argument (`strict`, `self-hosted`, `standard`, `offline`), which may only tighten the configured profile.

## Common types

### Status enum

Used by `VerifyReport.status`, `VerifyCheck.status`, `AuditPackage.status`, and `AuditReport.status`:

| Value | Meaning |
|---|---|
| `PASS` | Check passed |
| `WARN` | Passed with reservations; must be explained before production use |
| `FAIL` | Rejected; do not use in production |

Severity is ordered `PASS` < `WARN` < `FAIL`. A report-level status is always the worst status among its checks or packages.

### VerifyCheck

| Field | Type | Notes |
|---|---|---|
| `name` | string | Stable check identifier, e.g. `registry_exists` |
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

Example:

```json
{
  "target": "serde",
  "ecosystem": "crates",
  "resolved_repo": "serde-rs/serde",
  "status": "PASS",
  "checks": [
    { "name": "registry_exists", "status": "PASS", "detail": "exists on crates.io" },
    { "name": "repo_backlink", "status": "PASS", "detail": "registry points to serde-rs/serde" }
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

TreeEntry: `path` (string), `mode` (string), `type` (string), `size` (number, nullable), `sha` (string, nullable).

IssueItem: `number` (number), `title` (string), `body` (string, nullable), `state` (string), `url` (string, nullable), `is_pull_request` (boolean), `created_at` (string, nullable).

### `verify` / `oss_verify`

The document is a single [VerifyReport](#verifyreport).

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

Audits every direct dependency of a manifest in one pass. On the CLI, `mekiki audit <manifest>` reads the manifest file. Over MCP, `oss_audit` takes the manifest text inline in the required `manifest` argument and never reads a filesystem path; an optional `ecosystem` argument disambiguates the manifest type.

| Field | Type | Notes |
|---|---|---|
| `manifest` | string | CLI: the path as given. MCP: `inline` |
| `ecosystem` | string | Resolved ecosystem for the manifest |
| `packages` | array of AuditPackage | One per direct dependency, in manifest order |
| `status` | Status | Worst per-package status |
| `risk_flags` | array of string | Deduplicated union across packages |
| `summary` | string | One-line human summary |

AuditPackage:

| Field | Type | Notes |
|---|---|---|
| `name` | string | Dependency name from the manifest |
| `requirement` | string, nullable | Version constraint as written in the manifest |
| `ecosystem` | string | |
| `status` | Status | `report.status`, or `FAIL` when verification could not run |
| `report` | VerifyReport, nullable | Full verification report; null when the package could not be verified |
| `error` | string, nullable | Why verification could not run, e.g. unknown package or network failure |

If the manifest cannot be read or parsed, the CLI exits non-zero with a plain-text error and the MCP call returns `isError: true`; no partial document is emitted.

## SARIF 2.1.0 output for `audit --sarif`

`mekiki audit <manifest> --sarif <file>` (CLI only) writes a SARIF 2.1.0 log for CI code scanning integration, alongside the normal text or JSON output.

- Top level: `"$schema"` (`https://json.schemastore.org/sarif-2.1.0.json`), `"version": "2.1.0"`, and a single entry in `"runs"`.
- `runs[0].tool.driver`: `"name": "mekiki"`, the binary `"version"`, `"informationUri": "https://github.com/sahenjp/mekiki"`, and a `"rules"` array with one entry per distinct check name appearing in the results (`id`, `shortDescription.text`).
- `runs[0].results`: one entry per check whose status is not `PASS`, in package order. Checks with status `PASS` are omitted.

Status mapping:

| Check status | SARIF `level` | Emitted |
|---|---|---|
| `FAIL` | `error` | yes |
| `WARN` | `warning` | yes |
| `PASS` | n/a | no |

Each result carries:

| SARIF field | Value |
|---|---|
| `ruleId` | The VerifyCheck name |
| `level` | Per the mapping table |
| `message.text` | The check detail, prefixed with the package name |
| `locations[0].physicalLocation.artifactLocation.uri` | The manifest path as given on the command line |
| `properties.package` | Package name |
| `properties.ecosystem` | Ecosystem key |
| `properties.status` | `WARN` or `FAIL` |

## Ecosystem keys

Ecosystem identifiers used across documents: `crates`, `npm`, `pypi`, `rubygems`, `go`, `packagist`, `nuget`, and `github` for repository-only targets.

## Compatibility policy

The JSON contract follows semantic versioning, independent of the crate version:

- **Non-breaking (minor bump)**: adding new optional or nullable fields, new check names, new `warnings` values, new `risk_flags` values, and new top-level tool documents. Consumers must tolerate unknown fields and unknown enum-like string values (tolerant reader); `warnings` and `risk_flags` entries are open sets.
- **Breaking (major bump)**: removing or renaming fields, changing field types, changing field semantics, reordering semantics that consumers rely on, removing enum values, or removing a tool document.
- The `PASS` / `WARN` / `FAIL` status enum, the `structuredContent` MCP envelope, and the field tables above are part of the contract and stable within a major version.
- The SARIF output follows the SARIF 2.1.0 specification; the mapping table above is covered by the same policy.
