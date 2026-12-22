# JSON output contract (v1.3.0)

This document is the stability contract for machine-readable output produced by `mekiki`: CLI `--json` output and the JSON returned by the MCP tools `oss_discover`, `oss_compare`, `oss_inspect`, `oss_verify`, `oss_alternatives`, `oss_audit`, and `oss_scan_skill`. Consumers should be able to build against this document without reading the source.

The contract has its own version, independent of the crate version. Current contract version: **1.3.0** (additive optional `RepoInspect.tree_truncated`, `unexpected_binaries`, and `unexpected_binaries_omitted` over 1.2.0). The compatibility policy is defined in [Compatibility policy](#compatibility-policy).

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

The `initialize` response carries an `instructions` field: a short text describing the intended selection workflow (discover, compare, inspect, verify, scan skills), so a connecting agent knows how the tools are meant to be combined. Every entry in `tools/list` carries an `annotations` object with `readOnlyHint: true`; all seven tools are read-only. Both fields are advisory metadata for the harness, not part of the per-call document contract.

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
| `recommended_action` | string, optional | One-line advisory next step for a calling agent, derived from the worst status and risk flags: block the install, review the warnings, or proceed. Advisory text only; consumers decide whether and how to act on it |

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

| Field | Type | Notes |
|---|---|---|
| `summary` | RepoSummary | |
| `readme` | string, nullable | Sanitized README excerpt |
| `releases` | array of ReleaseNote | Latest releases |
| `manifests` | array of string | Manifest file names detected in the tree |
| `commit_count` | number, nullable | |
| `install_hook_present` | boolean | |
| `prompt_injection_suspected` | boolean | |
| `skill_files` | array of string, optional | Detected agent skill/instruction file paths (omitted when empty) |
| `skill_scan` | SkillScanReport, optional | Offline static scan result over auto-fetched agent instruction files (omitted when none) |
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

On the CLI, `mekiki audit <manifest>` reads a manifest or lockfile file. Accepted types are the manifests `Cargo.toml`, `package.json`, `pyproject.toml`, and `go.mod`, and the lockfiles `Cargo.lock`, `package-lock.json`, `requirements.txt`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `composer.json`, `composer.lock`, and `Gemfile.lock`. The optional `--limit` flag caps how many packages are verified, in file order; it accepts 1 to 200 and defaults to 50.

Over MCP, `oss_audit` never reads a filesystem path. The call supplies one of:

- `manifest_type` (`"Cargo.toml"`, `"package.json"`, `"pyproject.toml"`, `"go.mod"`, `"Cargo.lock"`, `"package-lock.json"`, `"requirements.txt"`, `"pnpm-lock.yaml"`, `"yarn.lock"`, `"uv.lock"`, `"poetry.lock"`, `"composer.json"`, `"composer.lock"`, or `"Gemfile.lock"`) plus `manifest_content` (the manifest or lockfile text inline, maximum 256 KiB), or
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

Ecosystem identifiers used across documents: `crates`, `npm`, `pypi`, `rubygems`, `go`, `packagist`, `nuget`, and `github` for repository-only targets.

## Compatibility policy

The JSON contract follows semantic versioning, independent of the crate version:

- **Non-breaking (minor bump)**: adding new optional or nullable fields, new check names, new `warnings` values, new `risk_flags` values, and new top-level tool documents. Consumers must tolerate unknown fields and unknown enum-like string values (tolerant reader); `warnings` and `risk_flags` entries are open sets.
- **Breaking (major bump)**: removing or renaming fields, changing field types, changing field semantics, reordering semantics that consumers rely on, removing enum values, or removing a tool document.
- The `Pass` / `Warn` / `Fail` status enum, the `structuredContent` MCP envelope, and the field tables above are part of the contract and stable within a major version.
- The SARIF output follows the SARIF 2.1.0 specification; the mapping table above is covered by the same policy.
