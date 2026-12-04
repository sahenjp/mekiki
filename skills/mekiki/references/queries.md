# Clean-room query expansion

Start with the locked runtime, capability, and operational constraint. Remove private names, repository URLs, customer terms, secrets, emails, hostnames, and local paths. Keep queries under 200 characters.

Use two or three orthogonal angles:

1. **Capability**: the concrete function, such as “Rust structured logging async JSON”.
2. **Ecosystem**: the runtime and registry, such as “Rust crate tracing subscriber production”.
3. **Constraint**: deployment or risk, such as “minimal dependency localhost daemon security”.

`oss_discover` fans these angles across GitHub GraphQL or REST fallback, HN Algolia, and optional RustXNG or SearXNG when `MEKIKI_SEARCH_URL` is configured. Keep each result’s source and query angle. Do not add internal product names to improve recall.

Example expansion for “a small Python tool that reads package metadata safely”:

- `Python package metadata inspection read-only`
- `PyPI package verification repository backlink OSV`
- `Python CLI minimal dependencies supply chain audit`

Use quoted terms only for stable ecosystem names. Avoid queries that contain tokens, credentials, private URLs, or full user prompts.

## Replacement queries

When the task is to replace a legacy, archived, or bloated dependency, keep the capability terms and swap the ecosystem angle toward maintenance signals:

- `Rust structured logging async JSON maintained`
- `Python async task queue actively maintained minimal deps`
- `npm validation library zero dependency maintained`

Feed the target into `oss_alternatives` with `--target` (or the positional form) plus `--language` and `--limit` to get ranked replacements, then run `oss_verify` on each finalist before recommending.

## HTML report delivery

`mekiki report` and `mekiki compare --html report.html` produce a self-contained HTML comparison report. Through the bridge, `compare --html` always routes to the CLI fallback so the file is written on the local filesystem even when the daemon is healthy.
