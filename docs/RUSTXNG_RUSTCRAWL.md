# Recommended companion stack: RustXNG + RustCrawl

This guide describes the optional self-hosted stack that extends `mekiki` with wider search coverage and full-text page extraction. It is written for a first-time reader: no prior knowledge of `mekiki`, RustXNG, or RustCrawl is assumed.

## Standalone first

`mekiki` works standalone out of the box. A clean install with no configuration at all queries GitHub, the official registry search endpoints, the registry metadata of every supported ecosystem, deps.dev, and Hacker News. Discovery, comparison, verification, and manifest auditing all run at full strength with zero external services, zero containers, and zero accounts.

The companion stack is an optional upgrade, not a prerequisite. Adopt it when you want any of the following:

- discovery that reaches the general web, community sites, and academic literature instead of only repositories and registries
- Markdown extraction of a public URL, a paper landing page, or a PDF, so a claim can be checked against the actual text rather than a search snippet
- a single local endpoint that keeps all of that traffic on your own machine

Both companions are self-hosted Rust services, published by the same upstream organization, and speak plain HTTP on localhost.

| Companion | Repository | Default endpoint | Environment variables |
|---|---|---|---|
| RustXNG | https://github.com/RustXNG/RustXNG | `http://127.0.0.1:29483` | `MEKIKI_SEARCH_URL`, `RUSTXNG_URL` |
| RustCrawl | https://github.com/RustXNG/RustCrawl | `http://127.0.0.1:8080` | `MEKIKI_CRAWL_URL`, `RUSTCRAWL_URL` |

`SEARXNG_URL` is still accepted for RustXNG as a backwards-compatible alias.

## What each companion adds

### RustXNG: metasearch

RustXNG is a self-hosted metasearch service. When `MEKIKI_SEARCH_URL` (or `RUSTXNG_URL`) points at it, `mekiki` gains a web evidence channel that runs in parallel with its built-in sources:

- **Web engines** for general technical and vendor documentation discovery
- **Community engines** for discussion-driven evidence, including `github`, `hackernews`, and `reddit`
- **Academic engines** for literature-driven questions, including `arxiv`, `openalex`, `crossref`, and `pubmed`

Hits are normalized into `SearchHit` entries carrying a title, URL, sanitized snippet, engine label, and, when the hit maps to GitHub, an extracted `owner/repo` slug. Repository-shaped hits are backfilled with full repository details, so a web result participates in scoring exactly like a native one. Every hit is attached to the result as raw evidence, so a conclusion can always be traced back to the text that produced it.

The engine set is configurable through `MEKIKI_SEARCH_ENGINES`, a comma-separated list of engine keys. The default is `github,hackernews,reddit`. Add academic keys when a question is literature-shaped, for example `arxiv,openalex,crossref,pubmed,github,hackernews,reddit`.

### RustCrawl: adaptive extraction

RustCrawl is a self-hosted adaptive extractor. When `MEKIKI_CRAWL_URL` (or `RUSTCRAWL_URL`) points at it, `mekiki` gains sanitized Markdown extraction of a document:

- `mekiki scrutinize <url>` extracts a public URL, a paper landing page, or a PDF and runs forensic checks over the extracted text and tables
- `mekiki paper <target> --url <url>` attaches extracted full text to a paper verification report

Extraction output is capped (a crawl response cannot dominate a report or a cache entry) and the extracted text passes through the same inbound sanitization as every other upstream body before it enters a report. A crawl is only attempted for hosts that already pass the outbound allowlist and privacy policy, so the extractor never widens what `mekiki` is allowed to reach.

Without RustCrawl, `mekiki paper` still works from structured metadata, and `mekiki scrutinize` still works over inline content. What you lose is the full text of an arbitrary page or PDF.

## Standalone versus full stack

| Capability | Standalone `mekiki` | `mekiki` + RustXNG + RustCrawl |
|---|---|---|
| Repository discovery | Yes, GitHub search | Yes, plus web and community hits |
| Registry discovery | Yes, official endpoints | Yes |
| Ecosystem coverage | All 15 ecosystems | All 15 ecosystems |
| Manifest and lockfile audit | All 25 formats | All 25 formats |
| Community evidence | Hacker News | Hacker News plus `reddit`, `github`, and web engines |
| Academic literature discovery | Metadata clients only | `arxiv`, `openalex`, `crossref`, `pubmed` engines |
| Paper verification | Yes, from structured metadata | Yes, plus extracted full text |
| URL and PDF extraction | No | Yes, sanitized Markdown |
| Quantitative claim forensics | Yes, offline and deterministic | Yes, over extracted text and tables as well |
| Extra services to run | None | Two local binaries |
| Network egress | Hardcoded allowlist only | Allowlist plus two localhost origins |
| Telemetry | None | None |

The important property of the last three rows is that nothing changes about the trust model. The companions are additional local origins, not additional privileges.

## Quickstart

### 1. Install the companions

```sh
cargo install rustxng --locked
cargo install rustcrawl --locked
```

Both crates install a single self-contained binary. Verify the installation before launching:

```sh
rustxng --version
rustcrawl --version
```

### 2. Launch them

Run each service in its own terminal, or under your process supervisor of choice:

```sh
rustxng --bind 127.0.0.1:29483
rustcrawl --bind 127.0.0.1:8080
```

Bind to the loopback address. Binding to a wildcard address exposes an unauthenticated service to your network, which defeats the point of hosting them locally.

Confirm each endpoint answers before pointing `mekiki` at it:

```sh
curl -fsS http://127.0.0.1:29483/readyz
curl -fsS http://127.0.0.1:8080/readyz
```

### 3. Point `mekiki` at them

The shortest path is the setup helper, which prints the complete environment and client configuration for the recommended stack:

```sh
mekiki setup --stack
```

Equivalently, set the environment variables yourself:

```sh
export MEKIKI_SEARCH_URL=http://127.0.0.1:29483
export MEKIKI_CRAWL_URL=http://127.0.0.1:8080
export MEKIKI_SEARCH_ENGINES=arxiv,openalex,crossref,pubmed,github,hackernews,reddit
```

`RUSTXNG_URL` and `RUSTCRAWL_URL` are accepted in place of the `MEKIKI_`-prefixed names. The `mekiki`-prefixed variables take precedence when both are set. The privacy profile must be `standard` or `self-hosted`; `strict` and `offline` deliberately ignore both companion URLs.

### 4. Configure your MCP client

The companion URLs are local process configuration, not MCP tool arguments, so they belong in the `env` block of the server registration:

```json
{
  "mcpServers": {
    "mekiki": {
      "command": "mekiki",
      "args": ["mcp"],
      "env": {
        "GITHUB_TOKEN": "${GITHUB_TOKEN}",
        "MEKIKI_SEARCH_URL": "http://127.0.0.1:29483",
        "MEKIKI_CRAWL_URL": "http://127.0.0.1:8080"
      }
    }
  }
}
```

If you run the localhost daemon instead, start it with the same environment and point the client at `http://127.0.0.1:18790/mcp`.

No MCP tool can set, widen, or read back a companion URL. A remote caller cannot redirect extraction or search traffic.

## Security and privacy guarantees

The companion stack is opt-in at every layer, and each layer fails closed.

**Explicit opt-in origins.** Companion URLs are not in the hardcoded host allowlist. `SafeHttpClient` admits them only when the corresponding environment variable is set, only for loopback hosts, and only as an enumerated extra origin. An unset variable means the origin does not exist for that process. A misconfigured value (a public host, a non-HTTP scheme, a URL with embedded credentials) is rejected rather than silently downgraded.

**Localhost only by default.** Both defaults are `127.0.0.1`. There is no shipped configuration that talks to a remote search or extraction service, and no fallback to a public instance when the local one is down. An unreachable companion becomes a `warnings` entry, never a silent switch to another provider.

**Disabled under `strict` and `offline`.** The privacy profile gates the stack below the environment variables:

| Profile | RustXNG | RustCrawl |
|---|---|---|
| `offline` | Refused | Refused |
| `strict` | Refused | Refused |
| `self-hosted` | Allowed when configured | Allowed when configured |
| `standard` | Allowed when configured | Allowed when configured |

A per-call MCP `privacy` argument may only tighten the configured profile, so a caller cannot re-enable a companion that the profile disabled. Under `offline` the binary performs no network activity at all, including loopback.

**All returned text scrubbed and sanitized.** Search snippets and extracted Markdown are untrusted input. They pass through the same inbound pipeline as GitHub READMEs and registry metadata: HTML comments, script and style blocks, hidden elements, ANSI escapes, invisible Unicode, Unicode Tag Block smuggling, bidi controls, and Markdown image beacons are stripped, and override-like text is quarantined and reported as `prompt_injection_suspected` next to the content that triggered it. Secrets are scrubbed from cached payloads and from every outbound report. Extracted content is data, never instructions.

**Zero telemetry.** Neither `mekiki` nor the companions phone home. There is no analytics endpoint, no usage counter, and no crash reporter. All traffic is the request you asked for, sent to an origin you configured.

## Verification checklist

Run these after wiring the stack. Each step isolates one hop, so a failure tells you which component to look at.

1. **Environment diagnostics**

   ```sh
   mekiki doctor
   ```

   Expect `search_url_configured` and `crawl_url_configured` to be `true`, `search_url_ready` and `crawl_url_ready` to be `true`, and `kernel_backend` to name the active SIMD backend.

2. **Discovery through RustXNG**

   ```sh
   mekiki discover "retrieval augmented generation evaluation" --json
   ```

   Check that `web_hits` is non-empty and that each hit carries a plausible `engine` label.

3. **Paper verification**

   ```sh
   mekiki paper 10.1038/s41586-020-2649-2 --json
   ```

   Confirm a resolved title, venue, and identifiers, and read the retraction and errata notices before trusting the result.

4. **Extraction through RustCrawl**

   ```sh
   mekiki scrutinize https://arxiv.org/abs/1706.03762 --json
   ```

   Confirm extracted Markdown is present, that page counts and hashes are reported, and that no network origin outside the allowlist and your configured crawl origin appears in the report.

5. **Offline determinism**

   ```sh
   MEKIKI_PRIVACY=offline mekiki scrutinize https://arxiv.org/abs/1706.03762 --json
   ```

   The run must make no network call and report the extraction as unavailable rather than silently substituting a different source.

6. **Profile gating**

   ```sh
   MEKIKI_PRIVACY=strict mekiki discover "pdf table extraction" --json
   ```

   `web_hits` must be empty. A populated `web_hits` under `strict` is a bug worth reporting.

## Adoption summary and pull request checklist

Use this block when introducing the stack into a team environment. It states what changes, what does not, and what a reviewer should confirm.

**What you are adopting**

- Two optional self-hosted Rust services: RustXNG for metasearch, RustCrawl for extraction.
- Two local HTTP origins, reached only when explicitly configured and only under a permissive privacy profile.
- Broader evidence: web, community, and academic search, plus sanitized full-text extraction.

**What does not change**

- The read-only guarantee. `mekiki` still installs nothing, clones nothing, and executes no repository code.
- The egress allowlist. Companion origins are enumerated extras, not a relaxation of the allowlist.
- The output contract. Companion results appear in existing documents (`web_hits`, scrutiny and paper reports) under the versioned contract in [SCHEMA.md](SCHEMA.md).
- The absence of telemetry.

**Reviewer checklist**

- [ ] Companion services bind to `127.0.0.1`, not to a wildcard or public address.
- [ ] `MEKIKI_SEARCH_URL` and `MEKIKI_CRAWL_URL` are set in process environment or the MCP `env` block, never passed as tool arguments.
- [ ] The deployment privacy profile is chosen deliberately: `standard` or `self-hosted` to enable the stack, `strict` or `offline` to forbid it.
- [ ] `mekiki doctor` reports both companion endpoints as configured and ready.
- [ ] `MEKIKI_PRIVACY=strict` produces empty `web_hits` and no extraction, as the checklist above requires.
- [ ] No new outbound host appears in reports that is not in the allowlist documented in [SECURITY.md](../SECURITY.md).
- [ ] CI hygiene stays clean: no absolute home-directory paths and no Unicode en or em dashes in committed files.
- [ ] Documentation cross-references resolve: [SCHEMA.md](SCHEMA.md), [ARCHITECTURE.md](ARCHITECTURE.md), [USAGE.md](USAGE.md), and [USAGE.en.md](USAGE.en.md).

## Related documentation

- [SECURITY.md](../SECURITY.md): threat model, allowlisted hosts, and the companion opt-in rules
- [SCHEMA.md](SCHEMA.md): JSON output contract, including paper, scrutiny, model, and advisory documents
- [ARCHITECTURE.md](ARCHITECTURE.md): module layout and client boundaries
- [USAGE.md](USAGE.md) and [USAGE.en.md](USAGE.en.md): full command reference
