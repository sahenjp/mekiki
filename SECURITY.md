# Security model

`mekiki` is a read-only OSS discovery and verification tool. Its controls are defense in depth and do not make untrusted text safe to execute.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2026.12.x | Yes       |
| Older releases | No    |

Versions follow CalVer (`YYYY.M.PATCH`, for example `2026.12.4`). Security fixes are released for the latest `2026.12.x` release only; older releases receive no backports.

## Six layers

1. **Outbound DLP** blocks secrets, tokens, local paths, emails, and private IPs. Queries are limited to 200 characters. Repository slugs require strict `owner/repo` validation. Requests use a hardcoded host allowlist, disable redirects, and scope GitHub authentication to `api.github.com`.
2. **Inbound prompt-injection sanitization** (`src/security/prompt_guard.rs` and `src/security/sanitize.rs`) scans raw untrusted text before stripping obfuscation layers, so hidden directives inside HTML comments, CSS-hidden HTML blocks, ANSI/OSC escapes, Unicode Tag Block smuggling (`U+E0000..U+E007F`), bidi controls, homoglyphs/fullwidth ASCII, and Base64 blobs are detected and reported as structured findings (EN and JP rules). HTML comments, `script`/`style`/`iframe`/`object`/`embed`/`svg`/`template`/`noscript`/`form` blocks, hidden HTML elements, ANSI escapes, invisible Unicode, and Markdown image beacons (plus dangerous `javascript:`/`data:`/`vbscript:` reference links) are stripped, and override-like text is quarantined with `prompt_injection_suspected`.
3. **Agent skill supply-chain scanning** (`src/skill_scan.rs`) inspects `SKILL.md` frontmatter (with elevated severity for always-loaded descriptions), helper scripts (`.py`, `.sh`, `.js`, `.ts`, `.ps1`, `.rb`, `.pl`), unexpected dotfiles/binaries, offline install-command typosquatting, and deterministic SHA-256 pinning digests without executing code. `mekiki scan-skill <path>` refuses symlinks and enforces file count, depth, and byte caps; the MCP tool `oss_scan_skill` accepts inline content only and makes zero network or filesystem calls.
4. **Strict read-only operation** permits no arbitrary file reads or writes, shell execution, or automatic package installation. Tokens are never written to caches, logs, or reports.
5. **Localhost daemon hardening** binds to `127.0.0.1`, checks the `Host` header against an allowlist, rejects every browser `Origin`, uses a per-install Bearer token with `0600` permissions, and exits after `--idle-timeout`.
6. **Privacy profiles** provide `strict`, `self-hosted`, `standard`, and `offline` modes.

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

The MCP server sends `instructions` on `initialize` and marks every tool with read-only `annotations` (`readOnlyHint`) in `tools/list`, so agent harnesses can enforce least privilege. Verification reports carry a `recommended_action` field (for example, block the install, review the warnings, or proceed). It is advisory text for the calling agent; mekiki never acts on it itself.

`discover` and `oss_discover` search GitHub, the official crates.io, npm, and RubyGems search endpoints, and Hacker News in parallel. Registry search traffic is subject to the same host allowlist, DLP, and sanitization controls as every other request. An optional self-hosted search backend (`MEKIKI_SEARCH_URL`) adds web results but is never required. The Python bridge supports the `audit` subcommand in both daemon and CLI fallback modes, inheriting the same token and localhost rules.

## Residual limits

The host agent or harness still controls tools such as Bash. A novel natural-language prompt injection can influence an agent unless the harness requires approval and uses read-only subagents for untrusted evidence. Review tool permissions and the final report before acting on it.

On macOS, an unsigned binary may be blocked by Gatekeeper. Use a trusted Homebrew package or build locally from the public source and review the checksum and source before execution.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Private Vulnerability Reporting at https://github.com/sahenjp/mekiki/security/advisories/new. Include reproduction steps and the affected version. Do not include credentials or private data in a report.

Expect an acknowledgment within a few days. Once a fix is released, credit is given to reporters who want it.
