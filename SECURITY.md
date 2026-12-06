# Security model

`mekiki` is a read-only OSS discovery and verification tool. Its controls are defense in depth and do not make untrusted text safe to execute.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| < 0.2.0 | No        |

Security fixes are released for the latest `0.2.x` release only. Older versions receive no backports.

## Five layers

1. **Outbound DLP** blocks secrets, tokens, local paths, emails, and private IPs. Queries are limited to 200 characters. Repository slugs require strict `owner/repo` validation. Requests use a hardcoded host allowlist, disable redirects, and scope GitHub authentication to `api.github.com`.
2. **Inbound prompt-injection sanitization** removes HTML comments, `script` and `style` blocks, zero-width characters, bidirectional controls, Unicode Tag Block characters (`U+E0000..U+E007F`), and Markdown image beacons. Override-like text is flagged and quarantined with `prompt_injection_suspected`.
3. **Strict read-only operation** permits no arbitrary file reads or writes, shell execution, or automatic package installation. Tokens are never written to caches, logs, or reports.
4. **Localhost daemon hardening** binds to `127.0.0.1`, checks the `Host` header against an allowlist, rejects every browser `Origin`, uses a per-install Bearer token with `0600` permissions, and exits after `--idle-timeout`.
5. **Privacy profiles** provide `strict`, `self-hosted`, `standard`, and `offline` modes.

## GitHub authentication and daemon token

GitHub authentication can use `GITHUB_TOKEN` or `GH_TOKEN`, or the active credentials from `gh auth login`. If no credentials are available, the service falls back to unauthenticated REST requests, which are limited to 60 requests per hour. GraphQL is unavailable in that fallback, so returned metadata is reduced and rate-limit failures are more likely.

The daemon stores its token at `~/.config/mekiki/daemon.token` on Linux and other Unix systems, at `~/Library/Application Support/mekiki/daemon.token` on macOS, or at `%APPDATA%\mekiki\daemon.token` on Windows. Set `MEKIKI_TOKEN_FILE` to choose a different file. Keep the file readable only by the account running the daemon.

## Residual limits

The host agent or harness still controls tools such as Bash. A novel natural-language prompt injection can influence an agent unless the harness requires approval and uses read-only subagents for untrusted evidence. Review tool permissions and the final report before acting on it.

On macOS, an unsigned binary may be blocked by Gatekeeper. Use a trusted Homebrew package or build locally from the public source and review the checksum and source before execution.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Private Vulnerability Reporting at https://github.com/sahenjp/mekiki/security/advisories/new. Include reproduction steps and the affected version. Do not include credentials or private data in a report.

Expect an acknowledgment within a few days. Once a fix is released, credit is given to reporters who want it.
