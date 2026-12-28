use crate::config::DlpPolicy;
use regex::Regex;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use thiserror::Error;

const QUERY_SECRET_PATTERN: &str = r"(?i)[?&](?:token|api_key|apikey|access_token|secret)=[^&\s]+";
const URL_USERINFO_PATTERN: &str = r"(?i)\bhttps?://[^/\s@]+@";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DlpError {
    #[error("query is empty")]
    Empty,
    #[error("query exceeds maximum length")]
    TooLong,
    #[error("query contains a secret")]
    Secret,
    #[error("query contains a local path")]
    LocalPath,
    #[error("query contains an email address")]
    Email,
    #[error("query contains a private IP address")]
    PrivateIp,
    #[error("query contains a high-entropy token")]
    HighEntropy,
    #[error("invalid repository slug")]
    InvalidSlug,
    #[error("invalid repository file path")]
    InvalidPath,
}
fn patterns() -> &'static [Regex] {
    static P: OnceLock<Vec<Regex>> = OnceLock::new();
    P.get_or_init(|| {
        [
            r"gh[pour]_[A-Za-z0-9_\-]+",
            r"github_pat_[A-Za-z0-9_\-]+",
            r"ghs_[A-Za-z0-9_\-]+",
            r"npm_[A-Za-z0-9]{20,}",
            r"pypi-[A-Za-z0-9_\-]{20,}",
            r"hf_[A-Za-z0-9]{20,}",
            r"dop_v1_[A-Za-z0-9]{20,}",
            r"whsec_[A-Za-z0-9]{16,}",
            r"shpat_[A-Za-z0-9]{16,}",
            r"\b(?:sk|rk)[-_](?:live|test|proj|ant)[-_][A-Za-z0-9]{16,}",
            r"\bsk-[A-Za-z0-9_-]{20,}",
            r"AKIA[0-9A-Z]{16}",
            r"ASIA[0-9A-Z]{16}",
            r"AIza[0-9A-Za-z_-]{35}",
            r"xox[baprs]-[A-Za-z0-9-]+",
            r"glpat-[A-Za-z0-9_\-]+",
            r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----",
            r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
            r"(?i)Authorization\s*:\s*Bearer\s+\S+",
            r"(?i)Authorization\s*:\s*Basic\s+\S+",
            r"(?i)\bx-api-key\s*:\s*\S{8,}",
            r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}",
            QUERY_SECRET_PATTERN,
            URL_USERINFO_PATTERN,
        ]
        .iter()
        .map(|p| Regex::new(p).unwrap())
        .collect()
    })
}
fn local_path_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?i)(?:[/]home/|/users/|/etc/|/var/|/tmp/|/root/|/private/|/proc/|/sys/|/opt/|/usr/|/mnt/|/volumes/|~/|~\\|\b[a-z]:[/\\]|\\\\[a-z0-9_.-]+\\)",
        )
        .unwrap()
    })
}
fn email_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"\b[\w.!#$%&'*+/=?^{}|~-]+@([\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+)\b").unwrap()
    })
}

fn contains_email(value: &str) -> bool {
    static SEMVER: OnceLock<Regex> = OnceLock::new();
    let semver = SEMVER.get_or_init(|| {
        Regex::new(r"(?i)^v?[0-9]+(?:\.[0-9]+){1,2}(?:-[a-z0-9-]+(?:\.[a-z0-9-]+)*)?$").unwrap()
    });
    email_pattern()
        .captures_iter(value)
        .any(|m| !semver.is_match(&m[1]))
}

fn contains_private_ipv6(value: &str) -> bool {
    value
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '.' | ':' | '%'))
        .filter_map(|token| {
            token
                .split('%')
                .next()?
                .trim_matches('.')
                .parse::<Ipv6Addr>()
                .ok()
        })
        .any(|ip| {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.to_ipv4_mapped().is_some_and(is_private_ipv4)
        })
}
/// True for IPv4 addresses in private, loopback, unspecified, link-local,
/// CGNAT, or benchmarking ranges.
fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
}
/// Scan maximal runs of ASCII digits and dots for private IPv4 addresses.
/// Runs are split on every character that is not a digit or a dot, so
/// dotted version strings such as `0.10.2` (three parts) or `1.10.0.0.1`
/// (five parts) stay a single run and fail `Ipv4Addr` parsing, while real
/// addresses like `10.0.0.1` inside `http://10.0.0.1:8080` or
/// `192.168.1.5/24` parse and are flagged.
fn contains_private_ipv4(value: &str) -> bool {
    value
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .filter(|run| !run.is_empty())
        .any(|run| {
            run.trim_matches('.')
                .parse::<Ipv4Addr>()
                .is_ok_and(is_private_ipv4)
        })
}
fn repo_slug_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").unwrap())
}
fn repo_file_path_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[A-Za-z0-9_./@+-]+$").unwrap())
}
fn hex_token_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\b[0-9a-f]{32,}\b").unwrap())
}
fn secret_keyword_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)\b(?:api[-_]?key|key|token|secret|password|auth|credential)s?\b").unwrap()
    })
}
fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Commit-context words that mark a query as a harmless commit-hash lookup
/// (e.g. `git commit <sha>`), not a leaked secret.
const COMMIT_CONTEXT_WORDS: &[&str] = &[
    "git", "commit", "commits", "sha", "sha1", "sha256", "revision", "rev", "tag", "tags",
    "checkout", "hash", "tree", "blob", "refs", "ref", "head", "branch", "master", "main",
    "revert", "diff", "blame", "log", "pick", "cherry",
];

/// True when every word in the query is either a commit hash or git context.
fn is_commit_hash_only_query(value: &str) -> bool {
    let mut has_hash = false;
    for word in value.split(|c: char| !c.is_ascii_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        if word.len() >= 7 && word.chars().all(|c| c.is_ascii_hexdigit()) {
            has_hash = true;
            continue;
        }
        let lowered = word.to_ascii_lowercase();
        if !COMMIT_CONTEXT_WORDS.contains(&lowered.as_str()) {
            return false;
        }
    }
    has_hash
}

/// Detect secret-grade hex blobs (32+ hex chars): always when a secret
/// keyword names them, at 40+ chars (git-sha-like), or at high entropy.
/// Standalone commit-hash-only queries stay allowed.
fn hex_secret_violation(value: &str, cfg: &DlpPolicy) -> bool {
    if is_commit_hash_only_query(value) {
        return false;
    }
    let has_secret_keyword = secret_keyword_pattern().is_match(value);
    for token in hex_token_pattern().find_iter(value) {
        let token = token.as_str();
        let token_entropy = entropy(token);
        if token_entropy < 3.3 {
            continue;
        }
        if cfg
            .allowlist_tokens
            .iter()
            .any(|t| token.eq_ignore_ascii_case(t))
        {
            continue;
        }
        if has_secret_keyword || token.len() >= 40 || token_entropy >= 3.5 {
            return true;
        }
    }
    false
}
pub fn validate_query(query: &str, cfg: &DlpPolicy) -> Result<String, DlpError> {
    validate_safe_arg(query, cfg)
}
pub fn validate_safe_arg(value: &str, cfg: &DlpPolicy) -> Result<String, DlpError> {
    if value.trim().is_empty() {
        return Err(DlpError::Empty);
    }
    if value.chars().count() > cfg.max_query_len {
        return Err(DlpError::TooLong);
    }
    if patterns().iter().any(|r| r.is_match(value)) {
        return Err(DlpError::Secret);
    }
    if cfg.block_local_paths && local_path_pattern().is_match(value) {
        return Err(DlpError::LocalPath);
    }
    if cfg.block_emails && contains_email(value) {
        return Err(DlpError::Email);
    }
    if cfg.block_private_ips && (contains_private_ipv6(value) || contains_private_ipv4(value)) {
        return Err(DlpError::PrivateIp);
    }
    if cfg.block_high_entropy {
        if hex_secret_violation(value, cfg) {
            return Err(DlpError::HighEntropy);
        }
        for word in value.split_whitespace() {
            let normalized = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            if normalized.len() >= cfg.high_entropy_min_len
                && !cfg
                    .allowlist_tokens
                    .iter()
                    .any(|t| normalized.eq_ignore_ascii_case(t))
                && normalized.chars().any(|c| c.is_ascii_uppercase())
                && normalized.chars().any(|c| c.is_ascii_lowercase())
                && normalized.chars().any(|c| c.is_ascii_digit())
                && entropy(normalized) >= cfg.high_entropy_threshold
            {
                return Err(DlpError::HighEntropy);
            }
        }
    }
    Ok(value.trim().to_owned())
}
pub fn validate_repo_slug(slug: &str) -> Result<(String, String), DlpError> {
    if slug.chars().count() > 140
        || slug.contains("..")
        || slug.matches('/').count() != 1
        || slug.chars().any(|c| c.is_control())
        || !repo_slug_pattern().is_match(slug)
    {
        return Err(DlpError::InvalidSlug);
    }
    let (o, r) = slug.split_once('/').unwrap();
    if o.is_empty() || r.is_empty() || o == "." || o == ".." || r == "." || r == ".." {
        return Err(DlpError::InvalidSlug);
    }
    Ok((o.to_string(), r.to_string()))
}
pub fn validate_repo_file_path(path: &str) -> Result<String, DlpError> {
    if path.is_empty()
        || path.len() > 256
        || path.starts_with('/')
        || path.contains("..")
        || !repo_file_path_pattern().is_match(path)
    {
        return Err(DlpError::InvalidPath);
    }
    Ok(path.to_string())
}
pub fn scrub_secrets(text: &str) -> String {
    let mut out = text.to_string();
    for r in patterns() {
        out = if r.as_str() == QUERY_SECRET_PATTERN {
            r.replace_all(&out, |caps: &regex::Captures<'_>| {
                let matched = caps.get(0).unwrap().as_str();
                let value_start = matched.find('=').unwrap() + 1;
                format!("{}[REDACTED]", &matched[..value_start])
            })
            .into_owned()
        } else if r.as_str() == URL_USERINFO_PATTERN {
            r.replace_all(&out, |caps: &regex::Captures<'_>| {
                let matched = caps.get(0).unwrap().as_str();
                let scheme_end = matched.find("://").unwrap() + 3;
                format!("{}[REDACTED]@", &matched[..scheme_end])
            })
            .into_owned()
        } else {
            r.replace_all(&out, "[REDACTED]").into_owned()
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Policy;

    #[test]
    fn dlp_rejects_private_ipv6_addresses() {
        let mut policy = Policy::default().unwrap().dlp;
        for value in [
            "::1",
            "(::),",
            "query [::1]:8080",
            "https://[fe80::2%25eth0]:443/path",
            "fe80:1:2:3:4:5:6:7%eth0.",
            "fd00:1:2:3:4:5:6:7",
            "fc00::a",
            "::ffff:10.0.0.1",
            "::ffff:a00:1",
        ] {
            assert_eq!(
                validate_safe_arg(value, &policy),
                Err(DlpError::PrivateIp),
                "{value}"
            );
        }
        for value in [
            "2001:4860::8888",
            "::ffff:8.8.8.8",
            "fec0::1",
            "label::text",
        ] {
            assert!(validate_safe_arg(value, &policy).is_ok(), "{value}");
        }
        policy.block_private_ips = false;
        assert!(validate_safe_arg("[::1]", &policy).is_ok());
    }

    #[test]
    fn dlp_distinguishes_version_pins_from_email_addresses() {
        let policy = Policy::default().unwrap().dlp;
        for value in [
            "lodash@4.17.21",
            "@scope/pkg@1.2.3",
            "pkg@v1.2.3-rc.1+build",
        ] {
            assert!(validate_safe_arg(value, &policy).is_ok(), "{value}");
        }
        for value in [
            "user@example.com",
            "user+tag@1.example.com",
            "pkg@1.2.3,user@example.com",
        ] {
            assert_eq!(
                validate_safe_arg(value, &policy),
                Err(DlpError::Email),
                "{value}"
            );
        }
    }
}
