use crate::config::DlpPolicy;
use regex::Regex;
use std::sync::OnceLock;
use thiserror::Error;

const QUERY_SECRET_PATTERN: &str = r"(?i)[?&](?:token|api_key|apikey|access_token|secret)=[^&\s]+";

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
            r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}",
            QUERY_SECRET_PATTERN,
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
            r"(?i)(?:/home/|/users/|/etc/|/var/|/tmp/|/root/|/private/|/proc/|/sys/|/opt/|/usr/|/mnt/|/volumes/|~/|~\\|\b[a-z]:[/\\]|\\\\[a-z0-9_.-]+\\)",
        )
        .unwrap()
    })
}
fn email_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\b[^\s@]+@[^\s@]+\.[^\s@]+\b").unwrap())
}
fn private_ip_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"\b(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)\d{1,3}(?:\.\d{1,3}){0,2}\b",
        )
        .unwrap()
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
    if cfg.block_emails && email_pattern().is_match(value) {
        return Err(DlpError::Email);
    }
    if cfg.block_private_ips && private_ip_pattern().is_match(value) {
        return Err(DlpError::PrivateIp);
    }
    if cfg.block_high_entropy {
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
        } else {
            r.replace_all(&out, "[REDACTED]").into_owned()
        };
    }
    out
}
