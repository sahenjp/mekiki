use super::prompt_guard::{fold_for_detection, is_invisible_char};
use crate::config::DlpPolicy;
use regex::Regex;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use thiserror::Error;

const MAX_VERSION_LEN: usize = 128;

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
    #[error("query contains invisible or control characters")]
    HiddenChars,
    #[error("invalid package version")]
    InvalidVersion,
}
#[derive(Clone, Copy)]
enum Redact {
    Whole,
    // Keeps `name=` so the redacted text still says what was removed.
    Value,
    Userinfo,
    // `sk-` also prefixes ordinary kebab-case names, which have no digit or capital.
    MixedOnly,
}

struct SecretRule {
    pattern: Regex,
    redact: Redact,
    // Scrub-only rules are too broad to reject a query on.
    rejects: bool,
}

fn secret_rules() -> &'static [SecretRule] {
    static P: OnceLock<Vec<SecretRule>> = OnceLock::new();
    P.get_or_init(|| {
        use Redact::{MixedOnly, Userinfo, Value, Whole};
        [
            // PEM blocks go first so their bodies are removed with the header.
            (
                r"(?s)-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|\z)",
                Whole,
                false,
            ),
            (r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----", Whole, true),
            (r"gh[pour]_[A-Za-z0-9_\-]+", Whole, true),
            (r"github_pat_[A-Za-z0-9_\-]+", Whole, true),
            (r"ghs_[A-Za-z0-9_\-]+", Whole, true),
            (r"npm_[A-Za-z0-9]{20,}", Whole, true),
            (r"pypi-[A-Za-z0-9_\-]{20,}", Whole, true),
            (r"hf_[A-Za-z0-9]{20,}", Whole, true),
            (r"dop_v1_[A-Za-z0-9]{20,}", Whole, true),
            (r"whsec_[A-Za-z0-9]{16,}", Whole, true),
            (r"shpat_[A-Za-z0-9]{16,}", Whole, true),
            (
                r"\b(?:sk|rk)[-_](?:live|test|proj|ant)[-_][A-Za-z0-9]{16,}",
                Whole,
                true,
            ),
            (r"\bsk-[A-Za-z0-9_-]{20,}", MixedOnly, true),
            (r"AKIA[0-9A-Z]{16}", Whole, true),
            (r"ASIA[0-9A-Z]{16}", Whole, true),
            (r"AIza[0-9A-Za-z_-]{35}", Whole, true),
            (r"xox[baprs]-[A-Za-z0-9-]+", Whole, true),
            (r"glpat-[A-Za-z0-9_\-]+", Whole, true),
            (r"(?i)\b0x[0-9a-f]{64}\b", Whole, true),
            (r"(?i)\bapi_key_[0-9a-f]{32,}", Whole, true),
            (
                r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
                Whole,
                true,
            ),
            (r"(?i)Authorization\s*:\s*Bearer\s+\S+", Whole, true),
            (r"(?i)Authorization\s*:\s*Basic\s+\S+", Whole, true),
            (r"(?i)\bx-api-key\s*:\s*\S{8,}", Whole, true),
            (r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}", Whole, true),
            (
                r"(?i)[?&](?:token|api_key|apikey|access_token|refresh_token|secret|client_secret|password|passwd)=[^&\s]+",
                Value,
                true,
            ),
            // Upper case only: `max_tokens=100` in a query is not a credential.
            (
                r#"\b(?:[A-Z0-9]+_)*(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|ACCESS_KEY|PRIVATE_KEY|API_KEY|APIKEY|TOKEN)=(?:"[^"\n]*"|'[^'\n]*'|[^\s&"']+)"#,
                Value,
                true,
            ),
            (
                r#"(?i)\b(?:db|database|mysql|postgres|redis)_(?:password|passwd)=(?:"[^"\n]*"|'[^'\n]*'|[^\s&"']+)"#,
                Value,
                true,
            ),
            // Greedy up to the last `@` so passwords containing `@` are fully covered.
            (r#"(?i)\bhttps?://[^/\s?#"<>]*@"#, Userinfo, true),
            (
                r#"(?i)\b[a-z][a-z0-9+.-]*://[^/\s?#"<>:@]*:[^/\s?#"<>]*@"#,
                Userinfo,
                true,
            ),
            // `ssh://git@host` carries no secret, so it is scrubbed but not rejected.
            (
                r#"(?i)\b[a-z][a-z0-9+.-]*://[^/\s?#"<>]*@"#,
                Userinfo,
                false,
            ),
        ]
        .into_iter()
        .map(|(pattern, redact, rejects)| SecretRule {
            pattern: Regex::new(pattern).expect("valid secret regex"),
            redact,
            rejects,
        })
        .collect()
    })
}

fn has_digit_or_uppercase(token: &str) -> bool {
    token
        .chars()
        .any(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
}

fn contains_secret(value: &str) -> bool {
    secret_rules()
        .iter()
        .filter(|rule| rule.rejects)
        .any(|rule| match rule.redact {
            Redact::MixedOnly => rule
                .pattern
                .find_iter(value)
                .any(|m| has_digit_or_uppercase(&m.as_str()[3..])),
            _ => rule.pattern.is_match(value),
        })
}

fn url_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // Stops before `?` and `#` so paths smuggled in a query string are still seen.
    R.get_or_init(|| {
        Regex::new(r#"(?i)\bhttps?://[^/\s?#"'<>,;]+[^\s?#"'<>,;]*"#).expect("valid url regex")
    })
}

// A path segment such as `/usr/` inside a web URL is not a local path.
fn contains_local_path(value: &str) -> bool {
    local_path_pattern().is_match(&url_pattern().replace_all(value, " "))
}

fn percent_decode_once(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .filter(|pair| pair.iter().all(u8::is_ascii_hexdigit))
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match decoded {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_hidden_chars(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() || is_invisible_char(c))
}

fn local_path_pattern() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?i)(?:[/]home/|/users/|/etc/|/var/|/tmp/|/root/|/private/|/proc/|/sys/|/opt/|/usr/|/mnt/|/volumes/|~/|~\\|\$\{?home\}?[/\\]\.|\b[a-z]:[/\\]|\\\\[a-z0-9_.-]+\\)",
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
            // Longer blobs such as 64-hex keys are never commit hashes here.
            if word.len() >= 32 && word.len() != 40 {
                return false;
            }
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
    let raw = value.trim();
    let decoded = percent_decode_once(raw);
    if has_hidden_chars(raw) || has_hidden_chars(&decoded) {
        return Err(DlpError::HiddenChars);
    }
    // Each view catches an encoding that would slip past the others.
    let mut views = vec![raw.to_owned()];
    for view in [
        fold_for_detection(raw),
        fold_for_detection(&decoded),
        decoded,
    ] {
        if !views.contains(&view) {
            views.push(view);
        }
    }
    let any = |check: &dyn Fn(&str) -> bool| views.iter().any(|v| check(v));
    if any(&contains_secret) {
        return Err(DlpError::Secret);
    }
    if cfg.block_local_paths && any(&contains_local_path) {
        return Err(DlpError::LocalPath);
    }
    if cfg.block_emails && any(&contains_email) {
        return Err(DlpError::Email);
    }
    if cfg.block_private_ips && any(&|v| contains_private_ipv6(v) || contains_private_ipv4(v)) {
        return Err(DlpError::PrivateIp);
    }
    if cfg.block_high_entropy && any(&|v| high_entropy_violation(v, cfg)) {
        return Err(DlpError::HighEntropy);
    }
    Ok(raw.to_owned())
}

fn high_entropy_violation(value: &str, cfg: &DlpPolicy) -> bool {
    hex_secret_violation(value, cfg)
        || value.split_whitespace().any(|word| {
            let normalized = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            normalized.len() >= cfg.high_entropy_min_len
                && !cfg
                    .allowlist_tokens
                    .iter()
                    .any(|t| normalized.eq_ignore_ascii_case(t))
                && normalized.chars().any(|c| c.is_ascii_uppercase())
                && normalized.chars().any(|c| c.is_ascii_lowercase())
                && normalized.chars().any(|c| c.is_ascii_digit())
                && entropy(normalized) >= cfg.high_entropy_threshold
        })
}

/// Validates a package version, where `10.0.0.1` is a release and not an IP.
pub fn validate_version(raw: &str) -> Result<(), DlpError> {
    static VERSION: OnceLock<Regex> = OnceLock::new();
    let version = VERSION.get_or_init(|| {
        Regex::new(r"^[vV]?[0-9]{1,14}(?:\.[0-9A-Za-z_]+)*(?:[-+~!.][0-9A-Za-z_.+-]+)?$")
            .expect("valid version regex")
    });
    let value = raw.trim();
    if value.is_empty() {
        return Err(DlpError::Empty);
    }
    if value.len() > MAX_VERSION_LEN {
        return Err(DlpError::TooLong);
    }
    if has_hidden_chars(value) {
        return Err(DlpError::HiddenChars);
    }
    if contains_secret(value) {
        return Err(DlpError::Secret);
    }
    if hex_token_pattern()
        .find_iter(value)
        .any(|m| entropy(m.as_str()) >= 3.3)
    {
        return Err(DlpError::HighEntropy);
    }
    if !version.is_match(value) {
        return Err(DlpError::InvalidVersion);
    }
    Ok(())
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
/// Redacts secret patterns, PEM blocks, and URL credentials from text.
pub fn redact_text(text: &str) -> String {
    let mut out = text.to_string();
    for rule in secret_rules() {
        if !rule.pattern.is_match(&out) {
            continue;
        }
        out = rule
            .pattern
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let matched = &caps[0];
                let keep = |end: Option<usize>| &matched[..end.unwrap_or(0)];
                match rule.redact {
                    Redact::Whole => "[REDACTED]".to_owned(),
                    Redact::Value => {
                        format!("{}[REDACTED]", keep(matched.find('=').map(|i| i + 1)))
                    }
                    Redact::Userinfo => {
                        format!("{}[REDACTED]@", keep(matched.find("://").map(|i| i + 3)))
                    }
                    Redact::MixedOnly if has_digit_or_uppercase(&matched[3..]) => {
                        "[REDACTED]".to_owned()
                    }
                    Redact::MixedOnly => matched.to_owned(),
                }
            })
            .into_owned();
    }
    out
}

/// Public alias for `redact_text`.
pub fn scrub_secrets(text: &str) -> String {
    redact_text(text)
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

    // Joined at runtime so no source line looks like a real credential.
    fn join(parts: &[&str]) -> String {
        parts.concat()
    }

    fn check(value: &str) -> Result<String, DlpError> {
        validate_safe_arg(value, &Policy::default().unwrap().dlp)
    }

    #[test]
    fn hidden_characters_are_rejected_in_every_view() {
        for value in [
            "se\u{200B}rde",
            "serde\u{202E}",
            "se\x00rde",
            "se\nrde",
            "serde%00",
            "se%E2%80%8Brde",
        ] {
            assert_eq!(check(value), Err(DlpError::HiddenChars), "{value:?}");
        }
        assert_eq!(check("  serde\n").unwrap(), "serde");
    }

    #[test]
    fn encoded_and_lookalike_values_are_rejected() {
        assert_eq!(check("%2Fetc%2Fpasswd"), Err(DlpError::LocalPath));
        assert_eq!(check("alice%40corp.com"), Err(DlpError::Email));
        assert_eq!(check("10%2E0%2E0%2E1"), Err(DlpError::PrivateIp));
        let fullwidth = join(&["\u{FF47}\u{FF48}p_", "abcdefghijklmnop"]);
        assert_eq!(check(&fullwidth), Err(DlpError::Secret));
        assert!(check("100% coverage c%23").is_ok());
    }

    #[test]
    fn extended_secret_shapes_are_rejected_and_scrubbed() {
        let hex32 = "0123456789abcdef".repeat(2);
        let hex64 = "0123456789abcdef".repeat(4);
        for value in [
            join(&["0x", &hex64]),
            join(&["api_key_", &hex32]),
            join(&["x.test/?pass", "word=hunter2"]),
            join(&["x.test/?a=1&client_", "secret=hunter2"]),
            join(&["DB_PASS", "WORD=hunter2"]),
            join(&["GITHUB_TO", "KEN=\"hunter2\""]),
            join(&["postgres://admin:hunter2", "@db.test/app"]),
            join(&["redis://:hunter2", "@cache.test"]),
        ] {
            assert_eq!(check(&value), Err(DlpError::Secret), "{value}");
            let redacted = redact_text(&value);
            assert!(!redacted.contains("hunter2"), "{redacted}");
            assert!(!redacted.contains(&hex32), "{redacted}");
            assert_eq!(redact_text(&redacted), redacted);
            assert_eq!(scrub_secrets(&value), redacted);
        }
        for benign in [
            "what does max_tokens=100 mean",
            "git+ssh://git@github.test/a/b",
            "set PASSWORD_MIN_LENGTH=12",
        ] {
            assert_ne!(check(benign), Err(DlpError::Secret), "{benign}");
        }
    }

    #[test]
    fn only_sha1_length_hashes_are_exempt() {
        let hex40 = "0123456789abcdef0123456789abcdef01234567";
        let hex64 = "0123456789abcdef".repeat(4);
        assert!(check(hex40).is_ok());
        assert!(check(&format!("git commit {hex40}")).is_ok());
        for value in [hex64.clone(), format!("git sha256 {hex64}")] {
            assert_eq!(check(&value), Err(DlpError::HighEntropy), "{value}");
        }
    }

    #[test]
    fn scrub_removes_whole_pem_blocks_and_all_userinfo() {
        let key = join(&[
            "before\n-----BEGIN RSA ",
            "PRIVATE KEY-----\nMIIBODY\n-----END RSA ",
            "PRIVATE KEY-----\nafter",
        ]);
        assert_eq!(scrub_secrets(&key), "before\n[REDACTED]\nafter");
        let cut_off = join(&["x -----BEGIN OPENSSH ", "PRIVATE KEY-----\nMIIBODY"]);
        assert_eq!(scrub_secrets(&cut_off), "x [REDACTED]");
        for (input, expected) in [
            (
                "amqp://user:p@ss@mq.test/v?x=a@b",
                "amqp://[REDACTED]@mq.test/v?x=a@b",
            ),
            ("ssh://git@host.test/r", "ssh://[REDACTED]@host.test/r"),
            ("https://host.test/a@b", "https://host.test/a@b"),
        ] {
            assert_eq!(scrub_secrets(input), expected);
        }
    }

    #[test]
    fn path_and_key_checks_avoid_known_false_positives() {
        for benign in [
            "https://github.test/a/b/tree/main/usr/lib",
            "see https://docs.test/var/opt",
            "sk-image-processing-toolkit",
        ] {
            assert!(check(benign).is_ok(), "{benign}");
        }
        assert_eq!(
            scrub_secrets("sk-image-processing-toolkit"),
            "sk-image-processing-toolkit"
        );
        let key = join(&["sk-", "Abcdefghij0123456789"]);
        assert_eq!(check(&key), Err(DlpError::Secret));
        for path in [
            "$HOME/.ssh/id_rsa",
            "${HOME}/.ssh/",
            "https://docs.test/?file=/etc/passwd",
            "file:///etc/passwd",
            "https://docs.test and /etc/passwd",
        ] {
            assert_eq!(check(path), Err(DlpError::LocalPath), "{path}");
        }
    }

    #[test]
    fn versions_are_not_mistaken_for_addresses() {
        for ok in [
            "10.0.0.1",
            "192.168.1.1",
            "v1.2.3",
            "1.0.0.RELEASE",
            "2.0.0rc1",
            "1!2.0",
            "v0.0.0-20210101000000-abcdefabcdef",
            "2.0.0+incompatible",
            "20210101",
        ] {
            assert_eq!(validate_version(ok), Ok(()), "{ok}");
        }
        let hex64 = "0123456789abcdef".repeat(4);
        for bad in ["", "latest", "1.0 && ls", "1.0/../x", &hex64, "1.0\u{200B}"] {
            assert!(validate_version(bad).is_err(), "{bad:?}");
        }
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
