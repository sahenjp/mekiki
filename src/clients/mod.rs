use crate::{
    cache::Cache,
    config::{PrivacyProfile, RuntimeConfig},
    security::{net::SafeHttpClient, sanitize_untrusted, scrub_secrets, validate_repo_slug},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use thiserror::Error;
pub mod depsdev;
pub mod github;
pub mod hn;
pub mod huggingface;
pub mod osv;
pub mod registries;
pub mod rustcrawl;
pub mod rustxng;
pub mod scholar;
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoSummary {
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub url: String,
    pub stars: u64,
    pub forks: u64,
    pub archived: bool,
    pub is_fork: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub pushed_at: Option<String>,
    pub language: Option<String>,
    pub license_spdx: Option<String>,
    pub license_name: Option<String>,
    pub topics: Vec<String>,
    pub latest_release: Option<String>,
    pub latest_release_published_at: Option<String>,
    pub open_issues: u64,
    #[serde(default)]
    pub closed_issues: Option<u64>,
    #[serde(default)]
    pub merged_prs: Option<u64>,
    #[serde(default)]
    pub prompt_injection_suspected: bool,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReleaseNote {
    pub tag: String,
    pub name: Option<String>,
    pub published_at: Option<String>,
    pub body: Option<String>,
    #[serde(default)]
    pub prompt_injection_suspected: bool,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoDetails {
    pub summary: RepoSummary,
    pub readme: Option<String>,
    pub releases: Vec<ReleaseNote>,
    pub manifests: Vec<String>,
    pub commit_count: Option<u64>,
    pub install_hook_present: bool,
    pub prompt_injection_suspected: bool,
    #[serde(default)]
    pub manifest_package: Option<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IssueItem {
    pub number: u64,
    pub title: String,
    pub body: Option<String>,
    pub state: String,
    pub url: Option<String>,
    pub is_pull_request: bool,
    pub created_at: Option<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TreeEntry {
    pub path: String,
    pub mode: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub size: Option<u64>,
    pub sha: Option<String>,
}
fn is_zero(value: &usize) -> bool {
    *value == 0
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoInspect {
    pub slug: String,
    pub tree: Vec<TreeEntry>,
    pub files: BTreeMap<String, String>,
    pub issues: Vec<IssueItem>,
    pub releases: Vec<ReleaseNote>,
    pub manifests: Vec<String>,
    pub install_hook_present: bool,
    pub prompt_injection_suspected: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tree_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unexpected_binaries: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unexpected_binaries_omitted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skill_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_scan: Option<crate::skill_scan::SkillScanReport>,
}
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("network: {0}")]
    Network(#[from] crate::security::net::NetError),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("decode: {0}")]
    Decode(String),
}
pub(crate) fn cache_json<T: Serialize>(
    cache: &Cache,
    key: &str,
    namespace: &str,
    value: &T,
    ttl: i64,
    etag: Option<&str>,
) -> Result<(), ClientError> {
    cache
        .put(
            key,
            namespace,
            &serde_json::to_string(value).map_err(|e| ClientError::Decode(e.to_string()))?,
            etag,
            ttl,
        )
        .map_err(|e| ClientError::Decode(e.to_string()))
}
pub(crate) fn parse_cached<T: for<'de> Deserialize<'de>>(
    cache: &Cache,
    key: &str,
) -> Result<Option<T>, ClientError> {
    cache
        .get_fresh(key)
        .map_err(|e| ClientError::Decode(e.to_string()))
        .and_then(|v| {
            v.map(|s| serde_json::from_str(&s).map_err(|e| ClientError::Decode(e.to_string())))
                .transpose()
        })
}
pub(crate) fn url_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
pub fn clean(value: &str, max: usize) -> (String, bool) {
    // The sanitizer also rechecks boundaries exposed by truncation.
    let s = sanitize_untrusted(&scrub_secrets(value), max);
    (s.text, s.injection_suspected)
}
fn normalized_url(raw: &str) -> String {
    url::Url::parse(raw.trim())
        .map(|u| u.to_string())
        .unwrap_or_default()
}

fn companion_allowed(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
}

type ClientPoolKey = (Option<String>, Option<String>, Option<PathBuf>);
type ClientPool = HashMap<ClientPoolKey, SafeHttpClient>;

pub(crate) fn client(cfg: &RuntimeConfig) -> Result<SafeHttpClient, ClientError> {
    static CLIENTS: OnceLock<Mutex<ClientPool>> = OnceLock::new();
    const MAX_POOLED_CLIENTS: usize = 16;

    let key: ClientPoolKey = (
        cfg.search_url.clone(),
        cfg.crawl_url.clone(),
        cfg.ca_bundle.clone(),
    );
    let pool = CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(client) = pool
        .lock()
        .expect("client pool mutex poisoned")
        .get(&key)
        .cloned()
    {
        return Ok(client);
    }

    let origins: Vec<_> = [cfg.search_url.as_deref(), cfg.crawl_url.as_deref()]
        .into_iter()
        .flatten()
        .filter(|origin| {
            let allowed = companion_allowed(origin);
            if !allowed {
                tracing::warn!("ignoring invalid or non-loopback companion origin");
            }
            allowed
        })
        .collect();
    let constructed = SafeHttpClient::new_with_origins(&origins, cfg.ca_bundle.as_deref())?;
    let mut clients = pool.lock().expect("client pool mutex poisoned");
    if !clients.contains_key(&key) && clients.len() >= MAX_POOLED_CLIENTS {
        clients.clear();
    }
    Ok(clients.entry(key).or_insert(constructed).clone())
}
fn check_outbound(cfg: &RuntimeConfig, value: &str) -> Result<(), ClientError> {
    crate::security::validate_safe_arg(value, &cfg.policy.dlp)
        .map(|_| ())
        .map_err(|e| ClientError::Invalid(e.to_string()))
}

pub(crate) fn online(profile: PrivacyProfile) -> bool {
    profile != PrivacyProfile::Offline
}
pub(crate) fn github_repo_slug(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(rest) = s
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("github:"))
        .map(|_| &s[7..])
    {
        let cleaned = rest.trim_start_matches('/').trim_end_matches(".git");
        return validate_repo_slug(cleaned).ok().map(|_| cleaned.to_owned());
    }
    if !s.contains("://") && !s.contains('@') && !s.starts_with("github.com/") {
        let trimmed = s.trim_end_matches(".git");
        if let Ok((owner, _)) = validate_repo_slug(trimmed)
            && !owner.contains('.')
        {
            return Some(trimmed.to_owned());
        }
    }
    let candidate = if let Some(rest) = s.strip_prefix("git@github.com:") {
        format!("https://github.com/{rest}")
    } else {
        let stripped = s.strip_prefix("git+").unwrap_or(s);
        if stripped.starts_with("github.com/") {
            format!("https://{stripped}")
        } else {
            stripped.to_owned()
        }
    };
    let url = url::Url::parse(&candidate).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    if host != "github.com" && host != "www.github.com" {
        return None;
    }
    let mut segments = url.path_segments()?.filter(|p| !p.is_empty());
    let owner = segments.next()?;
    let repo = segments.next()?.trim_end_matches(".git");
    if repo.is_empty() {
        return None;
    }
    let slug = format!("{owner}/{repo}");
    validate_repo_slug(&slug).ok().map(|_| slug)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_companions_do_not_disable_other_origins() {
        let mut cfg = RuntimeConfig {
            privacy: PrivacyProfile::Standard,
            policy: crate::config::Policy::default().unwrap(),
            search_url: Some("https://search.example.org".into()),
            crawl_url: Some("http://localhost:9801".into()),
            ca_bundle: None,
            cache_path: ":memory:".into(),
            allow_unauth_github: true,
        };
        for _ in 0..2 {
            let http = client(&cfg).unwrap();
            assert!(http.check("https://api.github.com/").is_ok());
            assert!(http.check("https://registry.npmjs.org/").is_ok());
            assert!(http.check("http://localhost:9801/").is_ok());
            assert!(http.check("https://search.example.org/").is_err());
            std::mem::swap(&mut cfg.search_url, &mut cfg.crawl_url);
        }
        cfg.ca_bundle = Some(PathBuf::from("missing-test-certificate.pem"));
        assert!(client(&cfg).is_err());
    }

    #[test]
    fn github_repo_slug_parses_urls_and_npm_shorthand() {
        assert_eq!(
            github_repo_slug("vercel/next.js").as_deref(),
            Some("vercel/next.js")
        );
        assert_eq!(
            github_repo_slug("github:vercel/next.js").as_deref(),
            Some("vercel/next.js")
        );
        assert_eq!(
            github_repo_slug("git+https://github.com/microsoft/TypeScript.git").as_deref(),
            Some("microsoft/TypeScript")
        );
        assert_eq!(
            github_repo_slug("git@github.com:serde-rs/serde.git").as_deref(),
            Some("serde-rs/serde")
        );
        assert_eq!(github_repo_slug("gitlab.com/foo"), None);
        assert_eq!(github_repo_slug("https://gitlab.com/foo/bar"), None);
    }
}
