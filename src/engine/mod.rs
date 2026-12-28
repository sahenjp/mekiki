mod compare;
mod discover;
pub mod scrutinize;
mod verify;

pub use scrutinize::*;

pub use compare::compare_markdown;

use crate::cache::Cache;
use crate::clients::{
    self, ClientError, RepoDetails, RepoSummary, depsdev::DepsDevSignal, hn::HnMention,
    registries::RegistryInfo, rustxng::SearchHit,
};
use crate::config::{PrivacyProfile, RuntimeConfig};
use crate::scoring::ScoredCandidate;
use crate::security::DlpError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

pub(super) const DEFAULT_PROFILE: &str = "production-safe";
pub(super) const MAX_COMPARE_REPOS: usize = 8;
pub(super) const MAX_DISCOVER_LIMIT: usize = 30;
pub(super) const MAX_ALTERNATIVES_LIMIT: usize = 20;
pub(super) const RUSTXNG_SLUG_BACKFILL: usize = 8;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("validation failed: {0}")]
    Validation(#[from] DlpError),
    #[error("upstream client error: {0}")]
    Client(#[from] ClientError),
    #[error("cache error: {0}")]
    Cache(#[from] crate::cache::CacheError),
    #[error("operation unavailable in offline privacy mode: {0}")]
    Offline(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct DiscoverParams {
    pub query: String,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoverResult {
    pub query: String,
    pub privacy: PrivacyProfile,
    pub profile: String,
    pub candidates: Vec<ScoredCandidate>,
    pub hn_mentions: Vec<HnMention>,
    pub web_hits: Vec<SearchHit>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CompareParams {
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompareItem {
    pub detail: RepoDetails,
    pub ecosystem: Option<String>,
    pub package: String,
    pub deps: Option<DepsDevSignal>,
    pub registry: Option<RegistryInfo>,
    pub scored: ScoredCandidate,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompareResult {
    pub profile: String,
    pub privacy: PrivacyProfile,
    pub items: Vec<CompareItem>,
    pub warnings: Vec<String>,
    pub summary_markdown: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AlternativesParams {
    pub target: String,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlternativesResult {
    pub target: String,
    pub target_summary: Option<RepoSummary>,
    pub derived_queries: Vec<String>,
    pub privacy: PrivacyProfile,
    pub profile: String,
    pub candidates: Vec<ScoredCandidate>,
    pub hn_mentions: Vec<HnMention>,
    pub web_hits: Vec<SearchHit>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InspectParams {
    pub repo: String,
    #[serde(default)]
    pub topic: Option<String>,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyParams {
    pub target: String,
    #[serde(default)]
    pub ecosystem: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCacheStats {
    pub entries: i64,
    pub fresh_entries: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: String,
    pub github_token_present: bool,
    pub privacy: PrivacyProfile,
    pub cache_stats: DoctorCacheStats,
    pub search_url_configured: bool,
    pub search_url_ready: Option<bool>,
    pub crawl_url_configured: bool,
    pub crawl_url_ready: Option<bool>,
    pub kernel_backend: String,
}

pub struct Engine {
    pub(crate) cfg: RuntimeConfig,
    pub(crate) cache: Arc<Cache>,
}

impl Engine {
    pub fn new(cfg: RuntimeConfig) -> Result<Self, EngineError> {
        let cache = Cache::open(&cfg.cache_path)?;
        Ok(Self::with_cache(cfg, Arc::new(cache)))
    }

    pub fn with_cache(cfg: RuntimeConfig, cache: Arc<Cache>) -> Self {
        Self { cfg, cache }
    }

    pub fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }
}

pub(super) fn unauthenticated_github_warning(cfg: &RuntimeConfig) -> Option<String> {
    if cfg.privacy == PrivacyProfile::Offline || !cfg.allow_unauth_github {
        return None;
    }
    clients::github::github_token().is_none().then(|| {
        "unauthenticated GitHub REST fallback active (60 req/hr limit); set GITHUB_TOKEN or run gh auth login for GraphQL".to_owned()
    })
}

pub(super) fn infer_ecosystem(language: Option<&str>) -> Option<&'static str> {
    let l = language?.to_ascii_lowercase();
    if l.contains("rust") {
        Some("crates")
    } else if l.contains("typescript") || l.contains("javascript") {
        Some("npm")
    } else if l.contains("python") {
        Some("pypi")
    } else if l == "go" || l == "golang" {
        Some("go")
    } else if l.contains("ruby") {
        Some("rubygems")
    } else if l.contains("php") {
        Some("packagist")
    } else if l == "c#" || l == "f#" || l.contains("csharp") || l.contains(".net") {
        Some("nuget")
    } else if l.contains("haskell") {
        Some("hackage")
    } else if matches!(l.as_str(), "elixir" | "erlang") {
        Some("hex")
    } else if matches!(l.as_str(), "dart" | "flutter") {
        Some("pub")
    } else if matches!(l.as_str(), "c" | "c++" | "c/c++") {
        Some("vcpkg")
    } else if l == "ocaml" {
        Some("opam")
    } else if l.contains("java") || matches!(l.as_str(), "kotlin" | "scala") {
        Some("maven")
    } else {
        None
    }
}

pub(super) fn infer_package(detail: &RepoDetails) -> (Option<&'static str>, String) {
    let eco = infer_ecosystem(detail.summary.language.as_deref());
    let package = detail
        .manifest_package
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| (!detail.summary.name.is_empty()).then(|| detail.summary.name.clone()))
        .unwrap_or_else(|| {
            detail
                .summary
                .slug
                .rsplit('/')
                .next()
                .unwrap_or(detail.summary.slug.as_str())
                .to_owned()
        });
    (eco, package)
}

pub(super) fn registry_matches(info: &RegistryInfo, slug: &str) -> bool {
    info.exists
        && info
            .repo_url
            .as_deref()
            .and_then(clients::github_repo_slug)
            .is_some_and(|s| s.eq_ignore_ascii_case(slug))
}

pub(super) fn markdown_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

pub(super) fn compact_count(value: u64) -> String {
    fn trimmed(value: f64, suffix: &str) -> String {
        let mut text = format!("{value:.1}");
        if text.ends_with(".0") {
            text.truncate(text.len() - 2);
        }
        format!("{text}{suffix}")
    }
    if value >= 1_000_000 {
        trimmed(value as f64 / 1_000_000.0, "M")
    } else if value >= 1_000 {
        trimmed(value as f64 / 1_000.0, "k")
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::discover::{alternative_queries, backfill_matches_language};
    use super::*;

    #[test]
    fn backfill_language_filter_is_case_insensitive() {
        let mut detail = RepoDetails::default();
        detail.summary.language = Some("Rust".into());
        assert!(backfill_matches_language(&detail, Some("rust")));
        assert!(backfill_matches_language(&detail, Some("  RUST ")));
        assert!(!backfill_matches_language(&detail, Some("python")));

        detail.summary.language = Some("C++".into());
        assert!(backfill_matches_language(&detail, Some("c++")));
        assert!(!backfill_matches_language(&detail, Some("c")));

        detail.summary.language = None;
        assert!(!backfill_matches_language(&detail, Some("rust")));
        assert!(backfill_matches_language(&detail, None));
        assert!(backfill_matches_language(&detail, Some("   ")));
    }

    #[test]
    fn alternative_queries_strip_filler_and_sort_by_stars() {
        let summary = RepoSummary {
            slug: "request/request".into(),
            name: "request".into(),
            language: Some("TypeScript".into()),
            description: Some("Simplified HTTP request client".into()),
            ..Default::default()
        };
        let (gh, mention) = alternative_queries("request/request", Some(&summary), true);
        assert_eq!(gh, "HTTP request client sort:stars");
        assert_eq!(mention, "request alternative");

        let (gh, _) = alternative_queries("fast lightweight http client", None, false);
        assert_eq!(gh, "http client sort:stars");

        let (gh, mention) = alternative_queries("owner/repo", None, true);
        assert_eq!(gh, "repo sort:stars");
        assert_eq!(mention, "repo alternative");
    }

    #[test]
    fn infer_ecosystem_maps_php_and_csharp_to_new_registries() {
        assert_eq!(infer_ecosystem(Some("PHP")), Some("packagist"));
        assert_eq!(infer_ecosystem(Some("C#")), Some("nuget"));
        assert_eq!(infer_ecosystem(Some("F#")), Some("nuget"));
    }

    #[test]
    fn infer_package_prefers_manifest_package() {
        let mut detail = RepoDetails::default();
        detail.summary.slug = "BurntSushi/rust-csv".into();
        detail.summary.name = "rust-csv".into();
        detail.summary.language = Some("Rust".into());
        detail.manifest_package = Some("csv".into());
        let (eco, package) = infer_package(&detail);
        assert_eq!(eco, Some("crates"));
        assert_eq!(package, "csv");
    }

    #[test]
    fn registry_matches_requires_matching_repository_url() {
        let mut info = RegistryInfo {
            exists: true,
            repo_url: None,
            ..Default::default()
        };
        assert!(!registry_matches(&info, "acme/tool"));

        info.repo_url = Some("https://github.com/acme/tool".into());
        assert!(registry_matches(&info, "ACME/tool"));

        info.repo_url = Some("https://github.com/other/tool".into());
        assert!(!registry_matches(&info, "acme/tool"));

        info.exists = false;
        info.repo_url = Some("https://github.com/acme/tool".into());
        assert!(!registry_matches(&info, "acme/tool"));
    }
}
