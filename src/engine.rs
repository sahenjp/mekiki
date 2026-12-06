use crate::cache::{Cache, CacheStats};
use crate::clients::{
    self, ClientError, RepoDetails, RepoInspect, RepoSummary, depsdev::DepsDevSignal,
    hn::HnMention, registries::RegistryInfo, rustxng::SearchHit,
};
use crate::config::{PrivacyProfile, RuntimeConfig};
use crate::scoring::{ScoredCandidate, effective_license, score_repo};
use crate::security::{
    DlpError, SafeHttpClient, scrub_secrets, validate_query, validate_repo_file_path,
    validate_repo_slug, validate_safe_arg,
};
use crate::verify::{self, VerificationInput, VerifyReport};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use thiserror::Error;

const DEFAULT_PROFILE: &str = "production-safe";
const MAX_COMPARE_REPOS: usize = 8;
const MAX_DISCOVER_LIMIT: usize = 30;
const MAX_ALTERNATIVES_LIMIT: usize = 20;
const RUSTXNG_SLUG_BACKFILL: usize = 8;
const ALT_QUERY_FILLER: &[&str] = &[
    "simplified",
    "simple",
    "fast",
    "fastest",
    "lightweight",
    "modern",
    "flexible",
    "powerful",
    "easy",
    "minimal",
    "tiny",
    "small",
    "better",
    "pure",
];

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

#[derive(Debug, Clone, Deserialize)]
pub struct VerifyParams {
    pub target: String,
    #[serde(default)]
    pub ecosystem: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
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

    pub async fn discover(&self, params: DiscoverParams) -> Result<DiscoverResult, EngineError> {
        let query = validate_query(&params.query, &self.cfg.policy.dlp)?;
        if let Some(language) = params.language.as_deref() {
            validate_safe_arg(language, &self.cfg.policy.dlp)?;
        }
        let profile = params
            .profile
            .clone()
            .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
        let limit = params.limit.unwrap_or(10).clamp(1, MAX_DISCOVER_LIMIT);
        let fetch = (limit.saturating_mul(2)).min(100);

        let (gh, hn_hits, web) = tokio::join!(
            clients::github::search_repos(
                &self.cfg,
                &self.cache,
                &query,
                params.language.as_deref(),
                fetch,
            ),
            clients::hn::search(&self.cfg, &self.cache, &query, limit),
            clients::rustxng::search(
                &self.cfg,
                &self.cache,
                &query,
                params.language.as_deref(),
                limit
            ),
        );

        let mut warnings = Vec::new();
        if let Some(warning) = unauthenticated_github_warning(&self.cfg) {
            warnings.push(warning);
        }
        let mut summaries = unwrap_client(gh, "github search", &mut warnings);
        let hn_mentions = unwrap_client(hn_hits, "hn search", &mut warnings);
        let web_hits = unwrap_client(web, "web search", &mut warnings);

        let mut details_map: HashMap<String, RepoDetails> = HashMap::new();
        if self.cfg.privacy != PrivacyProfile::Offline {
            let backfill_language = params
                .language
                .as_deref()
                .or_else(|| clients::github::infer_language_hint(&query));
            let mut seen: HashSet<String> =
                summaries.iter().map(|s| s.slug.to_lowercase()).collect();
            for d in backfill_repo_details(
                &self.cfg,
                &self.cache,
                &web_hits,
                &hn_mentions,
                &mut seen,
                backfill_language,
                &mut warnings,
            )
            .await
            {
                if d.summary.archived || d.summary.is_fork {
                    continue;
                }
                let slug_key = d.summary.slug.to_lowercase();
                summaries.push(d.summary.clone());
                details_map.insert(slug_key, d);
            }
        }

        let mut seen_slugs: HashSet<String> = HashSet::new();
        summaries.retain(|s| seen_slugs.insert(s.slug.to_lowercase()));

        let mut candidates: Vec<ScoredCandidate> = summaries
            .iter()
            .map(|s| {
                let detail = details_map.get(&s.slug.to_lowercase());
                score_repo(s, detail, None, None, &query, &profile, &self.cfg.policy)
            })
            .collect();
        candidates.sort_by(|a, b| b.total_score.total_cmp(&a.total_score));
        candidates.truncate(limit);

        Ok(DiscoverResult {
            query,
            privacy: self.cfg.privacy,
            profile,
            candidates,
            hn_mentions,
            web_hits,
            warnings,
        })
    }

    pub async fn compare(&self, params: CompareParams) -> Result<CompareResult, EngineError> {
        if params.repos.is_empty() {
            return Err(EngineError::Invalid(
                "compare requires at least 1 repository slug".to_owned(),
            ));
        }
        if params.repos.len() > MAX_COMPARE_REPOS {
            return Err(EngineError::Invalid(format!(
                "compare supports at most {MAX_COMPARE_REPOS} repositories (got {})",
                params.repos.len()
            )));
        }
        for slug in &params.repos {
            validate_repo_slug(slug)
                .map_err(|_| EngineError::Invalid(format!("invalid repository slug: {slug}")))?;
        }
        let profile = params
            .profile
            .clone()
            .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());

        let details =
            clients::github::batch_compare_repos(&self.cfg, &self.cache, &params.repos).await?;
        let count = details.len();
        let policy = self.cfg.policy.clone();
        let mut set = tokio::task::JoinSet::new();
        for (idx, detail) in details.into_iter().enumerate() {
            let cfg = self.cfg.clone();
            let cache = Arc::clone(&self.cache);
            let policy = policy.clone();
            let profile = profile.clone();
            set.spawn(async move {
                let slug = detail.summary.slug.clone();
                let (eco, package) = infer_package(&detail);
                let (eco, package, package_validated) =
                    match validate_safe_arg(&package, &policy.dlp) {
                        Ok(safe) => (eco, safe, true),
                        Err(_) => (None, package, false),
                    };
                let (deps, registry) = match eco {
                    Some(e) => {
                        let (d, r) = tokio::join!(
                            clients::depsdev::signal(&cfg, &cache, e, &package, Some(&slug)),
                            clients::registries::lookup(&cfg, &cache, e, &package),
                        );
                        (
                            d.ok().flatten(),
                            r.ok().filter(|ri| registry_matches(ri, &slug)),
                        )
                    }
                    None if package_validated => (
                        clients::depsdev::signal(&cfg, &cache, "github", &package, Some(&slug))
                            .await
                            .ok()
                            .flatten(),
                        None,
                    ),
                    None => (None, None),
                };
                let scored = score_repo(
                    &detail.summary,
                    Some(&detail),
                    deps.as_ref(),
                    registry.as_ref(),
                    &slug,
                    &profile,
                    &policy,
                );
                (
                    idx,
                    CompareItem {
                        detail,
                        ecosystem: eco.map(str::to_owned),
                        package,
                        deps,
                        registry,
                        scored,
                    },
                )
            });
        }
        let mut slots: Vec<Option<CompareItem>> = (0..count).map(|_| None).collect();
        while let Some(res) = set.join_next().await {
            if let Ok((idx, item)) = res {
                slots[idx] = Some(item);
            }
        }
        let mut items: Vec<CompareItem> = slots.into_iter().flatten().collect();
        items.sort_by(|a, b| b.scored.total_score.total_cmp(&a.scored.total_score));
        let summary_markdown = compare_markdown(&profile, self.cfg.privacy, &items);
        let warnings = unauthenticated_github_warning(&self.cfg)
            .into_iter()
            .collect();
        Ok(CompareResult {
            profile,
            privacy: self.cfg.privacy,
            items,
            warnings,
            summary_markdown,
        })
    }

    pub async fn alternatives(
        &self,
        params: AlternativesParams,
    ) -> Result<AlternativesResult, EngineError> {
        let target = validate_safe_arg(params.target.trim(), &self.cfg.policy.dlp)?;
        if let Some(language) = params.language.as_deref() {
            validate_safe_arg(language, &self.cfg.policy.dlp)?;
        }
        let profile = params
            .profile
            .clone()
            .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
        let limit = params.limit.unwrap_or(8).clamp(1, MAX_ALTERNATIVES_LIMIT);

        let mut warnings = Vec::new();
        if let Some(warning) = unauthenticated_github_warning(&self.cfg) {
            warnings.push(warning);
        }

        let is_slug = validate_repo_slug(&target).is_ok();
        let mut target_summary: Option<RepoSummary> = None;
        if is_slug {
            match clients::github::batch_compare_repos(
                &self.cfg,
                &self.cache,
                std::slice::from_ref(&target),
            )
            .await
            {
                Ok(details) => {
                    target_summary = details.into_iter().next().map(|d| d.summary);
                }
                Err(e) => warnings.push(format!(
                    "target repo fetch failed: {}",
                    scrub_secrets(&e.to_string())
                )),
            }
        }

        let (gh_query, mention_query) =
            alternative_queries(&target, target_summary.as_ref(), is_slug);
        let mut derived_queries = vec![gh_query.clone()];
        if mention_query != gh_query {
            derived_queries.push(mention_query.clone());
        }

        let lang = params
            .language
            .as_deref()
            .or_else(|| target_summary.as_ref().and_then(|s| s.language.as_deref()));
        let fetch = (limit.saturating_mul(3)).min(100);
        let (gh, hn_hits, web) = tokio::join!(
            clients::github::search_repos(&self.cfg, &self.cache, &gh_query, lang, fetch),
            clients::hn::search(&self.cfg, &self.cache, &mention_query, limit),
            clients::rustxng::search(&self.cfg, &self.cache, &mention_query, lang, limit),
        );

        let mut summaries = unwrap_client(gh, "github search", &mut warnings);
        let hn_mentions = unwrap_client(hn_hits, "hn search", &mut warnings);
        let web_hits = unwrap_client(web, "web search", &mut warnings);

        let mut seen_slugs: HashSet<String> = HashSet::new();
        summaries.retain(|s| {
            !s.archived
                && !s.is_fork
                && !s.slug.eq_ignore_ascii_case(&target)
                && seen_slugs.insert(s.slug.to_lowercase())
        });

        let backfill_language = lang.or_else(|| clients::github::infer_language_hint(&gh_query));
        let mut details_map: HashMap<String, RepoDetails> = HashMap::new();
        if self.cfg.privacy != PrivacyProfile::Offline {
            let mut seen: HashSet<String> =
                summaries.iter().map(|s| s.slug.to_lowercase()).collect();
            for d in backfill_repo_details(
                &self.cfg,
                &self.cache,
                &web_hits,
                &hn_mentions,
                &mut seen,
                backfill_language,
                &mut warnings,
            )
            .await
            {
                if d.summary.archived
                    || d.summary.is_fork
                    || d.summary.slug.eq_ignore_ascii_case(&target)
                {
                    continue;
                }
                let slug_key = d.summary.slug.to_lowercase();
                summaries.push(d.summary.clone());
                details_map.insert(slug_key, d);
            }
        }

        let mut candidates: Vec<ScoredCandidate> = summaries
            .iter()
            .map(|s| {
                let detail = details_map.get(&s.slug.to_lowercase());
                score_repo(s, detail, None, None, &gh_query, &profile, &self.cfg.policy)
            })
            .collect();
        candidates.sort_by(|a, b| b.total_score.total_cmp(&a.total_score));
        candidates.truncate(limit);

        Ok(AlternativesResult {
            target,
            target_summary,
            derived_queries,
            privacy: self.cfg.privacy,
            profile,
            candidates,
            hn_mentions,
            web_hits,
            warnings,
        })
    }

    pub async fn inspect(&self, params: InspectParams) -> Result<RepoInspect, EngineError> {
        validate_repo_slug(&params.repo).map_err(|_| {
            EngineError::Invalid(format!("invalid repository slug: {}", params.repo))
        })?;
        if let Some(topic) = &params.topic {
            validate_query(topic, &self.cfg.policy.dlp)?;
        }
        if params.files.len() > 20 {
            return Err(EngineError::Invalid(format!(
                "inspect supports at most 20 files (got {})",
                params.files.len()
            )));
        }
        for file in &params.files {
            validate_repo_file_path(file)?;
            validate_safe_arg(file, &self.cfg.policy.dlp)?;
        }
        if self.cfg.privacy == PrivacyProfile::Offline {
            return Err(EngineError::Offline(
                "inspect requires network access; use a non-offline privacy profile".to_owned(),
            ));
        }
        Ok(clients::github::inspect_repo(
            &self.cfg,
            &params.repo,
            params.topic.as_deref(),
            &params.files,
        )
        .await?)
    }

    pub async fn verify(&self, params: VerifyParams) -> Result<VerifyReport, EngineError> {
        validate_safe_arg(params.target.trim(), &self.cfg.policy.dlp)?;
        let eco_raw = params
            .ecosystem
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("auto");
        let explicit = normalize_verify_ecosystem(eco_raw).ok_or_else(|| {
            EngineError::Invalid(format!(
                "unsupported ecosystem: {eco_raw} (expected github, crates, npm, pypi, rubygems, go, or auto)"
            ))
        })?;

        let kind = if validate_repo_slug(&params.target).is_ok() {
            TargetKind::Repo(params.target.trim().to_owned())
        } else {
            validate_package_name(&params.target)?;
            TargetKind::Package(params.target.trim().to_owned())
        };

        let mut resolved_repo: Option<String> = None;
        if let Some(repo) = &params.repo {
            validate_repo_slug(repo)
                .map_err(|_| EngineError::Invalid(format!("invalid repository slug: {repo}")))?;
            resolved_repo = Some(repo.trim().to_owned());
        }
        let target_slug = match &kind {
            TargetKind::Repo(s) => Some(s.clone()),
            TargetKind::Package(_) => None,
        };
        if resolved_repo.is_none() {
            resolved_repo = target_slug.clone();
        }

        let mut repo_lookup_failed = false;
        let mut details = match &resolved_repo {
            Some(slug) => match clients::github::lookup_repo(&self.cfg, &self.cache, slug).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %scrub_secrets(&e.to_string()), slug = %slug, "github repository lookup failed");
                    repo_lookup_failed = true;
                    None
                }
            },
            None => None,
        };

        let inferred = details
            .as_ref()
            .and_then(|d| infer_ecosystem(d.summary.language.as_deref()));
        let package_name = match &kind {
            TargetKind::Package(p) => p.clone(),
            TargetKind::Repo(s) => details
                .as_ref()
                .and_then(|d| d.manifest_package.clone())
                .filter(|n| !n.trim().is_empty())
                .or_else(|| {
                    details
                        .as_ref()
                        .map(|d| d.summary.name.clone())
                        .filter(|n| !n.is_empty())
                })
                .unwrap_or_else(|| s.rsplit('/').next().unwrap_or(s.as_str()).to_owned()),
        };
        let package_name = validate_safe_arg(&package_name, &self.cfg.policy.dlp)?;

        let registry_eco: Option<&'static str> = match explicit {
            VerifyEcosystem::Github => None,
            VerifyEcosystem::Crates => Some("crates"),
            VerifyEcosystem::Npm => Some("npm"),
            VerifyEcosystem::Pypi => Some("pypi"),
            VerifyEcosystem::Rubygems => Some("rubygems"),
            VerifyEcosystem::Go => None,
            VerifyEcosystem::Auto => inferred.filter(|e| !matches!(*e, "go" | "maven")),
        };
        let needs_probe = matches!(explicit, VerifyEcosystem::Auto)
            && matches!(kind, TargetKind::Package(_))
            && inferred.is_none();
        let defer_deps_for_registry_repo =
            matches!(kind, TargetKind::Package(_)) && resolved_repo.is_none();

        let (registry, eco_label, mut deps) = if needs_probe {
            let (cr, nm, py, rb) = tokio::join!(
                clients::registries::lookup(&self.cfg, &self.cache, "crates", &package_name),
                clients::registries::lookup(&self.cfg, &self.cache, "npm", &package_name),
                clients::registries::lookup(&self.cfg, &self.cache, "pypi", &package_name),
                clients::registries::lookup(&self.cfg, &self.cache, "rubygems", &package_name),
            );
            let oks: Vec<(&'static str, RegistryInfo)> =
                [("crates", cr), ("npm", nm), ("pypi", py), ("rubygems", rb)]
                    .into_iter()
                    .filter_map(|(e, r)| r.ok().map(|i| (e, i)))
                    .collect();
            let picked = oks.iter().find(|(_, i)| i.exists).or_else(|| oks.first());
            let (label, reg) = match picked {
                Some((e, i)) => ((*e).to_owned(), Some((*i).clone())),
                None => ("unknown".to_owned(), None),
            };
            let dep = if defer_deps_for_registry_repo {
                None
            } else {
                clients::depsdev::signal(
                    &self.cfg,
                    &self.cache,
                    &label,
                    &package_name,
                    resolved_repo.as_deref(),
                )
                .await
                .ok()
                .flatten()
            };
            (reg, label, dep)
        } else {
            let deps_eco: &str = match explicit {
                VerifyEcosystem::Github => "github",
                VerifyEcosystem::Crates => "crates",
                VerifyEcosystem::Npm => "npm",
                VerifyEcosystem::Pypi => "pypi",
                VerifyEcosystem::Rubygems => "rubygems",
                VerifyEcosystem::Go => "go",
                VerifyEcosystem::Auto => inferred.unwrap_or("auto"),
            };
            let registry_fut = async {
                match registry_eco {
                    Some(e) => {
                        clients::registries::lookup(&self.cfg, &self.cache, e, &package_name)
                            .await
                            .ok()
                    }
                    None => None,
                }
            };
            let deps_fut = async {
                if defer_deps_for_registry_repo {
                    None
                } else {
                    clients::depsdev::signal(
                        &self.cfg,
                        &self.cache,
                        deps_eco,
                        &package_name,
                        resolved_repo.as_deref(),
                    )
                    .await
                    .ok()
                    .flatten()
                }
            };
            let (reg, dep) = tokio::join!(registry_fut, deps_fut);
            let label = match explicit {
                VerifyEcosystem::Github => "github".to_owned(),
                VerifyEcosystem::Crates => "crates".to_owned(),
                VerifyEcosystem::Npm => "npm".to_owned(),
                VerifyEcosystem::Pypi => "pypi".to_owned(),
                VerifyEcosystem::Rubygems => "rubygems".to_owned(),
                VerifyEcosystem::Go => "go".to_owned(),
                VerifyEcosystem::Auto => inferred.map(str::to_owned).unwrap_or_else(|| {
                    if resolved_repo.is_some() {
                        "github".to_owned()
                    } else {
                        "unknown".to_owned()
                    }
                }),
            };
            (reg, label, dep)
        };

        if defer_deps_for_registry_repo {
            if let Some(slug) = registry
                .as_ref()
                .and_then(|r| r.repo_url.as_deref())
                .and_then(clients::github_repo_slug)
            {
                resolved_repo = Some(slug.clone());
                details = match clients::github::lookup_repo(&self.cfg, &self.cache, &slug).await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %scrub_secrets(&e.to_string()), slug = %slug, "github repository lookup failed");
                        repo_lookup_failed = true;
                        None
                    }
                };
            }
            deps = clients::depsdev::signal(
                &self.cfg,
                &self.cache,
                &eco_label,
                &package_name,
                resolved_repo.as_deref(),
            )
            .await
            .ok()
            .flatten();
        }

        Ok(verify::evaluate_verification(VerificationInput {
            target: params.target.trim(),
            ecosystem: &eco_label,
            resolved_repo: resolved_repo.as_deref(),
            repo: details.as_ref().map(|d| &d.summary),
            detail: details.as_ref(),
            registry: registry.as_ref(),
            deps: deps.as_ref(),
            offline: self.cfg.privacy == PrivacyProfile::Offline,
            repo_lookup_failed,
            policy: &self.cfg.policy,
        }))
    }

    pub async fn doctor(&self) -> DoctorReport {
        let token_present = tokio::task::spawn_blocking(github_token_present)
            .await
            .unwrap_or(false);
        let CacheStats {
            entries,
            fresh_entries,
        } = self.cache.stats().unwrap_or(CacheStats {
            entries: 0,
            fresh_entries: 0,
        });
        let search_url_configured = self.cfg.search_url.is_some();
        let search_url_ready =
            if search_url_configured && self.cfg.privacy != PrivacyProfile::Offline {
                let base = self
                    .cfg
                    .search_url
                    .as_deref()
                    .unwrap_or_default()
                    .trim_end_matches('/');
                match SafeHttpClient::new(self.cfg.search_url.as_deref()) {
                    Ok(c) => Some(c.get_text(&format!("{base}/readyz"), None).await.is_ok()),
                    Err(_) => Some(false),
                }
            } else {
                None
            };
        DoctorReport {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            github_token_present: token_present,
            privacy: self.cfg.privacy,
            cache_stats: DoctorCacheStats {
                entries,
                fresh_entries,
            },
            search_url_configured,
            search_url_ready,
        }
    }
}

fn unauthenticated_github_warning(cfg: &RuntimeConfig) -> Option<String> {
    if cfg.privacy == PrivacyProfile::Offline || !cfg.allow_unauth_github {
        return None;
    }
    clients::github::github_token().is_none().then(|| {
        "unauthenticated GitHub REST fallback active (60 req/hr limit); set GITHUB_TOKEN or run gh auth login for GraphQL".to_owned()
    })
}

fn unwrap_client<T>(
    result: Result<Vec<T>, ClientError>,
    label: &str,
    warnings: &mut Vec<String>,
) -> Vec<T> {
    match result {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("{label} failed: {}", scrub_secrets(&e.to_string())));
            Vec::new()
        }
    }
}

fn push_backfill_slug(slug: &str, seen: &mut HashSet<String>, extra: &mut Vec<String>) {
    if validate_repo_slug(slug).is_err() {
        return;
    }
    if seen.insert(slug.to_lowercase()) {
        extra.push(slug.to_owned());
    }
}

fn backfill_slugs(
    web_hits: &[SearchHit],
    hn_mentions: &[HnMention],
    seen: &mut HashSet<String>,
) -> Vec<String> {
    let mut extra = Vec::new();
    for hit in web_hits {
        if extra.len() >= RUSTXNG_SLUG_BACKFILL {
            break;
        }
        if let Some(slug) = hit.extracted_slug.as_deref() {
            push_backfill_slug(slug, seen, &mut extra);
        }
    }
    for mention in hn_mentions {
        if extra.len() >= RUSTXNG_SLUG_BACKFILL {
            break;
        }
        if let Some(slug) = mention.url.as_deref().and_then(clients::github_repo_slug) {
            push_backfill_slug(&slug, seen, &mut extra);
        }
    }
    extra
}

async fn backfill_repo_details(
    cfg: &RuntimeConfig,
    cache: &Arc<Cache>,
    web_hits: &[SearchHit],
    hn_mentions: &[HnMention],
    seen: &mut HashSet<String>,
    language: Option<&str>,
    warnings: &mut Vec<String>,
) -> Vec<RepoDetails> {
    let extra = backfill_slugs(web_hits, hn_mentions, seen);
    if extra.is_empty() {
        return Vec::new();
    }
    match clients::github::batch_compare_repos(cfg, cache, &extra).await {
        Ok(details) => details
            .into_iter()
            .filter(|d| backfill_matches_language(d, language))
            .collect(),
        Err(e) => {
            warnings.push(format!(
                "github slug backfill failed: {}",
                scrub_secrets(&e.to_string())
            ));
            Vec::new()
        }
    }
}

fn backfill_matches_language(detail: &RepoDetails, language: Option<&str>) -> bool {
    let Some(lang) = language.map(str::trim).filter(|l| !l.is_empty()) else {
        return true;
    };
    detail
        .summary
        .language
        .as_deref()
        .is_some_and(|l| clients::github::language_token_eq(l, lang))
}

fn is_alt_query_filler(token: &str) -> bool {
    let t = token.trim_matches(|c: char| !c.is_alphanumeric());
    clients::github::is_search_filler(t)
        || ALT_QUERY_FILLER.iter().any(|f| t.eq_ignore_ascii_case(f))
}

fn alt_gh_query(terms: &[String], fallback: &str) -> String {
    let core: Vec<&str> = terms.iter().take(3).map(String::as_str).collect();
    if core.is_empty() {
        format!("{fallback} sort:stars")
    } else {
        format!("{} sort:stars", core.join(" "))
    }
}

fn alternative_queries(
    target: &str,
    summary: Option<&RepoSummary>,
    is_slug: bool,
) -> (String, String) {
    if let Some(s) = summary {
        let repo_name = s
            .slug
            .rsplit('/')
            .next()
            .filter(|n| !n.is_empty())
            .unwrap_or(s.slug.as_str());
        let lang = s.language.as_deref().map(str::to_ascii_lowercase);
        let is_lang = |t: &str| lang.as_deref().is_some_and(|l| t.eq_ignore_ascii_case(l));
        let mut terms: Vec<String> = Vec::new();
        for topic in &s.topics {
            if terms.len() >= 3 {
                break;
            }
            let t = topic.trim();
            if t.is_empty()
                || is_lang(t)
                || is_alt_query_filler(t)
                || terms.iter().any(|x| x.eq_ignore_ascii_case(t))
            {
                continue;
            }
            terms.push(t.to_owned());
        }
        if let Some(desc) = &s.description {
            for tok in desc.split(|c: char| !c.is_alphanumeric()) {
                if terms.len() >= 6 {
                    break;
                }
                let t = tok.trim();
                if t.len() < 3
                    || is_lang(t)
                    || is_alt_query_filler(t)
                    || terms.iter().any(|x| x.eq_ignore_ascii_case(t))
                {
                    continue;
                }
                terms.push(t.to_owned());
            }
        }
        let gh = alt_gh_query(&terms, repo_name);
        return (gh, format!("{repo_name} alternative"));
    }
    if is_slug {
        let name = target.rsplit('/').next().unwrap_or(target);
        return (format!("{name} sort:stars"), format!("{name} alternative"));
    }
    let kept: Vec<String> = target
        .split_whitespace()
        .filter(|t| !is_alt_query_filler(t))
        .map(str::to_owned)
        .collect();
    (alt_gh_query(&kept, target), format!("{target} alternative"))
}

fn infer_ecosystem(language: Option<&str>) -> Option<&'static str> {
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
    } else if l.contains("java") {
        Some("maven")
    } else {
        None
    }
}

fn infer_package(detail: &RepoDetails) -> (Option<&'static str>, String) {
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

fn registry_matches(info: &RegistryInfo, slug: &str) -> bool {
    info.exists
        && info
            .repo_url
            .as_deref()
            .and_then(clients::github_repo_slug)
            .is_some_and(|s| s.eq_ignore_ascii_case(slug))
}

fn markdown_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

fn compact_count(value: u64) -> String {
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

pub fn compare_markdown(profile: &str, privacy: PrivacyProfile, items: &[CompareItem]) -> String {
    let mut md = format!("# OSS comparison (profile: {profile}, privacy: {privacy:?})\n\n");
    md.push_str(
        "| # | Repository | Score | Stars | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |\n",
    );
    md.push_str("|---|---|---:|---:|---|---|---:|---:|---:|---:|---|\n");
    let mut ordered: Vec<&CompareItem> = items.iter().collect();
    ordered.sort_by(|a, b| b.scored.total_score.total_cmp(&a.scored.total_score));
    for (i, item) in ordered.into_iter().enumerate() {
        let summary = &item.detail.summary;
        let license = effective_license(summary, item.registry.as_ref())
            .or(summary.license_name.as_deref())
            .unwrap_or("-");
        let latest = summary.latest_release.as_deref().or_else(|| {
            item.registry
                .as_ref()
                .and_then(|r| r.latest_version.as_deref())
        });
        let downloads = item
            .registry
            .as_ref()
            .and_then(|r| r.downloads_total.or(r.downloads_recent))
            .map(compact_count)
            .unwrap_or_else(|| "-".to_owned());
        let deps = item
            .deps
            .as_ref()
            .and_then(|d| d.transitive_deps)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let cves = item
            .deps
            .as_ref()
            .filter(|d| d.advisories_checked || d.vuln_count > 0)
            .map(|d| d.vuln_count.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let scorecard = item
            .deps
            .as_ref()
            .and_then(|d| d.osc_score)
            .map(|s| format!("{s:.1}"))
            .unwrap_or_else(|| "-".to_owned());
        let flags = if item.scored.risk_flags.is_empty() {
            "-".to_owned()
        } else {
            item.scored.risk_flags.join(", ")
        };
        md.push_str(&format!(
            "| {} | {} | {:.1} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            i + 1,
            markdown_cell(&summary.slug),
            item.scored.total_score,
            summary.stars,
            markdown_cell(license),
            markdown_cell(latest.unwrap_or("-")),
            downloads,
            deps,
            cves,
            scorecard,
            markdown_cell(&flags)
        ));
    }
    md
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyEcosystem {
    Github,
    Crates,
    Npm,
    Pypi,
    Rubygems,
    Go,
    Auto,
}

fn normalize_verify_ecosystem(raw: &str) -> Option<VerifyEcosystem> {
    match raw.to_ascii_lowercase().as_str() {
        "github" => Some(VerifyEcosystem::Github),
        "crates" | "cargo" | "rust" => Some(VerifyEcosystem::Crates),
        "npm" | "node" | "javascript" | "js" => Some(VerifyEcosystem::Npm),
        "pypi" | "python" | "pip" => Some(VerifyEcosystem::Pypi),
        "rubygems" | "ruby" | "gem" => Some(VerifyEcosystem::Rubygems),
        "go" | "golang" => Some(VerifyEcosystem::Go),
        "auto" | "" => Some(VerifyEcosystem::Auto),
        _ => None,
    }
}

enum TargetKind {
    Repo(String),
    Package(String),
}

fn validate_package_name(target: &str) -> Result<(), EngineError> {
    let t = target.trim();
    let safe = !t.is_empty()
        && t.len() <= 128
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '@' | '/'));
    if safe {
        Ok(())
    } else {
        Err(EngineError::Invalid(
            "target is neither a valid owner/repo slug nor a safe package name".to_owned(),
        ))
    }
}

fn github_token_present() -> bool {
    clients::github::github_token().is_some()
}

#[cfg(test)]
mod tests {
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
