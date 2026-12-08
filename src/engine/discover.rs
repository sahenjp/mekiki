use crate::cache::Cache;
use crate::clients::{
    self, ClientError, RepoDetails, RepoSummary, hn::HnMention, rustxng::SearchHit,
};
use crate::config::{PrivacyProfile, RuntimeConfig};
use crate::scoring::{ScoredCandidate, score_repo};
use crate::security::{scrub_secrets, validate_query, validate_repo_slug, validate_safe_arg};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::{
    AlternativesParams, AlternativesResult, DEFAULT_PROFILE, DiscoverParams, DiscoverResult,
    Engine, EngineError, MAX_ALTERNATIVES_LIMIT, MAX_DISCOVER_LIMIT, RUSTXNG_SLUG_BACKFILL,
    unauthenticated_github_warning,
};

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

impl Engine {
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

        let (gh, hn_hits, web, registry_slugs) = tokio::join!(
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
            clients::registries::search_registry_slugs(
                &self.cfg,
                &self.cache,
                params.language.as_deref(),
                &query,
                RUSTXNG_SLUG_BACKFILL,
            ),
        );

        let mut warnings = Vec::new();
        if let Some(warning) = unauthenticated_github_warning(&self.cfg) {
            warnings.push(warning);
        }
        let mut summaries = unwrap_client(gh, "github search", &mut warnings);
        let hn_mentions = unwrap_client(hn_hits, "hn search", &mut warnings);
        let web_hits = unwrap_client(web, "web search", &mut warnings);
        let registry_slugs = unwrap_client(registry_slugs, "registry search", &mut warnings);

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
                BackfillSources {
                    registry_slugs: &registry_slugs,
                    web_hits: &web_hits,
                    hn_mentions: &hn_mentions,
                },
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
        let (gh, hn_hits, web, registry_slugs) = tokio::join!(
            clients::github::search_repos(&self.cfg, &self.cache, &gh_query, lang, fetch),
            clients::hn::search(&self.cfg, &self.cache, &mention_query, limit),
            clients::rustxng::search(&self.cfg, &self.cache, &mention_query, lang, limit),
            clients::registries::search_registry_slugs(
                &self.cfg,
                &self.cache,
                lang,
                &mention_query,
                RUSTXNG_SLUG_BACKFILL,
            ),
        );

        let mut summaries = unwrap_client(gh, "github search", &mut warnings);
        let hn_mentions = unwrap_client(hn_hits, "hn search", &mut warnings);
        let web_hits = unwrap_client(web, "web search", &mut warnings);
        let registry_slugs = unwrap_client(registry_slugs, "registry search", &mut warnings);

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
                BackfillSources {
                    registry_slugs: &registry_slugs,
                    web_hits: &web_hits,
                    hn_mentions: &hn_mentions,
                },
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

struct BackfillSources<'a> {
    registry_slugs: &'a [String],
    web_hits: &'a [SearchHit],
    hn_mentions: &'a [HnMention],
}

fn backfill_slugs(sources: &BackfillSources<'_>, seen: &mut HashSet<String>) -> Vec<String> {
    let mut extra = Vec::new();
    for slug in sources.registry_slugs {
        if extra.len() >= RUSTXNG_SLUG_BACKFILL {
            break;
        }
        push_backfill_slug(slug, seen, &mut extra);
    }
    for hit in sources.web_hits {
        if extra.len() >= RUSTXNG_SLUG_BACKFILL {
            break;
        }
        if let Some(slug) = hit.extracted_slug.as_deref() {
            push_backfill_slug(slug, seen, &mut extra);
        }
    }
    for mention in sources.hn_mentions {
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
    sources: BackfillSources<'_>,
    seen: &mut HashSet<String>,
    language: Option<&str>,
    warnings: &mut Vec<String>,
) -> Vec<RepoDetails> {
    let extra = backfill_slugs(&sources, seen);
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

pub(super) fn backfill_matches_language(detail: &RepoDetails, language: Option<&str>) -> bool {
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

pub(super) fn alternative_queries(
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
