use crate::clients::{
    Cache, ClientError, ReleaseNote, RepoDetails, RepoSummary, cache_json, clean, client, online,
    parse_cached, url_encode,
};
use crate::config::RuntimeConfig;
use crate::security::{NetError, SafeHttpClient, scrub_secrets, validate_repo_slug};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

use super::graphql::{graphql_batch_compare, graphql_lookup_repo, graphql_search_once};
use super::{
    REPO_CACHE_TTL, SEARCH_FILLER_WORDS, github_token, sanitize_release_notes, sanitize_summary,
};

const MANIFEST_FILES: [&str; 5] = [
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "build.rs",
];
pub(super) const COMPARE_MANIFESTS: [&str; 4] =
    ["Cargo.toml", "package.json", "pyproject.toml", "go.mod"];
const NPM_HOOKS: [&str; 3] = ["preinstall", "install", "postinstall"];
const GRAPHQL_BATCH_SIZE: usize = 20;

#[derive(Debug, Deserialize)]
struct NamedManifest {
    name: Option<String>,
}
#[derive(Debug, Deserialize)]
struct CargoManifest {
    package: Option<NamedManifest>,
}
#[derive(Debug, Deserialize)]
struct PyProjectManifest {
    project: Option<NamedManifest>,
    tool: Option<PyProjectTool>,
}
#[derive(Debug, Deserialize)]
struct PyProjectTool {
    poetry: Option<NamedManifest>,
}

pub fn manifest_package_name(file: &str, text: &str) -> Option<String> {
    match file {
        "Cargo.toml" => toml::from_str::<CargoManifest>(text).ok()?.package?.name,
        "pyproject.toml" => {
            let v = toml::from_str::<PyProjectManifest>(text).ok()?;
            let project_name = v.project.and_then(|p| p.name);
            let poetry_name = v.tool.and_then(|t| t.poetry).and_then(|p| p.name);
            project_name.or(poetry_name)
        }
        "package.json" => serde_json::from_str::<Value>(text)
            .ok()?
            .get("name")?
            .as_str()
            .map(str::to_owned),
        "go.mod" => text.lines().find_map(|line| {
            let line = line.trim();
            if line.starts_with("//") {
                return None;
            }
            let rest = line.strip_prefix("module ")?;
            let path = rest.split("//").next().unwrap_or(rest).trim();
            (!path.is_empty()).then(|| path.to_owned())
        }),
        _ => None,
    }
}

fn manifest_priority(language: Option<&str>) -> [&'static str; 3] {
    let l = language.unwrap_or_default().to_ascii_lowercase();
    if l.contains("rust") {
        ["Cargo.toml", "pyproject.toml", "package.json"]
    } else if l.contains("python") {
        ["pyproject.toml", "Cargo.toml", "package.json"]
    } else if l.contains("javascript") || l.contains("typescript") {
        ["package.json", "pyproject.toml", "Cargo.toml"]
    } else if l == "go" || l == "golang" {
        ["go.mod", "Cargo.toml", "package.json"]
    } else {
        ["Cargo.toml", "pyproject.toml", "package.json"]
    }
}

pub(super) fn choose_manifest_package(
    candidates: &HashMap<String, String>,
    language: Option<&str>,
) -> Option<String> {
    manifest_priority(language)
        .iter()
        .find_map(|name| candidates.get(*name).cloned())
}

fn summary_from_rest(v: &Value, slug: &str) -> RepoSummary {
    let license = v.get("license").cloned().unwrap_or(Value::Null);
    RepoSummary {
        slug: slug.to_owned(),
        name: v
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        description: v
            .get("description")
            .and_then(Value::as_str)
            .map(|s| clean(s, 4096).0),
        url: v
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        stars: v
            .get("stargazers_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        forks: v.get("forks_count").and_then(Value::as_u64).unwrap_or(0),
        archived: v.get("archived").and_then(Value::as_bool).unwrap_or(false),
        is_fork: v.get("fork").and_then(Value::as_bool).unwrap_or(false),
        created_at: v
            .get("created_at")
            .and_then(Value::as_str)
            .map(str::to_owned),
        updated_at: v
            .get("updated_at")
            .and_then(Value::as_str)
            .map(str::to_owned),
        pushed_at: v
            .get("pushed_at")
            .and_then(Value::as_str)
            .map(str::to_owned),
        language: v.get("language").and_then(Value::as_str).map(str::to_owned),
        license_spdx: license
            .get("spdx_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        license_name: license
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned),
        topics: v
            .get("topics")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        open_issues: v
            .get("open_issues_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        ..Default::default()
    }
}

pub(super) fn release_notes_from_rest(v: &Value) -> Vec<ReleaseNote> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|r| ReleaseNote {
                    tag: r
                        .get("tag_name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    name: r.get("name").and_then(Value::as_str).map(str::to_owned),
                    published_at: r
                        .get("published_at")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    body: r
                        .get("body")
                        .and_then(Value::as_str)
                        .map(|s| clean(s, 2048).0),
                    prompt_injection_suspected: false,
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn npm_install_hooks(package_json: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(package_json) else {
        return Vec::new();
    };
    let scripts = v.get("scripts").cloned().unwrap_or(Value::Null);
    NPM_HOOKS
        .iter()
        .copied()
        .filter(|k| {
            scripts
                .get(*k)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        })
        .map(str::to_owned)
        .collect()
}

pub(super) fn is_confirmed_repo_not_found(err: &NetError) -> bool {
    err.is_not_found()
}

async fn rest_compare_repo(
    c: &SafeHttpClient,
    slug: &str,
    token: Option<&str>,
) -> Result<Option<RepoDetails>, ClientError> {
    let (owner, repo) = slug
        .split_once('/')
        .ok_or_else(|| ClientError::Invalid(slug.to_owned()))?;
    let auth = token.map(|t| format!("Bearer {t}"));
    let api = match c
        .get_json::<Value>(
            &format!("https://api.github.com/repos/{owner}/{repo}"),
            auth.as_deref(),
        )
        .await
    {
        Ok(api) => api,
        Err(e) if is_confirmed_repo_not_found(&e) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if api.is_null() {
        return Err(ClientError::Decode(
            "github repository response was null".to_owned(),
        ));
    }
    let mut injection = false;
    let mut releases = c
        .get_json::<Value>(
            &format!("https://api.github.com/repos/{owner}/{repo}/releases?per_page=3"),
            auth.as_deref(),
        )
        .await
        .map(|v| release_notes_from_rest(&v))
        .unwrap_or_default();
    injection |= sanitize_release_notes(&mut releases);
    let tree = c
        .get_json::<Value>(
            &format!("https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD"),
            auth.as_deref(),
        )
        .await
        .unwrap_or(Value::Null);
    let top_level: Vec<&str> = tree
        .get("tree")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("path").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    let manifests: Vec<String> = MANIFEST_FILES
        .iter()
        .copied()
        .filter(|f| top_level.contains(f))
        .map(str::to_owned)
        .collect();
    let mut readme = None;
    if let Ok(text) = c
        .get_text(
            &format!("https://raw.githubusercontent.com/{owner}/{repo}/HEAD/README.md"),
            None,
        )
        .await
    {
        let (r, inj) = clean(&text, 8192);
        injection |= inj;
        if !r.is_empty() {
            readme = Some(r);
        }
    }
    let mut summary = summary_from_rest(&api, slug);
    injection |= sanitize_summary(&mut summary);
    let mut hooks = Vec::new();
    let mut manifest_packages = HashMap::new();
    for file in ["Cargo.toml", "package.json", "pyproject.toml", "go.mod"] {
        if !manifests.iter().any(|m| m == file) {
            continue;
        }
        let Ok(text) = c
            .get_text(
                &format!("https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{file}"),
                None,
            )
            .await
        else {
            continue;
        };
        let (_, manifest_inj) = clean(&text, 65536);
        injection |= manifest_inj;
        if file == "package.json" {
            hooks = npm_install_hooks(&text);
        }
        if let Some(name) = manifest_package_name(file, &text) {
            let (cleaned, name_inj) = clean(&name, 256);
            injection |= name_inj;
            if !cleaned.is_empty() {
                manifest_packages.insert(file.to_owned(), cleaned);
            }
        }
    }
    summary.latest_release = releases.first().map(|r| r.tag.clone());
    summary.latest_release_published_at = releases.first().and_then(|r| r.published_at.clone());
    let manifest_package = choose_manifest_package(&manifest_packages, summary.language.as_deref());
    Ok(Some(RepoDetails {
        summary,
        readme,
        releases,
        install_hook_present: manifests.iter().any(|m| m == "build.rs") || !hooks.is_empty(),
        manifests,
        commit_count: None,
        prompt_injection_suspected: injection,
        manifest_package,
    }))
}

pub(crate) fn language_token_eq(token: &str, language: &str) -> bool {
    token
        .trim_matches(|c: char| {
            matches!(
                c,
                ',' | '.' | ';' | ':' | '!' | '?' | '"' | '\'' | '(' | ')' | '[' | ']'
            )
        })
        .eq_ignore_ascii_case(language.trim())
}

pub fn infer_language_hint(query: &str) -> Option<&'static str> {
    query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .find_map(|token| {
            if token.eq_ignore_ascii_case("rust") {
                Some("Rust")
            } else if token.eq_ignore_ascii_case("python") {
                Some("Python")
            } else if token.eq_ignore_ascii_case("typescript") {
                Some("TypeScript")
            } else if token.eq_ignore_ascii_case("javascript") {
                Some("JavaScript")
            } else if token.eq_ignore_ascii_case("golang") {
                Some("Go")
            } else if token.eq_ignore_ascii_case("ruby") {
                Some("Ruby")
            } else {
                None
            }
        })
}

pub(super) fn dedupe_language_token(query: &str, language: Option<&str>) -> String {
    let Some(lang) = language.map(str::trim).filter(|l| !l.is_empty()) else {
        return query.to_owned();
    };
    let kept: Vec<&str> = query
        .split_whitespace()
        .filter(|tok| !language_token_eq(tok, lang))
        .collect();
    if kept.is_empty() {
        query.to_owned()
    } else {
        kept.join(" ")
    }
}

fn github_search_text(query: &str, language: Option<&str>) -> String {
    match language.map(str::trim).filter(|l| !l.is_empty()) {
        Some(l) => format!("{query} language:{l}"),
        None => query.to_owned(),
    }
}

fn normalized_token(token: &str) -> &str {
    token.trim_matches(|c: char| !c.is_alphanumeric())
}

pub(crate) fn is_search_filler(token: &str) -> bool {
    SEARCH_FILLER_WORDS
        .iter()
        .any(|&f| normalized_token(token).eq_ignore_ascii_case(f))
}

fn core_terms(query: &str, language: Option<&str>) -> Vec<String> {
    dedupe_language_token(query, language)
        .split_whitespace()
        .map(normalized_token)
        .filter(|t| !t.is_empty() && !is_search_filler(t))
        .take(6)
        .map(str::to_owned)
        .collect()
}

pub fn core_search_query(query: &str, language: Option<&str>) -> Option<String> {
    let terms = core_terms(query, language);
    if terms.is_empty() {
        return None;
    }
    let keep = if terms.len() > 3 { 3 } else { 2 };
    let core: Vec<&str> = terms
        .iter()
        .take(keep.min(terms.len()))
        .map(String::as_str)
        .collect();
    let mut q = core.join(" ");
    if let Some(l) = language.map(str::trim).filter(|l| !l.is_empty()) {
        q.push_str(&format!(" language:{l}"));
    }
    q.push_str(" sort:stars");
    Some(q)
}

async fn github_search_once(
    c: &SafeHttpClient,
    cfg: &RuntimeConfig,
    cache: &Cache,
    key: &str,
    token: Option<&str>,
    q: &str,
    limit: usize,
) -> Result<Vec<RepoSummary>, ClientError> {
    if let Some(token) = token {
        return graphql_search_once(c, cache, key, token, q, limit).await;
    }
    if !cfg.allow_unauth_github {
        return Ok(Vec::new());
    }
    let etag = cache.get_etag(key).ok().flatten();
    let url = format!(
        "https://api.github.com/search/repositories?q={}&per_page={}",
        url_encode(q),
        limit.min(100)
    );
    let (body, new_etag, unchanged) = c
        .get_json_with_etag::<Value>(&url, None, etag.as_deref())
        .await?;
    if unchanged {
        let cached = cache
            .get_stale(key)
            .map_err(|e| ClientError::Decode(e.to_string()))?
            .map(|s| serde_json::from_str::<Vec<RepoSummary>>(&s))
            .transpose()
            .map_err(|e| ClientError::Decode(e.to_string()))?
            .unwrap_or_default();
        let _ = cache.touch(key, 900);
        return Ok(cached);
    }
    let value = body.unwrap_or_default();
    let rows: Vec<RepoSummary> = value
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|v| {
                    let mut summary = summary_from_rest(
                        v,
                        v.get("full_name")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                    );
                    sanitize_summary(&mut summary);
                    summary
                })
                .collect()
        })
        .unwrap_or_default();
    cache_json(cache, key, "discover", &rows, 900, new_etag.as_deref())?;
    Ok(rows)
}

async fn github_search_cached(
    c: &SafeHttpClient,
    cfg: &RuntimeConfig,
    cache: &Cache,
    key: &str,
    token: Option<&str>,
    q: &str,
    limit: usize,
) -> Result<Vec<RepoSummary>, ClientError> {
    if let Some(v) = parse_cached(cache, key)? {
        return Ok(v);
    }
    github_search_once(c, cfg, cache, key, token, q, limit).await
}

pub async fn search_repos(
    cfg: &RuntimeConfig,
    cache: &Cache,
    query: &str,
    language: Option<&str>,
    limit: usize,
) -> Result<Vec<RepoSummary>, ClientError> {
    let lang = language.map(str::trim).filter(|l| !l.is_empty());
    let query = dedupe_language_token(query, lang);
    let key = format!("discover:{}:{}:{}", query, lang.unwrap_or_default(), limit);
    if let Some(v) = parse_cached(cache, &key)? {
        return Ok(v);
    }
    if !online(cfg.privacy) {
        return Ok(Vec::new());
    }
    let c = client(cfg)?;
    let token = github_token();
    let q = github_search_text(&query, lang);
    let raw_key = format!("discover-q:{q}:{limit}");
    let raw_search = github_search_cached(&c, cfg, cache, &raw_key, token.as_deref(), &q, limit);
    let effective_lang = lang.or_else(|| infer_language_hint(&query));
    let core_q = core_search_query(&query, effective_lang).filter(|core_q| core_q != &q);
    let (raw_results, core_results) = if let Some(core_q) = core_q {
        let core_key = format!("discover-core:{core_q}:{limit}");
        let core_search =
            github_search_cached(&c, cfg, cache, &core_key, token.as_deref(), &core_q, limit);
        let (raw_results, core_results) = tokio::join!(raw_search, core_search);
        match (raw_results, core_results) {
            (Ok(r), Ok(c)) => (r, Some(c)),
            (Ok(r), Err(e)) => {
                tracing::warn!(error = %scrub_secrets(&e.to_string()), "github core search failed; using raw search results");
                (r, None)
            }
            (Err(e), Ok(c)) => {
                tracing::warn!(error = %scrub_secrets(&e.to_string()), "github raw search failed; using core search results");
                (Vec::new(), Some(c))
            }
            (Err(e), Err(_)) => return Err(e),
        }
    } else {
        (raw_search.await?, None)
    };
    let mut result = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for hit in raw_results
        .into_iter()
        .chain(core_results.into_iter().flatten())
    {
        if seen.insert(hit.slug.to_lowercase()) {
            result.push(hit);
        }
    }
    result.truncate((limit.saturating_mul(2)).min(100));
    cache_json(cache, &key, "discover", &result, 900, None)?;
    Ok(result)
}

pub async fn lookup_repo(
    cfg: &RuntimeConfig,
    cache: &Cache,
    slug: &str,
) -> Result<Option<RepoDetails>, ClientError> {
    crate::clients::check_outbound(cfg, slug)?;
    validate_repo_slug(slug).map_err(|e| ClientError::Invalid(e.to_string()))?;
    let cache_key = format!("repo:{slug}");
    if let Some(details) = parse_cached(cache, &cache_key)? {
        return Ok(Some(details));
    }
    if !online(cfg.privacy) {
        return Ok(None);
    }

    let c = client(cfg)?;
    let token = github_token();
    if let Some(t) = token.as_deref() {
        match graphql_lookup_repo(&c, t, slug).await {
            Ok(Some(details)) => {
                cache_json(cache, &cache_key, "repo", &details, REPO_CACHE_TTL, None)?;
                return Ok(Some(details));
            }
            Ok(None) => return Ok(None),
            Err(e) => {
                tracing::warn!(error = %e, slug = %slug, "github graphql repository lookup failed; falling back to REST");
            }
        }
    }

    match rest_compare_repo(&c, slug, token.as_deref()).await? {
        Some(details) => {
            cache_json(cache, &cache_key, "repo", &details, REPO_CACHE_TTL, None)?;
            Ok(Some(details))
        }
        None => Ok(None),
    }
}

pub async fn batch_compare_repos(
    cfg: &RuntimeConfig,
    cache: &Cache,
    slugs: &[String],
) -> Result<Vec<RepoDetails>, ClientError> {
    for slug in slugs {
        crate::clients::check_outbound(cfg, slug)?;
        validate_repo_slug(slug).map_err(|e| ClientError::Invalid(e.to_string()))?;
    }
    let mut slots: Vec<Option<RepoDetails>> = Vec::with_capacity(slugs.len());
    let mut pending: Vec<String> = Vec::new();
    for slug in slugs {
        match parse_cached(cache, &format!("repo:{slug}"))? {
            Some(v) => slots.push(Some(v)),
            None => {
                slots.push(None);
                if !pending.contains(slug) {
                    pending.push(slug.clone());
                }
            }
        }
    }
    if !online(cfg.privacy) || pending.is_empty() {
        return Ok(slots.into_iter().flatten().collect());
    }
    let c = client(cfg)?;
    let token = github_token();
    let mut fetched: HashMap<String, RepoDetails> = HashMap::new();
    if let Some(t) = token.as_deref() {
        for chunk in pending.chunks(GRAPHQL_BATCH_SIZE) {
            match graphql_batch_compare(&c, t, chunk).await {
                Ok(map) => fetched.extend(map),
                Err(e) => {
                    tracing::warn!(error = %e, "github graphql batch compare failed; falling back to REST");
                    break;
                }
            }
        }
    }
    for slug in &pending {
        if fetched.contains_key(slug) {
            continue;
        }
        match rest_compare_repo(&c, slug, token.as_deref()).await {
            Ok(Some(d)) => {
                fetched.insert(slug.clone(), d);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, slug = %slug, "github repo compare failed");
            }
        }
    }
    for (slug, detail) in &fetched {
        cache_json(
            cache,
            &format!("repo:{slug}"),
            "repo",
            detail,
            REPO_CACHE_TTL,
            None,
        )?;
    }
    Ok(merge_repo_slots(slugs, slots, &fetched))
}

fn merge_repo_slots(
    slugs: &[String],
    slots: Vec<Option<RepoDetails>>,
    fetched: &HashMap<String, RepoDetails>,
) -> Vec<RepoDetails> {
    slugs
        .iter()
        .zip(slots)
        .filter_map(|(slug, cached)| cached.or_else(|| fetched.get(slug).cloned()))
        .collect()
}

#[test]
fn repeated_cold_and_warm_repositories_keep_the_same_slots() {
    let slugs = ["a/b", "a/c", "a/b"].map(str::to_owned);
    let detail = RepoDetails::default();
    let fetched = HashMap::from([(slugs[0].clone(), detail.clone())]);
    let cold = merge_repo_slots(&slugs, vec![None; 3], &fetched);
    let warm = merge_repo_slots(
        &slugs,
        vec![Some(detail.clone()), None, Some(detail)],
        &HashMap::new(),
    );
    assert_eq!(cold.len(), 2);
    assert_eq!(serde_json::json!(cold), serde_json::json!(warm));
}

#[test]
fn rest_does_not_report_missing_triage_as_zero() {
    let summary = summary_from_rest(&serde_json::json!({"open_issues_count":12}), "org/project");
    assert_eq!((summary.closed_issues, summary.merged_prs), (None, None));
}
