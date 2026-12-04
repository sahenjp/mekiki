use super::*;
use crate::config::PrivacyProfile;
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub engine: String,
    pub extracted_slug: Option<String>,
}

fn search_engines() -> String {
    let sanitized = std::env::var("MEKIKI_SEARCH_ENGINES")
        .ok()
        .map(|value| {
            value
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ',' | '_' | '-'))
                .take(128)
                .collect::<String>()
        })
        .filter(|value| !value.is_empty());
    sanitized.unwrap_or_else(|| "github,hackernews,reddit".to_owned())
}

pub async fn search(
    cfg: &RuntimeConfig,
    cache: &Cache,
    query: &str,
    language: Option<&str>,
    limit: usize,
) -> Result<Vec<SearchHit>, ClientError> {
    let enabled = cfg.search_url.is_some()
        && matches!(
            cfg.privacy,
            PrivacyProfile::Standard | PrivacyProfile::SelfHosted
        );
    if !enabled {
        return Ok(Vec::new());
    }
    let effective = match language.map(str::trim).filter(|l| !l.is_empty()) {
        Some(l)
            if !query
                .split_whitespace()
                .any(|tok| github::language_token_eq(tok, l)) =>
        {
            format!("{query} {l}")
        }
        _ => query.to_owned(),
    };
    let key = format!("rustxng:{effective}:{limit}");
    if let Some(v) = parse_cached(cache, &key)? {
        return Ok(v);
    }
    let base = cfg
        .search_url
        .as_deref()
        .unwrap_or_default()
        .trim_end_matches('/');
    let url = format!(
        "{base}/search?q={}&format=json&engines={}",
        url_encode(&effective),
        search_engines()
    );
    let c = client(cfg)?;
    let body = c.get_json::<Value>(&url, None).await?;
    let results = body
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| body.as_array().cloned())
        .unwrap_or_default();
    let out: Vec<SearchHit> = results
        .iter()
        .filter_map(|r| {
            let title = r.get("title").and_then(Value::as_str).unwrap_or_default();
            let url = r.get("url").and_then(Value::as_str).unwrap_or_default();
            if title.is_empty() || url.is_empty() {
                return None;
            }
            let (title, _) = clean(title, 512);
            let snippet_raw = r
                .get("content")
                .or_else(|| r.get("snippet"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let (snippet, _) = clean(snippet_raw, 1024);
            let (url, _) = clean(url, 2048);
            let (engine, _) = clean(
                r.get("engine").and_then(Value::as_str).unwrap_or_default(),
                128,
            );
            Some(SearchHit {
                title,
                url: url.clone(),
                snippet,
                engine,
                extracted_slug: github_repo_slug(&url),
            })
        })
        .take(limit.max(1))
        .collect();
    cache_json(cache, &key, "rustxng", &out, 900, None)?;
    Ok(out)
}
