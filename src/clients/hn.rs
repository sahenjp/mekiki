use super::*;
use crate::config::PrivacyProfile;
use serde_json::Value;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(transparent)]
pub struct MentionCount(pub Option<u64>);

impl std::fmt::Display for MentionCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(n) => write!(f, "{n}"),
            None => f.write_str("unknown"),
        }
    }
}

impl PartialEq<u64> for MentionCount {
    fn eq(&self, rhs: &u64) -> bool {
        self.0 == Some(*rhs)
    }
}

impl PartialOrd<u64> for MentionCount {
    fn partial_cmp(&self, rhs: &u64) -> Option<std::cmp::Ordering> {
        self.0?.partial_cmp(rhs)
    }
}

const HN_FILLER_WORDS: &[&str] = &[
    "fast",
    "fastest",
    "best",
    "modern",
    "simple",
    "lightweight",
    "good",
    "popular",
    "awesome",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HnMention {
    pub title: String,
    pub url: Option<String>,
    #[serde(default)]
    pub points: MentionCount,
    #[serde(default)]
    pub num_comments: MentionCount,
    pub created_at: Option<String>,
}

fn normalized_token(token: &str) -> &str {
    token.trim_matches(|c: char| !c.is_alphanumeric())
}

fn is_filler(token: &str) -> bool {
    HN_FILLER_WORDS
        .iter()
        .any(|&f| normalized_token(token).eq_ignore_ascii_case(f))
}

fn core_keywords(query: &str) -> Vec<String> {
    query
        .split_whitespace()
        .map(normalized_token)
        .filter(|t| t.len() >= 3 && !is_filler(t))
        .map(str::to_ascii_lowercase)
        .collect()
}

fn cleaned_query(query: &str) -> String {
    if core_keywords(query).len() < 2 {
        return query.to_owned();
    }
    query
        .split_whitespace()
        .filter(|t| {
            let n = normalized_token(t);
            !n.is_empty() && !is_filler(t)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn mention_matches_core(mention: &HnMention, keywords: &[String]) -> bool {
    if keywords.is_empty() {
        return true;
    }
    let title = mention.title.to_ascii_lowercase();
    let url = mention
        .url
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    keywords
        .iter()
        .any(|k| title.contains(k.as_str()) || url.contains(k.as_str()))
}

pub async fn search(
    cfg: &RuntimeConfig,
    cache: &Cache,
    query: &str,
    limit: usize,
) -> Result<Vec<HnMention>, ClientError> {
    let keywords = core_keywords(query);
    let q = cleaned_query(query);
    let key = format!("hn:{q}:{limit}");
    let raw: Vec<HnMention> = if let Some(v) = parse_cached(cache, &key)? {
        v
    } else {
        if cfg.privacy != PrivacyProfile::Standard {
            return Ok(Vec::new());
        }
        check_outbound(cfg, query)?;
        let c = client(cfg)?;
        let url = format!(
            "https://hn.algolia.com/api/v1/search?query={}&tags=story&hitsPerPage={}",
            url_encode(&q),
            limit.min(50)
        );
        let body = c.get_json::<Value>(&url, None).await?;
        let hits = body
            .get("hits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let out: Vec<HnMention> = hits
            .iter()
            .filter_map(|h| {
                let title = h.get("title").and_then(Value::as_str).unwrap_or_default();
                let (title, _) = clean(title, 512);
                if title.is_empty() {
                    return None;
                }
                Some(HnMention {
                    title,
                    url: h
                        .get("url")
                        .and_then(Value::as_str)
                        .map(|u| clean(u, 2048).0)
                        .filter(|s| !s.is_empty()),
                    points: MentionCount(h.get("points").and_then(Value::as_u64)),
                    num_comments: MentionCount(h.get("num_comments").and_then(Value::as_u64)),
                    created_at: h
                        .get("created_at")
                        .and_then(Value::as_str)
                        .map(|s| clean(s, 64).0),
                })
            })
            .collect();
        cache_json(cache, &key, "hn", &out, 1800, None)?;
        out
    };
    if keywords.is_empty() {
        return Ok(raw);
    }
    let matched: Vec<HnMention> = raw
        .iter()
        .filter(|h| mention_matches_core(h, &keywords))
        .cloned()
        .collect();
    Ok(if matched.is_empty() { raw } else { matched })
}

#[test]
fn unknown_counts_remain_distinct_from_zero() {
    let mention: HnMention = serde_json::from_str(r#"{"title":"story","num_comments":0}"#).unwrap();
    assert_eq!(mention.points.to_string(), "unknown");
    assert_eq!(mention.num_comments, 0);
    assert!(serde_json::json!(mention)["points"].is_null());
}
