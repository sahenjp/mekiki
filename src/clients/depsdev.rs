use super::*;
use crate::security::validate_repo_slug;
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DepsDevSignal {
    pub package: String,
    pub ecosystem: String,
    pub transitive_deps: Option<usize>,
    pub osc_score: Option<f64>,
    pub osc_checks: Vec<(String, f64)>,
    pub vuln_count: usize,
    pub advisory_ids: Vec<String>,
    #[serde(default)]
    pub advisories_checked: bool,
    #[serde(default)]
    pub earliest_published_at: Option<String>,
}

fn system_name(ecosystem: &str) -> Option<&'static str> {
    match ecosystem.to_ascii_lowercase().as_str() {
        "cargo" | "crates" | "rust" => Some("cargo"),
        "npm" | "node" | "javascript" | "js" => Some("npm"),
        "pypi" | "python" | "pip" => Some("pypi"),
        "go" | "golang" => Some("go"),
        "maven" | "java" => Some("maven"),
        "rubygems" | "ruby" | "gem" => Some("rubygems"),
        "nuget" | "dotnet" | "csharp" => Some("nuget"),
        _ => None,
    }
}

fn default_version(body: &Value) -> Option<String> {
    let versions = body.get("versions").and_then(Value::as_array)?;
    versions
        .iter()
        .find(|v| v.get("isDefault").and_then(Value::as_bool).unwrap_or(false))
        .or_else(|| versions.last())
        .and_then(|v| v.get("versionKey"))
        .and_then(|k| k.get("version"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn earliest_published_at(body: &Value) -> Option<String> {
    body.get("versions")?
        .as_array()?
        .iter()
        .filter_map(|v| v.get("publishedAt").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .min()
        .map(str::to_owned)
}

fn parse_transitive_deps(body: &Value) -> Option<usize> {
    let has_error = body
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|e| !e.trim().is_empty());
    if has_error {
        return None;
    }
    let nodes = body.get("nodes").and_then(Value::as_array)?;
    if nodes.is_empty() {
        return None;
    }
    Some(
        nodes
            .iter()
            .filter(|n| n.get("relation").and_then(Value::as_str) != Some("SELF"))
            .count(),
    )
}

async fn version_signal(
    c: &SafeHttpClient,
    system: &str,
    package: &str,
    version: &str,
    signal: &mut DepsDevSignal,
) {
    let base = format!(
        "https://api.deps.dev/v3alpha/systems/{system}/packages/{}/versions/{}",
        url_encode(package),
        url_encode(version)
    );
    if let Ok(v) = c.get_json::<Value>(&base, None).await {
        signal.advisories_checked = true;
        if let Some(keys) = v.get("advisoryKeys").and_then(Value::as_array) {
            signal.advisory_ids = keys
                .iter()
                .filter_map(|k| k.get("id").and_then(Value::as_str).map(str::to_owned))
                .collect();
            signal.vuln_count = signal.advisory_ids.len();
        }
    }
    if let Ok(v) = c
        .get_json::<Value>(&format!("{base}:dependencies"), None)
        .await
    {
        signal.transitive_deps = parse_transitive_deps(&v);
    }
}

async fn project_scorecard(c: &SafeHttpClient, slug: &str, signal: &mut DepsDevSignal) -> bool {
    let Ok((owner, repo)) = validate_repo_slug(slug) else {
        return false;
    };
    let id = url_encode(&format!("github.com/{owner}/{repo}"));
    let Ok(v) = c
        .get_json::<Value>(&format!("https://api.deps.dev/v3alpha/projects/{id}"), None)
        .await
    else {
        return false;
    };
    let Some(card) = v.get("scorecard") else {
        return false;
    };
    signal.osc_score = card.get("overallScore").and_then(Value::as_f64);
    if let Some(checks) = card.get("checks").and_then(Value::as_array) {
        signal.osc_checks = checks
            .iter()
            .filter_map(|ch| {
                let name = ch.get("name").and_then(Value::as_str)?.to_owned();
                let score = ch.get("score").and_then(Value::as_f64).unwrap_or(-1.0);
                Some((name, score))
            })
            .collect();
    }
    true
}

pub async fn signal(
    cfg: &RuntimeConfig,
    cache: &Cache,
    ecosystem: &str,
    package: &str,
    repo_slug: Option<&str>,
) -> Result<Option<DepsDevSignal>, ClientError> {
    signal_for_version(cfg, cache, ecosystem, package, None, repo_slug).await
}

pub async fn signal_for_version(
    cfg: &RuntimeConfig,
    cache: &Cache,
    ecosystem: &str,
    package: &str,
    version: Option<&str>,
    repo_slug: Option<&str>,
) -> Result<Option<DepsDevSignal>, ClientError> {
    if !online(cfg.privacy) {
        return Ok(None);
    }
    let eco = ecosystem.to_ascii_lowercase();
    let key = match version {
        Some(v) => format!(
            "depsdev:{eco}:{package}@{v}:{}",
            repo_slug.unwrap_or_default()
        ),
        None => format!("depsdev:{eco}:{package}:{}", repo_slug.unwrap_or_default()),
    };
    if let Some(v) = parse_cached::<Option<DepsDevSignal>>(cache, &key)? {
        return Ok(v);
    }
    let c = client(cfg)?;
    let mut out = DepsDevSignal {
        package: package.to_owned(),
        ecosystem: eco.clone(),
        ..Default::default()
    };
    let mut found = false;
    if let Some(system) = system_name(&eco) {
        let url = format!(
            "https://api.deps.dev/v3alpha/systems/{system}/packages/{}",
            url_encode(package)
        );
        if let Ok(body) = c.get_json::<Value>(&url, None).await {
            found = true;
            out.earliest_published_at = earliest_published_at(&body);
            let selected = version
                .map(str::to_owned)
                .or_else(|| default_version(&body));
            if let Some(version) = selected {
                version_signal(&c, system, package, &version, &mut out).await;
            }
        }
    }
    if let Some(slug) = repo_slug {
        found |= project_scorecard(&c, slug, &mut out).await;
    }
    let result = found.then_some(out);
    cache_json(cache, &key, "depsdev", &result, 86400, None)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_transitive_deps_returns_none_on_error_or_empty_nodes() {
        let errored =
            json!({"nodes": [], "edges": [], "error": "bytes/^1.2.1: no candidates found"});
        assert_eq!(parse_transitive_deps(&errored), None);

        let empty = json!({"nodes": [], "edges": [], "error": ""});
        assert_eq!(parse_transitive_deps(&empty), None);

        let zero_deps = json!({
            "nodes": [{"versionKey": {"name": "zod"}, "relation": "SELF"}],
            "error": ""
        });
        assert_eq!(parse_transitive_deps(&zero_deps), Some(0));

        let with_deps = json!({
            "nodes": [
                {"relation": "SELF"},
                {"relation": "DIRECT"},
                {"relation": "INDIRECT"}
            ]
        });
        assert_eq!(parse_transitive_deps(&with_deps), Some(2));
    }

    #[test]
    fn earliest_published_at_picks_minimum_timestamp() {
        let body = json!({
            "versions": [
                {"publishedAt": "2024-05-01T00:00:00Z"},
                {"publishedAt": "2019-02-03T10:20:30Z"},
                {"publishedAt": ""}
            ]
        });
        assert_eq!(
            earliest_published_at(&body).as_deref(),
            Some("2019-02-03T10:20:30Z")
        );
    }
}
