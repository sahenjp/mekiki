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
        "cargo" | "crates" | "rust" => Some("CARGO"),
        "npm" | "node" | "javascript" | "js" => Some("NPM"),
        "pypi" | "python" | "pip" => Some("PYPI"),
        "go" | "golang" => Some("GO"),
        "maven" | "java" | "kotlin" | "scala" => Some("MAVEN"),
        "rubygems" | "ruby" | "gem" => Some("RUBYGEMS"),
        "nuget" | "dotnet" | "csharp" => Some("NUGET"),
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
        .map(|s| clean(s, 128).0)
}

fn earliest_published_at(body: &Value) -> Option<String> {
    body.get("versions")?
        .as_array()?
        .iter()
        .filter_map(|v| v.get("publishedAt").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| {
            s.get(..4)
                .and_then(|y| y.parse::<u16>().ok())
                .is_some_and(|y| y > 1900)
                && crate::scoring::parse_timestamp(s).is_some()
        })
        .min()
        .map(|s| clean(s, 64).0)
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

type ScorecardParts = (Option<f64>, Vec<(String, f64)>);

#[derive(Debug, Default)]
struct VersionSignalParts {
    transitive_deps: Option<usize>,
    vuln_count: usize,
    advisory_ids: Vec<String>,
    advisories_checked: bool,
}

fn package_matches(key: &Value, system: &str, package: &str) -> bool {
    key["system"] == system
        && key["name"].as_str().is_some_and(|name| match system {
            "NUGET" => name.eq_ignore_ascii_case(package),
            "PYPI" => name.eq_ignore_ascii_case(&package.replace(['_', '.'], "-")),
            _ => name == package,
        })
}

fn advisory_ids(body: &Value, system: &str, package: &str, version: &str) -> Option<Vec<String>> {
    let key = &body["versionKey"];
    if body.get("error").is_some()
        || !package_matches(key, system, package)
        || key["version"] != version
    {
        return None;
    }
    let Some(keys) = body.get("advisoryKeys") else {
        return Some(Vec::new());
    };
    keys.as_array()?
        .iter()
        .map(|key| {
            let id = clean(key["id"].as_str()?, 128).0;
            (!id.trim().is_empty()).then_some(id)
        })
        .collect()
}

async fn version_signal(
    c: &SafeHttpClient,
    system: &str,
    package: &str,
    version: &str,
) -> VersionSignalParts {
    let base = format!(
        "https://api.deps.dev/v3alpha/systems/{system}/packages/{}/versions/{}",
        url_encode(package),
        url_encode(version)
    );
    let dependencies_url = format!("{base}:dependencies");
    let (advisories, dependencies) = tokio::join!(
        c.get_json::<Value>(&base, None),
        c.get_json::<Value>(&dependencies_url, None),
    );
    let mut out = VersionSignalParts::default();
    if let Ok(v) = advisories
        && let Some(ids) = advisory_ids(&v, system, package, version)
    {
        out.advisories_checked = true;
        out.vuln_count = ids.len();
        out.advisory_ids = ids;
    }
    if let Ok(v) = dependencies
        && v["nodes"].as_array().is_some_and(|nodes| {
            nodes.iter().any(|node| {
                let key = &node["versionKey"];
                node["relation"] == "SELF"
                    && package_matches(key, system, package)
                    && key["version"] == version
            })
        })
    {
        out.transitive_deps = parse_transitive_deps(&v);
    }
    out
}

fn apply_version_parts(signal: &mut DepsDevSignal, parts: VersionSignalParts) {
    signal.transitive_deps = parts.transitive_deps;
    signal.vuln_count = parts.vuln_count;
    signal.advisory_ids = parts.advisory_ids;
    signal.advisories_checked = parts.advisories_checked;
}

async fn project_scorecard(c: &SafeHttpClient, slug: &str) -> Option<ScorecardParts> {
    let (owner, repo) = validate_repo_slug(slug).ok()?;
    let id = url_encode(&format!("github.com/{owner}/{repo}"));
    let v = c
        .get_json::<Value>(&format!("https://api.deps.dev/v3alpha/projects/{id}"), None)
        .await
        .ok()?;
    let name = v.pointer("/projectKey/id")?.as_str()?;
    if !name.eq_ignore_ascii_case(&format!("github.com/{owner}/{repo}")) {
        return None;
    }
    let card = v.get("scorecard")?;
    let score = card.get("overallScore").and_then(Value::as_f64);
    let checks: Vec<_> = card
        .get("checks")
        .and_then(Value::as_array)
        .map(|checks| {
            checks
                .iter()
                .filter_map(|ch| {
                    let name = clean(ch.get("name").and_then(Value::as_str)?, 128).0;
                    let score = ch.get("score").and_then(Value::as_f64).unwrap_or(-1.0);
                    Some((name, score))
                })
                .collect()
        })
        .unwrap_or_default();
    (score.is_some() || !checks.is_empty()).then_some((score, checks))
}

fn apply_scorecard(signal: &mut DepsDevSignal, scorecard: Option<ScorecardParts>) -> bool {
    let Some((score, checks)) = scorecard else {
        return false;
    };
    signal.osc_score = score;
    signal.osc_checks = checks;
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
    let version = version.map(str::trim);
    let mut eco = ecosystem.to_ascii_lowercase();
    // deps.dev has no registry system for these ecosystems, so their cached
    // signal is the GitHub project Scorecard entry.
    let mut system = system_name(&eco);
    if system.is_none() {
        eco = "github".to_owned();
        system = system_name(&eco);
    }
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
    if !online(cfg.privacy) {
        return Ok(None);
    }
    if let Some(v) = version {
        crate::security::validate_version(v).map_err(|e| ClientError::Invalid(e.to_string()))?;
    }
    for value in [Some(package), repo_slug].into_iter().flatten() {
        check_outbound(cfg, value)?;
    }
    let c = client(cfg)?;
    let mut out = DepsDevSignal {
        package: package.to_owned(),
        ecosystem: eco.clone(),
        ..Default::default()
    };
    let package_lookup = async {
        let system = system?;
        let url = format!(
            "https://api.deps.dev/v3alpha/systems/{system}/packages/{}",
            url_encode(package)
        );
        Some(c.get_json::<Value>(&url, None).await)
    };
    let version_lookup = async { Some(version_signal(&c, system?, package, version?).await) };
    let scorecard_lookup = async { project_scorecard(&c, repo_slug?).await };
    let (package_response, mut parts, scorecard) =
        tokio::join!(package_lookup, version_lookup, scorecard_lookup);
    let confirmed_miss = matches!(&package_response, Some(Err(e)) if e.is_not_found());
    if let (Some(system), Some(Ok(body))) = (system, package_response)
        && body.get("error").is_none()
        && package_matches(&body["packageKey"], system, package)
    {
        out.earliest_published_at = earliest_published_at(&body);
        if version.is_none()
            && let Some(selected) = default_version(&body)
            && crate::security::validate_version(&selected).is_ok()
        {
            parts = Some(version_signal(&c, system, package, &selected).await);
        }
    }
    if let Some(parts) = parts {
        apply_version_parts(&mut out, parts);
    }
    let found = apply_scorecard(&mut out, scorecard)
        || out.earliest_published_at.is_some()
        || out.advisories_checked
        || out.transitive_deps.is_some();
    let result = found.then_some(out);
    if let Some(signal) = &result {
        let ttl = if system.is_some() && !signal.advisories_checked {
            300
        } else {
            86400
        };
        cache_json(cache, &key, "depsdev", &result, ttl, None)?;
    } else if confirmed_miss && repo_slug.is_none() && version.is_none() {
        cache_json(cache, &key, "depsdev", &result, 300, None)?;
    }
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

#[test]
fn advisory_evidence_requires_matching_version_and_valid_envelope() {
    let mut body = serde_json::json!({"versionKey":{"system":"NPM","name":"lib","version":"1.0"}});
    let parse = |v: &Value| advisory_ids(v, "NPM", "lib", "1.0");
    assert_eq!(parse(&body), Some(vec![]));
    assert!(parse(&Value::Null).is_none());
    body["advisoryKeys"] = serde_json::json!([{}]);
    assert!(parse(&body).is_none());
    body["advisoryKeys"] = serde_json::json!([]);
    body["versionKey"]["version"] = "2.0".into();
    assert!(parse(&body).is_none());
}
