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
    if let Ok(v) = c.get_json::<Value>(&base, None).await
        && let Some(keys) = v.get("advisoryKeys").and_then(Value::as_array)
    {
        signal.advisory_ids = keys
            .iter()
            .filter_map(|k| k.get("id").and_then(Value::as_str).map(str::to_owned))
            .collect();
        signal.vuln_count = signal.advisory_ids.len();
    }
    if let Ok(v) = c
        .get_json::<Value>(&format!("{base}:dependencies"), None)
        .await
        && let Some(nodes) = v.get("nodes").and_then(Value::as_array)
    {
        signal.transitive_deps = Some(
            nodes
                .iter()
                .filter(|n| n.get("relation").and_then(Value::as_str) != Some("SELF"))
                .count(),
        );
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
    if !online(cfg.privacy) {
        return Ok(None);
    }
    let eco = ecosystem.to_ascii_lowercase();
    let key = format!("depsdev:{eco}:{package}:{}", repo_slug.unwrap_or_default());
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
            if let Some(version) = default_version(&body) {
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
