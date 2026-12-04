use super::*;
use serde_json::Value;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryInfo {
    pub ecosystem: String,
    pub package: String,
    pub exists: bool,
    pub latest_version: Option<String>,
    pub created_at: Option<String>,
    pub downloads_total: Option<u64>,
    pub downloads_recent: Option<u64>,
    pub repo_url: Option<String>,
    pub license: Option<String>,
    #[serde(default)]
    pub deprecated_or_yanked: Option<String>,
    pub install_hooks: Vec<String>,
    #[serde(default = "default_true")]
    pub fetch_attempted: bool,
}

fn clean_opt(value: Option<&str>, max: usize) -> Option<String> {
    value.map(|s| clean(s, max).0).filter(|s| !s.is_empty())
}

fn http_not_found(err: &ClientError) -> bool {
    match err {
        ClientError::Network(crate::security::net::NetError::Request(m)) => m.contains("404"),
        _ => false,
    }
}

fn normalize_ecosystem(ecosystem: &str) -> Result<&'static str, ClientError> {
    match ecosystem.to_ascii_lowercase().as_str() {
        "crates" | "cargo" | "rust" => Ok("crates"),
        "npm" | "node" | "javascript" => Ok("npm"),
        "pypi" | "python" | "pip" => Ok("pypi"),
        "rubygems" | "ruby" | "gem" => Ok("rubygems"),
        "go" | "golang" => Ok("go"),
        "maven" | "java" => Ok("maven"),
        _ => Err(ClientError::Invalid(format!(
            "unsupported ecosystem: {ecosystem}"
        ))),
    }
}

async fn crates_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let url = format!("https://crates.io/api/v1/crates/{}", url_encode(package));
    let v = c.get_json::<Value>(&url, None).await?;
    let krate = v.get("crate").cloned().unwrap_or(Value::Null);
    let deprecated_or_yanked = krate
        .get("newest_version")
        .and_then(Value::as_str)
        .and_then(|newest| {
            v.get("versions")
                .and_then(Value::as_array)
                .and_then(|versions| {
                    versions.iter().find(|version| {
                        version.get("num").and_then(Value::as_str) == Some(newest)
                            && version
                                .get("yanked")
                                .and_then(Value::as_bool)
                                .unwrap_or(false)
                    })
                })
        })
        .map(|_| "crate version yanked".to_owned());
    Ok(RegistryInfo {
        ecosystem: "crates".into(),
        package: package.to_owned(),
        exists: true,
        latest_version: clean_opt(krate.get("newest_version").and_then(Value::as_str), 128),
        created_at: krate
            .get("created_at")
            .and_then(Value::as_str)
            .map(str::to_owned),
        downloads_total: krate.get("downloads").and_then(Value::as_u64),
        downloads_recent: krate.get("recent_downloads").and_then(Value::as_u64),
        repo_url: clean_opt(krate.get("repository").and_then(Value::as_str), 2048),
        license: clean_opt(krate.get("license").and_then(Value::as_str), 512),
        deprecated_or_yanked,
        install_hooks: Vec::new(),
        fetch_attempted: true,
    })
}

async fn npm_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let url = format!("https://registry.npmjs.org/{}", url_encode(package));
    let v = c.get_json::<Value>(&url, None).await?;
    let latest = v
        .get("dist-tags")
        .and_then(|d| d.get("latest"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let version_meta = latest
        .as_deref()
        .and_then(|lv| v.get("versions").and_then(|vs| vs.get(lv)));
    let scripts = version_meta
        .and_then(|m| m.get("scripts"))
        .cloned()
        .unwrap_or(Value::Null);
    let hooks: Vec<String> = ["preinstall", "install", "postinstall"]
        .iter()
        .copied()
        .filter(|k| scripts.get(*k).is_some())
        .map(str::to_owned)
        .collect();
    let repo_url = clean_opt(
        version_meta
            .and_then(|m| m.get("repository"))
            .and_then(|r| r.get("url").and_then(Value::as_str).or_else(|| r.as_str()))
            .or_else(|| {
                v.get("repository")
                    .and_then(|r| r.get("url").and_then(Value::as_str).or_else(|| r.as_str()))
            }),
        2048,
    );
    let deprecated_or_yanked = clean_opt(
        version_meta
            .and_then(|m| m.get("deprecated"))
            .and_then(Value::as_str),
        256,
    );
    let downloads_url = format!(
        "https://api.npmjs.org/downloads/point/last-month/{}",
        url_encode(package)
    );
    let downloads_recent = c
        .get_json::<Value>(&downloads_url, None)
        .await
        .ok()
        .and_then(|stats| stats.get("downloads").and_then(Value::as_u64));
    Ok(RegistryInfo {
        ecosystem: "npm".into(),
        package: package.to_owned(),
        exists: true,
        latest_version: clean_opt(latest.as_deref(), 128),
        created_at: v
            .get("time")
            .and_then(|t| t.get("created"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        downloads_total: None,
        downloads_recent,
        repo_url,
        license: clean_opt(
            version_meta
                .and_then(|m| m.get("license"))
                .and_then(Value::as_str),
            512,
        ),
        deprecated_or_yanked,
        install_hooks: hooks,
        fetch_attempted: true,
    })
}

async fn pypi_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let normalized = package.to_ascii_lowercase().replace(['_', '.'], "-");
    let url = format!("https://pypi.org/pypi/{}/json", url_encode(&normalized));
    let v = c.get_json::<Value>(&url, None).await?;
    let info = v.get("info").cloned().unwrap_or(Value::Null);
    let created_at = v
        .get("releases")
        .and_then(Value::as_object)
        .and_then(|releases| {
            releases
                .values()
                .filter_map(|files| files.as_array()?.first())
                .filter_map(|f| f.get("upload_time").and_then(Value::as_str))
                .min()
                .map(str::to_owned)
        });
    let latest_version_raw = info.get("version").and_then(Value::as_str);
    let deprecated_or_yanked = latest_version_raw
        .and_then(|latest| {
            v.get("releases")
                .and_then(|releases| releases.get(latest))
                .and_then(Value::as_array)
                .filter(|files| {
                    files
                        .iter()
                        .any(|file| file.get("yanked").and_then(Value::as_bool).unwrap_or(false))
                })
        })
        .map(|_| "latest version yanked".to_owned());
    let repo_url = clean_opt(
        info.get("project_urls")
            .and_then(Value::as_object)
            .and_then(|urls| {
                ["Repository", "Source", "Source Code", "Homepage", "Project"]
                    .iter()
                    .find_map(|k| urls.get(*k).and_then(Value::as_str))
            })
            .or_else(|| info.get("home_page").and_then(Value::as_str)),
        2048,
    );
    Ok(RegistryInfo {
        ecosystem: "pypi".into(),
        package: package.to_owned(),
        exists: true,
        latest_version: clean_opt(info.get("version").and_then(Value::as_str), 128),
        created_at,
        downloads_total: None,
        downloads_recent: None,
        repo_url,
        license: clean_opt(
            info.get("license_expression")
                .and_then(Value::as_str)
                .or_else(|| info.get("license").and_then(Value::as_str)),
            512,
        ),
        deprecated_or_yanked,
        install_hooks: Vec::new(),
        fetch_attempted: true,
    })
}

async fn rubygems_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let url = format!(
        "https://rubygems.org/api/v1/gems/{}.json",
        url_encode(package)
    );
    let v = c.get_json::<Value>(&url, None).await?;
    let repo_url = clean_opt(
        v.get("source_code_uri")
            .and_then(Value::as_str)
            .or_else(|| v.get("homepage_uri").and_then(Value::as_str))
            .or_else(|| {
                v.get("metadata")
                    .and_then(|m| m.get("source_code_uri"))
                    .and_then(Value::as_str)
            }),
        2048,
    );
    let license_raw = match v.get("licenses") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", "),
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    Ok(RegistryInfo {
        ecosystem: "rubygems".into(),
        package: package.to_owned(),
        exists: true,
        latest_version: clean_opt(v.get("version").and_then(Value::as_str), 128),
        created_at: v
            .get("version_created_at")
            .and_then(Value::as_str)
            .map(str::to_owned),
        downloads_total: v.get("downloads").and_then(Value::as_u64),
        downloads_recent: v.get("version_downloads").and_then(Value::as_u64),
        repo_url,
        license: clean_opt(
            (!license_raw.is_empty()).then_some(license_raw.as_str()),
            512,
        ),
        deprecated_or_yanked: None,
        install_hooks: Vec::new(),
        fetch_attempted: true,
    })
}

pub async fn lookup(
    cfg: &RuntimeConfig,
    cache: &Cache,
    ecosystem: &str,
    package: &str,
) -> Result<RegistryInfo, ClientError> {
    let eco = normalize_ecosystem(ecosystem)?;
    if matches!(eco, "go" | "maven") {
        return Ok(RegistryInfo {
            ecosystem: eco.to_owned(),
            package: package.to_owned(),
            fetch_attempted: false,
            ..Default::default()
        });
    }
    if !online(cfg.privacy) {
        return Ok(RegistryInfo {
            ecosystem: eco.to_owned(),
            package: package.to_owned(),
            ..Default::default()
        });
    }
    let key = format!("registry:{eco}:{package}");
    if let Some(v) = parse_cached(cache, &key)? {
        return Ok(v);
    }
    let c = client(cfg)?;
    let result = match eco {
        "crates" => crates_lookup(&c, package).await,
        "npm" => npm_lookup(&c, package).await,
        "pypi" => pypi_lookup(&c, package).await,
        "rubygems" => rubygems_lookup(&c, package).await,
        other => {
            return Ok(RegistryInfo {
                ecosystem: other.to_owned(),
                package: package.to_owned(),
                fetch_attempted: false,
                ..Default::default()
            });
        }
    };
    match result {
        Ok(info) => {
            cache_json(cache, &key, "registry", &info, 21600, None)?;
            Ok(info)
        }
        Err(e) if http_not_found(&e) => {
            let info = RegistryInfo {
                ecosystem: eco.to_owned(),
                package: package.to_owned(),
                fetch_attempted: true,
                ..Default::default()
            };
            cache_json(cache, &key, "registry", &info, 21600, None)?;
            Ok(info)
        }
        Err(e) => {
            tracing::warn!(error = %crate::security::scrub_secrets(&e.to_string()), "registry lookup unavailable");
            Ok(RegistryInfo {
                ecosystem: eco.to_owned(),
                package: package.to_owned(),
                fetch_attempted: false,
                ..Default::default()
            })
        }
    }
}
