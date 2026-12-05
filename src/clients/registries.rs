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

fn parse_crates_response(package: &str, v: &Value) -> RegistryInfo {
    let krate = v.get("crate").cloned().unwrap_or(Value::Null);
    let newest = krate.get("newest_version").and_then(Value::as_str);
    let versions = v.get("versions").and_then(Value::as_array);
    let version_meta = newest
        .and_then(|n| {
            versions.and_then(|vs| {
                vs.iter()
                    .find(|ver| ver.get("num").and_then(Value::as_str) == Some(n))
            })
        })
        .or_else(|| versions.and_then(|vs| vs.first()));
    let deprecated_or_yanked = version_meta
        .filter(|ver| ver.get("yanked").and_then(Value::as_bool).unwrap_or(false))
        .map(|_| "crate version yanked".to_owned());
    let license = clean_opt(
        krate
            .get("license")
            .and_then(Value::as_str)
            .or_else(|| version_meta.and_then(|ver| ver.get("license").and_then(Value::as_str))),
        512,
    );
    RegistryInfo {
        ecosystem: "crates".into(),
        package: package.to_owned(),
        exists: true,
        latest_version: clean_opt(newest, 128),
        created_at: krate
            .get("created_at")
            .and_then(Value::as_str)
            .map(str::to_owned),
        downloads_total: krate.get("downloads").and_then(Value::as_u64),
        downloads_recent: krate.get("recent_downloads").and_then(Value::as_u64),
        repo_url: clean_opt(krate.get("repository").and_then(Value::as_str), 2048),
        license,
        deprecated_or_yanked,
        install_hooks: Vec::new(),
        fetch_attempted: true,
    }
}

async fn crates_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let url = format!("https://crates.io/api/v1/crates/{}", url_encode(package));
    let v = c.get_json::<Value>(&url, None).await?;
    Ok(parse_crates_response(package, &v))
}

fn extract_npm_hooks(version_meta: Option<&Value>) -> Vec<String> {
    let scripts = version_meta
        .and_then(|m| m.get("scripts"))
        .cloned()
        .unwrap_or(Value::Null);
    ["preinstall", "install", "postinstall"]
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

fn extract_npm_repo(val: Option<&Value>) -> Option<String> {
    clean_opt(
        val.and_then(|m| m.get("repository"))
            .and_then(|r| r.get("url").and_then(Value::as_str).or_else(|| r.as_str())),
        2048,
    )
}

fn extract_npm_license(val: Option<&Value>) -> Option<String> {
    clean_opt(
        val.and_then(|m| m.get("license"))
            .and_then(|l| l.as_str().or_else(|| l.get("type").and_then(Value::as_str))),
        512,
    )
}

fn parse_npm_packument(package: &str, v: &Value, downloads_recent: Option<u64>) -> RegistryInfo {
    let latest = v
        .get("dist-tags")
        .and_then(|d| d.get("latest"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let version_meta = latest
        .as_deref()
        .and_then(|lv| v.get("versions").and_then(|vs| vs.get(lv)));
    let hooks = extract_npm_hooks(version_meta);
    let repo_url = extract_npm_repo(version_meta).or_else(|| extract_npm_repo(Some(v)));
    let deprecated_or_yanked = clean_opt(
        version_meta
            .and_then(|m| m.get("deprecated"))
            .and_then(Value::as_str),
        256,
    );
    RegistryInfo {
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
        license: extract_npm_license(version_meta),
        deprecated_or_yanked,
        install_hooks: hooks,
        fetch_attempted: true,
    }
}

fn parse_npm_latest(
    package: &str,
    version_meta: &Value,
    downloads_recent: Option<u64>,
) -> RegistryInfo {
    RegistryInfo {
        ecosystem: "npm".into(),
        package: package.to_owned(),
        exists: true,
        latest_version: clean_opt(version_meta.get("version").and_then(Value::as_str), 128),
        created_at: None,
        downloads_total: None,
        downloads_recent,
        repo_url: extract_npm_repo(Some(version_meta)),
        license: extract_npm_license(Some(version_meta)),
        deprecated_or_yanked: clean_opt(
            version_meta.get("deprecated").and_then(Value::as_str),
            256,
        ),
        install_hooks: extract_npm_hooks(Some(version_meta)),
        fetch_attempted: true,
    }
}

async fn npm_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let encoded = url_encode(package);
    let url = format!("https://registry.npmjs.org/{encoded}");
    let packument = c.get_json::<Value>(&url, None).await;
    let (v, is_latest_fallback) = match packument {
        Ok(val) => (val, false),
        Err(crate::security::net::NetError::Decode(_)) => {
            let latest_url = format!("https://registry.npmjs.org/{encoded}/latest");
            (c.get_json::<Value>(&latest_url, None).await?, true)
        }
        Err(err) => return Err(err.into()),
    };
    let downloads_url = format!("https://api.npmjs.org/downloads/point/last-month/{encoded}");
    let downloads_recent = c
        .get_json::<Value>(&downloads_url, None)
        .await
        .ok()
        .and_then(|stats| stats.get("downloads").and_then(Value::as_u64));
    Ok(if is_latest_fallback {
        parse_npm_latest(package, &v, downloads_recent)
    } else {
        parse_npm_packument(package, &v, downloads_recent)
    })
}

fn normalize_pypi_timestamp(file: &Value) -> Option<String> {
    if let Some(iso) = file
        .get("upload_time_iso_8601")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(iso.to_owned());
    }
    let raw = file
        .get("upload_time")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let bytes = raw.as_bytes();
    let has_tz = raw.ends_with(['Z', 'z'])
        || (bytes.len() >= 20 && bytes[19..].iter().any(|b| matches!(b, b'+' | b'-')));
    if has_tz {
        Some(raw.to_owned())
    } else if bytes.len() >= 19 && matches!(bytes[10], b'T' | b't' | b' ') {
        Some(format!("{raw}Z"))
    } else {
        None
    }
}

fn parse_pypi_response(package: &str, v: &Value) -> RegistryInfo {
    let info = v.get("info").cloned().unwrap_or(Value::Null);
    let created_at = v
        .get("releases")
        .and_then(Value::as_object)
        .and_then(|releases| {
            releases
                .values()
                .flat_map(|files| files.as_array().into_iter().flatten())
                .filter_map(normalize_pypi_timestamp)
                .min()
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
                [
                    "repository",
                    "source",
                    "source code",
                    "github",
                    "homepage",
                    "project",
                ]
                .iter()
                .find_map(|wanted| {
                    urls.iter().find_map(|(k, val)| {
                        k.eq_ignore_ascii_case(wanted)
                            .then(|| {
                                val.as_str()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("UNKNOWN"))
                            })
                            .flatten()
                    })
                })
            })
            .or_else(|| {
                info.get("home_page")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("UNKNOWN"))
            }),
        2048,
    );
    build_pypi_info(package, &info, created_at, deprecated_or_yanked, repo_url)
}

fn build_pypi_info(
    package: &str,
    info: &Value,
    created_at: Option<String>,
    deprecated_or_yanked: Option<String>,
    repo_url: Option<String>,
) -> RegistryInfo {
    RegistryInfo {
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
    }
}

async fn pypi_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let normalized = package.to_ascii_lowercase().replace(['_', '.'], "-");
    let url = format!("https://pypi.org/pypi/{}/json", url_encode(&normalized));
    let v = c.get_json::<Value>(&url, None).await?;
    Ok(parse_pypi_response(package, &v))
}

fn parse_rubygems_oldest_created_at(versions: &Value) -> Option<String> {
    versions
        .as_array()?
        .iter()
        .filter_map(|ver| ver.get("created_at").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .min()
        .map(str::to_owned)
}

fn parse_rubygems_response(package: &str, v: &Value, versions: Option<&Value>) -> RegistryInfo {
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
    RegistryInfo {
        ecosystem: "rubygems".into(),
        package: package.to_owned(),
        exists: true,
        latest_version: clean_opt(v.get("version").and_then(Value::as_str), 128),
        created_at: versions.and_then(parse_rubygems_oldest_created_at),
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
    }
}

async fn rubygems_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let encoded = url_encode(package);
    let url = format!("https://rubygems.org/api/v1/gems/{encoded}.json");
    let v = c.get_json::<Value>(&url, None).await?;
    let versions_url = format!("https://rubygems.org/api/v1/versions/{encoded}.json");
    let versions = c.get_json::<Value>(&versions_url, None).await.ok();
    Ok(parse_rubygems_response(package, &v, versions.as_ref()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn crates_response_falls_back_to_version_license() {
        let body = json!({
            "crate": {
                "newest_version": "1.0.2",
                "created_at": "2020-01-01T00:00:00Z",
                "downloads": 5000,
                "recent_downloads": 200,
                "repository": "https://github.com/acme/demo",
                "license": null
            },
            "versions": [
                {"num": "1.0.2", "yanked": false, "license": "MIT OR Apache-2.0"},
                {"num": "1.0.1", "yanked": true, "license": "MIT"}
            ]
        });
        let info = parse_crates_response("demo", &body);
        assert_eq!(info.license.as_deref(), Some("MIT OR Apache-2.0"));
        assert!(info.deprecated_or_yanked.is_none());
    }

    #[test]
    fn npm_latest_parses_shorthand_repo_and_ignores_blank_hooks() {
        let latest = json!({
            "version": "16.5.0",
            "license": "MIT",
            "repository": {"type": "git", "url": "vercel/next.js"},
            "scripts": {"postinstall": "   ", "install": null}
        });
        let info = parse_npm_latest("next", &latest, Some(1_000_000));
        assert!(info.exists);
        assert_eq!(info.latest_version.as_deref(), Some("16.5.0"));
        assert_eq!(info.repo_url.as_deref(), Some("vercel/next.js"));
        assert_eq!(info.license.as_deref(), Some("MIT"));
        assert!(info.created_at.is_none());
        assert!(info.install_hooks.is_empty());
    }

    #[test]
    fn pypi_response_uses_iso_upload_time_and_case_insensitive_urls() {
        let body = json!({
            "info": {
                "version": "2.0.0",
                "license": "Apache-2.0",
                "home_page": "UNKNOWN",
                "project_urls": {
                    "repository": "https://github.com/psf/requests"
                }
            },
            "releases": {
                "0.1.0": [],
                "0.2.0": [
                    {"upload_time": "2012-01-22T05:08:17", "yanked": false}
                ],
                "2.0.0": [
                    {"upload_time_iso_8601": "2024-01-01T00:00:00Z", "yanked": false}
                ]
            }
        });
        let info = parse_pypi_response("requests", &body);
        assert_eq!(info.created_at.as_deref(), Some("2012-01-22T05:08:17Z"));
        assert_eq!(
            info.repo_url.as_deref(),
            Some("https://github.com/psf/requests")
        );
    }

    #[test]
    fn rubygems_response_uses_oldest_version_created_at_not_version_created_at() {
        let gem = json!({
            "version": "8.1.4",
            "version_created_at": "2026-11-04T02:47:52.512Z",
            "downloads": 800000000u64,
            "version_downloads": 500000u64,
            "source_code_uri": "https://github.com/rails/rails",
            "licenses": ["MIT"]
        });
        let versions = json!([
            {"number": "8.1.4", "created_at": "2026-11-04T02:47:52.512Z"},
            {"number": "0.9.5", "created_at": "2009-07-25T18:01:49.000Z"}
        ]);
        let info = parse_rubygems_response("rails", &gem, Some(&versions));
        assert_eq!(info.created_at.as_deref(), Some("2009-07-25T18:01:49.000Z"));
        let without_versions = parse_rubygems_response("rails", &gem, None);
        assert!(without_versions.created_at.is_none());
    }
}
