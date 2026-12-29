use super::*;
use serde_json::Value;
use std::cmp::Ordering;
use std::fmt::Write as _;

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
    matches!(err, ClientError::Network(e) if e.is_not_found())
}

fn normalize_ecosystem(ecosystem: &str) -> Result<&'static str, ClientError> {
    match ecosystem.to_ascii_lowercase().as_str() {
        "crates" | "cargo" | "rust" => Ok("crates"),
        "npm" | "node" | "javascript" => Ok("npm"),
        "pypi" | "python" | "pip" => Ok("pypi"),
        "rubygems" | "ruby" | "gem" => Ok("rubygems"),
        "go" | "golang" => Ok("go"),
        "packagist" | "php" | "composer" => Ok("packagist"),
        "nuget" | "dotnet" | "csharp" => Ok("nuget"),
        "hackage" | "haskell" | "cabal" | "stack" => Ok("hackage"),
        "maven" | "java" | "kotlin" | "scala" => Ok("maven"),
        "hex" | "elixir" | "erlang" | "mix" => Ok("hex"),
        "pub" | "dart" | "flutter" => Ok("pub"),
        "conan" | "c" | "cpp" | "c++" => Ok("conan"),
        "vcpkg" => Ok("vcpkg"),
        "opam" | "ocaml" => Ok("opam"),
        _ => Err(ClientError::Invalid(format!(
            "unsupported ecosystem: {ecosystem}"
        ))),
    }
}

fn push_percent_encoded(out: &mut String, text: &str, case_encode: bool) {
    for ch in text.chars() {
        if case_encode && ch.is_ascii_uppercase() {
            out.push('!');
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_' | '~' | '!') {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).as_bytes() {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
}

fn go_module_escape(module: &str) -> String {
    module
        .split('/')
        .map(|segment| {
            let mut out = String::new();
            push_percent_encoded(&mut out, segment, true);
            out
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn validate_segments(path: &str) -> Result<(), ClientError> {
    if path
        .split('/')
        .any(|segment| matches!(segment.trim(), "" | "." | ".."))
    {
        return Err(ClientError::Invalid("invalid registry path segment".into()));
    }
    Ok(())
}

fn registry_path_escape(path: &str) -> Result<String, ClientError> {
    validate_segments(path)?;
    let mut out = String::new();
    for segment in path.split('/') {
        if !out.is_empty() {
            out.push('/');
        }
        push_percent_encoded(&mut out, segment, false);
    }
    Ok(out)
}

fn split_version(version: &str) -> (Vec<u64>, Option<String>) {
    let trimmed = version
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('+')
        .next()
        .unwrap_or_default();
    let (core, prerelease) = trimmed
        .split_once('-')
        .map_or((trimmed, None), |(c, p)| (c, Some(p.to_owned())));
    let numbers = core
        .split('.')
        .map(|part| {
            let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u64>().unwrap_or(0)
        })
        .collect();
    (numbers, prerelease)
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let aa: Vec<&str> = a.split('.').collect();
            let bb: Vec<&str> = b.split('.').collect();
            for idx in 0..aa.len().max(bb.len()) {
                let (Some(x), Some(y)) = (aa.get(idx), bb.get(idx)) else {
                    return aa.len().cmp(&bb.len());
                };
                let xn = x.parse::<u64>();
                let yn = y.parse::<u64>();
                let ord = match (xn, yn) {
                    (Ok(x), Ok(y)) => x.cmp(&y),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            Ordering::Equal
        }
    }
}

fn compare_versions(a: &str, b: &str) -> Ordering {
    let (an, ap) = split_version(a);
    let (bn, bp) = split_version(b);
    for idx in 0..an.len().max(bn.len()) {
        let ord = an
            .get(idx)
            .copied()
            .unwrap_or(0)
            .cmp(&bn.get(idx).copied().unwrap_or(0));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    compare_prerelease(ap.as_deref(), bp.as_deref())
}

fn version_of(value: &Value) -> &str {
    value.get("version").and_then(Value::as_str).unwrap_or("")
}

fn is_dev_version(version: &str) -> bool {
    let lower = version.trim().to_ascii_lowercase();
    lower.starts_with("dev-") || lower.ends_with("-dev") || lower.contains("-dev-")
}

fn parse_go_response(package: &str, v: &Value) -> RegistryInfo {
    RegistryInfo {
        ecosystem: "go".into(),
        package: package.to_owned(),
        exists: true,
        latest_version: clean_opt(v.get("Version").and_then(Value::as_str), 128),
        created_at: None,
        downloads_total: None,
        downloads_recent: None,
        repo_url: None,
        license: None,
        deprecated_or_yanked: None,
        install_hooks: Vec::new(),
        fetch_attempted: true,
    }
}

async fn go_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let url = format!(
        "https://proxy.golang.org/{}/@latest",
        go_module_escape(package)
    );
    let v = c.get_json::<Value>(&url, None).await?;
    Ok(parse_go_response(package, &v))
}

fn packagist_versions<'a>(package: &str, v: &'a Value) -> Vec<&'a Value> {
    let Some(packages) = v.get("packages").and_then(Value::as_object) else {
        return Vec::new();
    };
    packages
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(package))
        .or_else(|| packages.iter().next())
        .and_then(|(_, versions)| versions.as_array())
        .map(|versions| versions.iter().collect())
        .unwrap_or_default()
}

fn select_latest_version(mut versions: Vec<&Value>, skip_dev: bool) -> Option<&Value> {
    if skip_dev {
        let non_dev: Vec<&Value> = versions
            .iter()
            .copied()
            .filter(|v| !is_dev_version(version_of(v)))
            .collect();
        if !non_dev.is_empty() {
            versions = non_dev;
        }
    }
    versions
        .into_iter()
        .max_by(|a, b| compare_versions(version_of(a), version_of(b)))
}

fn oldest_timestamp<'a>(timestamps: impl Iterator<Item = Option<&'a str>>) -> Option<String> {
    timestamps
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .min()
        .map(str::to_owned)
}

fn parse_packagist_response(package: &str, v: &Value) -> RegistryInfo {
    let versions = packagist_versions(package, v);
    let selected = select_latest_version(versions.clone(), true);
    let created_at = oldest_timestamp(
        versions
            .iter()
            .map(|ver| ver.get("time").and_then(Value::as_str)),
    );
    let abandoned = selected.and_then(|ver| match ver.get("abandoned") {
        Some(Value::String(replacement)) if !replacement.trim().is_empty() => Some(format!(
            "package is abandoned; use {}",
            clean(replacement, 256).0
        )),
        Some(Value::Bool(true)) => Some("package is abandoned".to_owned()),
        Some(Value::Object(_)) => Some("package is abandoned".to_owned()),
        _ => None,
    });
    RegistryInfo {
        ecosystem: "packagist".into(),
        package: package.to_owned(),
        exists: selected.is_some(),
        latest_version: selected
            .and_then(|ver| clean_opt(ver.get("version").and_then(Value::as_str), 128)),
        created_at: clean_opt(created_at.as_deref(), 64),
        downloads_total: None,
        downloads_recent: None,
        repo_url: selected.and_then(|ver| {
            clean_opt(
                ver.get("source")
                    .and_then(|s| s.get("url"))
                    .and_then(Value::as_str),
                2048,
            )
        }),
        license: selected.and_then(|ver| license_expression(ver.get("license")?)),
        deprecated_or_yanked: abandoned,
        install_hooks: Vec::new(),
        fetch_attempted: true,
    }
}

async fn packagist_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let url = format!(
        "https://repo.packagist.org/p2/{}.json",
        registry_path_escape(&package.to_ascii_lowercase())?
    );
    let v = c.get_json::<Value>(&url, None).await?;
    Ok(parse_packagist_response(package, &v))
}

fn nuget_catalog_entries(v: &Value) -> Vec<&Value> {
    let mut entries = Vec::new();
    if let Some(items) = v.get("items").and_then(Value::as_array) {
        for page in items {
            if let Some(leaves) = page.get("items").and_then(Value::as_array) {
                entries.extend(leaves.iter());
            } else if page.get("catalogEntry").is_some() {
                entries.push(page);
            }
        }
    }
    entries
}

fn nuget_version_of(entry: &Value) -> &str {
    entry
        .get("catalogEntry")
        .and_then(|c| c.get("version"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn parse_nuget_deprecation(deprecation: Option<&Value>) -> Option<String> {
    match deprecation {
        Some(Value::Object(obj)) => obj
            .get("message")
            .and_then(Value::as_str)
            .map(|m| clean(m, 512).0)
            .filter(|m| !m.is_empty())
            .or_else(|| Some("package is deprecated".to_owned())),
        Some(Value::Bool(true)) => Some("package is deprecated".to_owned()),
        Some(Value::String(s)) => clean_opt(Some(s), 512),
        _ => None,
    }
}

fn parse_nuget_response(package: &str, v: &Value, version: Option<&str>) -> RegistryInfo {
    let entries = nuget_catalog_entries(v);
    let created_at = oldest_timestamp(entries.iter().map(|entry| {
        let catalog = entry.get("catalogEntry")?;
        if catalog.get("listed").and_then(Value::as_bool) == Some(false)
            || entry.get("listed").and_then(Value::as_bool) == Some(false)
        {
            return None;
        }
        let published = catalog.get("published")?.as_str()?;
        (published.get(..4)?.parse::<u16>().ok()? > 1900
            && crate::scoring::parse_timestamp(published).is_some())
        .then_some(published)
    }));
    let selected = entries
        .into_iter()
        .filter(|entry| {
            !nuget_version_of(entry).is_empty()
                && version.is_none_or(|v| v == nuget_version_of(entry))
        })
        .max_by(|a, b| compare_versions(nuget_version_of(a), nuget_version_of(b)));
    let catalog = selected.and_then(|entry| entry.get("catalogEntry"));
    RegistryInfo {
        ecosystem: "nuget".into(),
        package: package.to_owned(),
        exists: catalog.is_some() || v["items"].as_array().is_some_and(|pages| !pages.is_empty()),
        latest_version: catalog
            .and_then(|c| clean_opt(c.get("version").and_then(Value::as_str), 128)),
        created_at: clean_opt(created_at.as_deref(), 64),
        downloads_total: None,
        downloads_recent: None,
        repo_url: catalog
            .and_then(|c| clean_opt(c.get("projectUrl").and_then(Value::as_str), 2048)),
        license: catalog
            .and_then(|c| clean_opt(c.get("licenseExpression").and_then(Value::as_str), 512)),
        deprecated_or_yanked: catalog.and_then(|c| parse_nuget_deprecation(c.get("deprecation"))),
        install_hooks: Vec::new(),
        fetch_attempted: true,
    }
}

fn nuget_page_url(page: &Value, prefix: &str) -> Option<String> {
    if page["items"].is_array() {
        return None;
    }
    let url = page["@id"].as_str()?;
    let suffix = url.strip_prefix(prefix)?;
    (suffix.starts_with("page/")
        && suffix.ends_with(".json")
        && !suffix.contains("..")
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._+/".contains(&b)))
    .then(|| url.to_owned())
}

fn nuget_pages(index: &Value, prefix: &str) -> Vec<(usize, String)> {
    let Some(pages) = index["items"].as_array() else {
        return vec![];
    };
    // Prefer the newest and oldest pages when the history exceeds the budget.
    let mut external = pages
        .iter()
        .enumerate()
        .filter_map(|(i, page)| nuget_page_url(page, prefix).map(|url| (i, url)));
    external
        .next_back()
        .into_iter()
        .chain(external)
        .take(8)
        .collect()
}

async fn nuget_lookup(
    c: &SafeHttpClient,
    package: &str,
    version: Option<&str>,
) -> Result<RegistryInfo, ClientError> {
    let lower = package.to_ascii_lowercase();
    let url = format!(
        "https://api.nuget.org/v3/registration5-semver1/{}/index.json",
        url_encode(&lower)
    );
    let index = c.get_json::<Value>(&url, None).await?;
    resolve_nuget_pages(
        c,
        package,
        version,
        index,
        url.trim_end_matches("index.json"),
    )
    .await
}

async fn resolve_nuget_pages(
    c: &SafeHttpClient,
    package: &str,
    version: Option<&str>,
    mut index: Value,
    prefix: &str,
) -> Result<RegistryInfo, ClientError> {
    let mut external = nuget_pages(&index, prefix);
    if let Some(pin) = version
        && let Some((idx, page)) = index["items"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
            .find(|(_, p)| {
                p["lower"]
                    .as_str()
                    .is_some_and(|v| compare_versions(v, pin) != Ordering::Greater)
                    && p["upper"]
                        .as_str()
                        .is_some_and(|v| compare_versions(v, pin) != Ordering::Less)
            })
        && !external.iter().any(|(i, _)| *i == idx)
        && let Some(url) = nuget_page_url(page, prefix)
    {
        external.truncate(7);
        external.push((idx, url));
    }
    for (i, url) in external {
        if let Ok(mut page) = c.get_json::<Value>(&url, None).await
            && page["items"].is_array()
        {
            index["items"][i]["items"] = page["items"].take();
        }
    }
    let pages = index["items"]
        .as_array()
        .filter(|pages| !pages.is_empty())
        .ok_or_else(|| ClientError::Decode("empty NuGet registration".into()))?;
    let unresolved = |page: &Value| {
        !page["items"].as_array().is_some_and(|v| !v.is_empty())
            && page.get("catalogEntry").is_none()
    };
    let mut info = parse_nuget_response(package, &index, version);
    if pages.first().is_some_and(unresolved) {
        info.created_at = None;
    }
    if (version.is_some() && info.latest_version.is_none())
        || (version.is_none() && pages.last().is_some_and(unresolved))
    {
        return Ok(RegistryInfo {
            exists: true,
            fetch_attempted: true,
            package: package.into(),
            ecosystem: "nuget".into(),
            ..Default::default()
        });
    }
    Ok(info)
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
        created_at: clean_opt(krate.get("created_at").and_then(Value::as_str), 64),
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
        created_at: clean_opt(v.pointer("/time/created").and_then(Value::as_str), 64),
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
    let downloads_url = format!("https://api.npmjs.org/downloads/point/last-month/{encoded}");
    let (packument, downloads) = tokio::join!(
        c.get_json::<Value>(&url, None),
        c.get_json::<Value>(&downloads_url, None),
    );
    let (v, is_latest_fallback) = match packument {
        Ok(val) => (val, false),
        Err(crate::security::net::NetError::Decode(_)) => {
            let latest_url = format!("https://registry.npmjs.org/{encoded}/latest");
            (c.get_json::<Value>(&latest_url, None).await?, true)
        }
        Err(err) => return Err(err.into()),
    };
    let downloads_recent = downloads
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
                    !files.is_empty()
                        && files
                            .iter()
                            .all(|file| file.get("yanked").and_then(Value::as_bool) == Some(true))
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
        created_at: clean_opt(created_at.as_deref(), 64),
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
        created_at: clean_opt(
            versions
                .and_then(parse_rubygems_oldest_created_at)
                .as_deref(),
            64,
        ),
        downloads_total: v.get("downloads").and_then(Value::as_u64),
        downloads_recent: None,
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
    let versions_url = format!("https://rubygems.org/api/v1/versions/{encoded}.json");
    let (gem, versions) = tokio::join!(
        c.get_json::<Value>(&url, None),
        c.get_json::<Value>(&versions_url, None),
    );
    Ok(parse_rubygems_response(
        package,
        &gem?,
        versions.ok().as_ref(),
    ))
}

fn license_expression(value: &Value) -> Option<String> {
    if let Some(licenses) = value.as_array() {
        let joined = licenses
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" OR ");
        clean_opt(Some(&joined), 512)
    } else {
        clean_opt(value.as_str(), 512)
    }
}

fn found(ecosystem: &str, package: &str, version: Option<&str>) -> RegistryInfo {
    RegistryInfo {
        ecosystem: ecosystem.into(),
        package: package.into(),
        exists: true,
        latest_version: clean_opt(version, 128),
        fetch_attempted: true,
        ..Default::default()
    }
}

fn newest<'a>(versions: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    versions
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .max_by(|a, b| compare_versions(a, b))
}

fn parse_hackage_response(package: &str, body: &Value) -> Option<RegistryInfo> {
    let map = body.as_object()?;
    let latest = |status: &str| {
        let key = format!("{status}-version");
        let list = map
            .get(&key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        let entries = map
            .iter()
            .filter_map(|(k, v)| (v.as_str() == Some(status)).then_some(k.as_str()));
        newest(list.chain(entries))
    };
    let normal = latest("normal");
    let unpreferred = latest("unpreferred");
    let deprecated = latest("deprecated");
    let mut info = found(
        "hackage",
        package,
        Some(normal.or(unpreferred).or(deprecated)?),
    );
    if (normal.is_none() && unpreferred.is_none() && deprecated.is_some())
        || body.get("deprecated").and_then(Value::as_bool) == Some(true)
    {
        info.deprecated_or_yanked = Some("package is deprecated".into());
    }
    Some(info)
}

async fn hackage_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let base = format!(
        "https://hackage.haskell.org/package/{}",
        url_encode(package)
    );
    if let Ok(body) = c
        .get_json::<Value>(&format!("{base}/preferred.json"), None)
        .await
        && let Some(info) = parse_hackage_response(package, &body)
    {
        return Ok(info);
    }
    let body = c.get_json::<Value>(&format!("{base}.json"), None).await?;
    parse_hackage_response(package, &body)
        .ok_or_else(|| ClientError::Decode("missing Hackage versions".into()))
}

fn maven_coordinate(package: &str) -> (Option<&str>, &str) {
    package
        .split_once(':')
        .map_or((None, package), |(group, artifact)| (Some(group), artifact))
}

fn parse_maven_response(package: &str, body: &Value) -> Result<RegistryInfo, ClientError> {
    let docs = body
        .pointer("/response/docs")
        .and_then(Value::as_array)
        .ok_or_else(|| ClientError::Decode("missing Maven search results".into()))?;
    let (group, artifact) = maven_coordinate(package);
    let mut matches = docs.iter().filter(|doc| {
        doc.get("a").and_then(Value::as_str) == Some(artifact)
            && group.is_none_or(|g| doc.get("g").and_then(Value::as_str) == Some(g))
    });
    let first = matches.next();
    // Different groups can publish unrelated artifacts under the same name.
    let version = first
        .filter(|_| matches.next().is_none())
        .and_then(|doc| doc.get("latestVersion"))
        .and_then(Value::as_str);
    let mut info = found("maven", package, version);
    info.exists = first.is_some();
    if !info.exists && !docs.is_empty() {
        return Err(ClientError::Decode("unexpected Maven coordinates".into()));
    }
    Ok(info)
}

async fn maven_lookup(c: &SafeHttpClient, package: &str) -> Result<RegistryInfo, ClientError> {
    let (group, artifact) = maven_coordinate(package);
    for part in group.into_iter().chain([artifact]) {
        if part.is_empty()
            || !part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(ClientError::Invalid("invalid Maven coordinate".into()));
        }
    }
    let query = match group {
        Some(g) => format!(r#"g:"{g}" AND a:"{artifact}""#),
        None => format!(r#"a:"{artifact}""#),
    };
    let url = format!(
        "https://search.maven.org/solrsearch/select?q={}&rows=5&wt=json",
        url_encode(&query)
    );
    let body = c.get_json(&url, None).await?;
    parse_maven_response(package, &body)
}

fn parse_hex_response(package: &str, body: &Value) -> RegistryInfo {
    let releases = body.get("releases").and_then(Value::as_array);
    let latest = body
        .get("latest_version")
        .and_then(Value::as_str)
        .or_else(|| releases?.first()?.get("version")?.as_str());
    let mut info = found("hex", package, latest);
    info.created_at = clean_opt(body.get("inserted_at").and_then(Value::as_str), 64);
    info.downloads_total = body.pointer("/downloads/all").and_then(Value::as_u64);
    info.downloads_recent = body.pointer("/downloads/recent").and_then(Value::as_u64);
    info.license = body.pointer("/meta/licenses").and_then(license_expression);
    info.repo_url = clean_opt(
        body.pointer("/meta/links")
            .and_then(Value::as_object)
            .and_then(|links| {
                links
                    .values()
                    .filter_map(Value::as_str)
                    .find(|s| github_repo_slug(s).is_some())
            }),
        2048,
    );
    let retirement = latest.and_then(|version| {
        body.get("retirements")
            .and_then(|r| r.get(version))
            .or_else(|| {
                releases?
                    .iter()
                    .find(|r| r.get("version").and_then(Value::as_str) == Some(version))?
                    .get("retirement")
            })
    });
    if let Some(reason) =
        retirement.filter(|v| v.is_object() || v.is_string() || v.as_bool() == Some(true))
    {
        let detail = clean_opt(
            reason
                .get("reason")
                .and_then(Value::as_str)
                .or_else(|| reason.as_str()),
            128,
        );
        info.deprecated_or_yanked = Some(detail.map_or_else(
            || "release retired".into(),
            |s| format!("release retired: {s}"),
        ));
    }
    info
}

fn parse_pub_response(package: &str, body: &Value) -> RegistryInfo {
    let mut info = found(
        "pub",
        package,
        body.pointer("/latest/version").and_then(Value::as_str),
    );
    let earliest = oldest_timestamp(
        body.get("versions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|v| v.get("published").and_then(Value::as_str)),
    );
    info.created_at = clean_opt(earliest.as_deref(), 64);
    info.repo_url = clean_opt(
        ["repository", "homepage"]
            .iter()
            .find_map(|k| body.pointer("/latest/pubspec")?.get(k)?.as_str()),
        2048,
    );
    if body.get("isDiscontinued").and_then(Value::as_bool) == Some(true) {
        info.deprecated_or_yanked = Some("package discontinued".into());
    }
    info
}

fn parse_conan_response(package: &str, yaml: &str) -> RegistryInfo {
    let mut lines = yaml
        .lines()
        .map(|s| s.split('#').next().unwrap_or_default().trim_end())
        .filter(|s| !s.is_empty())
        .skip_while(|s| *s != "versions:")
        .skip(1)
        .take_while(|s| s.starts_with(' '))
        .peekable();
    let indent = lines.peek().map_or(0, |s| s.len() - s.trim_start().len());
    let versions = lines.filter_map(|line| {
        if line.len() - line.trim_start().len() != indent {
            return None;
        }
        let (version, _) = line.trim().split_once(':')?;
        Some(version.trim().trim_matches(['"', '\'']))
    });
    found("conan", package, newest(versions))
}

fn parse_vcpkg_response(package: &str, body: &Value) -> RegistryInfo {
    let version = [
        "version",
        "version-semver",
        "version-string",
        "version-date",
    ]
    .iter()
    .find_map(|key| body.get(key)?.as_str());
    let mut info = found("vcpkg", package, version);
    info.license = body.get("license").and_then(license_expression);
    info.repo_url = clean_opt(
        ["repository", "homepage"]
            .iter()
            .find_map(|key| body.get(key)?.as_str()),
        2048,
    );
    info
}

fn parse_opam_response(package: &str, body: &Value) -> RegistryInfo {
    let prefix = format!("{package}.");
    let versions = body.as_array().into_iter().flatten().filter_map(|entry| {
        if entry.get("type")?.as_str()? != "dir" {
            return None;
        }
        entry.get("name")?.as_str()?.strip_prefix(&prefix)
    });
    found("opam", package, newest(versions))
}

async fn index_lookup(
    c: &SafeHttpClient,
    eco: &str,
    package: &str,
) -> Result<RegistryInfo, ClientError> {
    if package.contains('/') {
        return Err(ClientError::Invalid(
            "expected a single package name".into(),
        ));
    }
    let name = registry_path_escape(package)?;
    let url = match eco {
        "hex" => format!("https://hex.pm/api/packages/{name}"),
        "pub" => format!("https://pub.dev/api/packages/{name}"),
        "conan" => format!(
            "https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/{name}/config.yml"
        ),
        "vcpkg" => format!(
            "https://raw.githubusercontent.com/microsoft/vcpkg/master/ports/{name}/vcpkg.json"
        ),
        "opam" => {
            format!("https://api.github.com/repos/ocaml/opam-repository/contents/packages/{name}")
        }
        _ => return Err(ClientError::Invalid("unknown registry".into())),
    };
    if eco == "conan" {
        let yaml = c.get_text(&url, None).await?;
        if !yaml.lines().any(|line| line.trim_end() == "versions:") {
            return Err(ClientError::Decode("missing Conan versions".into()));
        }
        return Ok(parse_conan_response(package, &yaml));
    }
    let body: Value = c.get_json(&url, None).await?;
    match eco {
        "hex" if body.get("name").and_then(Value::as_str) == Some(package) => {
            Ok(parse_hex_response(package, &body))
        }
        "pub" if body.get("name").and_then(Value::as_str) == Some(package) => {
            Ok(parse_pub_response(package, &body))
        }
        "vcpkg" if body.get("name").and_then(Value::as_str) == Some(package) => {
            Ok(parse_vcpkg_response(package, &body))
        }
        "opam" if body.is_array() => Ok(parse_opam_response(package, &body)),
        _ => Err(ClientError::Decode("unexpected package metadata".into())),
    }
}

fn registry_search_kind(language_hint: Option<&str>, query: &str) -> Option<&'static str> {
    let hint = language_hint
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
        .or_else(|| super::github::infer_language_hint(query).map(str::to_owned))?;
    match hint.to_ascii_lowercase().as_str() {
        "rust" | "cargo" | "crates" => Some("crates"),
        "javascript" | "typescript" | "node" | "nodejs" | "npm" => Some("npm"),
        "ruby" | "gem" | "rubygems" => Some("rubygems"),
        _ => None,
    }
}

fn registry_search_query(query: &str, language: &str) -> String {
    let canonical = match language {
        "crates" => "rust",
        "npm" => "javascript",
        "rubygems" => "ruby",
        other => other,
    };
    query
        .split_whitespace()
        .filter(|token| {
            !super::github::language_token_eq(token, canonical)
                && !super::github::language_token_eq(token, language)
                && !super::github::language_token_eq(token, "typescript")
                && !super::github::is_search_filler(token)
        })
        .take(6)
        .collect::<Vec<_>>()
        .join(" ")
}

fn push_slug(out: &mut Vec<String>, slug: Option<String>) {
    if let Some(slug) = slug
        && clean(&slug, 140).0 == slug
        && !out.iter().any(|s| s.eq_ignore_ascii_case(&slug))
    {
        out.push(slug);
    }
}

pub(crate) fn parse_crates_search_slugs(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for krate in v
        .get("crates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        push_slug(
            &mut out,
            krate
                .get("repository")
                .and_then(Value::as_str)
                .and_then(github_repo_slug),
        );
    }
    out
}

pub(crate) fn parse_npm_search_slugs(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for object in v
        .get("objects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        push_slug(
            &mut out,
            object
                .get("package")
                .and_then(|p| p.get("links"))
                .and_then(|l| l.get("repository"))
                .and_then(Value::as_str)
                .and_then(github_repo_slug),
        );
    }
    out
}

pub(crate) fn parse_rubygems_search_slugs(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for gem in v.as_array().into_iter().flatten() {
        push_slug(
            &mut out,
            gem.get("source_code_uri")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| gem.get("homepage_uri").and_then(Value::as_str))
                .and_then(github_repo_slug),
        );
    }
    out
}

/// Search the language registry that matches the request and extract GitHub
/// repository slugs. This uses only first-party registry endpoints already in
/// the network allowlist, so useful discovery remains available without a
/// configured RustXNG instance.
pub async fn search_registry_slugs(
    cfg: &RuntimeConfig,
    cache: &Cache,
    language_hint: Option<&str>,
    query: &str,
    limit: usize,
) -> Result<Vec<String>, ClientError> {
    let Some(kind) = registry_search_kind(language_hint, query) else {
        return Ok(Vec::new());
    };
    let limit = limit.clamp(1, 25);
    let search_query = {
        let q = registry_search_query(query, kind);
        if q.trim().is_empty() {
            query
                .split_whitespace()
                .take(6)
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            q
        }
    };
    if search_query.trim().is_empty() {
        return Ok(Vec::new());
    }
    let key = format!("registry-search:{kind}:{search_query}:{limit}");
    if let Some(v) = parse_cached(cache, &key)? {
        return Ok(v);
    }
    if !online(cfg.privacy) {
        return Ok(Vec::new());
    }
    check_outbound(cfg, query)?;
    let encoded = url_encode(&search_query);
    let url = match kind {
        "crates" => {
            format!("https://crates.io/api/v1/crates?q={encoded}&per_page={limit}&sort=downloads")
        }
        "npm" => format!("https://registry.npmjs.org/-/v1/search?text={encoded}&size={limit}"),
        "rubygems" => format!("https://rubygems.org/api/v1/search.json?query={encoded}"),
        _ => return Ok(Vec::new()),
    };
    let c = client(cfg)?;
    let body = c.get_json::<Value>(&url, None).await?;
    let mut slugs = match kind {
        "crates" => parse_crates_search_slugs(&body),
        "npm" => parse_npm_search_slugs(&body),
        "rubygems" => parse_rubygems_search_slugs(&body),
        _ => Vec::new(),
    };
    slugs.truncate(limit);
    cache_json(cache, &key, "registry-search", &slugs, 21600, None)?;
    Ok(slugs)
}

pub async fn lookup(
    cfg: &RuntimeConfig,
    cache: &Cache,
    ecosystem: &str,
    package: &str,
) -> Result<RegistryInfo, ClientError> {
    lookup_for_version(cfg, cache, ecosystem, package, None).await
}

async fn pinned_lookup(
    c: &SafeHttpClient,
    eco: &str,
    package: &str,
    version: &str,
) -> Result<RegistryInfo, ClientError> {
    let name = url_encode(package);
    let pin = url_encode(version);
    let url = match eco {
        "npm" => format!("https://registry.npmjs.org/{name}/{pin}"),
        "crates" => format!("https://crates.io/api/v1/crates/{name}/{pin}"),
        "pypi" => format!("https://pypi.org/pypi/{name}/{pin}/json"),
        "rubygems" => format!("https://rubygems.org/api/v2/rubygems/{name}/versions/{pin}.json"),
        "go" => format!(
            "https://proxy.golang.org/{}/@v/{pin}.info",
            go_module_escape(package)
        ),
        "nuget" => return nuget_lookup(c, package, Some(version)).await,
        _ => return Err(ClientError::Decode("version metadata unavailable".into())),
    };
    let body = c.get_json::<Value>(&url, None).await?;
    parse_pinned_response(eco, package, version, &body)
}

fn parse_pinned_response(
    eco: &str,
    package: &str,
    version: &str,
    body: &Value,
) -> Result<RegistryInfo, ClientError> {
    let (identity, release) = match eco {
        "npm" | "rubygems" => (&body["name"], &body["version"]),
        "pypi" => (&body["info"]["name"], &body["info"]["version"]),
        "crates" => (&body["version"]["crate"], &body["version"]["num"]),
        "go" => (&Value::Null, &body["Version"]),
        _ => return Err(ClientError::Decode("unsupported registry response".into())),
    };
    let matches_name = |name: &str| match eco {
        "pypi" => name
            .replace(['_', '.'], "-")
            .eq_ignore_ascii_case(&package.replace(['_', '.'], "-")),
        _ => name == package,
    };
    if body.get("error").is_some()
        || release.as_str() != Some(version)
        || (eco != "go" && !identity.as_str().is_some_and(matches_name))
    {
        return Err(ClientError::Decode(
            "registry release identity mismatch".into(),
        ));
    }
    let info = match eco {
        "npm" => parse_npm_latest(package, body, None),
        "pypi" => {
            let mut info = parse_pypi_response(package, body);
            if body["info"]["yanked"] == true {
                info.deprecated_or_yanked = Some("version yanked".into());
            }
            info
        }
        "rubygems" => parse_rubygems_response(package, body, None),
        "go" => parse_go_response(package, body),
        "crates" => {
            let v = &body["version"];
            RegistryInfo {
                ecosystem: eco.into(),
                package: package.into(),
                exists: true,
                fetch_attempted: true,
                latest_version: clean_opt(v["num"].as_str(), 128),
                license: clean_opt(v["license"].as_str(), 512),
                repo_url: clean_opt(v["repository"].as_str(), 2048),
                deprecated_or_yanked: (v["yanked"] == true).then(|| "crate version yanked".into()),
                ..Default::default()
            }
        }
        _ => unreachable!(),
    };
    Ok(info)
}

pub async fn lookup_for_version(
    cfg: &RuntimeConfig,
    cache: &Cache,
    ecosystem: &str,
    package: &str,
    version: Option<&str>,
) -> Result<RegistryInfo, ClientError> {
    let eco = normalize_ecosystem(ecosystem)?;
    validate_segments(package)?;
    let version = version.map(str::trim);
    let key = if let Some(v) = version {
        crate::security::validate_version(v).map_err(|e| ClientError::Invalid(e.to_string()))?;
        format!("registry-version:{eco}:{package}@{v}")
    } else {
        format!("registry:{eco}:{package}")
    };
    if let Some(v) = parse_cached::<RegistryInfo>(cache, &key)?
        && version.is_none_or(|pin| {
            v.package == package
                && v.ecosystem == eco
                && (!v.exists || v.latest_version.as_deref() == Some(pin))
        })
    {
        return Ok(v);
    }
    if !online(cfg.privacy) {
        return Ok(RegistryInfo {
            ecosystem: eco.to_owned(),
            package: package.to_owned(),
            ..Default::default()
        });
    }
    check_outbound(cfg, package)?;
    let c = client(cfg)?;
    let result = if let Some(pin) = version {
        pinned_lookup(&c, eco, package, pin).await
    } else {
        match eco {
            "crates" => crates_lookup(&c, package).await,
            "npm" => npm_lookup(&c, package).await,
            "pypi" => pypi_lookup(&c, package).await,
            "rubygems" => rubygems_lookup(&c, package).await,
            "go" => go_lookup(&c, package).await,
            "packagist" => packagist_lookup(&c, package).await,
            "nuget" => nuget_lookup(&c, package, None).await,
            "hackage" => hackage_lookup(&c, package).await,
            "maven" => maven_lookup(&c, package).await,
            "hex" | "pub" | "conan" | "vcpkg" | "opam" => index_lookup(&c, eco, package).await,
            other => {
                return Ok(RegistryInfo {
                    ecosystem: other.to_owned(),
                    package: package.to_owned(),
                    fetch_attempted: false,
                    ..Default::default()
                });
            }
        }
    };
    match result {
        Ok(info) => {
            if eco != "nuget" || info.latest_version.is_some() {
                cache_json(cache, &key, "registry", &info, 21600, None)?;
            }
            Ok(info)
        }
        Err(e @ ClientError::Invalid(_)) => Err(e),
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

    #[test]
    fn go_module_escape_uses_proxy_case_encoding() {
        assert_eq!(
            go_module_escape("github.com/BurntSushi/toml"),
            "github.com/!burnt!sushi/toml"
        );
        assert_eq!(
            go_module_escape("example.com/MIXED/case-OK"),
            "example.com/!m!i!x!e!d/case-!o!k"
        );
    }

    #[test]
    fn go_response_extracts_version_but_not_latest_time_as_creation() {
        let body = json!({
            "Version": "v1.4.2",
            "Time": "2024-05-06T07:08:09Z"
        });
        let info = parse_go_response("github.com/gin-gonic/gin", &body);
        assert_eq!(info.ecosystem, "go");
        assert!(info.exists);
        assert_eq!(info.latest_version.as_deref(), Some("v1.4.2"));
        assert!(info.created_at.is_none());
        assert!(info.fetch_attempted);
    }

    #[test]
    fn packagist_response_selects_latest_non_dev_and_metadata() {
        let body = json!({
            "packages": {
                "monolog/monolog": [
                    {
                        "version": "dev-main",
                        "time": "2026-01-01T00:00:00+00:00",
                        "source": {"url": "https://github.com/Seldaek/monolog.git"},
                        "license": ["MIT"]
                    },
                    {
                        "version": "1.9.0",
                        "time": "2014-01-01T00:00:00+00:00",
                        "source": {"url": "https://github.com/Seldaek/monolog.git"},
                        "license": ["MIT"]
                    },
                    {
                        "version": "1.10.0",
                        "time": "2014-05-01T00:00:00+00:00",
                        "source": {"url": "https://github.com/Seldaek/monolog.git"},
                        "license": ["MIT"],
                        "abandoned": "psr/log"
                    }
                ]
            }
        });
        let info = parse_packagist_response("monolog/monolog", &body);
        assert_eq!(info.latest_version.as_deref(), Some("1.10.0"));
        assert_eq!(
            info.created_at.as_deref(),
            Some("2014-01-01T00:00:00+00:00")
        );
        assert_eq!(
            info.repo_url.as_deref(),
            Some("https://github.com/Seldaek/monolog.git")
        );
        assert_eq!(info.license.as_deref(), Some("MIT"));
        assert!(
            info.deprecated_or_yanked
                .as_deref()
                .is_some_and(|s| s.contains("psr/log")),
            "{:?}",
            info.deprecated_or_yanked
        );
    }

    #[test]
    fn nuget_response_flattens_pages_and_selects_latest_version() {
        let body = json!({
            "items": [
                {
                    "items": [
                        {
                            "catalogEntry": {
                                "version": "13.0.9",
                                "published": "2021-01-01T00:00:00Z",
                                "projectUrl": "https://github.com/JamesNK/Newtonsoft.Json",
                                "licenseExpression": "MIT"
                            }
                        },
                        {
                            "catalogEntry": {
                                "version": "13.0.10",
                                "published": "2026-01-01T00:00:00Z",
                                "projectUrl": "https://github.com/JamesNK/Newtonsoft.Json",
                                "licenseExpression": "MIT",
                                "deprecation": {"message": "use System.Text.Json"}
                            }
                        }
                    ]
                }
            ]
        });
        let info = parse_nuget_response("Newtonsoft.Json", &body, None);
        assert_eq!(info.latest_version.as_deref(), Some("13.0.10"));
        assert_eq!(info.created_at.as_deref(), Some("2021-01-01T00:00:00Z"));
        assert_eq!(
            info.repo_url.as_deref(),
            Some("https://github.com/JamesNK/Newtonsoft.Json")
        );
        assert_eq!(info.license.as_deref(), Some("MIT"));
        assert!(
            info.deprecated_or_yanked
                .as_deref()
                .is_some_and(|s| s.contains("use System.Text.Json")),
            "{:?}",
            info.deprecated_or_yanked
        );
    }

    #[test]
    fn crates_search_slugs_extract_and_dedupe_github_repositories() {
        let body = json!({
            "crates": [
                {"repository": "https://github.com/serde-rs/serde"},
                {"repository": "https://github.com/serde-rs/serde.git"},
                {"repository": "https://gitlab.com/example/not-github"},
                {"repository": null}
            ]
        });
        assert_eq!(parse_crates_search_slugs(&body), vec!["serde-rs/serde"]);
    }

    #[test]
    fn npm_search_slugs_extract_repository_links() {
        let body = json!({
            "objects": [
                {"package": {"links": {"repository": "git+https://github.com/colinhacks/zod.git"}}},
                {"package": {"links": {"repository": "vercel/next.js"}}},
                {"package": {"links": {"repository": "https://gitlab.com/example/not-github"}}}
            ]
        });
        assert_eq!(
            parse_npm_search_slugs(&body),
            vec!["colinhacks/zod", "vercel/next.js"]
        );
    }

    #[test]
    fn rubygems_search_slugs_prefer_source_code_then_homepage() {
        let body = json!([
            {"source_code_uri": "https://github.com/rails/rails", "homepage_uri": "https://rubyonrails.org"},
            {"source_code_uri": "", "homepage_uri": "git@github.com:rubocop/rubocop.git"},
            {"source_code_uri": null, "homepage_uri": "https://gitlab.com/example/not-github"}
        ]);
        assert_eq!(
            parse_rubygems_search_slugs(&body),
            vec!["rails/rails", "rubocop/rubocop"]
        );
    }
}

#[cfg(test)]
mod registry_fixtures {
    use super::*;
    use serde_json::json;

    #[test]
    fn path_segments_and_registry_aliases() {
        for path in [
            "",
            ".",
            "..",
            "/x",
            "x/",
            "x//y",
            "a/./b",
            "../../packages.json",
        ] {
            assert!(registry_path_escape(path).is_err(), "{path}");
        }
        assert_eq!(registry_path_escape("a/b?#").unwrap(), "a/b%3F%23");
        for (eco, aliases) in [
            ("hackage", &["haskell", "cabal", "stack"][..]),
            ("maven", &["java", "kotlin", "scala"]),
            ("hex", &["elixir", "erlang", "mix"]),
            ("pub", &["dart", "flutter"]),
            ("conan", &["c", "cpp", "c++"]),
            ("opam", &["ocaml"]),
            ("vcpkg", &["vcpkg"]),
        ] {
            for alias in aliases {
                assert_eq!(normalize_ecosystem(alias).unwrap(), eco);
            }
        }
    }

    #[test]
    fn pypi_yanks_require_every_file_and_packagist_keeps_all_licenses() {
        for (files, yanked) in [
            (json!([]), false),
            (json!([{"yanked":true},{}]), false),
            (json!([{"yanked":true},{"yanked":false}]), false),
            (json!([{"yanked":true},{"yanked":true}]), true),
        ] {
            let v = json!({"info":{"version":"1"},"releases":{"1":files}});
            assert_eq!(
                parse_pypi_response("pkg", &v)
                    .deprecated_or_yanked
                    .is_some(),
                yanked
            );
        }
        let v = json!({"packages":{"a/b":[{"version":"2","license":["MIT","Apache-2.0"]}]}});
        assert_eq!(
            parse_packagist_response("a/b", &v).license.as_deref(),
            Some("MIT OR Apache-2.0")
        );
    }

    #[test]
    fn hackage_prefers_normal_and_reads_version_map() {
        let v = json!({"normal-version":["1.9","1.10"],"deprecated-version":["2"]});
        let info = parse_hackage_response("aeson", &v).unwrap();
        assert_eq!(info.latest_version.as_deref(), Some("1.10"));
        assert!(info.deprecated_or_yanked.is_none());
        let v = json!({"1.0":"deprecated","1.1":"deprecated"});
        let info = parse_hackage_response("demo", &v).unwrap();
        assert_eq!(info.latest_version.as_deref(), Some("1.1"));
        assert!(info.deprecated_or_yanked.is_some());
        assert!(parse_hackage_response("demo", &json!({})).is_none());
    }

    #[test]
    fn maven_disambiguates_group_and_handles_no_matches() {
        let v = json!({"response":{"docs":[{"g":"org.a","a":"lib","latestVersion":"2"},{"g":"org.b","a":"lib","latestVersion":"1"}]}});
        assert_eq!(
            parse_maven_response("org.b:lib", &v)
                .unwrap()
                .latest_version
                .as_deref(),
            Some("1")
        );
        let ambiguous = parse_maven_response("lib", &v).unwrap();
        assert!(ambiguous.exists && ambiguous.latest_version.is_none());
        assert!(
            !parse_maven_response("missing", &json!({"response":{"docs":[]}}))
                .unwrap()
                .exists
        );
        assert!(parse_maven_response("lib", &json!({})).is_err());
    }

    #[test]
    fn hex_checks_only_latest_retirement() {
        let mut v = json!({"latest_version":"2","inserted_at":"2016-01-01","downloads":{"all":25,"recent":7},
            "meta":{"licenses":["MIT","ISC"],"links":{"Docs":"https://hexdocs.pm/lib","Source":"https://github.com/acme/lib"}},
            "retirements":{"1":{"reason":"invalid"}}});
        let info = parse_hex_response("lib", &v);
        assert!(info.deprecated_or_yanked.is_none());
        assert_eq!(
            info.repo_url.as_deref(),
            Some("https://github.com/acme/lib")
        );
        assert_eq!(
            (info.downloads_total, info.downloads_recent),
            (Some(25), Some(7))
        );
        assert_eq!(info.license.as_deref(), Some("MIT OR ISC"));
        assert_eq!(info.created_at.as_deref(), Some("2016-01-01"));
        v["retirements"]["2"] = json!({"reason":"security"});
        assert!(
            parse_hex_response("lib", &v)
                .deprecated_or_yanked
                .unwrap()
                .contains("security")
        );
    }

    #[test]
    fn pub_reads_oldest_publication_and_discontinuation() {
        let v = json!({"latest":{"version":"2","pubspec":{"repository":"https://github.com/a/b"}},
            "versions":[{"published":"2024-01-01"},{"published":"2021-01-01"}],"isDiscontinued":true});
        let info = parse_pub_response("b", &v);
        assert_eq!(info.created_at.as_deref(), Some("2021-01-01"));
        assert_eq!(info.latest_version.as_deref(), Some("2"));
        assert_eq!(info.repo_url.as_deref(), Some("https://github.com/a/b"));
        assert!(info.deprecated_or_yanked.is_some());
    }

    #[test]
    fn native_indexes_read_only_version_keys_and_matching_directories() {
        let conan = parse_conan_response(
            "fmt",
            "versions:\n  '1.9':\n    folder: all\n  \"1.10\":\n    folder: all\nother:\n  999:",
        );
        assert_eq!(conan.latest_version.as_deref(), Some("1.10"));
        let v =
            json!({"version-semver":"3.4.5","homepage":"https://github.com/a/b","license":"MIT"});
        let port = parse_vcpkg_response("b", &v);
        assert_eq!(port.latest_version.as_deref(), Some("3.4.5"));
        assert_eq!(port.license.as_deref(), Some("MIT"));
        assert_eq!(port.repo_url.as_deref(), Some("https://github.com/a/b"));
        let dirs = json!([{"type":"dir","name":"a.1.10"},{"type":"dir","name":"a.1.9"},
            {"type":"dir","name":"b.3"},{"type":"file","name":"a.5"}]);
        assert_eq!(
            parse_opam_response("a", &dirs).latest_version.as_deref(),
            Some("1.10")
        );
    }
}

#[test]
fn external_nuget_history_is_bounded_and_sentinel_dates_do_not_age_packages() {
    use serde_json::json;
    let prefix = "https://api.nuget.org/v3/registration5-semver1/example/";
    let mut index = json!({"items":(0..12).map(|i|json!({"@id":format!("{prefix}page/{i}.0.0/{i}.9.9.json")})).collect::<Vec<_>>()});
    let pages = nuget_pages(&index, prefix);
    assert_eq!(pages.len(), 8);
    assert_eq!(pages[0].0, 11);
    assert_eq!(pages[1].0, 0);
    let partial = parse_nuget_response("Example", &index, None);
    assert!(partial.exists);
    assert!(partial.latest_version.is_none());
    index["items"][0]["items"] = json!([
      {"catalogEntry":{"version":"1.0.0","published":"1900-01-01T00:00:00Z"}},
      {"catalogEntry":{"version":"1.0.1","listed":false,"published":"1990-01-01T00:00:00Z"}},
      {"catalogEntry":{"version":"1.0.2","published":"2022-02-01T00:00:00Z","licenseExpression":"MIT"}}
    ]);
    index["items"][11]["items"] =
        json!([{"catalogEntry":{"version":"11.0.0","licenseExpression":"BSD"}}]);
    let info = parse_nuget_response("Example", &index, Some("1.0.2"));
    assert_eq!(info.created_at.as_deref(), Some("2022-02-01T00:00:00Z"));
    assert_eq!(info.license.as_deref(), Some("MIT"));
}

#[tokio::test]
async fn nuget_fetches_external_pages_without_turning_page_errors_into_misses() {
    use axum::{Router, routing::get};
    use serde_json::json;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let prefix = format!("http://{}/", listener.local_addr().unwrap());
    let router = Router::new().route(
        "/page/1/2.json",
        get(|| async {
            axum::Json(json!({"items":[
                {"catalogEntry":{"version":"1.0.0","published":"1900-01-01T00:00:00Z"}},
                {"catalogEntry":{"version":"2.0.0","published":"2020-01-01T00:00:00Z"}}
            ]}))
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = SafeHttpClient::new(Some(&prefix)).unwrap();
    let mut index = json!({"items":[{"@id":format!("{prefix}page/1/2.json")}]});
    let full = resolve_nuget_pages(&client, "example", None, index.clone(), &prefix)
        .await
        .unwrap();
    assert_eq!(full.latest_version.as_deref(), Some("2.0.0"));
    assert_eq!(full.created_at.as_deref(), Some("2020-01-01T00:00:00Z"));
    index["items"]
        .as_array_mut()
        .unwrap()
        .push(json!({"@id":format!("{prefix}page/3/4.json")}));
    let partial = resolve_nuget_pages(&client, "example", None, index, &prefix)
        .await
        .unwrap();
    assert!(partial.exists && partial.latest_version.is_none());
    for suffix in [
        "../other/page/1/2.json",
        "page/../../index.json",
        "page/1/2.json?next=x",
    ] {
        assert!(nuget_page_url(&json!({"@id":format!("{prefix}{suffix}")}), &prefix).is_none());
    }
}

#[test]
fn incomplete_registry_history_does_not_imply_package_age_or_recent_downloads() {
    let gem = parse_rubygems_response("lib", &serde_json::json!({"version_downloads": 100}), None);
    assert_eq!(gem.downloads_recent, None);
    let pkg = parse_pub_response(
        "lib",
        &serde_json::json!({"latest":{"version":"2.0.0","published":"2025-01-01T00:00:00Z"}}),
    );
    assert_eq!(pkg.created_at, None);
}

#[test]
fn pinned_response_rejects_another_package_or_release() {
    let body = serde_json::json!({"name":"my-lib","version":"1.0.0","deprecated":"old","scripts":{"install":"run"}});
    for (name, version) in [("other", "1.0.0"), ("my-lib", "2.0.0")] {
        assert!(parse_pinned_response("npm", name, version, &body).is_err());
    }
    let info = parse_pinned_response("npm", "my-lib", "1.0.0", &body).unwrap();
    assert_eq!(info.deprecated_or_yanked.as_deref(), Some("old"));
    assert_eq!(info.install_hooks, ["install"]);
}
