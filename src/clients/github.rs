use super::*;
use crate::security::{
    NetError, SafeHttpClient, scrub_secrets, validate_repo_file_path, validate_repo_slug,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

const MANIFEST_FILES: [&str; 5] = [
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "build.rs",
];
const COMPARE_MANIFESTS: [&str; 4] = ["Cargo.toml", "package.json", "pyproject.toml", "go.mod"];
const NPM_HOOKS: [&str; 3] = ["preinstall", "install", "postinstall"];
const GRAPHQL_BATCH_SIZE: usize = 20;
const REPO_CACHE_TTL: i64 = 21600;

const SEARCH_REPO_FIELDS: &str = "nameWithOwner name description url stargazerCount forkCount isArchived isFork createdAt updatedAt pushedAt primaryLanguage { name } licenseInfo { spdxId name } repositoryTopics(first: 8) { nodes { topic { name } } } latestRelease { tagName publishedAt } openIssues: issues(states: OPEN) { totalCount } closedIssues: issues(states: CLOSED) { totalCount } mergedPrs: pullRequests(states: MERGED) { totalCount }";

const REPO_NODE_FIELDS: &str = "name nameWithOwner description url stargazerCount forkCount isArchived isFork createdAt updatedAt pushedAt primaryLanguage { name } licenseInfo { spdxId name } repositoryTopics(first: 8) { nodes { topic { name } } } latestRelease { tagName publishedAt } releases(first: 3) { nodes { tagName name publishedAt description } } openIssues: issues(states: OPEN) { totalCount } closedIssues: issues(states: CLOSED) { totalCount } mergedPrs: pullRequests(states: MERGED) { totalCount } defaultBranchRef { target { ... on Commit { history(first: 1) { totalCount } } } } readmeObject: object(expression: \"HEAD:README.md\") { ... on Blob { text } } mCargoToml: object(expression: \"HEAD:Cargo.toml\") { ... on Blob { byteSize text } } mPackageJson: object(expression: \"HEAD:package.json\") { ... on Blob { byteSize text } } mPyprojectToml: object(expression: \"HEAD:pyproject.toml\") { ... on Blob { byteSize text } } mGoMod: object(expression: \"HEAD:go.mod\") { ... on Blob { byteSize text } } mBuildRs: object(expression: \"HEAD:build.rs\") { ... on Blob { byteSize } }";

const MANIFEST_ALIASES: [(&str, &str); 5] = [
    ("mCargoToml", "Cargo.toml"),
    ("mPackageJson", "package.json"),
    ("mPyprojectToml", "pyproject.toml"),
    ("mGoMod", "go.mod"),
    ("mBuildRs", "build.rs"),
];

pub(crate) const SEARCH_FILLER_WORDS: &[&str] = &[
    "fast",
    "fastest",
    "best",
    "modern",
    "simple",
    "lightweight",
    "good",
    "popular",
    "awesome",
    "library",
    "tool",
    "framework",
];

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

fn choose_manifest_package(
    candidates: &HashMap<String, String>,
    language: Option<&str>,
) -> Option<String> {
    manifest_priority(language)
        .iter()
        .find_map(|name| candidates.get(*name).cloned())
}

pub fn github_token() -> Option<String> {
    for key in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(v) = std::env::var(key) {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.to_owned());
            }
        }
    }
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("gh-token".into())
        .spawn(move || {
            let _ = tx.send(Command::new("gh").args(["auth", "token"]).output());
        })
        .ok()?;
    let output = rx.recv_timeout(Duration::from_secs(2)).ok()?.ok()?;
    if output.status.success() {
        let token = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}

fn graphql_query(query: &str) -> Value {
    json!({"query": query})
}

fn summary_from_graphql(v: &Value, slug: &str) -> RepoSummary {
    let license = v.get("licenseInfo").unwrap_or(&Value::Null);
    let release = v.get("latestRelease").unwrap_or(&Value::Null);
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
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        stars: v.get("stargazerCount").and_then(Value::as_u64).unwrap_or(0),
        forks: v.get("forkCount").and_then(Value::as_u64).unwrap_or(0),
        archived: v
            .get("isArchived")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_fork: v.get("isFork").and_then(Value::as_bool).unwrap_or(false),
        created_at: v
            .get("createdAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
        updated_at: v
            .get("updatedAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
        pushed_at: v.get("pushedAt").and_then(Value::as_str).map(str::to_owned),
        language: v
            .get("primaryLanguage")
            .and_then(|x| x.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        license_spdx: license
            .get("spdxId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        license_name: license
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned),
        topics: v
            .get("repositoryTopics")
            .and_then(|x| x.get("nodes"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        x.get("topic")
                            .and_then(|t| t.get("name"))
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .collect()
            })
            .unwrap_or_default(),
        latest_release: release
            .get("tagName")
            .and_then(Value::as_str)
            .map(str::to_owned),
        latest_release_published_at: release
            .get("publishedAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
        open_issues: v
            .get("openIssues")
            .and_then(|x| x.get("totalCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        closed_issues: v
            .get("closedIssues")
            .and_then(|x| x.get("totalCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        merged_prs: v
            .get("mergedPrs")
            .and_then(|x| x.get("totalCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        prompt_injection_suspected: false,
    }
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

fn release_notes_from_graphql(v: &Value) -> Vec<ReleaseNote> {
    v.get("releases")
        .and_then(|x| x.get("nodes"))
        .and_then(Value::as_array)
        .map(|nodes| {
            nodes
                .iter()
                .map(|r| ReleaseNote {
                    tag: r
                        .get("tagName")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    name: r.get("name").and_then(Value::as_str).map(str::to_owned),
                    published_at: r
                        .get("publishedAt")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    body: r
                        .get("description")
                        .and_then(Value::as_str)
                        .map(|s| clean(s, 2048).0),
                    prompt_injection_suspected: false,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn release_notes_from_rest(v: &Value) -> Vec<ReleaseNote> {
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

fn npm_install_hooks(package_json: &str) -> Vec<String> {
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

fn clean_owned(value: &mut String, max: usize, injection: &mut bool) {
    let (cleaned, suspected) = clean(value, max);
    *value = cleaned;
    *injection |= suspected;
}

fn clean_optional(value: &mut Option<String>, max: usize, injection: &mut bool) {
    if let Some(inner) = value {
        clean_owned(inner, max, injection);
        if inner.is_empty() {
            *value = None;
        }
    }
}

fn sanitize_summary(summary: &mut RepoSummary) -> bool {
    let mut injection = false;
    clean_owned(&mut summary.name, 256, &mut injection);
    clean_optional(&mut summary.description, 4096, &mut injection);
    clean_owned(&mut summary.url, 2048, &mut injection);
    clean_optional(&mut summary.language, 128, &mut injection);
    clean_optional(&mut summary.license_spdx, 128, &mut injection);
    clean_optional(&mut summary.license_name, 256, &mut injection);
    clean_optional(&mut summary.latest_release, 256, &mut injection);
    clean_optional(&mut summary.latest_release_published_at, 64, &mut injection);
    clean_optional(&mut summary.created_at, 64, &mut injection);
    clean_optional(&mut summary.updated_at, 64, &mut injection);
    clean_optional(&mut summary.pushed_at, 64, &mut injection);
    let mut topics = Vec::with_capacity(summary.topics.len());
    for topic in summary.topics.drain(..) {
        let mut topic = topic;
        clean_owned(&mut topic, 256, &mut injection);
        if !topic.is_empty() {
            topics.push(topic);
        }
    }
    summary.topics = topics;
    summary.prompt_injection_suspected = injection;
    injection
}

fn sanitize_release_notes(notes: &mut [ReleaseNote]) -> bool {
    let mut injection = false;
    for note in notes {
        let mut note_injection = false;
        clean_owned(&mut note.tag, 256, &mut note_injection);
        clean_optional(&mut note.name, 256, &mut note_injection);
        clean_optional(&mut note.published_at, 64, &mut note_injection);
        clean_optional(&mut note.body, 2048, &mut note_injection);
        note.prompt_injection_suspected = note_injection;
        injection |= note_injection;
    }
    injection
}

fn details_from_graphql(slug: &str, v: &Value) -> Option<RepoDetails> {
    if v.is_null() {
        return None;
    }
    let mut injection = false;
    let mut summary = summary_from_graphql(v, slug);
    injection |= sanitize_summary(&mut summary);
    let mut releases = release_notes_from_graphql(v);
    injection |= sanitize_release_notes(&mut releases);
    let readme_raw = v
        .get("readmeObject")
        .and_then(|x| x.get("text"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (readme, readme_inj) = clean(readme_raw, 8192);
    injection |= readme_inj;
    let mut hooks = Vec::new();
    let mut manifest_packages = HashMap::new();
    for (alias, file) in MANIFEST_ALIASES {
        let Some(text) = v
            .get(alias)
            .and_then(|o| o.get("text"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let (_, manifest_inj) = clean(text, 65536);
        injection |= manifest_inj;
        if file == "package.json" {
            hooks = npm_install_hooks(text);
        }
        if matches!(
            file,
            "Cargo.toml" | "pyproject.toml" | "package.json" | "go.mod"
        ) && let Some(name) = manifest_package_name(file, text)
        {
            let (cleaned, name_inj) = clean(&name, 256);
            injection |= name_inj;
            if !cleaned.is_empty() {
                manifest_packages.insert(file.to_owned(), cleaned);
            }
        }
    }
    let manifests: Vec<String> = MANIFEST_ALIASES
        .iter()
        .filter(|(alias, _)| v.get(*alias).is_some_and(|o| !o.is_null()))
        .map(|(_, name)| (*name).to_owned())
        .collect();
    let manifest_package = choose_manifest_package(&manifest_packages, summary.language.as_deref());
    Some(RepoDetails {
        summary,
        readme: (!readme.is_empty()).then_some(readme),
        releases,
        install_hook_present: manifests.iter().any(|m| m == "build.rs") || !hooks.is_empty(),
        manifests,
        commit_count: v
            .get("defaultBranchRef")
            .and_then(|x| x.get("target"))
            .and_then(|x| x.get("history"))
            .and_then(|x| x.get("totalCount"))
            .and_then(Value::as_u64),
        prompt_injection_suspected: injection,
        manifest_package,
    })
}

async fn graphql_batch_compare(
    c: &SafeHttpClient,
    token: &str,
    slugs: &[String],
) -> Result<HashMap<String, RepoDetails>, ClientError> {
    let mut query = String::from("query {");
    for (i, slug) in slugs.iter().enumerate() {
        let (owner, repo) = slug
            .split_once('/')
            .ok_or_else(|| ClientError::Invalid(slug.clone()))?;
        query.push_str(&format!(
            " r{i}: repository(owner: \"{owner}\", name: \"{repo}\") {{ {REPO_NODE_FIELDS} }}"
        ));
    }
    query.push_str(" }");
    let body = c
        .post_json::<Value, _>(
            "https://api.github.com/graphql",
            &graphql_query(&query),
            Some(&format!("Bearer {token}")),
        )
        .await?;
    ensure_graphql_data(&body)?;
    let data = body.get("data").cloned().unwrap_or(Value::Null);
    let mut out = HashMap::new();
    for (i, slug) in slugs.iter().enumerate() {
        let v = data.get(format!("r{i}")).cloned().unwrap_or(Value::Null);
        if let Some(d) = details_from_graphql(slug, &v) {
            out.insert(slug.clone(), d);
        }
    }
    Ok(out)
}

fn is_confirmed_repo_not_found(err: &NetError) -> bool {
    matches!(err, NetError::Request(msg) if msg.starts_with("HTTP 404") || msg.contains("HTTP 404"))
}

fn graphql_lookup_details(slug: &str, body: &Value) -> Result<Option<RepoDetails>, ClientError> {
    ensure_graphql_data(body)?;
    let data = body
        .get("data")
        .filter(|d| !d.is_null())
        .ok_or_else(|| ClientError::Decode("github graphql response missing data".to_owned()))?;
    let repo = data.get("r0").ok_or_else(|| {
        ClientError::Decode("github graphql response missing repository".to_owned())
    })?;
    if repo.is_null() {
        return Ok(None);
    }
    details_from_graphql(slug, repo)
        .map(Some)
        .ok_or_else(|| ClientError::Decode("github graphql repository decode failed".to_owned()))
}

async fn graphql_lookup_repo(
    c: &SafeHttpClient,
    token: &str,
    slug: &str,
) -> Result<Option<RepoDetails>, ClientError> {
    let (owner, repo) = slug
        .split_once('/')
        .ok_or_else(|| ClientError::Invalid(slug.to_owned()))?;
    let query = format!(
        "query {{ r0: repository(owner: \"{owner}\", name: \"{repo}\") {{ {REPO_NODE_FIELDS} }} }}"
    );
    let body = c
        .post_json::<Value, _>(
            "https://api.github.com/graphql",
            &graphql_query(&query),
            Some(&format!("Bearer {token}")),
        )
        .await?;
    graphql_lookup_details(slug, &body)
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

fn ensure_graphql_data(body: &Value) -> Result<(), ClientError> {
    let Some(errors) = body.get("errors").and_then(Value::as_array) else {
        return Ok(());
    };
    if errors.is_empty() {
        return Ok(());
    }
    let msg = errors
        .iter()
        .filter_map(|e| e.get("message").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("; ");
    let detail = if msg.is_empty() {
        "github graphql request failed".to_owned()
    } else {
        msg
    };
    Err(ClientError::Decode(scrub_secrets(&detail)))
}

fn graphql_search_document(q: &str, limit: usize) -> String {
    let encoded = serde_json::to_string(q).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        "query {{ search(query: {encoded}, type: REPOSITORY, first: {}) {{ nodes {{ ... on Repository {{ {SEARCH_REPO_FIELDS} }} }} }} }}",
        limit.min(100)
    )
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

fn dedupe_language_token(query: &str, language: Option<&str>) -> String {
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
        let gql = graphql_search_document(q, limit);
        let body = c
            .post_json::<Value, _>(
                "https://api.github.com/graphql",
                &graphql_query(&gql),
                Some(&format!("Bearer {token}")),
            )
            .await?;
        ensure_graphql_data(&body)?;
        let result = body
            .get("data")
            .and_then(|x| x.get("search"))
            .and_then(|x| x.get("nodes"))
            .and_then(Value::as_array)
            .map(|nodes| {
                nodes
                    .iter()
                    .filter_map(|v| {
                        let slug = v.get("nameWithOwner")?.as_str()?;
                        let mut summary = summary_from_graphql(v, slug);
                        sanitize_summary(&mut summary);
                        Some(summary)
                    })
                    .collect()
            })
            .unwrap_or_default();
        cache_json(cache, key, "discover", &result, 900, None)?;
        Ok(result)
    } else {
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
        validate_repo_slug(slug).map_err(|e| ClientError::Invalid(e.to_string()))?;
    }
    let mut slots: Vec<Option<RepoDetails>> = Vec::with_capacity(slugs.len());
    let mut pending: Vec<String> = Vec::new();
    for slug in slugs {
        match parse_cached(cache, &format!("repo:{slug}"))? {
            Some(v) => slots.push(Some(v)),
            None => {
                slots.push(None);
                pending.push(slug.clone());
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
    for (i, slug) in slugs.iter().enumerate() {
        if slots[i].is_some() {
            continue;
        }
        if let Some(d) = fetched.remove(slug) {
            cache_json(
                cache,
                &format!("repo:{slug}"),
                "repo",
                &d,
                REPO_CACHE_TTL,
                None,
            )?;
            slots[i] = Some(d);
        }
    }
    Ok(slots.into_iter().flatten().collect())
}

fn parse_issue_items(
    items: &[Value],
    needle: Option<&str>,
    prompt_injection_suspected: &mut bool,
) -> Vec<IssueItem> {
    let mut out = Vec::new();
    for item in items {
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(n) = needle
            && !title.to_ascii_lowercase().contains(n)
        {
            continue;
        }
        let (clean_title, inj) = clean(title, 512);
        *prompt_injection_suspected |= inj;
        let (body, binj) = item
            .get("body")
            .and_then(Value::as_str)
            .map(|b| clean(b, 2048))
            .unwrap_or_default();
        *prompt_injection_suspected |= binj;
        out.push(IssueItem {
            number: item.get("number").and_then(Value::as_u64).unwrap_or(0),
            title: clean_title,
            body: (!body.is_empty()).then_some(body),
            state: item
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            url: item
                .get("html_url")
                .and_then(Value::as_str)
                .map(str::to_owned),
            is_pull_request: item.get("pull_request").is_some(),
            created_at: item
                .get("created_at")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    out
}

pub async fn inspect_repo(
    cfg: &RuntimeConfig,
    slug: &str,
    topic_keyword: Option<&str>,
    files: &[String],
) -> Result<RepoInspect, ClientError> {
    let (owner, repo) =
        validate_repo_slug(slug).map_err(|e| ClientError::Invalid(e.to_string()))?;
    let mut out = RepoInspect {
        slug: slug.to_owned(),
        ..Default::default()
    };
    if !online(cfg.privacy) {
        return Ok(out);
    }
    let c = client(cfg)?;
    let token = github_token();
    let auth = token.as_deref().map(|t| format!("Bearer {t}"));
    if let Ok(tree) = c
        .get_json::<Value>(
            &format!("https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD"),
            auth.as_deref(),
        )
        .await
        && let Some(entries) = tree.get("tree").and_then(Value::as_array)
    {
        let mut tree_injection = false;
        out.tree = entries
            .iter()
            .map(|e| {
                let mut path = e
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let mut mode = e
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let mut kind = e
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let mut sha = e.get("sha").and_then(Value::as_str).map(str::to_owned);
                clean_owned(&mut path, 1024, &mut tree_injection);
                clean_owned(&mut mode, 32, &mut tree_injection);
                clean_owned(&mut kind, 32, &mut tree_injection);
                clean_optional(&mut sha, 128, &mut tree_injection);
                TreeEntry {
                    path,
                    mode,
                    kind,
                    size: e.get("size").and_then(Value::as_u64),
                    sha,
                }
            })
            .collect();
        out.prompt_injection_suspected |= tree_injection;
    }
    if let Ok(rel) = c
        .get_json::<Value>(
            &format!("https://api.github.com/repos/{owner}/{repo}/releases?per_page=3"),
            auth.as_deref(),
        )
        .await
    {
        out.releases = release_notes_from_rest(&rel);
        out.prompt_injection_suspected |= sanitize_release_notes(&mut out.releases);
    }
    for name in COMPARE_MANIFESTS {
        if out.tree.iter().any(|t| t.path == name && t.kind != "tree") {
            out.manifests.push(name.to_owned());
        }
    }
    let mut wanted = files.to_vec();
    for m in &out.manifests {
        if !wanted.contains(m) {
            wanted.push(m.clone());
        }
    }
    if files.is_empty()
        && let Some(changelog) = out.tree.iter().find(|t| {
            matches!(
                t.path.as_str(),
                "CHANGELOG.md" | "changelog.md" | "CHANGELOG"
            ) && t.kind != "tree"
        })
    {
        let path = changelog.path.clone();
        if !wanted.contains(&path) {
            wanted.push(path);
        }
    }
    let mut package_json_raw: Option<String> = None;
    for path in &wanted {
        let Ok(p) = validate_repo_file_path(path) else {
            continue;
        };
        if let Ok(text) = c
            .get_text(
                &format!("https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{p}"),
                None,
            )
            .await
        {
            let max_bytes = if files.is_empty()
                && matches!(p.as_str(), "CHANGELOG.md" | "changelog.md" | "CHANGELOG")
            {
                4096
            } else {
                8192
            };
            let (cleaned, inj) = clean(&text, max_bytes);
            out.prompt_injection_suspected |= inj;
            if p == "package.json" {
                package_json_raw = Some(text);
            }
            out.files.insert(p, cleaned);
        }
    }
    let build_rs_present = out
        .tree
        .iter()
        .any(|t| t.path == "build.rs" && t.kind != "tree");
    let npm_hooks = package_json_raw
        .as_deref()
        .map(npm_install_hooks)
        .unwrap_or_default();
    out.install_hook_present = build_rs_present || !npm_hooks.is_empty();
    let mut issue_items = Vec::new();
    if let Some(topic) = topic_keyword
        && let Ok(search) = c
            .get_json::<Value>(
                &format!(
                    "https://api.github.com/search/issues?q={}+repo:{owner}/{repo}&per_page=10",
                    url_encode(topic)
                ),
                auth.as_deref(),
            )
            .await
        && let Some(arr) = search.get("items").and_then(Value::as_array)
    {
        issue_items = parse_issue_items(arr, None, &mut out.prompt_injection_suspected);
    }
    if (topic_keyword.is_none() || issue_items.is_empty())
        && let Ok(issues) = c
            .get_json::<Value>(
                &format!(
                    "https://api.github.com/repos/{owner}/{repo}/issues?state=all&per_page=20"
                ),
                auth.as_deref(),
            )
            .await
        && let Some(arr) = issues.as_array()
    {
        let needle = topic_keyword.map(|k| k.to_ascii_lowercase());
        issue_items =
            parse_issue_items(arr, needle.as_deref(), &mut out.prompt_injection_suspected);
    }
    out.issues = issue_items;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_repo_not_found_only_matches_http_404() {
        assert!(is_confirmed_repo_not_found(&NetError::Request(
            "HTTP 404 Not Found".to_owned()
        )));
        assert!(is_confirmed_repo_not_found(&NetError::Request(
            "HTTP 404".to_owned()
        )));
        for message in [
            "HTTP 403 Forbidden",
            "HTTP 429 Too Many Requests",
            "HTTP 500 Internal Server Error",
            "connection closed before message completed",
            "operation timed out",
        ] {
            assert!(
                !is_confirmed_repo_not_found(&NetError::Request(message.to_owned())),
                "{message} must remain an error"
            );
        }
        assert!(!is_confirmed_repo_not_found(&NetError::Decode(
            "HTTP 404 in a decode error is not a confirmed repository 404".to_owned()
        )));
    }

    #[test]
    fn graphql_lookup_details_distinguishes_missing_repo_from_lookup_errors() {
        let missing = serde_json::json!({"data": {"r0": null}});
        assert!(matches!(
            graphql_lookup_details("acme/missing", &missing),
            Ok(None)
        ));
        for body in [
            serde_json::json!({"data": null}),
            serde_json::json!({}),
            serde_json::json!({"data": {"r0": null}, "errors": [{"message": "rate limit"}]}),
        ] {
            assert!(
                matches!(
                    graphql_lookup_details("acme/missing", &body),
                    Err(ClientError::Decode(_))
                ),
                "{body} must remain an error"
            );
        }
    }

    #[test]
    fn graphql_search_document_uses_repository_inline_fragment() {
        let doc = graphql_search_document("csv parser", 10);
        assert!(doc.contains("type: REPOSITORY"));
        assert!(doc.contains("nodes { ... on Repository {"));
        assert!(doc.contains("nameWithOwner"));
        assert!(doc.contains("first: 10"));

        let escaped = graphql_search_document("line1\nline2\t\"quoted\"", 5);
        assert!(!escaped.contains('\n'));
        assert!(escaped.contains("\\n"));
        assert!(escaped.contains("\\\"quoted\\\""));
    }

    #[test]
    fn npm_install_hooks_ignores_null_and_blank_scripts() {
        assert!(npm_install_hooks(r#"{"scripts":{"postinstall":null,"install":"  "}}"#).is_empty());
        assert_eq!(
            npm_install_hooks(r#"{"scripts":{"postinstall":"node setup.js","install":""}}"#),
            vec!["postinstall".to_owned()]
        );
    }

    #[test]
    fn dedupe_language_token_drops_only_standalone_match() {
        assert_eq!(
            dedupe_language_token("fast rust csv parser simd", Some("rust")),
            "fast csv parser simd"
        );
        assert_eq!(
            dedupe_language_token("Rust csv parser", Some("rust")),
            "csv parser"
        );
        assert_eq!(
            dedupe_language_token("rust-lang csv", Some("rust")),
            "rust-lang csv"
        );
        assert_eq!(dedupe_language_token("c++ csv", Some("C++")), "csv");
        assert_eq!(dedupe_language_token("rust, csv", Some("rust")), "csv");
        assert_eq!(dedupe_language_token("csv parser", None), "csv parser");
        assert_eq!(dedupe_language_token("rust", Some("rust")), "rust");
    }

    #[test]
    fn infer_language_hint_matches_standalone_tokens_case_insensitively() {
        assert_eq!(infer_language_hint("fast Rust csv parser"), Some("Rust"));
        assert_eq!(infer_language_hint("python, web api"), Some("Python"));
        assert_eq!(infer_language_hint("typescript!"), Some("TypeScript"));
        assert_eq!(infer_language_hint("JavaScript-ui"), Some("JavaScript"));
        assert_eq!(infer_language_hint("golang cli"), Some("Go"));
        assert_eq!(infer_language_hint("ruby gems"), Some("Ruby"));
    }

    #[test]
    fn infer_language_hint_ignores_embedded_tokens_and_plain_go() {
        assert_eq!(infer_language_hint("rustlang csv"), None);
        assert_eq!(infer_language_hint("go channels"), None);
        assert_eq!(infer_language_hint("csv parser"), None);
    }

    #[test]
    fn core_search_query_strips_filler_and_sorts_by_stars() {
        assert_eq!(
            core_search_query("fast rust csv parser simd", Some("rust")).as_deref(),
            Some("csv parser language:rust sort:stars")
        );
        assert_eq!(
            core_search_query("best modern web framework", None).as_deref(),
            Some("web sort:stars")
        );
        assert_eq!(core_search_query("fast awesome", None), None);
        assert!(
            core_search_query("csv", None)
                .unwrap()
                .ends_with("sort:stars")
        );
    }

    #[test]
    fn ensure_graphql_data_rejects_graphql_errors() {
        let bad = serde_json::json!({"data": null, "errors": [{"message": "bad query"}]});
        assert!(matches!(
            ensure_graphql_data(&bad),
            Err(ClientError::Decode(_))
        ));
        let missing_data = serde_json::json!({"errors": [{"message": "no data key"}]});
        assert!(matches!(
            ensure_graphql_data(&missing_data),
            Err(ClientError::Decode(_))
        ));
        let ok = serde_json::json!({"data": {"search": {"nodes": []}}});
        assert!(ensure_graphql_data(&ok).is_ok());
        let partial_errors = serde_json::json!({
            "data": {"r0": null},
            "errors": [{"message": "rate limit exceeded"}]
        });
        assert!(matches!(
            ensure_graphql_data(&partial_errors),
            Err(ClientError::Decode(_))
        ));
        let no_errors = serde_json::json!({"data": null});
        assert!(ensure_graphql_data(&no_errors).is_ok());
    }

    #[test]
    fn manifest_package_name_extracts_package_names() {
        assert_eq!(
            manifest_package_name(
                "Cargo.toml",
                "[package]\nname = \"csv\"\nversion = \"1.0.0\"\n"
            )
            .as_deref(),
            Some("csv")
        );
        assert_eq!(
            manifest_package_name(
                "package.json",
                "{\"name\": \"zod\", \"version\": \"3.0.0\"}"
            )
            .as_deref(),
            Some("zod")
        );
        assert_eq!(
            manifest_package_name(
                "pyproject.toml",
                "[project]\nname = \"httpx\"\nversion = \"0.27.0\"\n"
            )
            .as_deref(),
            Some("httpx")
        );
        assert_eq!(
            manifest_package_name("pyproject.toml", "[tool.poetry]\nname = \"poetry-pkg\"\n")
                .as_deref(),
            Some("poetry-pkg")
        );
    }
}
