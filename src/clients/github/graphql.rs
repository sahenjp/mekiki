use crate::clients::{
    Cache, ClientError, ReleaseNote, RepoDetails, RepoSummary, cache_json, clean,
};
use crate::security::{SafeHttpClient, scrub_secrets};
use serde_json::{Value, json};
use std::collections::HashMap;

use super::rest::{choose_manifest_package, manifest_package_name, npm_install_hooks};
use super::{sanitize_release_notes, sanitize_summary};

const SEARCH_REPO_FIELDS: &str = "nameWithOwner name description url stargazerCount forkCount isArchived isFork createdAt updatedAt pushedAt primaryLanguage { name } licenseInfo { spdxId name } repositoryTopics(first: 8) { nodes { topic { name } } } latestRelease { tagName publishedAt } openIssues: issues(states: OPEN) { totalCount } closedIssues: issues(states: CLOSED) { totalCount } mergedPrs: pullRequests(states: MERGED) { totalCount }";

const REPO_NODE_FIELDS: &str = "name nameWithOwner description url stargazerCount forkCount isArchived isFork createdAt updatedAt pushedAt primaryLanguage { name } licenseInfo { spdxId name } repositoryTopics(first: 8) { nodes { topic { name } } } latestRelease { tagName publishedAt } releases(first: 3) { nodes { tagName name publishedAt description } } openIssues: issues(states: OPEN) { totalCount } closedIssues: issues(states: CLOSED) { totalCount } mergedPrs: pullRequests(states: MERGED) { totalCount } defaultBranchRef { target { ... on Commit { history(first: 1) { totalCount } } } } readmeObject: object(expression: \"HEAD:README.md\") { ... on Blob { text } } mCargoToml: object(expression: \"HEAD:Cargo.toml\") { ... on Blob { byteSize text } } mPackageJson: object(expression: \"HEAD:package.json\") { ... on Blob { byteSize text } } mPyprojectToml: object(expression: \"HEAD:pyproject.toml\") { ... on Blob { byteSize text } } mGoMod: object(expression: \"HEAD:go.mod\") { ... on Blob { byteSize text } } mBuildRs: object(expression: \"HEAD:build.rs\") { ... on Blob { byteSize } }";

const MANIFEST_ALIASES: [(&str, &str); 5] = [
    ("mCargoToml", "Cargo.toml"),
    ("mPackageJson", "package.json"),
    ("mPyprojectToml", "pyproject.toml"),
    ("mGoMod", "go.mod"),
    ("mBuildRs", "build.rs"),
];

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

pub(super) async fn graphql_batch_compare(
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

pub(super) fn graphql_lookup_details(
    slug: &str,
    body: &Value,
) -> Result<Option<RepoDetails>, ClientError> {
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

pub(super) async fn graphql_lookup_repo(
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

pub(super) fn ensure_graphql_data(body: &Value) -> Result<(), ClientError> {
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

pub(super) fn graphql_search_document(q: &str, limit: usize) -> String {
    let encoded = serde_json::to_string(q).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        "query {{ search(query: {encoded}, type: REPOSITORY, first: {}) {{ nodes {{ ... on Repository {{ {SEARCH_REPO_FIELDS} }} }} }} }}",
        limit.min(100)
    )
}

pub(super) async fn graphql_search_once(
    c: &SafeHttpClient,
    cache: &Cache,
    key: &str,
    token: &str,
    q: &str,
    limit: usize,
) -> Result<Vec<RepoSummary>, ClientError> {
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
}
