use crate::clients::{
    ClientError, IssueItem, RepoInspect, TreeEntry, clean, client, online, url_encode,
};
use crate::config::RuntimeConfig;
use crate::security::{SafeHttpClient, validate_repo_file_path, validate_repo_slug};
use serde_json::Value;

use super::rest::{COMPARE_MANIFESTS, npm_install_hooks, release_notes_from_rest};
use super::{clean_optional, clean_owned, github_token, sanitize_release_notes};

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

async fn fetch_repo_file(
    c: SafeHttpClient,
    owner: String,
    repo: String,
    path: String,
) -> Option<(String, String)> {
    c.get_text(
        &format!("https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{path}"),
        None,
    )
    .await
    .ok()
    .map(|text| (path, text))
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

    let tree_url = format!("https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD");
    let releases_url = format!("https://api.github.com/repos/{owner}/{repo}/releases?per_page=3");
    let topic_search = async {
        match topic_keyword {
            Some(topic) => c
                .get_json::<Value>(
                    &format!(
                        "https://api.github.com/search/issues?q={}+repo:{owner}/{repo}&per_page=10",
                        url_encode(topic)
                    ),
                    auth.as_deref(),
                )
                .await
                .ok(),
            None => None,
        }
    };
    let (tree, releases, topic_search) = tokio::join!(
        c.get_json::<Value>(&tree_url, auth.as_deref()),
        c.get_json::<Value>(&releases_url, auth.as_deref()),
        topic_search,
    );

    if let Ok(tree) = tree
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
    if let Ok(rel) = releases {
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

    let file_fetches = async {
        let mut set = tokio::task::JoinSet::new();
        let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
        for path in &wanted {
            let Ok(p) = validate_repo_file_path(path) else {
                continue;
            };
            let permits = std::sync::Arc::clone(&permits);
            let client = c.clone();
            let owner = owner.to_owned();
            let repo = repo.to_owned();
            set.spawn(async move {
                let _permit = permits.acquire_owned().await.ok()?;
                fetch_repo_file(client, owner, repo, p).await
            });
        }
        let mut fetched = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(file)) = joined {
                fetched.push(file);
            }
        }
        fetched
    };
    let issue_items = async {
        let mut injection = false;
        let mut items = Vec::new();
        if let Some(search) = topic_search
            && let Some(arr) = search.get("items").and_then(Value::as_array)
        {
            items = parse_issue_items(arr, None, &mut injection);
        }
        if (topic_keyword.is_none() || items.is_empty())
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
            items = parse_issue_items(arr, needle.as_deref(), &mut injection);
        }
        (items, injection)
    };
    let (fetched_files, (issue_items, issue_injection)) = tokio::join!(file_fetches, issue_items);
    out.prompt_injection_suspected |= issue_injection;
    out.issues = issue_items;

    let mut package_json_raw: Option<String> = None;
    for (p, text) in fetched_files {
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
    let build_rs_present = out
        .tree
        .iter()
        .any(|t| t.path == "build.rs" && t.kind != "tree");
    let npm_hooks = package_json_raw
        .as_deref()
        .map(npm_install_hooks)
        .unwrap_or_default();
    out.install_hook_present = build_rs_present || !npm_hooks.is_empty();
    Ok(out)
}
