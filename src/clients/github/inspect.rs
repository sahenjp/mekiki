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
        let mut field = |key: &str, max| {
            item.get(key).and_then(Value::as_str).map(|value| {
                let (text, flagged) = clean(value, max);
                *prompt_injection_suspected |= flagged;
                text
            })
        };
        out.push(IssueItem {
            number: item.get("number").and_then(Value::as_u64).unwrap_or(0),
            title: clean_title,
            body: (!body.is_empty()).then_some(body),
            state: field("state", 32).unwrap_or_default(),
            url: field("html_url", 2048),
            is_pull_request: item.get("pull_request").is_some(),
            created_at: field("created_at", 64),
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

const AGENT_INSTRUCTION_BASENAMES: &[&str] = &[
    "skill.md",
    "agents.md",
    "claude.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".mcp.json",
    "mcp.json",
    "copilot-instructions.md",
];
const MAX_AUTO_SKILL_FILES: usize = 5;
const UNEXPECTED_BINARY_EXTS: &[&str] = &[
    "exe", "dll", "pyd", "so", "dylib", "msi", "jar", "scr", "vbs",
];
pub(crate) const MAX_UNEXPECTED_BINARIES: usize = 50;

fn is_agent_instruction_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if lower == ".github/copilot-instructions.md" || lower == ".claude-plugin/plugin.json" {
        return true;
    }
    if AGENT_INSTRUCTION_BASENAMES.contains(&basename) {
        return lower.split('/').count() <= 4;
    }
    false
}

fn is_unexpected_binary_path(path: &str) -> bool {
    let basename = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if let Some((_, ext)) = basename.rsplit_once('.')
        && UNEXPECTED_BINARY_EXTS.contains(&ext)
    {
        return true;
    }
    // Catch versioned shared objects like libfoo.so.1 or libfoo.so.1.2.3.
    if let Some((_, rest)) = basename.rsplit_once(".so.") {
        return !rest.is_empty()
            && rest
                .split('.')
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
    }
    false
}

pub(crate) fn collect_unexpected_binaries(
    tree: &[TreeEntry],
    limit: usize,
) -> (Vec<String>, usize) {
    let mut seen = std::collections::HashSet::new();
    let mut matches: Vec<String> = tree
        .iter()
        .filter(|entry| entry.kind != "tree" && entry.kind != "commit")
        .filter(|entry| is_unexpected_binary_path(&entry.path))
        .filter(|entry| seen.insert(entry.path.as_str()))
        .map(|entry| entry.path.clone())
        .collect();
    matches.sort_by(|a, b| {
        a.matches('/')
            .count()
            .cmp(&b.matches('/').count())
            .then_with(|| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()))
            .then_with(|| a.cmp(b))
    });
    let omitted = matches.len().saturating_sub(limit);
    matches.truncate(limit);
    (matches, omitted)
}

pub async fn inspect_repo(
    cfg: &RuntimeConfig,
    slug: &str,
    topic_keyword: Option<&str>,
    files: &[String],
) -> Result<RepoInspect, ClientError> {
    crate::clients::check_outbound(cfg, slug)?;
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

    let tree_url =
        format!("https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD?recursive=1");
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

    let mut tree_truncated = false;
    if let Ok(tree) = tree {
        tree_truncated = tree
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(entries) = tree.get("tree").and_then(Value::as_array) {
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
    }
    if let Ok(rel) = releases {
        out.releases = release_notes_from_rest(&rel);
        out.prompt_injection_suspected |= sanitize_release_notes(&mut out.releases);
    }
    out.tree_truncated = tree_truncated;
    let (unexpected_binaries, unexpected_binaries_omitted) =
        collect_unexpected_binaries(&out.tree, MAX_UNEXPECTED_BINARIES);
    out.unexpected_binaries = unexpected_binaries;
    out.unexpected_binaries_omitted = unexpected_binaries_omitted;
    for name in COMPARE_MANIFESTS {
        if out.tree.iter().any(|t| t.path == name && t.kind != "tree") {
            out.manifests.push(name.to_owned());
        }
    }
    for entry in &out.tree {
        if entry.kind != "tree"
            && is_agent_instruction_path(&entry.path)
            && !out.skill_files.contains(&entry.path)
        {
            out.skill_files.push(entry.path.clone());
        }
    }
    out.skill_files
        .sort_by_key(|p| (p.matches('/').count(), p.to_ascii_lowercase()));
    let mut wanted = files.to_vec();
    for m in &out.manifests {
        if !wanted.contains(m) {
            wanted.push(m.clone());
        }
    }
    let selected_skill_files: Vec<String> = out
        .skill_files
        .iter()
        .take(MAX_AUTO_SKILL_FILES)
        .cloned()
        .collect();
    for skill_path in &selected_skill_files {
        if !wanted.contains(skill_path) {
            wanted.push(skill_path.clone());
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
    let mut skill_inputs = Vec::new();
    for (p, text) in fetched_files {
        if out.skill_files.iter().any(|sp| sp == &p) {
            skill_inputs.push(crate::skill_scan::SkillFileInput {
                path: p.clone(),
                content: text.clone(),
            });
        }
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
    if !skill_inputs.is_empty() || tree_truncated || out.skill_files.len() > MAX_AUTO_SKILL_FILES {
        let mut report = crate::skill_scan::scan_skill_files(slug, &skill_inputs);
        let fetched_skill_paths: std::collections::HashSet<&str> =
            skill_inputs.iter().map(|s| s.path.as_str()).collect();
        let failed_fetches = selected_skill_files
            .iter()
            .filter(|p| !fetched_skill_paths.contains(p.as_str()))
            .count();
        if tree_truncated {
            report.frontmatter_warnings.push(
                "repository tree was truncated; additional instruction files may be unscanned"
                    .to_owned(),
            );
            out.prompt_injection_suspected = true;
        }
        if out.skill_files.len() > MAX_AUTO_SKILL_FILES {
            report.frontmatter_warnings.push(format!(
                "only first {MAX_AUTO_SKILL_FILES} of {} instruction files were auto-scanned",
                out.skill_files.len()
            ));
            out.prompt_injection_suspected = true;
        }
        if failed_fetches > 0 {
            report.frontmatter_warnings.push(format!(
                "{failed_fetches} detected instruction file(s) failed to fetch"
            ));
            out.prompt_injection_suspected = true;
        }
        if report.verdict != crate::skill_scan::SkillVerdict::Pass {
            out.prompt_injection_suspected |= !report.findings.is_empty();
        }
        out.skill_scan = Some(report);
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

#[test]
fn issue_metadata_is_sanitized() {
    let secret = format!("ghp_{}", "A".repeat(36));
    let issue = serde_json::json!({"state":secret,"html_url":secret,"created_at":secret});
    let mut flagged = false;
    let items = parse_issue_items(&[issue], None, &mut flagged);
    let item = &items[0];
    assert_eq!(item.state, "[REDACTED]");
    assert_eq!(item.url.as_deref(), Some("[REDACTED]"));
    assert_eq!(item.created_at.as_deref(), Some("[REDACTED]"));
}
