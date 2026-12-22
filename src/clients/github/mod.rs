mod graphql;
mod inspect;
mod rest;

pub use super::{IssueItem, ReleaseNote, RepoDetails, RepoInspect, RepoSummary, TreeEntry};
pub use inspect::inspect_repo;
pub use rest::{
    batch_compare_repos, core_search_query, infer_language_hint, lookup_repo,
    manifest_package_name, search_repos,
};
pub(crate) use rest::{is_search_filler, language_token_eq};

use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

pub(crate) const REPO_CACHE_TTL: i64 = 21600;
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

pub(crate) fn clean_owned(value: &mut String, max: usize, injection: &mut bool) {
    let (cleaned, suspected) = super::clean(value, max);
    *value = cleaned;
    *injection |= suspected;
}

pub(crate) fn clean_optional(value: &mut Option<String>, max: usize, injection: &mut bool) {
    if let Some(inner) = value {
        clean_owned(inner, max, injection);
        if inner.is_empty() {
            *value = None;
        }
    }
}

pub(crate) fn sanitize_summary(summary: &mut RepoSummary) -> bool {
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

pub(crate) fn sanitize_release_notes(notes: &mut [ReleaseNote]) -> bool {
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

#[cfg(test)]
mod tests {
    use super::graphql::{ensure_graphql_data, graphql_lookup_details, graphql_search_document};
    use super::inspect::{MAX_UNEXPECTED_BINARIES, collect_unexpected_binaries};
    use super::rest::{dedupe_language_token, is_confirmed_repo_not_found, npm_install_hooks};
    use super::*;
    use crate::clients::ClientError;
    use crate::security::NetError;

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

    #[test]
    fn collect_unexpected_binaries_filters_sorts_dedupes_and_caps() {
        let entry = |path: &str, kind: &str| TreeEntry {
            path: path.to_owned(),
            kind: kind.to_owned(),
            ..Default::default()
        };
        let tree = vec![
            entry("a/b/helper.DLL", "blob"),
            entry("bin/tool.exe", "blob"),
            entry("bin/tool.exe", "blob"),
            entry("native/ext.pyd", "blob"),
            entry("lib/libfoo.so", "blob"),
            entry("lib/libbar.so.1.2", "blob"),
            entry("lib/libbaz.dylib", "blob"),
            entry("dist/setup.msi", "blob"),
            entry("vendor/agent.jar", "blob"),
            entry("scripts/drop.scr", "blob"),
            entry("scripts/run.vbs", "blob"),
            entry("dir.exe", "tree"),
            entry("submod.jar", "commit"),
            entry("src/lib.so.rs", "blob"),
            entry("src/lib.so.", "blob"),
            entry("src/lib.so.1a", "blob"),
            entry("README.md", "blob"),
            entry("root.exe", "blob"),
        ];
        let (found, omitted) = collect_unexpected_binaries(&tree, MAX_UNEXPECTED_BINARIES);
        assert_eq!(omitted, 0);
        assert_eq!(
            found,
            vec![
                "root.exe",
                "bin/tool.exe",
                "dist/setup.msi",
                "lib/libbar.so.1.2",
                "lib/libbaz.dylib",
                "lib/libfoo.so",
                "native/ext.pyd",
                "scripts/drop.scr",
                "scripts/run.vbs",
                "vendor/agent.jar",
                "a/b/helper.DLL",
            ]
        );

        let many: Vec<TreeEntry> = (0..53)
            .map(|i| entry(&format!("pkg/bin_{i:02}.exe"), "blob"))
            .collect();
        let (capped, omitted) = collect_unexpected_binaries(&many, MAX_UNEXPECTED_BINARIES);
        assert_eq!(capped.len(), MAX_UNEXPECTED_BINARIES);
        assert_eq!(omitted, 3);
        assert_eq!(capped[0], "pkg/bin_00.exe");
        assert_eq!(capped[49], "pkg/bin_49.exe");
    }

    #[test]
    fn repo_inspect_omits_empty_binary_and_truncation_fields() {
        let empty = RepoInspect::default();
        let val = serde_json::to_value(&empty).unwrap();
        assert!(val.get("tree_truncated").is_none());
        assert!(val.get("unexpected_binaries").is_none());
        assert!(val.get("unexpected_binaries_omitted").is_none());

        let populated = RepoInspect {
            tree_truncated: true,
            unexpected_binaries: vec!["bin/tool.exe".to_owned()],
            unexpected_binaries_omitted: 2,
            ..Default::default()
        };
        let val = serde_json::to_value(&populated).unwrap();
        assert_eq!(val["tree_truncated"], true);
        assert_eq!(
            val["unexpected_binaries"],
            serde_json::json!(["bin/tool.exe"])
        );
        assert_eq!(val["unexpected_binaries_omitted"], 2);

        let roundtrip: RepoInspect = serde_json::from_value(val).unwrap();
        assert!(roundtrip.tree_truncated);
        assert_eq!(roundtrip.unexpected_binaries, vec!["bin/tool.exe"]);
        assert_eq!(roundtrip.unexpected_binaries_omitted, 2);
    }
}
