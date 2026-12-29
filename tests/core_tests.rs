use mekiki::{
    cache::Cache,
    clients::{RepoDetails, RepoSummary, depsdev::DepsDevSignal, github, registries::RegistryInfo},
    config::{Policy, PrivacyProfile, RuntimeConfig},
    engine::{
        AlternativesParams, CompareItem, CompareResult, DiscoverParams, Engine, EngineError,
        InspectParams, VerifyParams,
    },
    report::{escape_html, render_compare_html, write_compare_html},
    scoring::{ScoreBreakdown, ScoredCandidate, score_repo},
    security::{DlpError, net::SafeHttpClient},
    verify::{VerificationInput, VerifyReport, VerifyStatus, evaluate_verification},
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let shifted = days_since_epoch + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_shifted = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_shifted + 2) / 5 + 1) as u32;
    let month = (month_shifted + if month_shifted < 10 { 3 } else { -9 }) as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

fn days_ago_rfc3339(days: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - days * 86_400;
    let day_number = now.div_euclid(86_400);
    let second_of_day = now.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(day_number);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second_of_day / 3_600,
        (second_of_day % 3_600) / 60,
        second_of_day % 60
    )
}

fn cfg(privacy: PrivacyProfile) -> RuntimeConfig {
    RuntimeConfig {
        privacy,
        policy: Policy::default().unwrap(),
        search_url: None,
        crawl_url: None,
        ca_bundle: None,
        cache_path: PathBuf::from(":memory:"),
        allow_unauth_github: true,
    }
}

fn offline_engine() -> Engine {
    Engine::with_cache(
        cfg(PrivacyProfile::Offline),
        Arc::new(Cache::open_in_memory().unwrap()),
    )
}

#[test]
fn safe_http_client_loopback_requires_exact_origin() {
    let c = SafeHttpClient::new(Some("http://127.0.0.1:29483")).unwrap();
    assert!(c.check("http://127.0.0.1:29483/search?q=test").is_ok());
    assert!(c.check("http://127.0.0.1:8080/search?q=test").is_err());
    assert!(c.check("http://169.254.169.254/latest/meta-data").is_err());
    assert!(c.check("https://api.github.com/repos/a/b").is_ok());
    assert!(c.check("http://example.com/").is_err());
}

fn fixture_summary() -> RepoSummary {
    RepoSummary {
        slug: "acme/csv-parser".into(),
        name: "csv-parser".into(),
        description: Some("fast csv parser for rust".into()),
        url: "https://github.com/acme/csv-parser".into(),
        stars: 120,
        forks: 20,
        created_at: Some(days_ago_rfc3339(800)),
        updated_at: Some(days_ago_rfc3339(30)),
        pushed_at: Some(days_ago_rfc3339(30)),
        language: Some("Rust".into()),
        license_spdx: Some("MIT".into()),
        topics: vec!["csv".into(), "parser".into(), "rust".into()],
        latest_release: Some("v1.2.0".into()),
        latest_release_published_at: Some(days_ago_rfc3339(60)),
        open_issues: 8,
        closed_issues: Some(40),
        merged_prs: Some(15),
        ..Default::default()
    }
}

fn fixture_detail() -> RepoDetails {
    RepoDetails {
        manifests: vec!["Cargo.toml".into()],
        readme: Some("# csv-parser".into()),
        commit_count: Some(900),
        ..Default::default()
    }
}

#[test]
fn scoring_profiles_weight_fit_differently() {
    let policy = Policy::default().unwrap();
    let summary = fixture_summary();
    let detail = fixture_detail();
    let safe = score_repo(
        &summary,
        Some(&detail),
        None,
        None,
        "csv parser rust",
        "production-safe",
        &policy,
    );
    let minimal = score_repo(
        &summary,
        Some(&detail),
        None,
        None,
        "csv parser rust",
        "minimal-deps",
        &policy,
    );
    assert!(safe.total_score > 0.0 && safe.total_score <= 100.0);
    assert!(minimal.total_score > 0.0 && minimal.total_score <= 100.0);
    assert!(minimal.breakdown.fit >= safe.breakdown.fit);
    assert!(
        minimal.total_score > safe.total_score,
        "minimal_deps should favor fit-heavy match: {safe:?} vs {minimal:?}"
    );
}

#[test]
fn copyleft_license_flags_exact_and_suffixed_spdx_ids() {
    let policy = Policy::default().unwrap();
    let detail = fixture_detail();
    for spdx in [
        "GPL-3.0",
        "AGPL-3.0",
        "GPL-3.0-or-later",
        "GPL-3.0-only",
        "LGPL-2.1",
    ] {
        let mut summary = fixture_summary();
        summary.license_spdx = Some(spdx.into());
        let scored = score_repo(
            &summary,
            Some(&detail),
            None,
            None,
            "csv parser rust",
            "production-safe",
            &policy,
        );
        assert!(
            scored.risk_flags.contains(&"copyleft_license".to_owned()),
            "{spdx} should be flagged copyleft: {:?}",
            scored.risk_flags
        );
    }
    for spdx in ["MIT", "Apache-2.0", "BSD-3-Clause"] {
        let mut summary = fixture_summary();
        summary.license_spdx = Some(spdx.into());
        let scored = score_repo(
            &summary,
            Some(&detail),
            None,
            None,
            "csv parser rust",
            "production-safe",
            &policy,
        );
        assert!(
            !scored.risk_flags.contains(&"copyleft_license".to_owned()),
            "{spdx} should not be flagged copyleft: {:?}",
            scored.risk_flags
        );
    }
}

#[test]
fn mature_stable_overrides_stale_for_high_star_bounded_issues() {
    let policy = Policy::default().unwrap();
    let mut summary = fixture_summary();
    summary.slug = "big/established".into();
    summary.stars = 5000;
    summary.open_issues = 120;
    summary.pushed_at = Some(days_ago_rfc3339(800));
    summary.updated_at = summary.pushed_at.clone();
    let scored = score_repo(
        &summary,
        None,
        None,
        None,
        "established",
        "production-safe",
        &policy,
    );
    assert!(
        scored.risk_flags.contains(&"mature_stable".to_owned()),
        "flags: {:?}",
        scored.risk_flags
    );
    assert!(!scored.risk_flags.contains(&"stale".to_owned()));

    summary.stars = 50;
    let low = score_repo(
        &summary,
        None,
        None,
        None,
        "established",
        "production-safe",
        &policy,
    );
    assert!(
        low.risk_flags.contains(&"stale".to_owned()),
        "flags: {:?}",
        low.risk_flags
    );
    assert!(!low.risk_flags.contains(&"mature_stable".to_owned()));
}

fn healthy_inputs<'a>(
    target: &'a str,
    repo: &'a RepoSummary,
    detail: &'a RepoDetails,
    registry: &'a RegistryInfo,
    deps: &'a DepsDevSignal,
    policy: &'a Policy,
) -> VerificationInput<'a> {
    VerificationInput {
        target,
        ecosystem: "crates",
        resolved_repo: Some("acme/csv-parser"),
        repo: Some(repo),
        detail: Some(detail),
        registry: Some(registry),
        deps: Some(deps),
        offline: false,
        repo_lookup_failed: false,
        policy,
    }
}

fn healthy_registry() -> RegistryInfo {
    RegistryInfo {
        ecosystem: "crates".into(),
        package: "csv-parser".into(),
        exists: true,
        latest_version: Some("1.2.0".into()),
        created_at: Some("2019-01-01T00:00:00Z".into()),
        downloads_total: Some(2_000_000),
        downloads_recent: Some(50_000),
        repo_url: Some("https://github.com/acme/csv-parser".into()),
        license: Some("MIT".into()),
        deprecated_or_yanked: None,
        install_hooks: vec![],
        fetch_attempted: true,
    }
}

fn healthy_deps() -> DepsDevSignal {
    DepsDevSignal {
        package: "csv-parser".into(),
        ecosystem: "crates".into(),
        transitive_deps: Some(2),
        osc_score: Some(8.5),
        osc_checks: vec![("Code-Review".into(), 9.0)],
        vuln_count: 0,
        advisory_ids: vec![],
        advisories_checked: true,
        earliest_published_at: None,
    }
}

#[test]
fn verify_pass_on_healthy_candidate() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let detail = fixture_detail();
    let registry = healthy_registry();
    let deps = healthy_deps();
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    assert_eq!(report.status, VerifyStatus::Pass, "{}", report.summary);
    assert!(
        report.checks.iter().all(|c| c.status == VerifyStatus::Pass),
        "{:?}",
        report.checks
    );
}

#[test]
fn verify_repository_only_github_passes_without_registry() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let detail = fixture_detail();
    let deps = healthy_deps();
    let report = evaluate_verification(VerificationInput {
        target: "acme/csv-parser",
        ecosystem: "github",
        resolved_repo: Some("acme/csv-parser"),
        repo: Some(&repo),
        detail: Some(&detail),
        registry: None,
        deps: Some(&deps),
        offline: false,
        repo_lookup_failed: false,
        policy: &policy,
    });
    assert_eq!(report.status, VerifyStatus::Pass, "{}", report.summary);
    assert!(
        report.checks.iter().all(|c| c.status == VerifyStatus::Pass),
        "{:?}",
        report.checks
    );
    let package_status = report
        .checks
        .iter()
        .find(|c| c.name == "package_status")
        .unwrap();
    assert_eq!(
        package_status.detail,
        "not applicable (repository-only check)"
    );
}

#[test]
fn verify_fail_when_missing_or_archived() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let detail = fixture_detail();
    let mut registry = healthy_registry();
    registry.exists = false;
    let deps = healthy_deps();
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    assert_eq!(report.status, VerifyStatus::Fail);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "existence" && c.status == VerifyStatus::Fail)
    );

    let mut archived = fixture_summary();
    archived.archived = true;
    let registry = healthy_registry();
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &archived,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    assert_eq!(report.status, VerifyStatus::Fail);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "archive_status" && c.status == VerifyStatus::Fail)
    );
    assert!(report.risk_flags.contains(&"archived".to_owned()));
}

#[test]
fn verify_repo_lookup_failure_warns_without_target_missing() {
    let policy = Policy::default().unwrap();
    let report = evaluate_verification(VerificationInput {
        target: "csv-parser",
        ecosystem: "crates",
        resolved_repo: Some("acme/csv-parser"),
        repo: None,
        detail: None,
        registry: None,
        deps: None,
        offline: false,
        repo_lookup_failed: true,
        policy: &policy,
    });
    let existence = report
        .checks
        .iter()
        .find(|c| c.name == "existence")
        .unwrap();
    assert_eq!(existence.status, VerifyStatus::Warn, "{existence:?}");
    assert!(
        existence.detail.contains("repository lookup unavailable"),
        "{}",
        existence.detail
    );
    assert!(
        !report.risk_flags.contains(&"target_missing".to_owned()),
        "{:?}",
        report.risk_flags
    );
}

#[test]
fn verify_confirmed_missing_repo_fails_with_target_missing() {
    let policy = Policy::default().unwrap();
    let report = evaluate_verification(VerificationInput {
        target: "csv-parser",
        ecosystem: "crates",
        resolved_repo: Some("acme/csv-parser"),
        repo: None,
        detail: None,
        registry: None,
        deps: None,
        offline: false,
        repo_lookup_failed: false,
        policy: &policy,
    });
    let existence = report
        .checks
        .iter()
        .find(|c| c.name == "existence")
        .unwrap();
    assert_eq!(existence.status, VerifyStatus::Fail, "{existence:?}");
    assert!(
        report.risk_flags.contains(&"target_missing".to_owned()),
        "{:?}",
        report.risk_flags
    );
}

#[test]
fn score_repo_falls_back_to_registry_license_for_noassertion() {
    let policy = Policy::default().unwrap();
    let mut summary = fixture_summary();
    summary.license_spdx = Some("NOASSERTION".into());
    let detail = fixture_detail();
    let mut registry = healthy_registry();
    registry.license = Some("MIT OR Apache-2.0".into());
    let scored = score_repo(
        &summary,
        Some(&detail),
        None,
        Some(&registry),
        "csv parser rust",
        "production-safe",
        &policy,
    );
    assert!(
        !scored.risk_flags.contains(&"missing_license".to_owned()),
        "{:?}",
        scored.risk_flags
    );
}

#[test]
fn verify_falls_back_to_registry_license_for_noassertion() {
    let policy = Policy::default().unwrap();
    let mut repo = fixture_summary();
    repo.license_spdx = Some("NOASSERTION".into());
    let detail = fixture_detail();
    let mut registry = healthy_registry();
    registry.license = Some("MIT OR Apache-2.0".into());
    let deps = healthy_deps();
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    let license = report.checks.iter().find(|c| c.name == "license").unwrap();
    assert_eq!(license.status, VerifyStatus::Pass, "{license:?}");
    assert_eq!(license.detail, "license: MIT OR Apache-2.0");
    assert!(
        !report.risk_flags.contains(&"missing_license".to_owned()),
        "{:?}",
        report.risk_flags
    );
}

#[test]
fn verify_warn_on_repo_mismatch_and_slopsquat() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let detail = fixture_detail();
    let deps = healthy_deps();

    let mut mismatched = healthy_registry();
    mismatched.repo_url = Some("https://github.com/evil/impostor".into());
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &mismatched,
        &deps,
        &policy,
    ));
    assert_eq!(report.status, VerifyStatus::Warn);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "repository_backlink" && c.status == VerifyStatus::Warn)
    );

    let mut young = healthy_registry();
    young.created_at = Some(days_ago_rfc3339(10));
    young.downloads_total = Some(50);
    young.downloads_recent = Some(10);
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &young,
        &deps,
        &policy,
    ));
    assert_eq!(report.status, VerifyStatus::Warn);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "slopsquatting" && c.status == VerifyStatus::Warn)
    );
    assert!(report.risk_flags.contains(&"slopsquat_suspect".to_owned()));
}

#[test]
fn typosquatting_warns_for_close_popular_package_name() {
    let policy = Policy::default().unwrap();
    let report = evaluate_verification(VerificationInput {
        target: "serd",
        ecosystem: "crates",
        resolved_repo: None,
        repo: None,
        detail: None,
        registry: None,
        deps: None,
        offline: false,
        repo_lookup_failed: false,
        policy: &policy,
    });
    let typo = report
        .checks
        .iter()
        .find(|c| c.name == "typosquatting")
        .expect("typosquatting check missing");
    assert_eq!(typo.status, VerifyStatus::Warn, "{typo:?}");
    assert!(
        typo.detail
            .contains("package name closely resembles popular package `serde`"),
        "{}",
        typo.detail
    );
    assert!(
        report
            .risk_flags
            .contains(&"typosquatting_suspected".to_owned()),
        "{:?}",
        report.risk_flags
    );
}

#[test]
fn typosquatting_passes_for_exact_popular_package_name() {
    let policy = Policy::default().unwrap();
    let report = evaluate_verification(VerificationInput {
        target: "serde",
        ecosystem: "crates",
        resolved_repo: None,
        repo: None,
        detail: None,
        registry: None,
        deps: None,
        offline: false,
        repo_lookup_failed: false,
        policy: &policy,
    });
    let typo = report
        .checks
        .iter()
        .find(|c| c.name == "typosquatting")
        .expect("typosquatting check missing");
    assert_eq!(typo.status, VerifyStatus::Pass, "{typo:?}");
    assert!(
        !report
            .risk_flags
            .contains(&"typosquatting_suspected".to_owned()),
        "{:?}",
        report.risk_flags
    );
}

#[test]
fn verify_warn_on_install_hooks_and_copyleft() {
    let policy = Policy::default().unwrap();
    let mut repo = fixture_summary();
    repo.license_spdx = Some("GPL-3.0-only".into());
    let detail = fixture_detail();
    let mut registry = healthy_registry();
    registry.install_hooks = vec!["postinstall".into()];
    registry.license = Some("GPL-3.0-only".into());
    let deps = healthy_deps();
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    assert_eq!(report.status, VerifyStatus::Warn);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "install_hooks" && c.status == VerifyStatus::Warn)
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "license" && c.status == VerifyStatus::Warn)
    );
    assert!(
        report
            .risk_flags
            .contains(&"install_hook_present".to_owned())
    );
    assert!(report.risk_flags.contains(&"copyleft_license".to_owned()));
}

#[test]
fn minimal_deps_penalizes_heavy_transitive_dependencies() {
    let policy = Policy::default().unwrap();
    let summary = fixture_summary();
    let detail = fixture_detail();
    let mut light = healthy_deps();
    light.transitive_deps = Some(3);
    let mut heavy = healthy_deps();
    heavy.transitive_deps = Some(200);

    let light_score = score_repo(
        &summary,
        Some(&detail),
        Some(&light),
        None,
        "csv parser rust",
        "minimal-deps",
        &policy,
    );
    let heavy_score = score_repo(
        &summary,
        Some(&detail),
        Some(&heavy),
        None,
        "csv parser rust",
        "minimal-deps",
        &policy,
    );
    assert!(
        light_score.total_score > heavy_score.total_score,
        "light={light_score:?} heavy={heavy_score:?}"
    );
    assert!(
        heavy_score
            .risk_flags
            .contains(&"heavy_dependencies".to_owned()),
        "{:?}",
        heavy_score.risk_flags
    );
}

#[test]
fn verify_missing_registry_link_uses_no_registry_repo_link_flag() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let detail = fixture_detail();
    let deps = healthy_deps();
    let mut registry = healthy_registry();
    registry.repo_url = None;
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    assert!(
        report
            .risk_flags
            .contains(&"no_registry_repo_link".to_owned()),
        "{:?}",
        report.risk_flags
    );
    assert!(!report.risk_flags.contains(&"repo_link_mismatch".to_owned()));
}

/// Join two fragments at runtime so no source line contains a contiguous
/// provider secret prefix plus token body. These are synthetic test values.
fn synthetic(a: &str, b: &str) -> String {
    format!("{a}{b}")
}

#[tokio::test]
async fn engine_validates_arguments_before_network() {
    let engine = offline_engine();
    let ghp = synthetic("gh", "p_abcdefghijklmnopqrstuvwxyz1234567890");
    let err = engine
        .discover(DiscoverParams {
            query: "csv parser".to_owned(),
            language: Some(format!("rust {ghp}")),
            profile: None,
            limit: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::Validation(DlpError::Secret)),
        "{err:?}"
    );

    let err = engine
        .inspect(InspectParams {
            repo: "acme/csv-parser".to_owned(),
            topic: None,
            files: vec![format!("src/{ghp}.rs")],
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::Validation(DlpError::Secret)),
        "{err:?}"
    );

    let too_many = (0..21).map(|i| format!("src/file{i}.rs")).collect();
    let err = engine
        .inspect(InspectParams {
            repo: "acme/csv-parser".to_owned(),
            topic: None,
            files: too_many,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::Invalid(_)), "{err:?}");

    let err = engine
        .verify(VerifyParams {
            target: format!("rust {ghp}"),
            ecosystem: None,
            repo: None,
            version: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::Validation(DlpError::Secret)),
        "{err:?}"
    );
}

#[tokio::test]
async fn engine_verify_offline_warns_instead_of_target_missing() {
    let engine = offline_engine();
    let report = engine
        .verify(VerifyParams {
            target: "csv-parser".to_owned(),
            ecosystem: Some("crates".to_owned()),
            repo: None,
            version: None,
        })
        .await
        .unwrap();
    assert_eq!(report.status, VerifyStatus::Warn, "{}", report.summary);
    let existence = report
        .checks
        .iter()
        .find(|c| c.name == "existence")
        .unwrap();
    assert_eq!(existence.status, VerifyStatus::Warn);
    assert!(
        !report.risk_flags.contains(&"target_missing".to_owned()),
        "{:?}",
        report.risk_flags
    );
}

#[test]
fn offline_clients_return_empty_without_network() {
    let cache = Cache::open_in_memory().unwrap();
    let offline = cfg(PrivacyProfile::Offline);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        assert!(
            mekiki::clients::github::search_repos(&offline, &cache, "csv", None, 5)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            mekiki::clients::hn::search(&offline, &cache, "csv", 5)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            mekiki::clients::rustxng::search(&offline, &cache, "csv", None, 5)
                .await
                .unwrap()
                .is_empty()
        );
        let reg = mekiki::clients::registries::lookup(&offline, &cache, "crates", "serde")
            .await
            .unwrap();
        assert!(!reg.exists);
        assert!(
            mekiki::clients::depsdev::signal(&offline, &cache, "cargo", "serde", None)
                .await
                .unwrap()
                .is_none()
        );
        let inspect = mekiki::clients::github::inspect_repo(&offline, "a/b", None, &[])
            .await
            .unwrap();
        assert!(inspect.tree.is_empty() && inspect.issues.is_empty());
    });
}

#[test]
fn github_core_query_strips_noise_words() {
    let q = github::core_search_query("fast rust csv parser simd", Some("rust")).unwrap();
    assert_eq!(q, "csv parser language:rust sort:stars");
    assert!(!q.contains("fast"));
    assert!(
        !q.split_whitespace()
            .any(|t| t.eq_ignore_ascii_case("rust") && !t.contains(':'))
    );
    assert!(q.contains("language:rust"));
    assert!(q.contains("sort:stars"));

    assert!(github::core_search_query("fast awesome", None).is_none());
}

#[test]
fn manifest_package_name_parses_go_mod() {
    assert_eq!(
        github::manifest_package_name(
            "go.mod",
            "// leading comment\nmodule github.com/gin-gonic/gin\n\ngo 1.21\n"
        )
        .as_deref(),
        Some("github.com/gin-gonic/gin")
    );
    assert_eq!(
        github::manifest_package_name(
            "go.mod",
            "// module fake.example/x\nmodule example.com/real/pkg // indirect note\n"
        )
        .as_deref(),
        Some("example.com/real/pkg")
    );
    assert_eq!(github::manifest_package_name("go.mod", "go 1.21\n"), None);
}

#[test]
fn report_escapes_untrusted_strings_and_urls() {
    assert_eq!(
        escape_html("<a href=\"x\">&'</a>"),
        "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
    );

    let summary = RepoSummary {
        slug: "evil/<script>alert(1)</script>".into(),
        name: "x".into(),
        url: "javascript:alert(1)".into(),
        description: Some("<script>alert(1)</script>".into()),
        ..Default::default()
    };
    let item = CompareItem {
        detail: RepoDetails {
            summary: summary.clone(),
            readme: Some("<script>alert(2)</script>".into()),
            ..Default::default()
        },
        ecosystem: Some("crates".into()),
        package: "<img src=x onerror=alert(1)>".into(),
        deps: None,
        registry: None,
        scored: ScoredCandidate {
            summary,
            total_score: 42.5,
            breakdown: ScoreBreakdown::default(),
            risk_flags: vec!["archived".into(), "high_vuln_count".into()],
        },
    };
    let result = CompareResult {
        profile: "production-safe".into(),
        privacy: PrivacyProfile::Standard,
        items: vec![item],
        warnings: vec!["<script>warn</script>".into()],
        summary_markdown: String::new(),
    };

    let html = render_compare_html(&result);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.trim_end().ends_with("</html>"));
    assert!(!html.contains("<script"), "raw script tag leaked");
    assert!(!html.contains("<link"), "external resource tag present");
    assert!(!html.contains("javascript:alert(1)"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/report.html");
    write_compare_html(&result, &path).unwrap();
    assert!(path.exists());
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written, html);
}

#[test]
fn default_policy_uses_scorecard_warn_threshold() {
    let policy = Policy::default().unwrap();
    assert_eq!(policy.risk.min_scorecard_warn, 6.0);
}

#[test]
fn relevance_gated_scoring_prefers_canonical_exact_match() {
    let policy = Policy::default().unwrap();
    let mut canonical = fixture_summary();
    canonical.slug = "BurntSushi/rust-csv".into();
    canonical.name = "rust-csv".into();
    canonical.description = Some("A fast CSV parser for Rust".into());
    canonical.stars = 3_500;
    canonical.forks = 180;
    canonical.open_issues = 20;
    canonical.closed_issues = Some(180);
    canonical.merged_prs = Some(120);

    let mut off_topic = fixture_summary();
    off_topic.slug = "mega/runtime".into();
    off_topic.name = "runtime".into();
    off_topic.description = Some("A fast application runtime with optional csv import".into());
    off_topic.topics = vec!["runtime".into(), "async".into()];
    off_topic.stars = 25_000;
    off_topic.forks = 2_000;
    off_topic.open_issues = 20;
    off_topic.closed_issues = Some(5_000);
    off_topic.merged_prs = Some(4_000);

    let query = "fast rust csv parser";
    let canonical_score = score_repo(
        &canonical,
        None,
        None,
        None,
        query,
        "production-safe",
        &policy,
    );
    let off_topic_score = score_repo(
        &off_topic,
        None,
        None,
        None,
        query,
        "production-safe",
        &policy,
    );
    assert!(
        canonical_score.breakdown.fit >= 3.5,
        "canonical fit: {:?}",
        canonical_score.breakdown
    );
    assert!(
        off_topic_score.breakdown.fit < 3.5,
        "off-topic fit: {:?}",
        off_topic_score.breakdown
    );
    assert!(
        canonical_score.total_score > off_topic_score.total_score,
        "canonical={canonical_score:?} off_topic={off_topic_score:?}"
    );
}

#[test]
fn registry_latest_version_satisfies_release_readiness() {
    let policy = Policy::default().unwrap();
    let mut summary = fixture_summary();
    summary.latest_release = None;
    summary.latest_release_published_at = None;
    let detail = fixture_detail();
    let mut registry = healthy_registry();

    let scored = score_repo(
        &summary,
        Some(&detail),
        None,
        Some(&registry),
        "csv parser rust",
        "production-safe",
        &policy,
    );
    assert!(
        !scored.risk_flags.contains(&"no_releases".to_owned()),
        "flags: {:?}",
        scored.risk_flags
    );

    registry.latest_version = None;
    let scored = score_repo(
        &summary,
        Some(&detail),
        None,
        Some(&registry),
        "csv parser rust",
        "production-safe",
        &policy,
    );
    assert!(
        scored.risk_flags.contains(&"no_releases".to_owned()),
        "flags: {:?}",
        scored.risk_flags
    );
}

#[test]
fn verify_scorecard_uses_policy_warning_threshold() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let detail = fixture_detail();
    let registry = healthy_registry();
    let mut deps = healthy_deps();

    deps.osc_score = Some(6.9);
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    let scorecard = report
        .checks
        .iter()
        .find(|c| c.name == "openssf_scorecard")
        .unwrap();
    assert_eq!(scorecard.status, VerifyStatus::Pass, "{scorecard:?}");

    deps.osc_score = Some(4.5);
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    let scorecard = report
        .checks
        .iter()
        .find(|c| c.name == "openssf_scorecard")
        .unwrap();
    assert_eq!(scorecard.status, VerifyStatus::Warn, "{scorecard:?}");
    assert!(
        scorecard.detail.contains("below 6.0"),
        "{}",
        scorecard.detail
    );
    assert!(report.risk_flags.contains(&"low_scorecard".to_owned()));
}

#[test]
fn verify_missing_target_never_passes_install_hooks() {
    let policy = Policy::default().unwrap();
    let registry = RegistryInfo {
        ecosystem: "crates".into(),
        package: "missing-package".into(),
        exists: false,
        fetch_attempted: true,
        ..Default::default()
    };
    let report = evaluate_verification(VerificationInput {
        target: "missing-package",
        ecosystem: "crates",
        resolved_repo: None,
        repo: None,
        detail: None,
        registry: Some(&registry),
        deps: None,
        offline: false,
        repo_lookup_failed: false,
        policy: &policy,
    });
    assert_eq!(report.status, VerifyStatus::Fail);
    let hooks = report
        .checks
        .iter()
        .find(|c| c.name == "install_hooks")
        .unwrap();
    assert_eq!(hooks.status, VerifyStatus::Warn, "{hooks:?}");
    assert_eq!(
        hooks.detail,
        "skipped: target does not exist or data unavailable"
    );
}

#[test]
fn verify_deprecated_or_yanked_package_warns_and_flags() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let detail = fixture_detail();
    let mut registry = healthy_registry();
    registry.deprecated_or_yanked = Some("deprecated by upstream".into());
    let deps = healthy_deps();
    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    let status = report
        .checks
        .iter()
        .find(|c| c.name == "package_status")
        .unwrap();
    assert_eq!(status.status, VerifyStatus::Warn, "{status:?}");
    assert!(
        status.detail.contains("deprecated by upstream"),
        "{}",
        status.detail
    );
    assert!(
        report
            .risk_flags
            .contains(&"deprecated_or_yanked".to_owned()),
        "{:?}",
        report.risk_flags
    );
}

#[test]
fn report_marks_deprecated_or_yanked_registry() {
    let summary = fixture_summary();
    let mut registry = healthy_registry();
    registry.deprecated_or_yanked = Some("deprecated by upstream".into());
    let item = CompareItem {
        detail: RepoDetails {
            summary: summary.clone(),
            ..Default::default()
        },
        ecosystem: Some("crates".into()),
        package: "csv-parser".into(),
        deps: None,
        registry: Some(registry),
        scored: ScoredCandidate {
            summary,
            total_score: 80.0,
            breakdown: ScoreBreakdown::default(),
            risk_flags: vec![],
        },
    };
    let result = CompareResult {
        profile: "production-safe".into(),
        privacy: PrivacyProfile::Standard,
        items: vec![item],
        warnings: vec![],
        summary_markdown: String::new(),
    };
    let html = render_compare_html(&result);
    assert!(html.contains("Deprecated / Yanked"));
    assert!(html.contains("deprecated by upstream"));
    assert!(
        html.contains("chip bad"),
        "deprecated package should render a warning chip"
    );
}

#[tokio::test]
async fn engine_alternatives_offline_returns_empty_result() {
    let engine = offline_engine();
    let result = engine
        .alternatives(AlternativesParams {
            target: "csv parser".to_owned(),
            language: None,
            profile: None,
            limit: None,
        })
        .await
        .unwrap();
    assert!(result.candidates.is_empty());
    assert!(result.hn_mentions.is_empty());
    assert!(result.web_hits.is_empty());
    assert!(result.target_summary.is_none());
    assert_eq!(result.privacy, PrivacyProfile::Offline);
    assert_eq!(result.target, "csv parser");
    assert!(
        result
            .derived_queries
            .iter()
            .any(|q| q.contains("alternative"))
    );

    let slug_result = engine
        .alternatives(AlternativesParams {
            target: "acme/csv-parser".to_owned(),
            language: None,
            profile: None,
            limit: Some(4),
        })
        .await
        .unwrap();
    assert!(slug_result.candidates.is_empty());
    assert!(slug_result.target_summary.is_none());

    let err = engine
        .alternatives(AlternativesParams {
            target: "   ".to_owned(),
            language: None,
            profile: None,
            limit: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::Validation(DlpError::Empty)),
        "{err:?}"
    );
}

#[test]
fn verify_warns_when_advisories_not_checked_and_on_prompt_injection() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let mut detail = fixture_detail();
    detail.prompt_injection_suspected = true;
    let registry = healthy_registry();
    let mut deps = healthy_deps();
    deps.advisories_checked = false;

    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    assert_eq!(report.status, VerifyStatus::Warn);
    let vuln_check = report
        .checks
        .iter()
        .find(|c| c.name == "known_vulnerabilities")
        .unwrap();
    assert_eq!(vuln_check.status, VerifyStatus::Warn);
    let inj_check = report
        .checks
        .iter()
        .find(|c| c.name == "prompt_injection")
        .unwrap();
    assert_eq!(inj_check.status, VerifyStatus::Warn);
    assert!(
        report
            .risk_flags
            .contains(&"prompt_injection_suspected".to_owned())
    );
}

#[test]
fn verify_uses_depsdev_earliest_published_at_when_registry_created_at_missing() {
    let policy = Policy::default().unwrap();
    let repo = fixture_summary();
    let detail = fixture_detail();
    let mut registry = healthy_registry();
    registry.created_at = None;
    let mut deps = healthy_deps();
    deps.earliest_published_at = Some("2015-01-01T00:00:00Z".into());

    let report = evaluate_verification(healthy_inputs(
        "csv-parser",
        &repo,
        &detail,
        &registry,
        &deps,
        &policy,
    ));
    assert_eq!(report.status, VerifyStatus::Pass, "{}", report.summary);
    let slopsquat = report
        .checks
        .iter()
        .find(|c| c.name == "slopsquatting")
        .unwrap();
    assert_eq!(slopsquat.status, VerifyStatus::Pass);
}

#[test]
fn report_renders_unchecked_cves_as_dash_and_styles_readme() {
    let summary = fixture_summary();
    let mut deps = healthy_deps();
    deps.advisories_checked = false;
    let item = CompareItem {
        detail: fixture_detail(),
        ecosystem: Some("crates".into()),
        package: "csv-parser".into(),
        deps: Some(deps),
        registry: Some(healthy_registry()),
        scored: ScoredCandidate {
            summary,
            total_score: 80.0,
            breakdown: ScoreBreakdown::default(),
            risk_flags: vec![],
        },
    };
    let result = CompareResult {
        profile: "production-safe".into(),
        privacy: PrivacyProfile::Standard,
        items: vec![item],
        warnings: vec![],
        summary_markdown: String::new(),
    };
    let html = render_compare_html(&result);
    assert!(html.contains("details.readme pre"));
    assert!(html.contains("<dt>Vulnerabilities</dt><dd>-</dd>"));
}

#[test]
fn cache_get_stale_and_touch_preserve_expired_etag_entries() {
    let c = Cache::open_in_memory().unwrap();
    c.put(
        "discover-q:csv",
        "discover",
        r#"[{"slug":"a/b"}]"#,
        Some("\"etag-1\""),
        -10,
    )
    .unwrap();
    assert!(c.get_fresh("discover-q:csv").unwrap().is_none());
    let stale = c.get_stale("discover-q:csv").unwrap();
    assert!(stale.is_some());
    assert!(c.touch("discover-q:csv", 900).unwrap());
    assert_eq!(c.get_fresh("discover-q:csv").unwrap(), stale);
}

#[test]
fn cache_l1_read_through_scrubs_expires_and_clears() {
    let c = Cache::open_in_memory().unwrap();
    let secret = synthetic("gh", "p_abcdefghijklmnopqrstuvwxyz1234567890");
    let payload = format!(r#"{{"token":"{secret}","ok":true}}"#);
    c.put("l1:test-secret", "test", &payload, None, 60).unwrap();
    let cached = c.get_fresh("l1:test-secret").unwrap().unwrap();
    assert!(!cached.contains(&secret));
    assert!(cached.contains("[REDACTED]"));

    c.clear().unwrap();
    assert!(c.get_fresh("l1:test-secret").unwrap().is_none());

    c.put("l1:expired", "test", "expired", None, -1).unwrap();
    assert!(c.get_fresh("l1:expired").unwrap().is_none());
    assert_eq!(
        c.get_stale("l1:expired").unwrap().as_deref(),
        Some("expired")
    );
    assert!(c.touch("l1:expired", 60).unwrap());
    assert_eq!(
        c.get_fresh("l1:expired").unwrap().as_deref(),
        Some("expired")
    );
}

#[test]
fn cache_creates_expires_at_index_and_prunes_expired_rows() {
    use rusqlite::OptionalExtension;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.db");
    let cache = Cache::open(&path).unwrap();
    cache
        .put("expired-key", "test", "payload", None, -10)
        .unwrap();

    let conn = rusqlite::Connection::open(&path).unwrap();
    let index_name: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_entries_expires_at'",
            [],
            |row| row.get(0),
        )
        .optional()
        .unwrap();
    assert_eq!(index_name.as_deref(), Some("idx_entries_expires_at"));

    assert_eq!(cache.prune_expired(0).unwrap(), 1);
    assert_eq!(cache.stats().unwrap().entries, 0);
}

#[test]
fn parse_manifest_extracts_cargo_dependencies() {
    let targets = mekiki::audit::parse_manifest(
        "Cargo.toml",
        r#"
[dependencies]
serde = "1"
tokio = { version = "1", features = ["macros"] }

[dev-dependencies]
tempfile = "3"

[build-dependencies]
cc = "1"
"#,
    )
    .unwrap();
    let names: Vec<(&str, &str)> = targets
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.package.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("crates", "serde"),
            ("crates", "tokio"),
            ("crates", "tempfile"),
            ("crates", "cc")
        ]
    );
}

#[test]
fn parse_manifest_extracts_package_json_dependencies() {
    let targets = mekiki::audit::parse_manifest(
        "package.json",
        r#"{"dependencies":{"react":"latest","lodash":"^4.0.0"},"devDependencies":{"typescript":"^5"}}"#,
    )
    .unwrap();
    let names: Vec<(&str, &str)> = targets
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.package.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![("npm", "lodash"), ("npm", "react"), ("npm", "typescript")]
    );
}

#[test]
fn parse_manifest_extracts_pyproject_dependencies() {
    let targets = mekiki::audit::parse_manifest(
        "pyproject.toml",
        r#"
[project]
dependencies = ["requests>=2", "numpy; python_version>'3.10'", "rich"]
"#,
    )
    .unwrap();
    let names: Vec<(&str, &str)> = targets
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.package.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![("pypi", "requests"), ("pypi", "numpy"), ("pypi", "rich")]
    );
}

#[test]
fn parse_manifest_extracts_poetry_dependencies_section() {
    let targets = mekiki::audit::parse_manifest(
        "pyproject.toml",
        r#"
[tool.poetry.dependencies]
python = "^3.11"
requests = "^2.31"
flask = { version = "3.0", source = "pypi" }
"#,
    )
    .unwrap();
    let names: Vec<(&str, &str)> = targets
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.package.as_str()))
        .collect();
    let mut names = names;
    names.sort();
    assert_eq!(names, vec![("pypi", "flask"), ("pypi", "requests")]);
}

#[test]
fn parse_manifest_trims_quoted_go_mod_module_paths() {
    let targets =
        mekiki::audit::parse_manifest("go.mod", "require \"github.com/gin-gonic/gin\" v1.10.0\n")
            .unwrap();
    let names: Vec<(&str, &str)> = targets
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.package.as_str()))
        .collect();
    assert_eq!(names, vec![("go", "github.com/gin-gonic/gin")]);
}

#[test]
fn parse_manifest_extracts_go_requirements_and_deduplicates() {
    let targets = mekiki::audit::parse_manifest(
        "go.mod",
        r#"
module example.com/app

go 1.22

require github.com/gin-gonic/gin v1.10.0

require (
    github.com/stretchr/testify v1.9.0 // indirect
    github.com/gin-gonic/gin v1.10.0
)
"#,
    )
    .unwrap();
    let names: Vec<(&str, &str)> = targets
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.package.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("go", "github.com/gin-gonic/gin"),
            ("go", "github.com/stretchr/testify")
        ]
    );
}

#[test]
fn render_audit_sarif_is_valid_json_and_sarif_210() {
    let policy = Policy::default().unwrap();
    let verification = evaluate_verification(VerificationInput {
        target: "missing-package",
        ecosystem: "crates",
        resolved_repo: None,
        repo: None,
        detail: None,
        registry: None,
        deps: None,
        offline: false,
        repo_lookup_failed: false,
        policy: &policy,
    });
    let report = mekiki::audit::AuditReport {
        source: r"test project\Cargo.toml".into(),
        total: 1,
        passed: 0,
        warned: 0,
        failed: 1,
        results: vec![verification],
        truncated_count: 0,
    };
    let rendered = mekiki::audit::render_audit_sarif(&report);
    let sarif: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["$schema"].as_str().unwrap().contains("sarif"));
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "mekiki");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "test%20project/Cargo.toml"
    );
    assert!(results[0]["ruleId"].as_str().is_some());
    assert!(results[0]["message"]["text"].as_str().is_some());
    assert!(
        mekiki::audit::render_audit_markdown(&report).contains("missing-package"),
        "markdown should include package name"
    );
}

#[test]
fn expanded_typosquatting_detects_common_high_value_package_typos() {
    assert_eq!(
        mekiki::typosquat::find_typosquat_target("pypi", "reqeusts"),
        Some("requests")
    );
    assert_eq!(
        mekiki::typosquat::find_typosquat_target("npm", "lodaash"),
        Some("lodash")
    );
    assert_eq!(
        mekiki::typosquat::find_typosquat_target("crates", "tokioo"),
        Some("tokio")
    );
}

#[test]
fn expanded_typosquatting_detects_separator_and_part_swap_variants() {
    assert_eq!(
        mekiki::typosquat::find_typosquat_target("npm", "fetch-node"),
        Some("node-fetch")
    );
    assert_eq!(
        mekiki::typosquat::find_typosquat_target("npm", "left_pad"),
        Some("left-pad")
    );
}

#[test]
fn typosquatting_detects_adjacent_transpositions_with_osa_distance() {
    assert_eq!(
        mekiki::typosquat::find_typosquat_target("npm", "lodahs"),
        Some("lodash")
    );
    assert_eq!(
        mekiki::typosquat::find_typosquat_target("npm", "lodash"),
        None
    );
}

#[test]
fn expanded_typosquatting_never_flags_exact_or_pep503_popular_names() {
    for (ecosystem, package) in [
        ("pypi", "requests"),
        ("pypi", "python-dateutil"),
        ("pypi", "python_dateutil"),
        ("pypi", "python.dateutil"),
        ("npm", "lodash"),
        ("crates", "serde"),
        ("rubygems", "rails"),
        ("go", "github.com/gin-gonic/gin"),
        ("packagist", "symfony/console"),
        ("nuget", "newtonsoft.json"),
    ] {
        assert_eq!(
            mekiki::typosquat::find_typosquat_target(ecosystem, package),
            None,
            "{ecosystem}/{package}"
        );
    }
    assert_eq!(
        mekiki::typosquat::find_typosquat_target("crates", "csv-parser"),
        None
    );
}

#[test]
fn typosquatting_repeated_calls_remain_exact_and_fast() {
    let started = Instant::now();
    for _ in 0..256 {
        assert_eq!(
            mekiki::typosquat::find_typosquat_target("npm", "lodahs"),
            Some("lodash")
        );
        assert_eq!(
            mekiki::typosquat::find_typosquat_target("pypi", "python_dateutil"),
            None
        );
        assert_eq!(
            mekiki::typosquat::find_typosquat_target("crates", "tokioo"),
            Some("tokio")
        );
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "768 repeated typosquat lookups took {:?}",
        started.elapsed()
    );
}

#[test]
fn parse_manifest_extracts_external_packages_from_cargo_lock() {
    let targets = mekiki::audit::parse_manifest(
        "Cargo.lock",
        r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "tokio"]

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tokio"
version = "1.48.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "local-member"
version = "0.2.0"
"#,
    )
    .unwrap();
    let names: Vec<(&str, &str)> = targets
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.package.as_str()))
        .collect();
    assert_eq!(names, vec![("crates", "serde"), ("crates", "tokio")]);
}

#[test]
fn parse_manifest_extracts_package_lock_v3_and_v1_packages() {
    let v3 = mekiki::audit::parse_manifest(
        "package-lock.json",
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name":"app"},
    "node_modules/react": {"version":"18.3.1"},
    "node_modules/@scope/pkg": {"version":"1.0.0"},
    "node_modules/react/node_modules/scheduler": {"version":"0.23.2"}
  }
}"#,
    )
    .unwrap();
    let names: Vec<&str> = v3.iter().map(|t| t.package.as_str()).collect();
    assert_eq!(names, vec!["@scope/pkg", "react", "scheduler"]);
    assert!(v3.iter().all(|t| t.ecosystem == "npm"));

    let v1 = mekiki::audit::parse_manifest(
        "package-lock.json",
        r#"{"lockfileVersion":1,"dependencies":{"lodash":{"version":"4.17.21"},"react":{"version":"18.3.1"}}}"#,
    )
    .unwrap();
    let names: Vec<&str> = v1.iter().map(|t| t.package.as_str()).collect();
    assert_eq!(names, vec!["lodash", "react"]);
}

#[test]
fn parse_manifest_extracts_requirements_txt_and_ignores_non_packages() {
    let targets = mekiki::audit::parse_manifest(
        "requirements.txt",
        r#"
# comment
requests[security]==2.31.0  # inline comment
numpy>=1.26; python_version >= "3.10"
-r base.txt
-e git+https://example.com/repo.git#egg=ignored
--extra-index-url https://pypi.example/simple
https://example.com/archive.tar.gz
hg+ssh://example.com/repo
flask @ https://example.com/flask.whl
rich~=13.0
django<5
"#,
    )
    .unwrap();
    let names: Vec<(&str, &str)> = targets
        .iter()
        .map(|t| (t.ecosystem.as_str(), t.package.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("pypi", "requests"),
            ("pypi", "numpy"),
            ("pypi", "rich"),
            ("pypi", "django")
        ]
    );
}

#[test]
fn parse_manifest_with_limit_enforces_caller_supplied_limit() {
    let content = r#"{"dependencies":{"react":"latest","lodash":"^4","zod":"^3"}}"#;
    let limited = mekiki::audit::parse_manifest_with_limit("package.json", content, 2).unwrap();
    assert_eq!(limited.len(), 2);
    let default_limited = mekiki::audit::parse_manifest("package.json", content).unwrap();
    assert_eq!(default_limited.len(), 3);
    assert_eq!(
        mekiki::audit::parse_manifest_with_limit("package.json", content, 1)
            .unwrap()
            .len(),
        1
    );
}

#[cfg(test)]
mod red_team_b_accuracy_regressions {
    use super::*;

    fn names_versions(targets: &[mekiki::audit::AuditTarget]) -> Vec<(&str, &str, Option<&str>)> {
        targets
            .iter()
            .map(|t| {
                (
                    t.ecosystem.as_str(),
                    t.package.as_str(),
                    t.version.as_deref(),
                )
            })
            .collect()
    }

    #[test]
    fn audit_targets_include_exact_versions_from_lockfiles_and_pins() {
        let cargo_lock = mekiki::audit::parse_manifest(
            "Cargo.lock",
            r#"
[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
        )
        .unwrap();
        assert_eq!(
            names_versions(&cargo_lock),
            vec![("crates", "serde", Some("1.0.219"))]
        );

        let package_lock = mekiki::audit::parse_manifest(
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{"node_modules/@scope/pkg":{"version":"1.2.3"}}}"#,
        )
        .unwrap();
        assert_eq!(
            names_versions(&package_lock),
            vec![("npm", "@scope/pkg", Some("1.2.3"))]
        );

        let requirements = mekiki::audit::parse_manifest(
            "requirements.txt",
            "requests[security]==2.31.0\nnumpy>=1.26\n",
        )
        .unwrap();
        assert_eq!(
            names_versions(&requirements),
            vec![
                ("pypi", "requests", Some("2.31.0")),
                ("pypi", "numpy", None)
            ]
        );

        let go_mod =
            mekiki::audit::parse_manifest("go.mod", "require github.com/gin-gonic/gin v1.10.0\n")
                .unwrap();
        assert_eq!(
            names_versions(&go_mod),
            vec![("go", "github.com/gin-gonic/gin", Some("v1.10.0"))]
        );
    }

    #[test]
    fn cargo_manifest_uses_renamed_workspace_and_target_dependencies() {
        let targets = mekiki::audit::parse_manifest(
            "Cargo.toml",
            r#"
[dependencies]
innocent = { package = "real-crate", version = "=1.2.3" }

[workspace.dependencies]
shared = { version = "=2.0.0" }

[target.'cfg(unix)'.dependencies]
unix-only = "=3.1.0"
"#,
        )
        .unwrap();
        let mut got = names_versions(&targets);
        got.sort();
        assert_eq!(
            got,
            vec![
                ("crates", "real-crate", Some("1.2.3")),
                ("crates", "shared", Some("2.0.0")),
                ("crates", "unix-only", Some("3.1.0")),
            ]
        );
    }

    #[test]
    fn package_json_includes_optional_and_peer_dependencies() {
        let targets = mekiki::audit::parse_manifest(
            "package.json",
            r#"{"dependencies":{"react":"18.3.1"},"optionalDependencies":{"fsevents":"2.3.3"},"peerDependencies":{"typescript":"5.6.2"}}"#,
        )
        .unwrap();
        let mut got = names_versions(&targets);
        got.sort();
        assert_eq!(
            got,
            vec![
                ("npm", "fsevents", Some("2.3.3")),
                ("npm", "react", Some("18.3.1")),
                ("npm", "typescript", Some("5.6.2")),
            ]
        );
    }

    #[test]
    fn new_lockfile_parsers_extract_names_and_exact_versions() {
        let cases: Vec<(&str, &str, &str, &str)> = vec![
            (
                "pnpm-lock.yaml",
                "lockfileVersion: '9.0'\npackages:\n  '@scope/pkg@1.2.3':\n    resolution: {integrity: x}\n  react@18.3.1:\n    resolution: {integrity: y}\n",
                "@scope/pkg",
                "1.2.3",
            ),
            (
                "yarn.lock",
                "# yarn lockfile v1\n\"@scope/pkg@^1.0.0\":\n  version \"1.2.3\"\nreact@^18:\n  version \"18.3.1\"\n",
                "@scope/pkg",
                "1.2.3",
            ),
            (
                "uv.lock",
                "version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
                "requests",
                "2.31.0",
            ),
            (
                "poetry.lock",
                "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n",
                "requests",
                "2.31.0",
            ),
            (
                "composer.lock",
                r#"{"packages":[{"name":"monolog/monolog","version":"3.7.0"}],"packages-dev":[]}"#,
                "monolog/monolog",
                "3.7.0",
            ),
            (
                "Gemfile.lock",
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.1.4)\n      rake (= 13.0.0)\n    rake (13.0.0)\n\nPLATFORMS\n  ruby\n",
                "rails",
                "7.1.4",
            ),
        ];
        for (filename, content, package, version) in cases {
            let targets = mekiki::audit::parse_manifest(filename, content).unwrap();
            assert!(
                names_versions(&targets)
                    .iter()
                    .any(|(_, p, v)| *p == package && *v == Some(version)),
                "{filename} missing {package} {version}: {targets:?}"
            );
        }

        let composer_json = mekiki::audit::parse_manifest(
            "composer.json",
            r#"{"require":{"monolog/monolog":"3.7.0"},"require-dev":{"phpunit/phpunit":"10.5.0"}}"#,
        )
        .unwrap();
        assert!(names_versions(&composer_json).contains(&(
            "packagist",
            "monolog/monolog",
            Some("3.7.0")
        )));
    }

    #[test]
    fn parse_manifest_counted_reports_truncated_unique_dependencies() {
        let content = r#"{"dependencies":{"a":"1.0.0","b":"1.0.0","c":"1.0.0"}}"#;
        let parsed = mekiki::audit::parse_manifest_counted("package.json", content, 2).unwrap();
        assert_eq!(parsed.targets.len(), 2);
        assert_eq!(parsed.truncated_count, 1);

        let policy = Policy::default().unwrap();
        let verification = evaluate_verification(VerificationInput {
            target: "a",
            ecosystem: "npm",
            resolved_repo: None,
            repo: None,
            detail: None,
            registry: None,
            deps: None,
            offline: true,
            repo_lookup_failed: false,
            policy: &policy,
        });
        let report = mekiki::audit::AuditReport {
            source: "package.json".into(),
            total: 1,
            passed: 0,
            warned: 1,
            failed: 0,
            results: vec![verification],
            truncated_count: 2,
        };
        assert!(
            mekiki::audit::render_audit_markdown(&report)
                .contains("Note: 2 additional dependencies omitted due to limit")
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["truncated_count"], 2);
    }

    #[test]
    fn typosquatting_detects_combosquatting_and_unicode_homoglyphs() {
        assert_eq!(
            mekiki::typosquat::find_typosquat_target("npm", "lodash-utils"),
            Some("lodash")
        );
        assert_eq!(
            mekiki::typosquat::find_typosquat_target("pypi", "py-requests"),
            Some("requests")
        );
        assert_eq!(
            mekiki::typosquat::find_typosquat_target("npm", "react-official"),
            Some("react")
        );
        assert_eq!(
            mekiki::typosquat::find_typosquat_target("pypi", "rеquests"),
            Some("requests"),
            "Cyrillic е should fold toward ASCII e"
        );
        assert_eq!(
            mekiki::typosquat::find_typosquat_target("npm", "lodash"),
            None
        );
    }

    #[test]
    fn established_package_with_downloads_and_age_avoids_edit_distance_false_positive() {
        let policy = Policy::default().unwrap();
        let mut registry = healthy_registry();
        registry.package = "lodaash".into();
        registry.created_at = Some(days_ago_rfc3339(800));
        registry.downloads_total = Some(2_000_000);
        registry.downloads_recent = None;
        let report = evaluate_verification(VerificationInput {
            target: "lodaash",
            ecosystem: "npm",
            resolved_repo: None,
            repo: None,
            detail: None,
            registry: Some(&registry),
            deps: None,
            offline: false,
            repo_lookup_failed: false,
            policy: &policy,
        });
        assert!(
            !report
                .risk_flags
                .contains(&"typosquatting_suspected".to_owned()),
            "established package should not be flagged: {report:?}"
        );

        registry.downloads_total = Some(10);
        let report = evaluate_verification(VerificationInput {
            target: "lodaash",
            ecosystem: "npm",
            resolved_repo: None,
            repo: None,
            detail: None,
            registry: Some(&registry),
            deps: None,
            offline: false,
            repo_lookup_failed: false,
            policy: &policy,
        });
        assert!(
            report
                .risk_flags
                .contains(&"typosquatting_suspected".to_owned()),
            "low-download lookalike should still be flagged: {report:?}"
        );
    }

    #[test]
    fn cache_prune_expired_removes_only_rows_beyond_grace_period() {
        let c = Cache::open_in_memory().unwrap();
        c.put("old", "test", "old", Some("etag-old"), -8 * 86_400)
            .unwrap();
        c.put("recent", "test", "recent", Some("etag-new"), -60)
            .unwrap();
        assert_eq!(c.prune_expired(7 * 86_400).unwrap(), 1);
        assert!(c.get_stale("old").unwrap().is_none());
        assert_eq!(c.get_stale("recent").unwrap().as_deref(), Some("recent"));
    }
}

#[test]
fn verify_report_serializes_recommended_action_for_each_status() {
    for (status, action) in [
        (VerifyStatus::Pass, "install"),
        (VerifyStatus::Warn, "review_warnings"),
        (VerifyStatus::Fail, "reject"),
    ] {
        let report = VerifyReport {
            target: "demo".into(),
            ecosystem: "crates".into(),
            resolved_repo: None,
            status,
            checks: vec![],
            risk_flags: vec![],
            summary: "demo".into(),
        };
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["recommended_action"], action);
    }
}

#[test]
fn manifest_filters_non_registry_dependencies() {
    for (filename, text, expected) in [
        (
            "Cargo.toml",
            r#"[dependencies]
local = { path = "../lib" }
source = { git = "https://example.com/pkg" }
member.workspace = true
serde = "1"
"#,
            "serde",
        ),
        (
            "package.json",
            r#"{"dependencies":{"a":"file:../x","b":"link:x","c":"workspace:*","d":"git+ssh://host/repo","e":"https://a/b","f":"http://a/b","g":"github:a/b","h":"owner/repo","alias":"npm:real@1.2.3"}}"#,
            "real",
        ),
        (
            "pyproject.toml",
            r#"[project]
dependencies = ["demo @ https://example.com/demo.whl", "wheel@file:./pkg"]
[tool.poetry.dependencies]
foo = { path = "../foo" }
bar = { git = "https://example.com/bar" }
requests = "2.1.0"
"#,
            "requests",
        ),
        (
            "composer.json",
            r#"{"require":{"php":"8","ext-json":"*","lib-icu":"*","composer-plugin-api":"*","composer-runtime-api":"*","lib-acme/demo":"*"}}"#,
            "lib-acme/demo",
        ),
    ] {
        let targets = mekiki::audit::parse_manifest(filename, text).unwrap();
        assert_eq!(
            targets
                .iter()
                .map(|t| t.package.as_str())
                .collect::<Vec<_>>(),
            [expected],
            "{filename}"
        );
    }
}

#[test]
fn pyproject_groups_skip_includes_and_direct_references() {
    let targets = mekiki::audit::parse_manifest(
        "pyproject.toml",
        r#"
[project.optional-dependencies]
web = ["fastapi==1.2.3", "private @ https://example.com/a.whl"]
[dependency-groups]
test = ["pytest>=8", {include-group="lint"}]
"#,
    )
    .unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].version.as_deref(), Some("1.2.3"));
    assert_eq!(targets[1].package, "pytest");
}

#[test]
fn additional_manifests_extract_registry_coordinates_and_pins() {
    for (filename, text, eco, package, version) in [
        (
            "Gemfile.lock",
            "GEM\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n",
            "rubygems",
            "nokogiri",
            Some("1.16.0"),
        ),
        (
            "cabal.project.freeze",
            "constraints: any.aeson ==2.1.0.0,\n             aeson +ordered-keymap\nindex-state: 2024-01-01",
            "hackage",
            "aeson",
            Some("2.1.0.0"),
        ),
        (
            "lib.cabal",
            "library\n  build-depends:\n    text >= 2 && < 3 -- comment\n  default-language: Haskell2010",
            "hackage",
            "text",
            None,
        ),
        (
            "pom.xml",
            r#"<dependencies><!-- <dependency><groupId>a</groupId><artifactId>x</artifactId></dependency> -->
<dependency>
  <groupId>org.example</groupId><artifactId>demo</artifactId>
  <version>1.2</version>
</dependency></dependencies>"#,
            "maven",
            "org.example:demo",
            Some("1.2"),
        ),
        (
            "mix.exs",
            r#"[{:plug, "~> 1.0"}, {:local, "1.2.3", path: "../x"}]"#,
            "hex",
            "plug",
            None,
        ),
        (
            "mix.lock",
            r#"%{"plug": {:hex, :plug, "1.15.2", "checksum", [:mix], [], "hexpm", "hash"}}"#,
            "hex",
            "plug",
            Some("1.15.2"),
        ),
        (
            "pubspec.yaml",
            "dependencies:\n  flutter:\n    sdk: flutter\n  foo:\n    path: ../foo\ndev_dependencies:\n  http: ^1.0.0\n",
            "pub",
            "http",
            None,
        ),
        (
            "pubspec.lock",
            "packages:\n  foo:\n    source: git\n    version: '1.0.0'\n  http:\n    source: hosted\n    version: \"1.2.3\"\nsdks:\n  dart: 3.0.0\n",
            "pub",
            "http",
            Some("1.2.3"),
        ),
        (
            "vcpkg.json",
            r#"{"dependencies":["fmt",{"name":"fmt","features":["core"]}],"overrides":[{"name":"fmt","version":"10.0.0"}]}"#,
            "vcpkg",
            "fmt",
            Some("10.0.0"),
        ),
        (
            "conanfile.txt",
            "[requires]\nzlib/1.3.1@acme/stable\n[generators]\nCMakeDeps",
            "conan",
            "zlib",
            Some("1.3.1"),
        ),
        (
            "build.zig.zon",
            r#".{ .dependencies = .{ .lib = .{ .url = "https://github.com/acme/lib/archive/v1.tar.gz" }, .other = .{ .path = "../other" } } }"#,
            "github",
            "acme/lib",
            None,
        ),
        (
            "pkg.opam",
            r#"depends: [ "dune" {= "3.14.2"} ] conflicts: ["bad"]"#,
            "opam",
            "dune",
            Some("3.14.2"),
        ),
    ] {
        let parsed = mekiki::audit::parse_manifest(filename, text).unwrap();
        assert_eq!(parsed.len(), 1, "{filename}: {parsed:?}");
        let t = &parsed[0];
        assert_eq!(
            (
                t.ecosystem.as_str(),
                t.package.as_str(),
                t.version.as_deref()
            ),
            (eco, package, version),
            "{filename}"
        );
    }
}

#[test]
fn cache_redacts_nested_json_without_consuming_adjacent_values() {
    let cache = Cache::open_in_memory().unwrap();
    let payload = r#"{"items":[{"link":"https://example.test/?token=abc","count":4},true,null],"nested":["Authorization: Bearer abcdefghijklmnop","safe"]}"#;
    cache.put("nested", "tests", payload, None, 60).unwrap();
    for raw in [cache.get_fresh("nested"), cache.get_stale("nested")] {
        let value: serde_json::Value = serde_json::from_str(&raw.unwrap().unwrap()).unwrap();
        assert_eq!(
            value["items"][0]["link"],
            "https://example.test/?token=[REDACTED]"
        );
        assert_eq!(value["items"][0]["count"], 4);
        assert_eq!(value["nested"], serde_json::json!(["[REDACTED]", "safe"]));
    }
}

#[tokio::test]
async fn offline_clients_read_warm_entries_without_constructing_http_clients() {
    use mekiki::clients::{depsdev, hn, registries};
    let cache = Cache::open_in_memory().unwrap();
    let mut offline = cfg(PrivacyProfile::Offline);
    offline.crawl_url = Some("invalid url".into());
    let reg = RegistryInfo {
        exists: true,
        package: "serde".into(),
        ..Default::default()
    };
    let signal = DepsDevSignal {
        package: "serde".into(),
        ..Default::default()
    };
    let mention = hn::HnMention {
        title: "serde".into(),
        ..Default::default()
    };
    for (key, value) in [
        ("registry:crates:serde", serde_json::json!(reg)),
        (
            "registry-search:crates:serde:3",
            serde_json::json!(["serde-rs/serde"]),
        ),
        ("depsdev:crates:serde:", serde_json::json!(signal)),
        ("hn:serde:3", serde_json::json!([mention])),
    ] {
        cache
            .put(key, "test", &value.to_string(), None, 60)
            .unwrap();
    }
    assert!(
        registries::lookup(&offline, &cache, "cargo", "serde")
            .await
            .unwrap()
            .exists
    );
    assert_eq!(
        registries::search_registry_slugs(&offline, &cache, Some("rust"), "serde", 3)
            .await
            .unwrap(),
        ["serde-rs/serde"]
    );
    assert!(
        depsdev::signal(&offline, &cache, "crates", "serde", None)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        hn::search(&offline, &cache, "serde", 3).await.unwrap()[0].title,
        "serde"
    );
}

#[test]
fn explicit_origins_are_independent_and_checked_in_full() {
    let urls = ["http://127.0.0.1:4444", "http://localhost:5555"];
    let client = SafeHttpClient::new_with_origins(&urls, None).unwrap();
    for url in urls {
        assert!(client.check(url).is_ok());
    }
    for url in [
        "http://127.0.0.1:5555",
        "https://localhost:5555",
        "http://localhost:4444",
        "https://example.com",
    ] {
        assert!(client.check(url).is_err(), "{url}");
    }
    assert!(SafeHttpClient::new_with_origins(&[urls[0], "http://169.254.169.254"], None).is_err());
}

fn established_registry(package: &str) -> RegistryInfo {
    RegistryInfo {
        package: package.into(),
        exists: true,
        fetch_attempted: true,
        created_at: Some("2015-01-01T00:00:00Z".into()),
        downloads_recent: Some(1_000_000),
        ..healthy_registry()
    }
}

fn typosquat_flagged(ecosystem: &str, package: &str, registry: Option<&RegistryInfo>) -> bool {
    let policy = Policy::default().unwrap();
    evaluate_verification(VerificationInput {
        target: package,
        ecosystem,
        resolved_repo: None,
        repo: None,
        detail: None,
        registry,
        deps: None,
        offline: registry.is_none(),
        repo_lookup_failed: false,
        policy: &policy,
    })
    .risk_flags
    .iter()
    .any(|flag| flag == "typosquatting_suspected")
}

#[test]
fn companion_packages_pass_while_unknown_combosquats_stay_flagged() {
    use mekiki::typosquat::find_typosquat_target;
    for (ecosystem, package) in [
        ("pypi", "pydantic-core"),
        ("pypi", "pydantic_core"),
        ("crates", "serde_core"),
        ("crates", "rayon-core"),
        ("npm", "jest-cli"),
        ("npm", "jasmine-core"),
    ] {
        assert_eq!(find_typosquat_target(ecosystem, package), None, "{package}");
    }
    for (ecosystem, package) in [
        ("npm", "lodash-utils"),
        ("pypi", "requests-sdk"),
        ("crates", "tokio-official"),
    ] {
        assert!(typosquat_flagged(ecosystem, package, None), "{package}");
        let mut young = established_registry(package);
        young.created_at = Some(days_ago_rfc3339(30));
        assert!(
            typosquat_flagged(ecosystem, package, Some(&young)),
            "{package}"
        );
        let old = established_registry(package);
        assert!(
            !typosquat_flagged(ecosystem, package, Some(&old)),
            "{package}"
        );
    }
    // Look-alike characters stay flagged however popular the name is.
    let lookalike = "r\u{435}quests";
    assert!(typosquat_flagged(
        "pypi",
        lookalike,
        Some(&established_registry(lookalike))
    ));
}

#[test]
fn extended_confusables_are_folded() {
    use mekiki::typosquat::{TyposquatMatchKind, find_typosquat_match};
    for (ecosystem, lookalike, target) in [
        ("npm", "\u{455}\u{4bb}\u{430}rp", "sharp"),
        ("npm", "\u{4cf}odash", "lodash"),
        ("npm", "\u{458}query", "jquery"),
        ("npm", "\u{501}ebug", "debug"),
        (
            "npm",
            "\u{ff4c}\u{ff4f}\u{ff44}\u{ff41}\u{ff53}\u{ff48}",
            "lodash",
        ),
        ("npm", "\u{ff33}\u{ff28}\u{ff21}\u{ff32}\u{ff30}", "sharp"),
    ] {
        let found = find_typosquat_match(ecosystem, lookalike).unwrap();
        assert_eq!(found.target, target, "{lookalike}");
        assert_eq!(found.kind, TyposquatMatchKind::Homoglyph, "{lookalike}");
    }
}

fn markers(filename: &str, content: &str) -> (Vec<String>, Vec<String>) {
    let parsed = mekiki::audit::parse_manifest_counted(filename, content, 50).unwrap();
    let packages = parsed
        .targets
        .iter()
        .filter(|t| t.ecosystem != "unverified-source")
        .map(|t| match &t.version {
            Some(version) => format!("{}@{version}", t.package),
            None => t.package.clone(),
        })
        .collect();
    // The plain parser never exposes markers as packages.
    let plain = mekiki::audit::parse_manifest(filename, content).unwrap();
    assert!(plain.iter().all(|t| t.ecosystem != "unverified-source"));
    (packages, parsed.unverified_sources)
}

#[test]
fn requirements_report_every_line_they_cannot_verify() {
    let (packages, sources) = markers(
        "requirements.txt",
        "flask\t# tab comment\nrequests==2.0 \\\n    --hash=sha256:00\n-ihttp://e.example/s\n--index-u=http://e.example/s\n--trusted-host e.example\n-rnested.txt\n-r base.txt\n./local.tar.gz\nvendor/dir\npkg @ https://e.example/p.tgz\n-e .\n# -i http://ignored.example\nnumpy ; sys_platform == 'linux/x'\n",
    );
    assert_eq!(packages, ["flask", "requests@2.0", "numpy"]);
    assert_eq!(
        sources,
        [
            "attached-include:nested.txt",
            "custom-index:requirements",
            "followed-include:base.txt",
            "path:.",
            "path:dir",
            "path:local.tar.gz",
            "trusted-host:e.example",
            "url:pkg",
        ]
    );
}

#[test]
fn lockfiles_resolve_aliases_and_flag_non_registry_sources() {
    let (packages, sources) = markers(
        "package-lock.json",
        r#"{"packages":{
            "":{},
            "node_modules/alias":{"name":"real","version":"1.0.0"},
            "node_modules/forked":{"version":"1.0.0","resolved":"git+ssh://git@e.example/x.git"},
            "node_modules/mirrored":{"version":"2.0.0","resolved":"https://npm.e.example/m.tgz"},
            "node_modules/linked":{"link":true,"resolved":"../linked"}
        }}"#,
    );
    assert_eq!(packages, ["real@1.0.0", "mirrored@2.0.0"]);
    assert_eq!(
        sources,
        ["custom-registry:mirrored", "path:linked", "source:forked"]
    );

    let (packages, sources) = markers(
        "package-lock.json",
        r#"{"dependencies":{"a":{"version":"npm:real@1.2.3"},"g":{"version":"git+https://e.example/g.git"}}}"#,
    );
    assert_eq!(packages, ["real@1.2.3"]);
    assert_eq!(sources, ["source:g"]);

    let (packages, sources) = markers(
        "yarn.lock",
        "__metadata:\n  version: 8\n\n\"alias@npm:real@^1.0.0\":\n  version: 1.1.0\n\n\"@scope/a@npm:@scope/b@^2\":\n  version: 2.0.0\n\n\"range@>=1.0.0, <2.0.0\":\n  version \"1.5.0\"\n\n\"g@git+https://e.example/g.git\":\n  version \"1.0.0\"\n",
    );
    assert_eq!(packages, ["real@1.1.0", "@scope/b@2.0.0", "range@1.5.0"]);
    assert_eq!(sources, ["source:g"]);

    let (packages, sources) = markers(
        "pnpm-lock.yaml",
        "packages:\n  /foo/1.2.3_react@18.0.0:\n    dev: false\n  /@s/bar/2.0.0:\n    dev: false\n  /@s/baz@3.0.0:\n    dev: false\n  qux@4.0.0(react@18.0.0):\n    dev: false\n  dep@https://codeload.github.com/a/b:\n    dev: false\n  github.com/a/c/0123:\n    dev: false\n",
    );
    assert_eq!(
        packages,
        ["foo@1.2.3", "@s/bar@2.0.0", "@s/baz@3.0.0", "qux@4.0.0"]
    );
    assert_eq!(sources, ["source:dep", "source:github.com/a/c/0123"]);

    let (packages, sources) = markers(
        "Cargo.lock",
        "[[package]]\nname = \"own\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"forked\"\nversion = \"1.0.0\"\nsource = \"git+https://e.example/f\"\n\n[[package]]\nname = \"private\"\nversion = \"1.0.0\"\nsource = \"sparse+https://crates.e.example/\"\n",
    );
    assert_eq!(packages, ["private@1.0.0"]);
    assert_eq!(sources, ["custom-registry:private", "git:forked"]);

    let (packages, sources) = markers(
        "uv.lock",
        "[[package]]\nname = \"app\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"gitdep\"\nsource = { git = \"https://e.example/g\" }\n\n[[package]]\nname = \"private\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.e.example/simple\" }\n",
    );
    assert_eq!(packages, ["private@1.0"]);
    assert_eq!(sources, ["custom-registry:private", "source:gitdep"]);

    let (packages, sources) = markers(
        "poetry.lock",
        "[[package]]\nname = \"gitdep\"\nversion = \"1.0\"\n[package.source]\ntype = \"git\"\nurl = \"https://e.example/g\"\n\n[[package]]\nname = \"private\"\nversion = \"2.0\"\n[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.e.example\"\n",
    );
    assert_eq!(packages, ["private@2.0"]);
    assert_eq!(sources, ["custom-registry:private", "source:gitdep"]);
}

#[tokio::test]
async fn a_manifest_of_only_direct_sources_warns_instead_of_passing() {
    let parsed = mekiki::audit::parse_manifest_counted(
        "Cargo.toml",
        "[dependencies]\nfork = { git = \"https://e.example/f\" }\nlocal = { path = \"../l\" }\n",
        50,
    )
    .unwrap();
    let report = offline_engine()
        .audit("Cargo.toml".into(), parsed.targets)
        .await
        .unwrap();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        (&json["warned"], &json["failed"], &json["passed"]),
        (&2.into(), &0.into(), &0.into()),
        "{json}"
    );
    assert_eq!(json["results"][0]["status"], "Warn");
    assert_eq!(json["results"][0]["recommended_action"], "review_warnings");
    let markdown = mekiki::audit::render_audit_markdown(&report);
    assert!(markdown.contains("2 warned, 0 failed"), "{markdown}");
    let sarif = mekiki::audit::render_audit_sarif(&report);
    assert!(sarif.contains("unverified_source"), "{sarif}");
    assert!(!sarif.contains("\"error\""), "{sarif}");
}

#[test]
fn sarif_uris_are_encoded_and_report_truncation() {
    for (source, uri) in [
        ("project#1/Cargo.toml", "project%231/Cargo.toml"),
        ("100% ready/package.json", "100%25%20ready/package.json"),
        ("a?b/go.mod", "a%3Fb/go.mod"),
        ("\u{e9}/uv.lock", "%C3%A9/uv.lock"),
        (r"C:\work\pom.xml", "file:///C:/work/pom.xml"),
        ("./Cargo.toml", "Cargo.toml"),
    ] {
        let report = mekiki::audit::AuditReport {
            source: source.into(),
            total: 0,
            passed: 0,
            warned: 0,
            failed: 0,
            results: vec![mekiki::verify::VerifyReport {
                target: "x".into(),
                ecosystem: "crates".into(),
                resolved_repo: None,
                status: VerifyStatus::Warn,
                checks: Vec::new(),
                risk_flags: Vec::new(),
                summary: String::new(),
            }],
            truncated_count: 3,
        };
        let sarif: serde_json::Value =
            serde_json::from_str(&mekiki::audit::render_audit_sarif(&report)).unwrap();
        let run = &sarif["runs"][0];
        assert_eq!(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            uri
        );
        let note = &run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"];
        assert!(note.as_str().unwrap().starts_with('3'), "{note}");
    }
}

#[test]
fn prerelease_labels_containing_x_are_exact_versions() {
    let targets = mekiki::audit::parse_manifest(
        "package.json",
        r#"{"dependencies":{"a":"1.0.0-next.1","b":"1.2.x","c":"1.x"}}"#,
    )
    .unwrap();
    let versions: Vec<_> = targets.iter().map(|t| t.version.as_deref()).collect();
    assert_eq!(versions, [Some("1.0.0-next.1"), None, None]);
}

fn scored(language: &str, name: &str, query: &str) -> ScoredCandidate {
    let summary = RepoSummary {
        slug: format!("acme/{name}"),
        name: name.into(),
        language: Some(language.into()),
        description: None,
        topics: Vec::new(),
        ..fixture_summary()
    };
    let policy = Policy::default().unwrap();
    score_repo(
        &summary,
        None,
        None,
        None,
        query,
        "production-safe",
        &policy,
    )
}

#[test]
fn a_slash_in_the_query_does_not_change_relevance_weighting() {
    let slashed = scored("Rust", "runtime", "json/yaml converter");
    let spaced = scored("Rust", "runtime", "json yaml converter");
    assert_eq!(slashed.breakdown.fit, spaced.breakdown.fit);
    assert_eq!(slashed.total_score, spaced.total_score);
    // Scoring a repository against its own slug is not a search.
    let own = scored("Rust", "runtime", "acme/runtime");
    assert!(own.total_score > spaced.total_score);
}

#[test]
fn language_aliases_do_not_dilute_query_fit() {
    for (language, query) in [
        ("Go", "golang cli"),
        ("Python", "py cli"),
        ("TypeScript", "ts cli"),
        ("JavaScript", "js cli"),
        ("Rust", "rs cli"),
    ] {
        let fit = scored(language, "cli", query).breakdown.fit;
        assert_eq!(fit, 5.0, "{query}");
    }
}

#[test]
fn missing_triage_counts_are_neutral() {
    let mut summary = fixture_summary();
    summary.closed_issues = None;
    summary.merged_prs = None;
    summary.open_issues = 200;
    let policy = Policy::default().unwrap();
    let score = |s: &RepoSummary| {
        score_repo(s, None, None, None, "csv", "default", &policy)
            .breakdown
            .maintenance
    };
    let neutral = score(&summary);
    summary.open_issues = 0;
    summary.closed_issues = Some(0);
    summary.merged_prs = Some(0);
    assert_eq!(score(&summary), neutral);
    summary.open_issues = 200;
    assert!(score(&summary) < neutral);
}

#[test]
fn imozuru_dispatches_articles_and_rasters_and_checks_numeric_boundaries() {
    use mekiki::imozuru::{audit_imozuru_dir, render_imozuru_sarif};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sources = root.join("sources");
    std::fs::create_dir(&sources).unwrap();
    assert_eq!(audit_imozuru_dir(root).unwrap().verdict, VerifyStatus::Warn);
    std::fs::write(
        sources.join("article.xml"),
        "<article><body><p>112%</p></body></article>",
    )
    .unwrap();
    image::RgbImage::new(64, 64)
        .save(sources.join("plot.png"))
        .unwrap();
    std::fs::write(
        root.join("extracts.json"),
        serde_json::json!({"claims":[{"quotes":[
        {"file":"article.xml","line":1,"text":"12%"},
        {"file":"article.xml","line":1,"text":"112%"},
        {"file":"article.xml","line":1,"text":"文".repeat(250)}
    ]},{"quotes":"invalid"}]})
        .to_string(),
    )
    .unwrap();
    let mut report = audit_imozuru_dir(root).unwrap();
    assert_eq!(report.quotes_matched, 1);
    assert_eq!(report.quote_mismatches[0].text, "12%");
    assert!(report.quote_mismatches[1].text.ends_with("..."));
    assert!(
        report
            .warnings
            .iter()
            .any(|s| s.contains("must be an array"))
    );
    for kind in ["jats", "image"] {
        assert!(
            report
                .source_reports
                .iter()
                .any(|s| s.artifact_kind == kind),
            "{:?}",
            report.warnings
        );
    }
    let fingerprints = |r: &mekiki::imozuru::ImozuruAuditReport| {
        render_imozuru_sarif(r)["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["partialFingerprints"].clone())
            .collect::<Vec<_>>()
    };
    let original = fingerprints(&report);
    report.topic_dir = "moved".into();
    assert_eq!(original, fingerprints(&report));
}

#[test]
fn upstream_fields_are_scrubbed_before_truncation() {
    use mekiki::clients::{clean, huggingface::parse_hf_response};
    let secret = format!("ghp_{}", "a".repeat(36));
    assert!(!clean(&secret, 12).0.contains("ghp_"));
    let info = parse_hf_response(
        "model",
        "acme/model",
        &serde_json::json!({"id":"acme/model","gated":secret,"siblings":[{"rfilename":format!("{secret}.py")},{"rfilename":format!("{}.bin","x".repeat(300))}]}),
    );
    assert!(!info.gated.unwrap().contains("ghp_"));
    assert!(!info.custom_code_files[0].contains("ghp_"));
    assert!(info.unsafe_pickle_files[0].len() <= 128);
    assert!(!parse_hf_response("model", "acme/model", &serde_json::json!({"id":false})).exists);
}
