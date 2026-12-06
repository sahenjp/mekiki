use crate::clients::{
    RepoDetails, RepoSummary, depsdev::DepsDevSignal, github_repo_slug, registries::RegistryInfo,
};
use crate::config::Policy;
use crate::scoring::{days_old, license_is_copyleft};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifyStatus {
    Pass,
    Warn,
    Fail,
}

impl VerifyStatus {
    fn worst(self, other: Self) -> Self {
        match (self, other) {
            (Self::Fail, _) | (_, Self::Fail) => Self::Fail,
            (Self::Warn, _) | (_, Self::Warn) => Self::Warn,
            _ => Self::Pass,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyCheck {
    pub name: String,
    pub status: VerifyStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub target: String,
    pub ecosystem: String,
    pub resolved_repo: Option<String>,
    pub status: VerifyStatus,
    pub checks: Vec<VerifyCheck>,
    pub risk_flags: Vec<String>,
    pub summary: String,
}

pub struct VerificationInput<'a> {
    pub target: &'a str,
    pub ecosystem: &'a str,
    pub resolved_repo: Option<&'a str>,
    pub repo: Option<&'a RepoSummary>,
    pub detail: Option<&'a RepoDetails>,
    pub registry: Option<&'a RegistryInfo>,
    pub deps: Option<&'a DepsDevSignal>,
    pub offline: bool,
    pub repo_lookup_failed: bool,
    pub policy: &'a Policy,
}

fn check(name: &str, status: VerifyStatus, detail: impl Into<String>) -> VerifyCheck {
    VerifyCheck {
        name: name.to_owned(),
        status,
        detail: detail.into(),
    }
}

fn repo_summary<'a>(input: &'a VerificationInput<'a>) -> Option<&'a RepoSummary> {
    input.repo.or_else(|| input.detail.map(|d| &d.summary))
}

fn license_value_known(spdx: &str) -> bool {
    let spdx = spdx.trim();
    !spdx.is_empty()
        && !spdx.eq_ignore_ascii_case("NOASSERTION")
        && !spdx.eq_ignore_ascii_case("NONE")
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut cur = vec![0; b_chars.len() + 1];
    for (i, ca) in a.chars().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b_chars.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != *cb))
                .min(prev[j + 1] + 1)
                .min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b_chars.len()]
}

fn popular_packages(ecosystem: &str) -> &'static [&'static str] {
    match ecosystem {
        "crates" => &[
            "serde",
            "serde_json",
            "tokio",
            "reqwest",
            "rand",
            "clap",
            "anyhow",
            "thiserror",
            "regex",
            "log",
            "tracing",
            "syn",
            "quote",
            "libc",
            "hyper",
            "axum",
            "sqlx",
            "rayon",
            "chrono",
            "actix-web",
        ],
        "npm" => &[
            "react",
            "react-dom",
            "lodash",
            "express",
            "axios",
            "typescript",
            "next",
            "vue",
            "webpack",
            "vite",
            "eslint",
            "prettier",
            "chalk",
            "commander",
            "debug",
            "moment",
            "dayjs",
            "zod",
            "nestjs",
            "tailwindcss",
        ],
        "pypi" => &[
            "requests",
            "numpy",
            "pandas",
            "django",
            "flask",
            "fastapi",
            "sqlalchemy",
            "pydantic",
            "pytest",
            "boto3",
            "click",
            "rich",
            "httpx",
            "celery",
            "pillow",
            "scipy",
            "matplotlib",
            "tensorflow",
            "torch",
            "transformers",
        ],
        "rubygems" => &[
            "rails",
            "rake",
            "bundler",
            "rspec",
            "sidekiq",
            "puma",
            "nokogiri",
            "devise",
            "faraday",
            "sinatra",
            "capybara",
            "activerecord",
            "activesupport",
            "json",
            "minitest",
            "rubocop",
            "pg",
            "redis",
            "httparty",
            "factory_bot",
        ],
        "go" => &[
            "github.com/gin-gonic/gin",
            "github.com/gorilla/mux",
            "github.com/spf13/cobra",
            "github.com/spf13/viper",
            "github.com/stretchr/testify",
            "github.com/sirupsen/logrus",
            "google.golang.org/grpc",
            "github.com/go-sql-driver/mysql",
            "github.com/lib/pq",
            "github.com/redis/go-redis/v9",
            "github.com/prometheus/client_golang",
            "github.com/golang/protobuf",
            "github.com/pkg/errors",
            "github.com/jinzhu/gorm",
            "github.com/labstack/echo",
            "github.com/urfave/cli",
            "go.uber.org/zap",
            "golang.org/x/net",
            "golang.org/x/crypto",
            "github.com/google/uuid",
        ],
        "packagist" => &[
            "symfony/console",
            "laravel/framework",
            "guzzlehttp/guzzle",
            "monolog/monolog",
            "phpunit/phpunit",
            "doctrine/orm",
            "twig/twig",
            "psr/log",
            "composer/semver",
            "ramsey/uuid",
            "league/flysystem",
            "symfony/http-foundation",
            "symfony/event-dispatcher",
            "nesbot/carbon",
            "intervention/image",
            "spatie/laravel-permission",
            "phpmailer/phpmailer",
            "vlucas/phpdotenv",
            "mockery/mockery",
            "swiftmailer/swiftmailer",
        ],
        "nuget" => &[
            "newtonsoft.json",
            "serilog",
            "nunit",
            "xunit",
            "moq",
            "automapper",
            "fluentvalidation",
            "dapper",
            "polly",
            "nlog",
            "swashbuckle.aspnetcore",
            "microsoft.extensions.logging",
            "microsoft.entityframeworkcore",
            "system.text.json",
            "mediatr",
            "hangfire",
            "quartz",
            "restsharp",
            "humanizer",
            "csvhelper",
        ],
        _ => &[],
    }
}

fn typosquatting_candidate<'a>(input: &'a VerificationInput<'a>) -> &'a str {
    if let Some(package) = input
        .registry
        .map(|r| r.package.as_str())
        .filter(|p| !p.trim().is_empty())
    {
        return package;
    }
    let target = input.target.trim();
    if input.ecosystem == "github" {
        target.rsplit('/').next().unwrap_or(target)
    } else {
        target
    }
}

fn typosquatting_check(input: &VerificationInput<'_>) -> (VerifyCheck, bool) {
    let package = typosquatting_candidate(input).trim().to_ascii_lowercase();
    let popular = popular_packages(input.ecosystem);
    if package.chars().count() >= 4 && !popular.is_empty() {
        let threshold = if package.chars().count() >= 7 { 2 } else { 1 };
        if let Some(close) = popular
            .iter()
            .copied()
            .filter(|name| *name != package)
            .find(|name| levenshtein(&package, name) <= threshold)
        {
            return (
                check(
                    "typosquatting",
                    VerifyStatus::Warn,
                    format!("package name closely resembles popular package `{close}`"),
                ),
                true,
            );
        }
    }
    (
        check(
            "typosquatting",
            VerifyStatus::Pass,
            "no close resemblance to popular package names",
        ),
        false,
    )
}

pub fn evaluate_verification(input: VerificationInput<'_>) -> VerifyReport {
    let mut checks = Vec::new();
    let mut flags = Vec::new();
    let summary = repo_summary(&input);
    let repository_only = input.registry.is_none() && matches!(input.ecosystem, "github" | "go");

    let upstream_unavailable = input.offline || input.registry.is_some_and(|r| !r.fetch_attempted);
    let registry_missing = input
        .registry
        .is_some_and(|r| !r.exists && r.fetch_attempted);
    let repo_missing = !input.repo_lookup_failed
        && !upstream_unavailable
        && input.resolved_repo.is_some()
        && summary.is_none();
    let has_positive = input.registry.is_some_and(|r| r.exists) || summary.is_some();
    if registry_missing || repo_missing {
        checks.push(check(
            "existence",
            VerifyStatus::Fail,
            "target not found (registry 404 or repository missing)",
        ));
        flags.push("target_missing".to_owned());
    } else if has_positive {
        checks.push(check(
            "existence",
            VerifyStatus::Pass,
            "target exists in registry and/or repository",
        ));
    } else if input.repo_lookup_failed {
        checks.push(check(
            "existence",
            VerifyStatus::Warn,
            "repository lookup unavailable (rate limit or network error); existence not verified",
        ));
    } else if upstream_unavailable {
        checks.push(check(
            "existence",
            VerifyStatus::Warn,
            "offline or upstream unavailable; existence not verified",
        ));
    } else {
        checks.push(check(
            "existence",
            VerifyStatus::Warn,
            "no registry or repository data available",
        ));
    }

    let (typosquatting, typosquatting_suspected) = typosquatting_check(&input);
    checks.push(typosquatting);
    if typosquatting_suspected {
        flags.push("typosquatting_suspected".to_owned());
    }

    if let Some(message) = input
        .registry
        .and_then(|r| r.deprecated_or_yanked.as_deref())
    {
        let detail = if message.trim().is_empty() {
            "package is deprecated or yanked".to_owned()
        } else {
            message.to_owned()
        };
        checks.push(check("package_status", VerifyStatus::Warn, detail));
        flags.push("deprecated_or_yanked".to_owned());
    } else if input
        .registry
        .is_some_and(|r| r.exists && r.deprecated_or_yanked.is_none())
    {
        checks.push(check(
            "package_status",
            VerifyStatus::Pass,
            "package is active (not deprecated or yanked)",
        ));
    } else if repository_only {
        checks.push(check(
            "package_status",
            VerifyStatus::Pass,
            "not applicable (repository-only check)",
        ));
    } else {
        checks.push(check(
            "package_status",
            VerifyStatus::Warn,
            "package status unavailable",
        ));
    }

    match summary {
        Some(s) if s.archived => {
            checks.push(check(
                "archive_status",
                VerifyStatus::Fail,
                "repository is archived",
            ));
            flags.push("archived".to_owned());
        }
        Some(_) => checks.push(check(
            "archive_status",
            VerifyStatus::Pass,
            "repository is not archived",
        )),
        None => checks.push(check(
            "archive_status",
            VerifyStatus::Warn,
            "repository metadata unavailable",
        )),
    }

    let pkg_slug = input
        .registry
        .and_then(|r| r.repo_url.as_deref())
        .and_then(github_repo_slug);
    match (pkg_slug, input.resolved_repo) {
        (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {
            checks.push(check(
                "repository_backlink",
                VerifyStatus::Pass,
                format!("registry links to {a}"),
            ));
        }
        (Some(a), Some(b)) => {
            checks.push(check(
                "repository_backlink",
                VerifyStatus::Warn,
                format!("registry links to {a} but resolved repo is {b}"),
            ));
            flags.push("repo_link_mismatch".to_owned());
        }
        (None, Some(_)) if repository_only => {
            checks.push(check(
                "repository_backlink",
                VerifyStatus::Pass,
                "not applicable (repository-only check)",
            ));
        }
        (None, Some(b)) => {
            checks.push(check(
                "repository_backlink",
                VerifyStatus::Warn,
                format!("registry metadata has no GitHub link for resolved repo {b}"),
            ));
            flags.push("no_registry_repo_link".to_owned());
        }
        (_, None) => checks.push(check(
            "repository_backlink",
            VerifyStatus::Warn,
            "no repository resolved for backlink comparison",
        )),
    }

    let age_days = input
        .registry
        .and_then(|r| r.created_at.as_deref())
        .or_else(|| {
            input
                .registry
                .filter(|r| r.exists)
                .and_then(|_| input.deps.and_then(|d| d.earliest_published_at.as_deref()))
        })
        .and_then(|d| days_old(Some(d)));
    let downloads = input
        .registry
        .and_then(|r| r.downloads_total.or(r.downloads_recent));
    let risk = &input.policy.risk;
    match (age_days, downloads) {
        (Some(age), Some(dl))
            if age <= risk.slopsquat_max_age_days && dl < risk.slopsquat_min_downloads =>
        {
            checks.push(check(
                "slopsquatting",
                VerifyStatus::Warn,
                format!("package is {age} days old with only {dl} downloads"),
            ));
            flags.push("slopsquat_suspect".to_owned());
        }
        (Some(age), Some(dl)) => {
            checks.push(check(
                "slopsquatting",
                VerifyStatus::Pass,
                format!("package age {age}d, downloads {dl}"),
            ));
        }
        (Some(age), None) if age <= risk.slopsquat_max_age_days => {
            checks.push(check(
                "slopsquatting",
                VerifyStatus::Warn,
                format!("package is only {age} days old; download data unavailable"),
            ));
        }
        (Some(age), None) => {
            checks.push(check(
                "slopsquatting",
                VerifyStatus::Pass,
                format!("package age {age}d exceeds slopsquat window"),
            ));
        }
        (None, _) if repository_only => checks.push(check(
            "slopsquatting",
            VerifyStatus::Pass,
            "not applicable (repository-only check)",
        )),
        (None, _) => checks.push(check(
            "slopsquatting",
            VerifyStatus::Warn,
            "package creation date unavailable",
        )),
    }

    match input.deps {
        Some(d) if d.vuln_count > 0 => {
            checks.push(check(
                "known_vulnerabilities",
                VerifyStatus::Warn,
                format!(
                    "{} known advisories: {}",
                    d.vuln_count,
                    d.advisory_ids.join(", ")
                ),
            ));
            flags.push("known_vulnerabilities".to_owned());
        }
        Some(d) if d.advisories_checked => checks.push(check(
            "known_vulnerabilities",
            VerifyStatus::Pass,
            "no known advisories",
        )),
        _ => checks.push(check(
            "known_vulnerabilities",
            VerifyStatus::Warn,
            "dependency advisory data unavailable",
        )),
    }

    match input.deps.and_then(|d| d.osc_score) {
        Some(score) if score >= risk.min_scorecard_warn => checks.push(check(
            "openssf_scorecard",
            VerifyStatus::Pass,
            format!("scorecard {score:.1}/10"),
        )),
        Some(score) => {
            checks.push(check(
                "openssf_scorecard",
                VerifyStatus::Warn,
                format!(
                    "scorecard {score:.1}/10 below {:.1}",
                    risk.min_scorecard_warn
                ),
            ));
            flags.push("low_scorecard".to_owned());
        }
        None => checks.push(check(
            "openssf_scorecard",
            VerifyStatus::Warn,
            "scorecard data unavailable",
        )),
    }

    let license = summary
        .and_then(|s| s.license_spdx.clone())
        .filter(|l| license_value_known(l))
        .or_else(|| input.registry.and_then(|r| r.license.clone()));
    match license.as_deref() {
        Some(l) if license_is_copyleft(l, &risk.copyleft_spdx) => {
            checks.push(check(
                "license",
                VerifyStatus::Warn,
                format!("copyleft license: {l}"),
            ));
            flags.push("copyleft_license".to_owned());
        }
        Some(l)
            if !l.trim().is_empty()
                && !l.eq_ignore_ascii_case("NOASSERTION")
                && !l.eq_ignore_ascii_case("NONE") =>
        {
            checks.push(check(
                "license",
                VerifyStatus::Pass,
                format!("license: {l}"),
            ));
        }
        _ => {
            checks.push(check(
                "license",
                VerifyStatus::Warn,
                "license missing or unrecognized",
            ));
            flags.push("missing_license".to_owned());
        }
    }

    let mut hooks: Vec<String> = input
        .registry
        .map(|r| r.install_hooks.clone())
        .unwrap_or_default();
    if input.detail.is_some_and(|d| d.install_hook_present) {
        hooks.push("repository_install_hook".to_owned());
    }
    if registry_missing || repo_missing || !has_positive {
        checks.push(check(
            "install_hooks",
            VerifyStatus::Warn,
            "skipped: target does not exist or data unavailable",
        ));
    } else if input.registry.is_none() && input.detail.is_none() {
        checks.push(check(
            "install_hooks",
            VerifyStatus::Warn,
            "no registry or repository data for hook detection",
        ));
    } else if hooks.is_empty() {
        checks.push(check(
            "install_hooks",
            VerifyStatus::Pass,
            "no install hooks detected",
        ));
    } else {
        checks.push(check(
            "install_hooks",
            VerifyStatus::Warn,
            format!("install hooks present: {}", hooks.join(", ")),
        ));
        flags.push("install_hook_present".to_owned());
    }

    let injection_suspected = summary.is_some_and(|s| s.prompt_injection_suspected)
        || input.detail.is_some_and(|d| d.prompt_injection_suspected);
    if injection_suspected {
        checks.push(check(
            "prompt_injection",
            VerifyStatus::Warn,
            "suspicious prompt-injection indicators detected in repository content",
        ));
        flags.push("prompt_injection_suspected".to_owned());
    } else {
        checks.push(check(
            "prompt_injection",
            VerifyStatus::Pass,
            "no prompt-injection indicators detected",
        ));
    }
    if summary.is_some_and(|s| s.is_fork) {
        flags.push("fork".to_owned());
    }

    let status = checks
        .iter()
        .map(|c| c.status)
        .fold(VerifyStatus::Pass, VerifyStatus::worst);
    let warns = checks
        .iter()
        .filter(|c| c.status == VerifyStatus::Warn)
        .count();
    let summary_text = format!(
        "{}: {} ({}, {} checks, {} warnings)",
        status.label(),
        input.target,
        input.ecosystem,
        checks.len(),
        warns
    );
    VerifyReport {
        target: input.target.to_owned(),
        ecosystem: input.ecosystem.to_owned(),
        resolved_repo: input.resolved_repo.map(str::to_owned),
        status,
        checks,
        risk_flags: flags,
        summary: summary_text,
    }
}
