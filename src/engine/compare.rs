use crate::clients;
use crate::config::PrivacyProfile;
use crate::scoring::{effective_license, score_repo};
use crate::security::{validate_repo_slug, validate_safe_arg};
use std::sync::Arc;

use super::{
    CompareItem, CompareParams, CompareResult, DEFAULT_PROFILE, Engine, EngineError,
    MAX_COMPARE_REPOS, compact_count, infer_package, markdown_cell, registry_matches,
    unauthenticated_github_warning,
};

impl Engine {
    pub async fn compare(&self, params: CompareParams) -> Result<CompareResult, EngineError> {
        if params.repos.is_empty() {
            return Err(EngineError::Invalid(
                "compare requires at least 1 repository slug".to_owned(),
            ));
        }
        if params.repos.len() > MAX_COMPARE_REPOS {
            return Err(EngineError::Invalid(format!(
                "compare supports at most {MAX_COMPARE_REPOS} repositories (got {})",
                params.repos.len()
            )));
        }
        for slug in &params.repos {
            validate_safe_arg(slug, &self.cfg.policy.dlp)?;
            validate_repo_slug(slug)
                .map_err(|_| EngineError::Invalid(format!("invalid repository slug: {slug}")))?;
        }
        let profile = params
            .profile
            .clone()
            .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());

        let details =
            clients::github::batch_compare_repos(&self.cfg, &self.cache, &params.repos).await?;
        let mut warnings: Vec<_> = unauthenticated_github_warning(&self.cfg)
            .into_iter()
            .collect();
        for slug in &params.repos {
            if !details
                .iter()
                .any(|d| d.summary.slug.eq_ignore_ascii_case(slug))
            {
                warnings.push(format!(
                    "Repository omitted: {slug} (not found, unavailable or uncached)"
                ));
            }
        }
        let count = details.len();
        let policy = self.cfg.policy.clone();
        let mut set = tokio::task::JoinSet::new();
        for (idx, detail) in details.into_iter().enumerate() {
            let cfg = self.cfg.clone();
            let cache = Arc::clone(&self.cache);
            let policy = policy.clone();
            let profile = profile.clone();
            set.spawn(async move {
                let slug = detail.summary.slug.clone();
                let (eco, package) = infer_package(&detail);
                let (eco, package, package_validated) =
                    match validate_safe_arg(&package, &policy.dlp) {
                        Ok(safe) => (eco, safe, true),
                        Err(_) => (None, package, false),
                    };
                let (deps, registry) = match eco {
                    Some(e) => {
                        let (d, r) = tokio::join!(
                            clients::depsdev::signal(&cfg, &cache, e, &package, Some(&slug)),
                            clients::registries::lookup(&cfg, &cache, e, &package),
                        );
                        let registry = Some(r?).filter(|ri| registry_matches(ri, &slug));
                        let deps = d?.and_then(|signal| {
                            if registry.is_some() {
                                Some(signal)
                            } else if signal.osc_score.is_some() || !signal.osc_checks.is_empty() {
                                Some(clients::depsdev::DepsDevSignal {
                                    ecosystem: "github".into(),
                                    package: slug.clone(),
                                    osc_score: signal.osc_score,
                                    osc_checks: signal.osc_checks,
                                    ..Default::default()
                                })
                            } else {
                                None
                            }
                        });
                        (deps, registry)
                    }
                    None if package_validated => (
                        clients::depsdev::signal(&cfg, &cache, "github", &package, Some(&slug))
                            .await?,
                        None,
                    ),
                    None => (None, None),
                };
                let scored = score_repo(
                    &detail.summary,
                    Some(&detail),
                    deps.as_ref(),
                    registry.as_ref(),
                    &slug,
                    &profile,
                    &policy,
                );
                Ok::<_, clients::ClientError>((
                    idx,
                    CompareItem {
                        detail,
                        ecosystem: eco.map(str::to_owned),
                        package,
                        deps,
                        registry,
                        scored,
                    },
                ))
            });
        }
        let mut slots: Vec<Option<CompareItem>> = (0..count).map(|_| None).collect();
        while let Some(res) = set.join_next().await {
            let (idx, item) =
                res.map_err(|_| clients::ClientError::Decode("comparison worker failed".into()))??;
            slots[idx] = Some(item);
        }
        let mut items: Vec<CompareItem> = slots.into_iter().flatten().collect();
        items.sort_by(|a, b| b.scored.total_score.total_cmp(&a.scored.total_score));
        let summary_markdown = compare_markdown(&profile, self.cfg.privacy, &items);
        Ok(CompareResult {
            profile,
            privacy: self.cfg.privacy,
            items,
            warnings,
            summary_markdown,
        })
    }
}

pub fn compare_markdown(profile: &str, privacy: PrivacyProfile, items: &[CompareItem]) -> String {
    let mut md = format!("# OSS comparison (profile: {profile}, privacy: {privacy:?})\n\n");
    md.push_str(
        "| # | Repository | Score | Stars | Closed issues | Merged PRs | License | Latest | Downloads | Deps | CVEs | Scorecard | Risk flags |\n",
    );
    md.push_str("|---|---|---:|---:|---:|---:|---|---|---:|---:|---:|---:|---|\n");
    let mut ordered: Vec<&CompareItem> = items.iter().collect();
    ordered.sort_by(|a, b| b.scored.total_score.total_cmp(&a.scored.total_score));
    for (i, item) in ordered.into_iter().enumerate() {
        let summary = &item.detail.summary;
        let license = effective_license(summary, item.registry.as_ref())
            .or(summary.license_name.as_deref())
            .unwrap_or("-");
        let latest = summary.latest_release.as_deref().or_else(|| {
            item.registry
                .as_ref()
                .and_then(|r| r.latest_version.as_deref())
        });
        let downloads = item
            .registry
            .as_ref()
            .and_then(|r| r.downloads_total.or(r.downloads_recent))
            .map(compact_count)
            .unwrap_or_else(|| "-".to_owned());
        let deps = item
            .deps
            .as_ref()
            .and_then(|d| d.transitive_deps)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let cves = item
            .deps
            .as_ref()
            .filter(|d| d.advisories_checked || d.vuln_count > 0)
            .map(|d| d.vuln_count.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let scorecard = item
            .deps
            .as_ref()
            .and_then(|d| d.osc_score)
            .map(|s| format!("{s:.1}"))
            .unwrap_or_else(|| "-".to_owned());
        let flags = if item.scored.risk_flags.is_empty() {
            "-".to_owned()
        } else {
            item.scored.risk_flags.join(", ")
        };
        md.push_str(&format!(
            "| {} | {} | {:.1} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            i + 1,
            markdown_cell(&summary.slug),
            item.scored.total_score,
            summary.stars,
            summary
                .closed_issues
                .map_or_else(|| "unknown".into(), |v| v.to_string()),
            summary
                .merged_prs
                .map_or_else(|| "unknown".into(), |v| v.to_string()),
            markdown_cell(license),
            markdown_cell(latest.unwrap_or("-")),
            downloads,
            deps,
            cves,
            scorecard,
            markdown_cell(&flags)
        ));
    }
    md
}
