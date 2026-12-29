use crate::audit::{AuditReport, AuditTarget};
use crate::cache::CacheStats;
use crate::clients::{self, RepoInspect, registries::RegistryInfo};
use crate::config::PrivacyProfile;
use crate::security::{
    scrub_secrets, validate_query, validate_repo_file_path, validate_repo_slug, validate_safe_arg,
};
use crate::verify::{self, VerificationInput, VerifyCheck, VerifyReport, VerifyStatus};
use std::collections::HashSet;
use std::sync::Arc;

use super::{
    DoctorCacheStats, DoctorReport, Engine, EngineError, InspectParams, VerifyParams,
    infer_ecosystem,
};

impl Engine {
    pub async fn inspect(&self, params: InspectParams) -> Result<RepoInspect, EngineError> {
        validate_safe_arg(&params.repo, &self.cfg.policy.dlp)?;
        validate_repo_slug(&params.repo).map_err(|_| {
            EngineError::Invalid(format!("invalid repository slug: {}", params.repo))
        })?;
        if let Some(topic) = &params.topic {
            validate_query(topic, &self.cfg.policy.dlp)?;
        }
        if params.files.len() > 20 {
            return Err(EngineError::Invalid(format!(
                "inspect supports at most 20 files (got {})",
                params.files.len()
            )));
        }
        for file in &params.files {
            validate_repo_file_path(file)?;
            validate_safe_arg(file, &self.cfg.policy.dlp)?;
        }
        if self.cfg.privacy == PrivacyProfile::Offline {
            return Err(EngineError::Offline(
                "inspect requires network access; use a non-offline privacy profile".to_owned(),
            ));
        }
        Ok(clients::github::inspect_repo(
            &self.cfg,
            &params.repo,
            params.topic.as_deref(),
            &params.files,
        )
        .await?)
    }

    pub async fn verify(&self, params: VerifyParams) -> Result<VerifyReport, EngineError> {
        validate_safe_arg(params.target.trim(), &self.cfg.policy.dlp)?;
        if let Some(version) = params.version.as_deref() {
            crate::security::validate_version(version)?;
        }
        let requested_version = params
            .version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let eco_raw = params
            .ecosystem
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("auto");
        validate_safe_arg(eco_raw, &self.cfg.policy.dlp)?;
        let explicit = normalize_verify_ecosystem(eco_raw).ok_or_else(|| {
            EngineError::Invalid(format!(
                "unsupported ecosystem: {eco_raw} (expected github, crates, npm, pypi, rubygems, go, packagist, nuget, hackage, maven, hex, pub, conan, vcpkg, opam, or auto)"
            ))
        })?;

        let explicit = if explicit == VerifyEcosystem::Auto
            && params
                .target
                .trim()
                .split_once('/')
                .is_some_and(|(host, _)| !host.starts_with('@') && host.contains('.'))
        {
            VerifyEcosystem::Go
        } else {
            explicit
        };
        let explicit_package_slash_name = matches!(
            explicit,
            VerifyEcosystem::Packagist | VerifyEcosystem::Go | VerifyEcosystem::Npm
        );
        let kind = if !explicit_package_slash_name && validate_repo_slug(&params.target).is_ok() {
            TargetKind::Repo(params.target.trim().to_owned())
        } else {
            validate_package_name(&params.target)?;
            TargetKind::Package(params.target.trim().to_owned())
        };

        let mut resolved_repo: Option<String> = None;
        if let Some(repo) = &params.repo {
            validate_safe_arg(repo, &self.cfg.policy.dlp)?;
            validate_repo_slug(repo)
                .map_err(|_| EngineError::Invalid(format!("invalid repository slug: {repo}")))?;
            resolved_repo = Some(repo.trim().to_owned());
        }
        let target_slug = match &kind {
            TargetKind::Repo(s) => Some(s.clone()),
            TargetKind::Package(_) => None,
        };
        if resolved_repo.is_none() {
            resolved_repo = target_slug.clone();
        }

        let mut repo_lookup_failed = false;
        let upfront_package_name = match &kind {
            TargetKind::Package(p) => p.clone(),
            TargetKind::Repo(s) => s.rsplit('/').next().unwrap_or(s.as_str()).to_owned(),
        };
        let upfront_parallel =
            !matches!(explicit, VerifyEcosystem::Auto) && resolved_repo.is_some();
        let mut prefetched_registry: Option<RegistryInfo> = None;
        let mut prefetched_deps: Option<clients::depsdev::DepsDevSignal> = None;
        let mut prefetched_package_name: Option<String> = None;
        let mut details = if upfront_parallel {
            let package_for_prefetch =
                validate_safe_arg(&upfront_package_name, &self.cfg.policy.dlp)?;
            let slug = resolved_repo
                .as_deref()
                .expect("upfront parallel verify requires a repository slug")
                .to_owned();
            let deps_eco = verify_deps_ecosystem(explicit, None);
            let github_lookup = clients::github::lookup_repo(&self.cfg, &self.cache, &slug);
            let registry_lookup = async {
                match registry_eco_for_explicit(explicit) {
                    Some(e) => clients::registries::lookup_for_version(
                        &self.cfg,
                        &self.cache,
                        e,
                        &package_for_prefetch,
                        requested_version,
                    )
                    .await
                    .ok(),
                    None => None,
                }
            };
            let deps_lookup = clients::depsdev::signal_for_version(
                &self.cfg,
                &self.cache,
                deps_eco,
                &package_for_prefetch,
                requested_version,
                resolved_repo.as_deref(),
            );
            let (repo_result, registry, dep) =
                tokio::join!(github_lookup, registry_lookup, deps_lookup);
            prefetched_registry = registry;
            prefetched_deps = dep.ok().flatten();
            prefetched_package_name = Some(package_for_prefetch);
            match repo_result {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %scrub_secrets(&e.to_string()), slug = %slug, "github repository lookup failed");
                    repo_lookup_failed = true;
                    None
                }
            }
        } else {
            match &resolved_repo {
                Some(slug) => {
                    match clients::github::lookup_repo(&self.cfg, &self.cache, slug).await {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(error = %scrub_secrets(&e.to_string()), slug = %slug, "github repository lookup failed");
                            repo_lookup_failed = true;
                            None
                        }
                    }
                }
                None => None,
            }
        };

        let inferred = details
            .as_ref()
            .and_then(|d| infer_ecosystem(d.summary.language.as_deref()));
        let package_name = match &kind {
            TargetKind::Package(p) => p.clone(),
            TargetKind::Repo(s) => details
                .as_ref()
                .and_then(|d| d.manifest_package.clone())
                .filter(|n| !n.trim().is_empty())
                .or_else(|| {
                    details
                        .as_ref()
                        .map(|d| d.summary.name.clone())
                        .filter(|n| !n.is_empty())
                })
                .unwrap_or_else(|| s.rsplit('/').next().unwrap_or(s.as_str()).to_owned()),
        };
        let package_name = validate_safe_arg(&package_name, &self.cfg.policy.dlp)?;

        let registry_eco: Option<&'static str> = match explicit {
            VerifyEcosystem::Auto => inferred,
            _ => registry_eco_for_explicit(explicit),
        };
        let needs_probe = matches!(explicit, VerifyEcosystem::Auto)
            && matches!(kind, TargetKind::Package(_))
            && inferred.is_none();
        let defer_deps_for_registry_repo =
            matches!(kind, TargetKind::Package(_)) && resolved_repo.is_none();

        let (registry, eco_label, mut deps) = if needs_probe {
            let probe = |eco| {
                clients::registries::lookup_for_version(
                    &self.cfg,
                    &self.cache,
                    eco,
                    &package_name,
                    requested_version,
                )
            };
            let (cr, nm, py, rb, ha, hx, pb) = tokio::join!(
                probe("crates"),
                probe("npm"),
                probe("pypi"),
                probe("rubygems"),
                probe("hackage"),
                probe("hex"),
                probe("pub"),
            );
            let results = [cr, nm, py, rb, ha, hx, pb];
            let all_missing = results
                .iter()
                .all(|r| r.as_ref().is_ok_and(|r| r.fetch_attempted && !r.exists));
            let mut found = results.into_iter().flatten();
            let reg = if all_missing {
                found.next()
            } else {
                found.find(|r| r.exists)
            };
            let label = reg
                .as_ref()
                .filter(|r| r.exists)
                .map_or_else(|| "unknown".to_owned(), |r| r.ecosystem.clone());
            let dep = if defer_deps_for_registry_repo {
                None
            } else {
                clients::depsdev::signal_for_version(
                    &self.cfg,
                    &self.cache,
                    &label,
                    &package_name,
                    requested_version,
                    resolved_repo.as_deref(),
                )
                .await
                .ok()
                .flatten()
            };
            (reg, label, dep)
        } else {
            let deps_eco: &str = verify_deps_ecosystem(explicit, inferred);
            let registry_fut = async {
                match registry_eco {
                    Some(e) => clients::registries::lookup_for_version(
                        &self.cfg,
                        &self.cache,
                        e,
                        &package_name,
                        requested_version,
                    )
                    .await
                    .ok(),
                    None => None,
                }
            };
            let deps_fut = async {
                if defer_deps_for_registry_repo {
                    None
                } else {
                    clients::depsdev::signal_for_version(
                        &self.cfg,
                        &self.cache,
                        deps_eco,
                        &package_name,
                        requested_version,
                        resolved_repo.as_deref(),
                    )
                    .await
                    .ok()
                    .flatten()
                }
            };
            let (reg, dep) = if prefetched_package_name.as_deref() == Some(package_name.as_str()) {
                (prefetched_registry.take(), prefetched_deps.take())
            } else {
                tokio::join!(registry_fut, deps_fut)
            };
            let label = if deps_eco == "auto" {
                if resolved_repo.is_some() {
                    "github"
                } else {
                    "unknown"
                }
            } else {
                deps_eco
            }
            .to_owned();
            (reg, label, dep)
        };

        if defer_deps_for_registry_repo {
            if let Some(slug) = registry
                .as_ref()
                .and_then(|r| r.repo_url.as_deref())
                .and_then(clients::github_repo_slug)
            {
                resolved_repo = Some(slug.clone());
                details = match clients::github::lookup_repo(&self.cfg, &self.cache, &slug).await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %scrub_secrets(&e.to_string()), slug = %slug, "github repository lookup failed");
                        repo_lookup_failed = true;
                        None
                    }
                };
            }
            deps = clients::depsdev::signal_for_version(
                &self.cfg,
                &self.cache,
                &eco_label,
                &package_name,
                requested_version,
                resolved_repo.as_deref(),
            )
            .await
            .ok()
            .flatten();
        }

        Ok(verify::evaluate_verification(VerificationInput {
            target: params.target.trim(),
            ecosystem: &eco_label,
            resolved_repo: resolved_repo.as_deref(),
            repo: details.as_ref().map(|d| &d.summary),
            detail: details.as_ref(),
            registry: registry
                .as_ref()
                .filter(|r| !(r.ecosystem == "nuget" && r.exists && r.latest_version.is_none())),
            deps: deps.as_ref(),
            offline: self.cfg.privacy == PrivacyProfile::Offline,
            repo_lookup_failed,
            policy: &self.cfg.policy,
        }))
    }

    pub async fn audit(
        &self,
        source: String,
        targets: Vec<AuditTarget>,
    ) -> Result<AuditReport, EngineError> {
        self.audit_with_truncated_count(source, targets, 0).await
    }

    pub async fn audit_with_truncated_count(
        &self,
        source: String,
        targets: Vec<AuditTarget>,
        truncated_count: usize,
    ) -> Result<AuditReport, EngineError> {
        if targets.len() > 200 {
            return Err(EngineError::Invalid(format!(
                "audit supports at most 200 packages (got {})",
                targets.len()
            )));
        }
        let mut validated = Vec::with_capacity(targets.len());
        for target in targets {
            let ecosystem = validate_safe_arg(target.ecosystem.trim(), &self.cfg.policy.dlp)?;
            let package = validate_safe_arg(target.package.trim(), &self.cfg.policy.dlp)?;
            let version = target
                .version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| crate::security::validate_version(v).map(|()| v.to_owned()))
                .transpose()?;
            validated.push(AuditTarget {
                ecosystem,
                package,
                version,
            });
        }

        const AUDIT_CONCURRENCY: usize = 12;

        if self.cfg.privacy != PrivacyProfile::Offline {
            let registry_semaphore = Arc::new(tokio::sync::Semaphore::new(AUDIT_CONCURRENCY));
            let mut registry_set = tokio::task::JoinSet::new();
            for target in &validated {
                if validate_package_name(&target.package).is_err() {
                    continue;
                }
                let cfg = self.cfg.clone();
                let cache = Arc::clone(&self.cache);
                let ecosystem = target.ecosystem.clone();
                let package = target.package.clone();
                let version = target.version.clone();
                let registry_semaphore = Arc::clone(&registry_semaphore);
                registry_set.spawn(async move {
                    let _permit = registry_semaphore
                        .acquire_owned()
                        .await
                        .expect("audit registry semaphore closed");
                    clients::registries::lookup_for_version(
                        &cfg,
                        &cache,
                        &ecosystem,
                        &package,
                        version.as_deref(),
                    )
                    .await
                    .ok()
                    .and_then(|info| info.repo_url.as_deref().and_then(clients::github_repo_slug))
                });
            }
            let mut slugs = Vec::new();
            let mut seen_slugs = HashSet::new();
            while let Some(joined) = registry_set.join_next().await {
                if let Ok(Some(slug)) = joined
                    && seen_slugs.insert(slug.to_lowercase())
                {
                    slugs.push(slug);
                }
            }
            let uncached_slugs: Vec<String> = slugs
                .into_iter()
                .filter(|slug| {
                    self.cache
                        .get_fresh(&format!("repo:{slug}"))
                        .ok()
                        .flatten()
                        .is_none()
                })
                .collect();
            if !uncached_slugs.is_empty()
                && clients::github::github_token().is_some()
                && let Err(e) =
                    clients::github::batch_compare_repos(&self.cfg, &self.cache, &uncached_slugs)
                        .await
            {
                tracing::warn!(error = %scrub_secrets(&e.to_string()), "github audit prefetch failed");
            }
        }

        let mut slots: Vec<Option<VerifyReport>> = (0..validated.len()).map(|_| None).collect();
        let semaphore = Arc::new(tokio::sync::Semaphore::new(AUDIT_CONCURRENCY));
        let mut set = tokio::task::JoinSet::new();
        for (idx, target) in validated.into_iter().enumerate() {
            let engine = Engine::with_cache(self.cfg.clone(), Arc::clone(&self.cache));
            let semaphore = Arc::clone(&semaphore);
            set.spawn(async move {
                let _permit = semaphore
                    .acquire_owned()
                    .await
                    .expect("audit semaphore closed");
                let result = engine
                    .verify(VerifyParams {
                        target: target.package.clone(),
                        ecosystem: Some(target.ecosystem.clone()),
                        repo: None,
                        version: target.version,
                    })
                    .await;
                let report = result.unwrap_or_else(|error| {
                    let detail = clients::clean(&error.to_string(), 512).0;
                    VerifyReport {
                        target: clients::clean(&target.package, 128).0,
                        ecosystem: clients::clean(&target.ecosystem, 64).0,
                        resolved_repo: None,
                        status: VerifyStatus::Fail,
                        checks: vec![VerifyCheck {
                            name: "validation".into(),
                            status: VerifyStatus::Fail,
                            detail: detail.clone(),
                        }],
                        risk_flags: vec!["target_invalid".into()],
                        summary: format!("Target verification failed: {detail}"),
                    }
                });
                (idx, report)
            });
        }
        while let Some(joined) = set.join_next().await {
            let (idx, result) = joined.map_err(|e| {
                EngineError::Invalid(format!("audit verification task failed: {e}"))
            })?;
            slots[idx] = Some(result);
        }
        let results: Vec<VerifyReport> = slots.into_iter().flatten().collect();
        let passed = results
            .iter()
            .filter(|r| r.status == VerifyStatus::Pass)
            .count();
        let warned = results
            .iter()
            .filter(|r| r.status == VerifyStatus::Warn)
            .count();
        let failed = results
            .iter()
            .filter(|r| r.status == VerifyStatus::Fail)
            .count();
        Ok(AuditReport {
            source,
            total: results.len(),
            passed,
            warned,
            failed,
            results,
            truncated_count,
        })
    }

    pub async fn doctor(&self) -> DoctorReport {
        let token_present = tokio::task::spawn_blocking(github_token_present)
            .await
            .unwrap_or(false);
        let CacheStats {
            entries,
            fresh_entries,
        } = self.cache.stats().unwrap_or(CacheStats {
            entries: 0,
            fresh_entries: 0,
        });
        let search_url_configured = self.cfg.search_url.is_some();
        let (search_url_ready, crawl_url_ready) = tokio::join!(
            clients::rustxng::check_ready(&self.cfg),
            clients::rustcrawl::check_ready(&self.cfg),
        );
        DoctorReport {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            github_token_present: token_present,
            privacy: self.cfg.privacy,
            cache_stats: DoctorCacheStats {
                entries,
                fresh_entries,
            },
            search_url_configured,
            search_url_ready,
            crawl_url_configured: self.cfg.crawl_url.is_some(),
            crawl_url_ready,
            kernel_backend: crate::kernels::active_backend().to_owned(),
        }
    }
}

fn registry_eco_for_explicit(explicit: VerifyEcosystem) -> Option<&'static str> {
    match explicit {
        VerifyEcosystem::Github => None,
        VerifyEcosystem::Crates => Some("crates"),
        VerifyEcosystem::Npm => Some("npm"),
        VerifyEcosystem::Pypi => Some("pypi"),
        VerifyEcosystem::Rubygems => Some("rubygems"),
        VerifyEcosystem::Go => Some("go"),
        VerifyEcosystem::Packagist => Some("packagist"),
        VerifyEcosystem::Nuget => Some("nuget"),
        VerifyEcosystem::Hackage => Some("hackage"),
        VerifyEcosystem::Maven => Some("maven"),
        VerifyEcosystem::Hex => Some("hex"),
        VerifyEcosystem::Pub => Some("pub"),
        VerifyEcosystem::Conan => Some("conan"),
        VerifyEcosystem::Vcpkg => Some("vcpkg"),
        VerifyEcosystem::Opam => Some("opam"),
        VerifyEcosystem::Auto => None,
    }
}

fn verify_deps_ecosystem(
    explicit: VerifyEcosystem,
    inferred: Option<&'static str>,
) -> &'static str {
    registry_eco_for_explicit(explicit).unwrap_or_else(|| {
        if explicit == VerifyEcosystem::Github {
            "github"
        } else {
            inferred.unwrap_or("auto")
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyEcosystem {
    Github,
    Crates,
    Npm,
    Pypi,
    Rubygems,
    Go,
    Packagist,
    Nuget,
    Hackage,
    Maven,
    Hex,
    Pub,
    Conan,
    Vcpkg,
    Opam,
    Auto,
}

fn normalize_verify_ecosystem(raw: &str) -> Option<VerifyEcosystem> {
    match raw.to_ascii_lowercase().as_str() {
        "github" => Some(VerifyEcosystem::Github),
        "crates" | "cargo" | "rust" => Some(VerifyEcosystem::Crates),
        "npm" | "node" | "javascript" | "js" => Some(VerifyEcosystem::Npm),
        "pypi" | "python" | "pip" => Some(VerifyEcosystem::Pypi),
        "rubygems" | "ruby" | "gem" => Some(VerifyEcosystem::Rubygems),
        "go" | "golang" => Some(VerifyEcosystem::Go),
        "packagist" | "php" | "composer" => Some(VerifyEcosystem::Packagist),
        "nuget" | "dotnet" | "csharp" => Some(VerifyEcosystem::Nuget),
        "hackage" | "haskell" | "cabal" | "stack" => Some(VerifyEcosystem::Hackage),
        "maven" | "java" | "kotlin" | "scala" => Some(VerifyEcosystem::Maven),
        "hex" | "elixir" | "erlang" | "mix" => Some(VerifyEcosystem::Hex),
        "pub" | "dart" | "flutter" => Some(VerifyEcosystem::Pub),
        "conan" | "c" | "cpp" | "c++" => Some(VerifyEcosystem::Conan),
        "vcpkg" => Some(VerifyEcosystem::Vcpkg),
        "opam" | "ocaml" => Some(VerifyEcosystem::Opam),
        "auto" | "" => Some(VerifyEcosystem::Auto),
        _ => None,
    }
}

enum TargetKind {
    Repo(String),
    Package(String),
}

fn validate_package_name(target: &str) -> Result<(), EngineError> {
    let t = target.trim();
    let safe = !t.is_empty()
        && t.len() <= 128
        && !t
            .split('/')
            .any(|segment| matches!(segment, "" | "." | ".."))
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '@' | '/' | ':'));
    if safe {
        Ok(())
    } else {
        Err(EngineError::Invalid(
            "target is neither a valid owner/repo slug nor a safe package name".to_owned(),
        ))
    }
}

fn github_token_present() -> bool {
    clients::github::github_token().is_some()
}
