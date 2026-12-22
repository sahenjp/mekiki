use crate::clients::{RepoSummary, hn::HnMention, rustxng::SearchHit};
use crate::config::{PrivacyProfile, RuntimeConfig};
use crate::engine::{
    AlternativesParams, AlternativesResult, CompareParams, DiscoverParams, Engine, EngineError,
    InspectParams, VerifyParams,
};
use crate::hook::{
    BlockedPackage, HookDecision, HookPackage, evaluate_hook_reports,
    extract_install_plan_with_policy, format_block_message, format_claude_code_deny,
    parse_hook_stdin,
};
use crate::mcp::http::{DaemonState, build_router, load_or_create_token, token_file_path};
use crate::scoring::ScoredCandidate;
use crate::security::{scrub_secrets, validate_repo_slug};
use crate::verify::{VerifyReport, VerifyStatus};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "mekiki",
    version,
    about = "Read-only OSS discovery, comparison, inspection, and verification"
)]
pub struct Cli {
    #[arg(long, global = true, value_parser = parse_privacy)]
    pub privacy: Option<PrivacyProfile>,
    #[arg(long, global = true)]
    pub policy: Option<String>,
    #[arg(long = "search-url", global = true)]
    pub search_url: Option<String>,
    #[arg(
        long = "ca-bundle",
        global = true,
        env = "MEKIKI_CA_BUNDLE",
        value_name = "PATH"
    )]
    pub ca_bundle: Option<std::ffi::OsString>,
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the MCP server over stdio
    Mcp,
    /// Run the hardened localhost HTTP daemon
    Serve {
        #[arg(long, default_value_t = 18790)]
        port: u16,
        #[arg(long, default_value_t = 1800)]
        idle_timeout: u64,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
    },
    /// Discover OSS candidates for a query
    Discover {
        #[arg(value_name = "QUERY")]
        query_pos: Option<String>,
        #[arg(long, value_name = "Q")]
        query: Option<String>,
        #[arg(long)]
        language: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Find open-source alternatives to a target repository or package
    Alternatives {
        #[arg(value_name = "TARGET")]
        target_pos: Option<String>,
        #[arg(long, value_name = "TARGET")]
        target: Option<String>,
        #[arg(long)]
        language: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, default_value_t = 8)]
        limit: usize,
    },
    /// Compare repositories side by side
    Compare {
        #[arg(long = "repo")]
        repos_flag: Vec<String>,
        #[arg(value_name = "REPO")]
        repos_pos: Vec<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, value_name = "PATH")]
        html: Option<String>,
    },
    /// Compare repositories and write an HTML report
    Report {
        #[arg(long = "repo")]
        repos_flag: Vec<String>,
        #[arg(value_name = "REPO")]
        repos_pos: Vec<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, default_value = "report.html")]
        out: String,
    },
    /// Inspect a single repository without cloning
    Inspect {
        #[arg(value_name = "REPO")]
        repo_pos: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        topic: Option<String>,
        #[arg(long = "file")]
        files: Vec<String>,
    },
    /// Verify a package or repository against slopsquatting
    Verify {
        #[arg(value_name = "TARGET")]
        target_pos: Option<String>,
        #[arg(long)]
        ecosystem: Option<String>,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        repo: Option<String>,
    },
    /// Audit dependencies listed in a manifest file
    Audit {
        #[arg(value_name = "PATH")]
        path: PathBuf,
        #[arg(long, value_name = "PATH")]
        sarif: Option<PathBuf>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Scan a local AI agent skill file or directory for prompt injection and supply-chain risks
    ScanSkill {
        #[arg(value_name = "PATH")]
        path: PathBuf,
        #[arg(long, value_name = "PATH")]
        sarif: Option<PathBuf>,
        #[arg(long, default_value = "high", value_parser = ["low", "medium", "high", "critical"])]
        fail_on: String,
        #[arg(long, value_name = "SHA256")]
        verify_sha256: Option<String>,
    },
    /// Pre-install firewall hook for agent shell commands
    Hook {
        #[arg(long)]
        command: Option<String>,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        fail_closed: bool,
        #[arg(long, default_value = "text", value_parser = ["text","claude-code","codex","cursor","gemini-cli","gemini"])]
        format: String,
    },
    /// Print ready-to-paste MCP setup snippets for supported clients
    Setup {
        #[arg(long, default_value = "all")]
        client: String,
        #[arg(long)]
        hook: bool,
    },
    /// Manage the local cache
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Check for or apply a verified self-update
    Update {
        #[arg(long)]
        check: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Run environment and connectivity diagnostics
    Doctor,
}

#[derive(Subcommand)]
pub enum CacheAction {
    Stats,
    Clear,
}

fn parse_privacy(raw: &str) -> Result<PrivacyProfile, String> {
    match raw.to_ascii_lowercase().replace(['_', '-'], "").as_str() {
        "strict" => Ok(PrivacyProfile::Strict),
        "selfhosted" => Ok(PrivacyProfile::SelfHosted),
        "standard" => Ok(PrivacyProfile::Standard),
        "offline" => Ok(PrivacyProfile::Offline),
        _ => Err(format!(
            "invalid privacy profile: {raw} (expected strict, self-hosted, standard, or offline)"
        )),
    }
}

pub async fn run() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let json = cli.json;
    let cfg = match build_config(&cli) {
        Ok(c) => c,
        Err(e) => return fail(&e.to_string()),
    };
    let engine = match Engine::new(cfg) {
        Ok(e) => e,
        Err(e) => return fail(&scrub_secrets(&e.to_string())),
    };

    match cli.command {
        Command::Mcp => {
            crate::mcp::stdio::run_stdio(engine).await;
            ExitCode::SUCCESS
        }
        Command::Serve {
            port,
            idle_timeout,
            host,
        } => serve(engine, port, idle_timeout, &host).await,
        Command::Discover {
            query_pos,
            query,
            language,
            profile,
            limit,
        } => {
            let Some(q) = query.or(query_pos) else {
                return fail("discover requires a query (positional or --query)");
            };
            let params = DiscoverParams {
                query: q,
                language,
                profile,
                limit: Some(limit),
            };
            finish(engine.discover(params).await, json, |r| {
                let mut out = format!(
                    "Query: {:?} (profile: {}, privacy: {:?})\n",
                    r.query, r.profile, r.privacy
                );
                if r.candidates.is_empty() {
                    out.push_str(
                        "No candidates found.\n\
                         hint: offline mode only reads the local cache; run once online to warm it, then retry.\n\
                         hint: online with zero hits means the query was too narrow; try broader terms or drop --language.\n",
                    );
                }
                append_candidates(&mut out, &r.candidates);
                append_mentions(&mut out, &r.hn_mentions, &r.web_hits);
                for w in &r.warnings {
                    out.push_str(&format!("warning: {w}\n"));
                }
                out
            })
        }
        Command::Alternatives {
            target_pos,
            target,
            language,
            profile,
            limit,
        } => {
            let Some(t) = target.or(target_pos) else {
                return fail("alternatives requires a target (positional or --target)");
            };
            let params = AlternativesParams {
                target: t,
                language,
                profile,
                limit: Some(limit),
            };
            finish(engine.alternatives(params).await, json, render_alternatives)
        }
        Command::Compare {
            repos_flag,
            repos_pos,
            profile,
            html,
        } => {
            let mut repos = repos_flag;
            repos.extend(repos_pos);
            let params = CompareParams { repos, profile };
            let result = engine.compare(params).await;
            let html_path = match (&result, &html) {
                (Ok(r), Some(path)) => {
                    match crate::report::write_compare_html(r, std::path::Path::new(path)) {
                        Ok(()) => Some(path.clone()),
                        Err(e) => {
                            return fail(&format!(
                                "failed to write HTML report to {path}: {}",
                                scrub_secrets(&e.to_string())
                            ));
                        }
                    }
                }
                _ => None,
            };
            if json && let Some(path) = &html_path {
                eprintln!("Wrote HTML comparison report to {path}");
            }
            finish(result, json, |r| {
                let mut out = r.summary_markdown.clone();
                if let Some(path) = &html_path {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str(&format!("Wrote HTML comparison report to {path}\n"));
                }
                out
            })
        }
        Command::Report {
            repos_flag,
            repos_pos,
            profile,
            out,
        } => {
            let mut repos = repos_flag;
            repos.extend(repos_pos);
            let params = CompareParams { repos, profile };
            match engine.compare(params).await {
                Ok(r) => match crate::report::write_compare_html(&r, std::path::Path::new(&out)) {
                    Ok(()) => {
                        if json {
                            eprintln!("Wrote HTML comparison report to {out}");
                            let mut payload = serde_json::to_value(&r).unwrap_or_default();
                            if let Some(obj) = payload.as_object_mut() {
                                obj.insert(
                                    "report_path".to_owned(),
                                    serde_json::Value::String(out.clone()),
                                );
                            }
                            match serde_json::to_string_pretty(&payload) {
                                Ok(text) => println!("{text}"),
                                Err(e) => return fail(&e.to_string()),
                            }
                        } else {
                            println!("Wrote HTML comparison report to {out}");
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(&format!(
                        "failed to write HTML report to {out}: {}",
                        scrub_secrets(&e.to_string())
                    )),
                },
                Err(e) => fail(&scrub_secrets(&e.to_string())),
            }
        }
        Command::Inspect {
            repo_pos,
            repo,
            topic,
            files,
        } => {
            let Some(r) = repo.or(repo_pos) else {
                return fail("inspect requires a repository slug (positional or --repo)");
            };
            let params = InspectParams {
                repo: r,
                topic,
                files,
            };
            finish(engine.inspect(params).await, json, |r| {
                let mut out = format!("Repository: {}\n", r.slug);
                let hook_tag = if r.install_hook_present {
                    "[WARN]"
                } else {
                    "[PASS]"
                };
                out.push_str(&format!(
                    "{hook_tag} Install hooks: {}\n",
                    if r.install_hook_present {
                        "detected"
                    } else {
                        "none detected"
                    }
                ));
                let inj_tag = if r.prompt_injection_suspected {
                    "[WARN]"
                } else {
                    "[PASS]"
                };
                out.push_str(&format!(
                    "{inj_tag} Prompt injection: {}\n",
                    if r.prompt_injection_suspected {
                        "suspected"
                    } else {
                        "not suspected"
                    }
                ));
                out.push_str(&format!("Tree entries: {}\n", r.tree.len()));
                out.push_str(&format!(
                    "Manifests: {}\n",
                    if r.manifests.is_empty() {
                        "-".to_owned()
                    } else {
                        r.manifests.join(", ")
                    }
                ));
                if !r.unexpected_binaries.is_empty() {
                    let mut suffix = String::new();
                    if r.unexpected_binaries_omitted > 0 {
                        suffix.push_str(&format!(
                            ", +{} more omitted",
                            r.unexpected_binaries_omitted
                        ));
                    }
                    if r.tree_truncated {
                        suffix.push_str("; tree truncated, additional files may be omitted");
                    }
                    out.push_str(&format!(
                        "[WARN] Unexpected binaries: {}{suffix}\n",
                        r.unexpected_binaries.join(", ")
                    ));
                } else if r.tree_truncated {
                    out.push_str("[WARN] Tree truncated: additional files may be omitted\n");
                }
                if !r.skill_files.is_empty() {
                    out.push_str(&format!(
                        "Agent skill files: {}\n",
                        r.skill_files.join(", ")
                    ));
                }
                if let Some(scan) = &r.skill_scan {
                    out.push_str(&format!(
                        "Skill scan: {} (risk {}/100, {} finding(s))\n",
                        scan.verdict.label(),
                        scan.risk_score,
                        scan.findings.len()
                    ));
                }
                if !r.releases.is_empty() {
                    out.push_str("Releases:\n");
                    for rel in r.releases.iter().take(3) {
                        out.push_str(&format!(
                            "- {} ({})\n",
                            rel.tag,
                            short_date(rel.published_at.as_deref())
                        ));
                    }
                }
                out.push_str(&format!("Files fetched: {}\n", r.files.len()));
                for (path, content) in &r.files {
                    out.push_str(&format!("\n--- {path} ---\n{content}\n"));
                }
                out.push_str(&format!("Issues: {}\n", r.issues.len()));
                for i in &r.issues {
                    out.push_str(&format!("- #{} [{}] {}\n", i.number, i.state, i.title));
                }
                out
            })
        }
        Command::Verify {
            target_pos,
            ecosystem,
            package,
            repo,
        } => {
            let Some((target, repo_param)) = resolve_verify_args(target_pos, package, repo) else {
                return fail("verify requires a target, --package, or --repo");
            };
            let params = VerifyParams {
                target,
                ecosystem,
                repo: repo_param,
                version: None,
            };
            finish(engine.verify(params).await, json, |r| {
                let mut out = format!("{}\n", r.summary);
                if let Some(repo) = &r.resolved_repo {
                    out.push_str(&format!("Resolved repo: {repo}\n"));
                }
                for c in &r.checks {
                    let tag = match c.status {
                        VerifyStatus::Pass => "[PASS]",
                        VerifyStatus::Warn => "[WARN]",
                        VerifyStatus::Fail => "[FAIL]",
                    };
                    out.push_str(&format!("  {tag} {} - {}\n", c.name, c.detail));
                }
                if !r.risk_flags.is_empty() {
                    out.push_str(&format!("Risk flags: {}\n", r.risk_flags.join(", ")));
                }
                out
            })
        }
        Command::Hook {
            command,
            strict,
            fail_closed,
            format,
        } => {
            let raw = match command {
                Some(c) => c,
                None => match read_hook_stdin() {
                    Ok(c) => c,
                    Err(e) => return hook_input_error(&e, fail_closed, &format),
                },
            };
            let command = match parse_hook_stdin(&raw) {
                Ok(Some(c)) => c,
                Ok(None) => return hook_allow(&format),
                Err(e) => return hook_input_error(&e, fail_closed, &format),
            };
            let mut plan = extract_install_plan_with_policy(&command, &engine.cfg.policy.hook);
            let mut seen: std::collections::BTreeSet<_> = plan
                .targets
                .iter()
                .filter(|t| t.ecosystem == "pypi")
                .map(|t| t.package.to_ascii_lowercase())
                .collect();
            let mut manifest_errors = Vec::new();
            let mut manifest_visited = std::collections::BTreeSet::new();
            let mut manifest_loaded = LoadedHookRequirements::default();
            for manifest in &plan.manifest_files {
                collect_hook_requirements(
                    std::path::Path::new(&manifest.path),
                    0,
                    &mut manifest_visited,
                    &mut manifest_loaded,
                    &mut manifest_errors,
                );
            }
            plan.targets.extend(
                manifest_loaded
                    .targets
                    .into_iter()
                    .filter(|t| seen.insert(t.package.to_ascii_lowercase())),
            );
            plan.policy_blocks.extend(manifest_loaded.policy_blocks);
            for err in manifest_errors {
                if fail_closed {
                    return hook_input_error(&err, true, &format);
                }
                eprintln!("warning: {err}");
            }
            if plan.targets.is_empty() && plan.policy_blocks.is_empty() {
                return hook_allow(&format);
            }
            let reports = match verify_hook_packages(&engine, plan.targets).await {
                Ok(r) => r,
                Err(e) => {
                    return hook_input_error(&scrub_secrets(&e.to_string()), fail_closed, &format);
                }
            };
            let mut decision = evaluate_hook_reports(reports, strict, fail_closed);
            decision.blocked.extend(plan.policy_blocks);
            decision.allowed = decision.blocked.is_empty();
            emit_hook_decision(&decision, &format, json)
        }
        Command::Audit { path, sarif, limit } => {
            let metadata = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    return fail(&format!(
                        "failed to read manifest {}: {}",
                        path.display(),
                        scrub_secrets(&e.to_string())
                    ));
                }
            };
            let max_bytes = audit_file_size_limit(&path);
            if metadata.len() > max_bytes as u64 {
                return fail(&format!("manifest exceeds {} KiB limit", max_bytes / 1024));
            }
            let content = match std::fs::read_to_string(&path) {
                Ok(c) if c.len() <= max_bytes => c,
                Ok(_) => {
                    return fail(&format!("manifest exceeds {} KiB limit", max_bytes / 1024));
                }
                Err(e) => {
                    return fail(&format!(
                        "failed to read manifest {}: {}",
                        path.display(),
                        scrub_secrets(&e.to_string())
                    ));
                }
            };
            let source = path.display().to_string();
            let parsed = match crate::audit::parse_manifest_counted(
                &source,
                &content,
                limit.clamp(1, 200),
            ) {
                Ok(t) => t,
                Err(e) => return fail(&e),
            };
            let truncated_count = parsed.truncated_count;
            match engine
                .audit_with_truncated_count(source, parsed.targets, truncated_count)
                .await
            {
                Ok(report) => {
                    if let Some(sarif_path) = sarif
                        && let Err(e) =
                            std::fs::write(&sarif_path, crate::audit::render_audit_sarif(&report))
                    {
                        return fail(&format!(
                            "failed to write SARIF report {}: {}",
                            sarif_path.display(),
                            scrub_secrets(&e.to_string())
                        ));
                    }
                    if json {
                        match serde_json::to_string_pretty(&report) {
                            Ok(text) => println!("{text}"),
                            Err(e) => return fail(&e.to_string()),
                        }
                    } else {
                        print!("{}", crate::audit::render_audit_markdown(&report));
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&scrub_secrets(&e.to_string())),
            }
        }
        Command::ScanSkill {
            path,
            sarif,
            fail_on,
            verify_sha256,
        } => {
            let report = match crate::skill_scan::scan_skill_path(&path) {
                Ok(r) => r,
                Err(e) => return fail(&scrub_secrets(&e)),
            };
            if let Some(sarif_path) = sarif {
                if let Err(e) = std::fs::write(
                    &sarif_path,
                    crate::skill_scan::render_skill_scan_sarif(&report),
                ) {
                    return fail(&format!(
                        "failed to write SARIF report {}: {}",
                        sarif_path.display(),
                        scrub_secrets(&e.to_string())
                    ));
                }
                if json {
                    eprintln!("Wrote SARIF skill scan report to {}", sarif_path.display());
                }
            }
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => println!("{text}"),
                    Err(e) => return fail(&e.to_string()),
                }
            } else {
                print!("{}", crate::skill_scan::render_skill_scan_markdown(&report));
            }
            let threshold = match fail_on.as_str() {
                "low" => crate::security::PromptSeverity::Low,
                "medium" => crate::security::PromptSeverity::Medium,
                "critical" => crate::security::PromptSeverity::Critical,
                _ => crate::security::PromptSeverity::High,
            };
            let sha_mismatch = verify_sha256
                .as_deref()
                .is_some_and(|expected| !expected.trim().eq_ignore_ascii_case(&report.sha256));
            if sha_mismatch {
                eprintln!(
                    "error: sha256 mismatch (expected {}, got {})",
                    verify_sha256.unwrap_or_default().trim(),
                    report.sha256
                );
                return ExitCode::from(2);
            }
            if report.findings.iter().any(|f| f.severity >= threshold) {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Command::Setup { client, hook } => match setup_snippets(&client, hook) {
            Ok(snippets) => {
                if json {
                    let map: serde_json::Map<String, serde_json::Value> = snippets
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), serde_json::Value::String(v)))
                        .collect();
                    match serde_json::to_string_pretty(&serde_json::Value::Object(map)) {
                        Ok(text) => println!("{text}"),
                        Err(e) => return fail(&e.to_string()),
                    }
                } else {
                    for (name, snippet) in &snippets {
                        println!("=== {name} ===\n{snippet}\n");
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        Command::Cache { action } => match action {
            CacheAction::Stats => match engine.cache.stats() {
                Ok(s) => {
                    if json {
                        match serde_json::to_string_pretty(&serde_json::json!({
                            "entries": s.entries,
                            "fresh_entries": s.fresh_entries
                        })) {
                            Ok(text) => println!("{text}"),
                            Err(e) => return fail(&e.to_string()),
                        }
                    } else {
                        println!("entries: {}\nfresh: {}", s.entries, s.fresh_entries);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e.to_string()),
            },
            CacheAction::Clear => match engine.cache.clear() {
                Ok(()) => {
                    if json {
                        println!("{{\"cleared\":true}}");
                    } else {
                        println!("cache cleared");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e.to_string()),
            },
        },
        Command::Update { check, yes } => {
            match crate::update::check_latest_release(&engine.cfg).await {
                Ok(release) => {
                    let should_apply = yes && !check && release.update_available;
                    if should_apply {
                        match crate::update::apply_update(&engine.cfg, &release).await {
                            Ok(path) => {
                                if json {
                                    let mut payload =
                                        serde_json::to_value(&release).unwrap_or_default();
                                    if let Some(obj) = payload.as_object_mut() {
                                        obj.insert(
                                            "updated_path".to_owned(),
                                            serde_json::Value::String(path.display().to_string()),
                                        );
                                    }
                                    match serde_json::to_string_pretty(&payload) {
                                        Ok(text) => println!("{text}"),
                                        Err(e) => return fail(&e.to_string()),
                                    }
                                } else {
                                    println!(
                                        "updated mekiki {} -> {} at {}",
                                        release.current_version,
                                        release.latest_version,
                                        path.display()
                                    );
                                }
                                ExitCode::SUCCESS
                            }
                            Err(e) => fail(&scrub_secrets(&e)),
                        }
                    } else {
                        if json {
                            match serde_json::to_string_pretty(&release) {
                                Ok(text) => println!("{text}"),
                                Err(e) => return fail(&e.to_string()),
                            }
                        } else {
                            println!("current version: {}", release.current_version);
                            println!(
                                "latest version: {} ({})",
                                release.latest_version, release.tag_name
                            );
                            if release.update_available {
                                println!("update available: {}", release.html_url);
                                println!("run `mekiki update --yes` to verify and apply it");
                            } else {
                                println!("mekiki is up to date");
                            }
                        }
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => fail(&scrub_secrets(&e)),
            }
        }
        Command::Doctor => {
            let report = engine.doctor().await;
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => return fail(&e.to_string()),
                }
            } else {
                println!("version: {}", report.version);
                println!("privacy: {:?}", report.privacy);
                println!("github token present: {}", report.github_token_present);
                println!(
                    "cache entries: {} (fresh: {})",
                    report.cache_stats.entries, report.cache_stats.fresh_entries
                );
                println!("search url configured: {}", report.search_url_configured);
                match report.search_url_ready {
                    Some(ready) => println!("search url ready: {ready}"),
                    None => println!("search url ready: n/a"),
                }
            }
            ExitCode::SUCCESS
        }
    }
}

fn audit_file_size_limit(path: &std::path::Path) -> usize {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        name.as_str(),
        "cargo.lock" | "package-lock.json" | "requirements.txt"
    ) {
        2 * 1024 * 1024
    } else {
        256 * 1024
    }
}

fn read_hook_stdin() -> Result<String, String> {
    use std::io::Read as _;

    let mut input = String::new();
    std::io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_string(&mut input)
        .map_err(|e| format!("failed to read hook stdin: {e}"))?;
    if input.len() > 1024 * 1024 {
        return Err("hook stdin exceeds 1 MiB limit".to_owned());
    }
    Ok(input)
}

#[derive(Default)]
struct LoadedHookRequirements {
    targets: Vec<HookPackage>,
    policy_blocks: Vec<BlockedPackage>,
}

fn requirements_option_arg<'a>(line: &'a str, flags: &[&str]) -> Option<&'a str> {
    for flag in flags {
        if let Some(rest) = line.strip_prefix(flag) {
            if let Some(after_eq) = rest.strip_prefix('=') {
                let val = after_eq.trim();
                return (!val.is_empty()).then_some(val);
            }
            if rest.chars().next().is_some_and(char::is_whitespace) {
                let val = rest.trim();
                return (!val.is_empty()).then_some(val);
            }
        }
    }
    None
}

fn is_remote_req_source(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.contains("://")
        || lower.starts_with("git+")
        || lower.starts_with("hg+")
        || lower.starts_with("svn+")
        || lower.starts_with("bzr+")
        || lower.starts_with("file:")
}

fn read_requirements_checked(path: &std::path::Path) -> Result<Option<String>, String> {
    use std::io::Read;

    let read_error = |e: std::io::Error| {
        format!(
            "failed to read requirements: {}",
            scrub_secrets(&e.to_string())
        )
    };
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(read_error(e)),
    };
    if !metadata.is_file() {
        return Err("requirements must be a regular file, not a symlink or directory".into());
    }
    let limit = audit_file_size_limit(std::path::Path::new("requirements.txt")) as u64;
    let too_large = "requirements file exceeds 2 MiB limit";
    if metadata.len() > limit {
        return Err(too_large.into());
    }
    let mut content = String::new();
    std::fs::File::open(path)
        .map_err(read_error)?
        .take(limit + 1)
        .read_to_string(&mut content)
        .map_err(read_error)?;
    if content.len() as u64 > limit {
        return Err(too_large.into());
    }
    Ok(Some(content))
}

fn logical_requirements_lines(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for raw in content.lines() {
        let trimmed_end = raw.trim_end_matches('\r');
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            current.push_str(prefix);
        } else {
            current.push_str(trimmed_end);
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn strip_requirements_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return line[..idx].trim();
        }
    }
    line.trim()
}

fn collect_hook_requirements(
    path: &std::path::Path,
    depth: usize,
    visited: &mut std::collections::BTreeSet<std::path::PathBuf>,
    out: &mut LoadedHookRequirements,
    errors: &mut Vec<String>,
) {
    const MAX_REQ_DEPTH: usize = 4;
    const MAX_REQ_TARGETS: usize = 50;

    let path_str = path.to_string_lossy();
    if is_remote_req_source(&path_str) {
        out.policy_blocks.push(BlockedPackage {
            ecosystem: "pypi".to_owned(),
            package: scrub_secrets(&path_str),
            status: VerifyStatus::Fail,
            risk_flags: vec!["unverified_remote_install".to_owned()],
            summary: format!(
                "remote requirements `{}` bypasses mekiki registry verification",
                scrub_secrets(&path_str)
            ),
        });
        return;
    }
    if depth > MAX_REQ_DEPTH {
        errors.push(format!(
            "requirements include depth exceeded limit ({MAX_REQ_DEPTH})"
        ));
        return;
    }
    if out.targets.len() >= MAX_REQ_TARGETS {
        return;
    }
    let content = match read_requirements_checked(path) {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            errors.push(e);
            return;
        }
    };
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical) {
        return;
    }

    let logical = logical_requirements_lines(&content);
    let normalized_content = logical.join("\n");
    let remaining = MAX_REQ_TARGETS.saturating_sub(out.targets.len());
    match crate::audit::parse_manifest_counted("requirements.txt", &normalized_content, remaining) {
        Ok(parsed) => {
            out.targets
                .extend(parsed.targets.into_iter().map(|t| HookPackage {
                    ecosystem: t.ecosystem,
                    package: t.package,
                }));
            if parsed.truncated_count > 0 {
                errors.push(format!(
                    "requirements file truncated ({} additional package(s) skipped at {MAX_REQ_TARGETS}-package hook limit)",
                    parsed.truncated_count
                ));
            }
        }
        Err(e) => errors.push(e),
    }

    let parent_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    for raw_line in &logical {
        let line = strip_requirements_comment(raw_line);
        if line.is_empty() {
            continue;
        }
        if let Some(nested) = requirements_option_arg(line, &["-r", "--requirement"]) {
            let nested = nested.trim_matches(|c| c == '"' || c == '\'');
            if is_remote_req_source(nested) {
                out.policy_blocks.push(BlockedPackage {
                    ecosystem: "pypi".to_owned(),
                    package: scrub_secrets(nested),
                    status: VerifyStatus::Fail,
                    risk_flags: vec!["unverified_remote_install".to_owned()],
                    summary: format!(
                        "remote requirements `{}` bypasses mekiki registry verification",
                        scrub_secrets(nested)
                    ),
                });
            } else {
                let nested_path = match parent_dir {
                    Some(dir) if !std::path::Path::new(nested).is_absolute() => dir.join(nested),
                    _ => std::path::PathBuf::from(nested),
                };
                collect_hook_requirements(&nested_path, depth + 1, visited, out, errors);
            }
            continue;
        }
        if let Some(override_url) = requirements_option_arg(
            line,
            &[
                "-i",
                "--index-url",
                "--extra-index-url",
                "-f",
                "--find-links",
            ],
        ) {
            out.policy_blocks.push(BlockedPackage {
                ecosystem: "pypi".to_owned(),
                package: scrub_secrets(override_url),
                status: VerifyStatus::Fail,
                risk_flags: vec!["custom_registry_override".to_owned()],
                summary: format!(
                    "custom registry override `{}` in requirements file bypasses mekiki registry verification",
                    scrub_secrets(override_url)
                ),
            });
            continue;
        }
        if let Some(editable) = requirements_option_arg(line, &["-e", "--editable"])
            && is_remote_req_source(editable)
        {
            out.policy_blocks.push(BlockedPackage {
                ecosystem: "pypi".to_owned(),
                package: scrub_secrets(editable),
                status: VerifyStatus::Fail,
                risk_flags: vec!["unverified_remote_install".to_owned()],
                summary: format!(
                    "remote URL install `{}` in requirements file bypasses mekiki registry verification",
                    scrub_secrets(editable)
                ),
            });
            continue;
        }
        if !line.starts_with('-')
            && (is_remote_req_source(line)
                || line
                    .split_once(" @ ")
                    .is_some_and(|(_, src)| is_remote_req_source(src)))
        {
            out.policy_blocks.push(BlockedPackage {
                ecosystem: "pypi".to_owned(),
                package: scrub_secrets(line),
                status: VerifyStatus::Fail,
                risk_flags: vec!["unverified_remote_install".to_owned()],
                summary: format!(
                    "remote URL install `{}` in requirements file bypasses mekiki registry verification",
                    scrub_secrets(line)
                ),
            });
        }
    }
}

fn hook_allow(format: &str) -> ExitCode {
    match format {
        "cursor" => println!("{}", serde_json::json!({"permission":"allow"})),
        "gemini-cli" | "gemini" => println!("{}", serde_json::json!({"decision":"allow"})),
        _ => {}
    }
    ExitCode::SUCCESS
}

fn emit_hook_decision(decision: &HookDecision, format: &str, json: bool) -> ExitCode {
    if format == "text" && json {
        match serde_json::to_string_pretty(decision) {
            Ok(text) => println!("{text}"),
            Err(e) => return fail(&e.to_string()),
        }
    } else if decision.allowed {
        return hook_allow(format);
    } else {
        let message = format_block_message(decision);
        match format {
            "claude-code" | "codex" => println!("{}", format_claude_code_deny(decision)),
            "cursor" => println!(
                "{}",
                serde_json::json!({"permission":"deny","user_message":message,"agent_message":message})
            ),
            "gemini-cli" | "gemini" => println!(
                "{}",
                serde_json::json!({"decision":"deny","reason":message,"systemMessage":message})
            ),
            _ => eprint!("{message}"),
        }
    }
    if format == "text" && !decision.allowed {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn hook_input_error(message: &str, fail_closed: bool, format: &str) -> ExitCode {
    if !fail_closed {
        eprintln!("warning: {message}");
        return hook_allow(format);
    }
    let decision = HookDecision {
        allowed: false,
        blocked: vec![BlockedPackage {
            ecosystem: "hook".to_owned(),
            package: "stdin".to_owned(),
            status: VerifyStatus::Fail,
            risk_flags: Vec::new(),
            summary: message.to_owned(),
        }],
        warnings: Vec::new(),
        checked: Vec::new(),
    };
    emit_hook_decision(&decision, format, false)
}

async fn verify_hook_packages(
    engine: &Engine,
    targets: Vec<HookPackage>,
) -> Result<Vec<VerifyReport>, EngineError> {
    let mut slots: Vec<Option<VerifyReport>> = (0..targets.len()).map(|_| None).collect();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(8));
    let mut set = tokio::task::JoinSet::new();
    for (idx, target) in targets.into_iter().enumerate() {
        let engine = Engine::with_cache(engine.cfg.clone(), Arc::clone(&engine.cache));
        let semaphore = Arc::clone(&semaphore);
        set.spawn(async move {
            let _permit = semaphore
                .acquire_owned()
                .await
                .expect("hook semaphore closed");
            let ecosystem = target.ecosystem.clone();
            let package = target.package.clone();
            let result = engine
                .verify(VerifyParams {
                    target: target.package,
                    ecosystem: Some(target.ecosystem),
                    repo: None,
                    version: None,
                })
                .await;
            (idx, ecosystem, package, result)
        });
    }
    while let Some(joined) = set.join_next().await {
        let (idx, ecosystem, package, result) = joined
            .map_err(|e| EngineError::Invalid(format!("hook verification task failed: {e}")))?;
        let report = match result {
            Ok(report) => report,
            Err(err) => {
                let redacted_target = match &err {
                    EngineError::Validation(_) => "[REDACTED]".to_owned(),
                    _ => scrub_secrets(&package),
                };
                VerifyReport {
                    target: redacted_target,
                    ecosystem,
                    resolved_repo: None,
                    status: VerifyStatus::Fail,
                    checks: Vec::new(),
                    risk_flags: vec!["target_invalid".to_owned()],
                    summary: format!(
                        "target verification failed: {}",
                        scrub_secrets(&err.to_string())
                    ),
                }
            }
        };
        slots[idx] = Some(report);
    }
    Ok(slots.into_iter().flatten().collect())
}

fn resolve_verify_args(
    target_pos: Option<String>,
    package: Option<String>,
    repo: Option<String>,
) -> Option<(String, Option<String>)> {
    let target = package
        .clone()
        .or_else(|| target_pos.clone())
        .or_else(|| repo.clone())?;
    let mut repo_param = repo;
    if package.is_some()
        && repo_param.is_none()
        && let Some(pos) = target_pos
        && validate_repo_slug(&pos).is_ok()
    {
        repo_param = Some(pos);
    }
    Some((target, repo_param))
}

fn build_config(cli: &Cli) -> Result<RuntimeConfig, crate::config::ConfigError> {
    let mut cfg = RuntimeConfig::from_env(cli.policy.as_deref())?;
    if let Some(p) = cli.privacy {
        cfg.privacy = p;
    }
    if let Some(u) = &cli.search_url {
        cfg.search_url = Some(u.clone());
    }
    // an empty or whitespace-only --ca-bundle / MEKIKI_CA_BUNDLE is treated
    // as unset, matching RuntimeConfig::from_env
    if let Some(path) = &cli.ca_bundle
        && !path.to_string_lossy().trim().is_empty()
    {
        cfg.ca_bundle = Some(PathBuf::from(path));
    }
    Ok(cfg)
}

async fn serve(engine: Engine, port: u16, idle_timeout: u64, host: &str) -> ExitCode {
    let ip = match host.to_ascii_lowercase().as_str() {
        "127.0.0.1" | "localhost" => std::net::IpAddr::from([127, 0, 0, 1]),
        "::1" => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        _ => {
            return fail("serve --host must be one of: 127.0.0.1, localhost, ::1");
        }
    };
    let listener = match tokio::net::TcpListener::bind((ip, port)).await {
        Ok(l) => l,
        Err(e) => return fail(&format!("bind failed: {e}")),
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let token_path = match token_file_path() {
        Ok(p) => p,
        Err(e) => {
            return fail(&format!(
                "token path setup failed: {}",
                scrub_secrets(&e.to_string())
            ));
        }
    };
    let token = match load_or_create_token(&token_path) {
        Ok(t) => t,
        Err(e) => {
            return fail(&format!(
                "token setup failed: {}",
                scrub_secrets(&e.to_string())
            ));
        }
    };
    let display_host = if ip.is_ipv6() {
        format!("[{ip}]")
    } else {
        ip.to_string()
    };
    eprintln!(
        "mekiki daemon listening on http://{display_host}:{actual_port} (token file: {})",
        token_path.display()
    );
    let state = Arc::new(DaemonState::new(engine, token, actual_port));
    let router = build_router(Arc::clone(&state));
    let shutdown = shutdown_signal(state, idle_timeout);
    if let Err(e) = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
    {
        return fail(&format!("daemon error: {e}"));
    }
    eprintln!("mekiki daemon stopped");
    ExitCode::SUCCESS
}

async fn shutdown_signal(state: Arc<DaemonState>, idle_timeout: u64) {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = wait_sigterm() => {}
        _ = idle_watchdog(state, idle_timeout) => {}
    }
}

#[cfg(unix)]
async fn wait_sigterm() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut sig) => {
            sig.recv().await;
        }
        Err(_) => std::future::pending::<()>().await,
    }
}

#[cfg(not(unix))]
async fn wait_sigterm() {
    std::future::pending::<()>().await
}

async fn idle_watchdog(state: Arc<DaemonState>, idle_timeout: u64) {
    if idle_timeout == 0 {
        std::future::pending::<()>().await;
        return;
    }
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let last = state.last_activity.load(Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now.saturating_sub(last) >= idle_timeout {
            eprintln!("mekiki daemon idle for {idle_timeout}s; shutting down");
            return;
        }
    }
}

fn short_date(value: Option<&str>) -> String {
    let Some(s) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return "-".to_owned();
    };
    s.get(..10).unwrap_or(s).to_owned()
}

fn truncate_chars(value: &str, max: usize) -> String {
    let flat = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let mut out: String = flat.chars().take(max.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn license_label(s: &RepoSummary) -> &str {
    s.license_spdx
        .as_deref()
        .or(s.license_name.as_deref())
        .unwrap_or("-")
}

fn repo_meta(s: &RepoSummary) -> String {
    format!(
        "{}  ★ {} | {} | {} | pushed {}",
        s.slug,
        s.stars,
        license_label(s),
        s.language.as_deref().unwrap_or("-"),
        short_date(s.pushed_at.as_deref())
    )
}

fn risk_label(flags: &[String]) -> String {
    if flags.is_empty() {
        "clean".to_owned()
    } else {
        flags.join(", ")
    }
}

fn candidate_line(index: usize, c: &ScoredCandidate) -> String {
    format!(
        "{}. {} | score {:.1} | {}",
        index + 1,
        repo_meta(&c.summary),
        c.total_score,
        risk_label(&c.risk_flags)
    )
}

fn append_candidates(out: &mut String, candidates: &[ScoredCandidate]) {
    for (i, c) in candidates.iter().enumerate() {
        out.push_str(&candidate_line(i, c));
        out.push('\n');
        if let Some(desc) = c.summary.description.as_deref() {
            let d = truncate_chars(desc, 100);
            if !d.is_empty() {
                out.push_str(&format!("   {d}\n"));
            }
        }
        out.push_str(&format!("   {}\n", c.summary.url));
    }
}

fn append_mentions(out: &mut String, hn: &[HnMention], web: &[SearchHit]) {
    if !hn.is_empty() {
        out.push_str("\nHN mentions:\n");
        for h in hn {
            let comments = if h.num_comments > 0 {
                format!(", {} comments", h.num_comments)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "- {} ({} pts{comments}) | {}\n",
                h.title,
                h.points,
                h.url.as_deref().unwrap_or("-")
            ));
        }
    }
    if !web.is_empty() {
        out.push_str("\nWeb hits:\n");
        for w in web {
            out.push_str(&format!("- {} | {}\n", w.title, w.url));
        }
    }
}

fn render_alternatives(r: &AlternativesResult) -> String {
    let mut out = format!(
        "Target: {} (profile: {}, privacy: {:?})\n",
        r.target, r.profile, r.privacy
    );
    if let Some(t) = &r.target_summary {
        out.push_str(&format!("  {}\n", repo_meta(t)));
        if let Some(desc) = t.description.as_deref() {
            let d = truncate_chars(desc, 100);
            if !d.is_empty() {
                out.push_str(&format!("   {d}\n"));
            }
        }
        out.push_str(&format!("   {}\n", t.url));
    }
    if !r.derived_queries.is_empty() {
        out.push_str("Derived queries:\n");
        for q in &r.derived_queries {
            out.push_str(&format!("- \"{q}\"\n"));
        }
    }
    if r.candidates.is_empty() {
        out.push_str(
            "No alternatives found.\n\
             hint: offline mode only reads the local cache; run once online to warm it, then retry.\n",
        );
    }
    append_candidates(&mut out, &r.candidates);
    append_mentions(&mut out, &r.hn_mentions, &r.web_hits);
    for w in &r.warnings {
        out.push_str(&format!("warning: {w}\n"));
    }
    out
}

fn setup_snippets(client: &str, hook: bool) -> Result<Vec<(&'static str, String)>, String> {
    let normalized = client.trim().to_ascii_lowercase().replace(['_', '-'], "");
    let selected = match normalized.as_str() {
        "all" => "all",
        "claudecode" | "claude" => "claude-code",
        "codex" => "codex",
        "cursor" => "cursor",
        "geminicli" | "gemini" => "gemini-cli",
        "claudedesktop" | "desktop" if hook => {
            return Err("claude-desktop does not support --hook".into());
        }
        "claudedesktop" | "desktop" => "claude-desktop",
        _ => {
            return Err(format!(
                "unknown client: {client} (expected all, claude-code, codex, cursor, gemini-cli, or claude-desktop)"
            ));
        }
    };
    if hook {
        use serde_json::json;
        let clients = [
            (
                "claude-code-hook",
                "~/.claude/settings.json",
                "PreToolUse",
                "Bash",
            ),
            ("codex-hook", "~/.codex/hooks.json", "PreToolUse", "^Bash$"),
            (
                "cursor-hook",
                "~/.cursor/hooks.json",
                "beforeShellExecution",
                "",
            ),
            (
                "gemini-cli-hook",
                "~/.gemini/settings.json",
                "BeforeTool",
                "run_shell_command",
            ),
        ];
        let mut snippets = Vec::new();
        for (key, path, event, matcher) in clients {
            let name = key.trim_end_matches("-hook");
            if selected != "all" && selected != name {
                continue;
            }
            let command = format!("mekiki hook --format {name}");
            let config = if name == "cursor" {
                json!({"version":1,"hooks":{(event):[{"command":command}]}})
            } else {
                json!({"hooks":{(event):[{"matcher":matcher,"hooks":[{"type":"command","command":command}]}]}})
            };
            snippets.push((key, format!("# {path}\n{config:#}")));
        }
        return Ok(snippets);
    }
    let claude_code = (
        "claude-code",
        r#"claude mcp add mekiki -- mekiki mcp

Optional RustXNG/self-hosted search boost:
  claude mcp add mekiki -e MEKIKI_SEARCH_URL=http://127.0.0.1:29483 -- mekiki mcp

Pre-install firewall hook:
  run `mekiki setup --hook` for the ready-to-paste ~/.claude/settings.json PreToolUse snippet"#
            .to_owned(),
    );
    let codex = (
        "codex",
        r#"# ~/.codex/config.toml
[mcp_servers.mekiki]
command = "mekiki"
args = ["mcp"]

# Optional RustXNG/self-hosted search boost:
# [mcp_servers.mekiki.env]
# MEKIKI_SEARCH_URL = "http://127.0.0.1:29483""#
            .to_owned(),
    );
    let json_snippet = |path: &str| {
        format!(
            r#"# {path}
{{
  "mcpServers": {{
    "mekiki": {{
      "command": "mekiki",
      "args": ["mcp"]
    }}
  }}
}}

# Optional RustXNG/self-hosted search boost: add an "env" block to the
# "mekiki" entry:
#   "env": {{ "MEKIKI_SEARCH_URL": "http://127.0.0.1:29483" }}"#
        )
    };
    let cursor = ("cursor", json_snippet("~/.cursor/mcp.json"));
    let claude_desktop = (
        "claude-desktop",
        json_snippet("claude_desktop_config.json (Claude Desktop settings)"),
    );
    let gemini = ("gemini-cli", json_snippet("~/.gemini/settings.json"));
    Ok([claude_code, codex, cursor, claude_desktop, gemini]
        .into_iter()
        .filter(|(name, _)| selected == "all" || selected == *name)
        .collect())
}

fn finish<T: Serialize>(
    result: Result<T, EngineError>,
    json: bool,
    human: impl FnOnce(&T) -> String,
) -> ExitCode {
    match result {
        Ok(value) => {
            if json {
                match serde_json::to_string_pretty(&value) {
                    Ok(text) => println!("{text}"),
                    Err(e) => return fail(&e.to_string()),
                }
            } else {
                print!("{}", human(&value));
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&scrub_secrets(&e.to_string())),
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("error: {}", scrub_secrets(message));
    ExitCode::FAILURE
}
