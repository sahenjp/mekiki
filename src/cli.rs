use crate::clients::{RepoSummary, hn::HnMention, rustxng::SearchHit};
use crate::config::{PrivacyProfile, RuntimeConfig};
use crate::engine::{
    AlternativesParams, AlternativesResult, CompareParams, DiscoverParams, Engine, EngineError,
    InspectParams, VerifyParams,
};
use crate::hook::{
    BlockedPackage, HookDecision, HookPackage, evaluate_hook_reports, extract_install_plan,
    format_block_message, format_claude_code_deny, parse_hook_stdin,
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
    /// Pre-install firewall hook for agent shell commands
    Hook {
        #[arg(long)]
        command: Option<String>,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        fail_closed: bool,
        #[arg(long, default_value = "text")]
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
                Ok(None) => return ExitCode::SUCCESS,
                Err(e) => return hook_input_error(&e, fail_closed, &format),
            };
            let plan = extract_install_plan(&command);
            if plan.targets.is_empty() && plan.policy_blocks.is_empty() {
                return ExitCode::SUCCESS;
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
            if decision.allowed {
                if json {
                    match serde_json::to_string_pretty(&decision) {
                        Ok(text) => println!("{text}"),
                        Err(e) => return fail(&e.to_string()),
                    }
                }
                ExitCode::SUCCESS
            } else if format.eq_ignore_ascii_case("claude-code") {
                println!("{}", format_claude_code_deny(&decision));
                ExitCode::SUCCESS
            } else {
                if json {
                    match serde_json::to_string_pretty(&decision) {
                        Ok(text) => println!("{text}"),
                        Err(e) => return fail(&e.to_string()),
                    }
                } else {
                    eprint!("{}", format_block_message(&decision));
                }
                ExitCode::from(2)
            }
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
        Command::Setup { client, hook } => {
            if hook {
                let snippet = claude_code_hook_snippet();
                if json {
                    let payload = serde_json::json!({ "claude-code-hook": snippet });
                    match serde_json::to_string_pretty(&payload) {
                        Ok(text) => println!("{text}"),
                        Err(e) => return fail(&e.to_string()),
                    }
                } else {
                    println!("=== claude-code-hook ===\n{snippet}\n");
                }
                return ExitCode::SUCCESS;
            }
            match setup_snippets(&client) {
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
            }
        }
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

/// Handle hook input and verification errors. Fail-open (default) logs a
/// warning and allows; fail-closed emits a block decision (deny JSON with
/// exit 0 for claude-code, stderr message with exit 2 otherwise).
fn hook_input_error(message: &str, fail_closed: bool, format: &str) -> ExitCode {
    if !fail_closed {
        eprintln!("warning: {message}");
        return ExitCode::SUCCESS;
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
    if format.eq_ignore_ascii_case("claude-code") {
        println!("{}", format_claude_code_deny(&decision));
        ExitCode::SUCCESS
    } else {
        eprint!("{}", format_block_message(&decision));
        ExitCode::from(2)
    }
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
            let result = engine
                .verify(VerifyParams {
                    target: target.package,
                    ecosystem: Some(target.ecosystem),
                    repo: None,
                    version: None,
                })
                .await;
            (idx, result)
        });
    }
    while let Some(joined) = set.join_next().await {
        let (idx, result) = joined
            .map_err(|e| EngineError::Invalid(format!("hook verification task failed: {e}")))?;
        slots[idx] = Some(result?);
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

fn claude_code_hook_snippet() -> String {
    r#"# ~/.claude/settings.json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "mekiki hook --format claude-code"
          }
        ]
      }
    ]
  }
}"#
    .to_owned()
}

fn setup_snippets(client: &str) -> Result<Vec<(&'static str, String)>, String> {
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
    let all = vec![claude_code, codex, cursor, claude_desktop];
    let normalized = client.trim().to_ascii_lowercase().replace(['_', '-'], "");
    match normalized.as_str() {
        "all" => Ok(all),
        "claudecode" | "claude" => Ok(vec![all[0].clone()]),
        "codex" => Ok(vec![all[1].clone()]),
        "cursor" => Ok(vec![all[2].clone()]),
        "claudedesktop" | "desktop" => Ok(vec![all[3].clone()]),
        _ => Err(format!(
            "unknown client: {client} (expected all, claude-code, codex, cursor, or claude-desktop)"
        )),
    }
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
