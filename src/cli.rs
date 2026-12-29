use crate::clients::{RepoSummary, hn::HnMention, rustxng::SearchHit};
use crate::config::{PrivacyProfile, RuntimeConfig};
use crate::engine::{
    AdvisoryVerifyParams, AlternativesParams, AlternativesResult, CompareParams, DiscoverParams,
    Engine, EngineError, InspectParams, ModelSearchParams, ModelVerifyParams, PaperCitationParams,
    PaperCitationResult, PaperDiscoverParams, PaperVerifyParams, UrlScrutinyParams, VerifyParams,
};
use crate::forensics::{self, ArtifactScrutinyReport, ForensicSeverity};
use crate::hook::{
    BlockedPackage, HookDecision, HookPackage, UNPARSED_ECOSYSTEM, evaluate_hook_reports,
    extract_install_plan_with_policy, format_block_message, format_claude_code_deny,
    parse_hook_stdin,
};
use crate::mcp::http::{
    DaemonState, HEADER_READ_TIMEOUT, SHUTDOWN_GRACE, build_router, load_or_create_token,
    token_file_path,
};
use crate::scoring::ScoredCandidate;
use crate::security::{redact_text, validate_repo_slug};
use crate::verify::{VerifyCheck, VerifyReport, VerifyStatus};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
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
    about = "Read-only verification and forensic scrutiny engine for OSS, papers, AI models, skills, advisories, and binaries"
)]
pub struct Cli {
    #[arg(long, global = true, value_parser = parse_privacy)]
    pub privacy: Option<PrivacyProfile>,
    #[arg(long, global = true)]
    pub policy: Option<String>,
    #[arg(long = "search-url", global = true)]
    pub search_url: Option<String>,
    #[arg(long, global = true, value_name = "URL")]
    pub crawl_url: Option<String>,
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
    /// Verifies a package, repository, paper, model, dataset or advisory.
    Verify {
        #[arg(value_name = "TARGET")]
        target_pos: Option<String>,
        #[arg(long)]
        ecosystem: Option<String>,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long, value_name = "VER")]
        pkg_version: Option<String>,
        #[arg(long, default_value="auto", value_parser=["oss","paper","model","dataset","advisory","auto"])]
        genre: String,
    },
    /// Finds papers or checks publication status and scientific claims.
    Paper {
        target: String,
        #[arg(long)]
        discover: bool,
        #[arg(long)]
        refs: bool,
        #[arg(long)]
        cites: bool,
        #[arg(long)]
        field: Option<String>,
        #[arg(long, default_value_t = 10)]
        limit: usize,
        #[arg(long)]
        text_file: Option<PathBuf>,
        #[arg(long)]
        url: Option<String>,
    },
    /// Searches or verifies Hugging Face models and datasets.
    Model {
        target: String,
        #[arg(long)]
        dataset: bool,
        #[arg(long)]
        search: bool,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Verifies a security advisory identifier with OSV.
    Advisory { id: String },
    /// Checks a local artifact offline or extracts a public page via RustCrawl.
    Scrutinize {
        target: String,
        #[arg(long,default_value="auto",value_parser=["auto","text","jats","csv","xlsx","pdf","code","image","binary","model","url"])]
        kind: String,
        #[arg(long,default_value="general",value_parser=["general","paper","supply-chain"])]
        profile: String,
        #[arg(long, value_name = "PATH")]
        gencode: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long,default_value="high",value_parser=["low","medium","high","critical"])]
        fail_on: String,
    },
    /// Audit dependencies listed in a manifest file
    // `--fail-on` goes through the builder so the public variant keeps its fields.
    #[command(arg(clap::Arg::new("fail_on")
        .long("fail-on")
        .value_name("VERDICT")
        .value_parser(["fail", "warn"])
        .help("Exit 1 on this verdict or worse (warn also covers skipped packages)")))]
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
        #[arg(long, conflicts_with = "hook")]
        stack: bool,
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
    PrivacyProfile::parse(raw).map_err(|_| {
        format!(
            "invalid privacy profile: {raw} (expected strict, self-hosted, standard, or offline)"
        )
    })
}

pub async fn run() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let matches = Cli::command().get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(e) => e.exit(),
    };
    let audit_fail_on = matches
        .subcommand_matches("audit")
        .and_then(|audit| audit.get_one::<String>("fail_on"));
    let json = cli.json;
    let engine = build_config(&cli)
        .map_err(|e| e.to_string())
        .and_then(|cfg| Engine::new(cfg).map_err(|e| e.to_string()));
    let engine = match engine {
        Ok(engine) => engine,
        Err(e) => {
            let message = redact_text(&e);
            return match &cli.command {
                Command::Hook { format, .. } => hook_setup_error(&message, format, json),
                _ => fail(&message),
            };
        }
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
                                redact_text(&e.to_string())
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
                        redact_text(&e.to_string())
                    )),
                },
                Err(e) => fail(&redact_text(&e.to_string())),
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
            pkg_version,
            genre,
        } => {
            let Some((target, repo_param)) = resolve_verify_args(target_pos, package, repo) else {
                return fail("verify requires a target, --package, or --repo");
            };
            let genre = if genre == "auto" {
                if ecosystem.is_some() || repo_param.is_some() || pkg_version.is_some() {
                    "oss"
                } else {
                    infer_genre(&target)
                }
            } else {
                &genre
            };
            if genre != "oss"
                && (ecosystem.is_some() || repo_param.is_some() || pkg_version.is_some())
            {
                return fail("--ecosystem, --repo and --pkg-version require the OSS genre");
            }
            match genre {
                "paper" => paper(&engine, target, None, None, json).await,
                "model" | "dataset" => model(&engine, target, genre, json).await,
                "advisory" => advisory(&engine, target, json).await,
                _ => {
                    let params = VerifyParams {
                        target,
                        ecosystem,
                        repo: repo_param,
                        version: pkg_version,
                    };
                    finish(engine.verify(params).await, json, |r| {
                        let mut out = format!("{}\n", r.summary);
                        if let Some(repo) = &r.resolved_repo {
                            out.push_str(&format!("Resolved repo: {repo}\n"));
                        }
                        out.push_str(&render_checks(&r.checks, &r.risk_flags));
                        out
                    })
                }
            }
        }
        Command::Paper {
            target,
            discover,
            refs,
            cites,
            field,
            limit,
            text_file,
            url,
        } => {
            if refs || cites {
                if refs && cites {
                    return fail("--refs and --cites cannot be combined");
                }
                if discover || field.is_some() || text_file.is_some() || url.is_some() {
                    return fail(
                        "--refs/--cites cannot be combined with --discover, --field, --text-file, or --url",
                    );
                }
                let direction = if refs { "refs" } else { "cites" };
                return paper_citations(&engine, target, direction, limit, json).await;
            }
            if discover {
                if text_file.is_some() || url.is_some() {
                    return fail("--text-file and --url require paper verification");
                }
                let params = PaperDiscoverParams {
                    query: target,
                    field,
                    limit: Some(limit),
                };
                finish(engine.discover_papers(params).await, json, |r| {
                    let mut out = format!("{} papers for {:?}\n", r.papers.len(), r.query);
                    for p in &r.papers {
                        out.push_str(&format!("  {}  {}\n", p.id, p.title));
                    }
                    append_mentions(&mut out, &[], &r.web_hits);
                    for w in &r.warnings {
                        out.push_str(&format!("warning: {w}\n"));
                    }
                    out
                })
            } else {
                let text = match text_file.as_deref().map(read_artifact).transpose() {
                    Ok(Some(bytes)) => match String::from_utf8(bytes) {
                        Ok(text) => Some(text),
                        Err(_) => return fail("expected UTF-8 paper text"),
                    },
                    Ok(None) => None,
                    Err(e) => return fail(&e),
                };
                paper(&engine, target, text, url, json).await
            }
        }
        Command::Model {
            target,
            dataset,
            search,
            limit,
        } => {
            let kind = if dataset { "dataset" } else { "model" };
            if search {
                let params = ModelSearchParams {
                    query: target,
                    kind: Some(kind.into()),
                    limit: Some(limit),
                };
                finish(engine.search_models(params).await, json, |r| {
                    let mut out = format!(
                        "{} {} results for {:?}\n",
                        r.artifacts.len(),
                        r.kind,
                        r.query
                    );
                    for item in &r.artifacts {
                        out.push_str(&format!(
                            "  {}  license: {}\n",
                            item.id,
                            item.license.as_deref().unwrap_or("unknown")
                        ));
                    }
                    for w in &r.warnings {
                        out.push_str(&format!("warning: {w}\n"));
                    }
                    out
                })
            } else {
                model(&engine, target, kind, json).await
            }
        }
        Command::Advisory { id } => advisory(&engine, id, json).await,
        Command::Scrutinize {
            target,
            kind,
            profile,
            gencode,
            sarif,
            fail_on,
        } => {
            scrutinize(
                &engine,
                target,
                ScrutinizeOptions {
                    kind: &kind,
                    profile: &profile,
                    gencode: gencode.as_deref(),
                    sarif: sarif.as_deref(),
                    fail_on: &fail_on,
                    json,
                },
            )
            .await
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
                    Err(e) => {
                        // Oversized input is denied in every mode, like a long command.
                        let deny = fail_closed || e == HOOK_STDIN_TOO_LARGE;
                        return hook_input_error(&e, deny, &format, json);
                    }
                },
            };
            let command = match parse_hook_stdin(&raw) {
                Ok(Some(c)) => c,
                Ok(None) => return hook_pass(&format, json, Vec::new()),
                Err(e) => return hook_input_error(&e, fail_closed, &format, json),
            };
            let cwd = hook_payload_cwd(&raw);
            let mut plan = extract_install_plan_with_policy(&command, &engine.cfg.policy.hook);
            let mut seen: std::collections::BTreeSet<_> = plan
                .targets
                .iter()
                .map(|t| (t.ecosystem.clone(), t.package.to_ascii_lowercase()))
                .collect();
            let mut manifest_errors = Vec::new();
            let mut manifest_visited = std::collections::BTreeSet::new();
            let mut manifest_loaded = LoadedHookRequirements::default();
            for manifest in &plan.manifest_files {
                collect_hook_requirements(
                    &hook_manifest_path(&manifest.path, cwd.as_deref()),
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
                    .filter(|t| seen.insert((t.ecosystem.clone(), t.package.to_ascii_lowercase()))),
            );
            plan.policy_blocks.extend(manifest_loaded.policy_blocks);
            if fail_closed && let Some(err) = manifest_errors.first() {
                return hook_input_error(err, true, &format, json);
            }
            for err in &manifest_errors {
                eprintln!("warning: {err}");
            }
            if plan.targets.is_empty() && plan.policy_blocks.is_empty() {
                return hook_pass(&format, json, manifest_errors);
            }
            let reports = match verify_hook_packages(&engine, plan.targets).await {
                Ok(r) => r,
                Err(e) => {
                    let message = redact_text(&e.to_string());
                    return hook_input_error(&message, fail_closed, &format, json);
                }
            };
            let mut decision = evaluate_hook_reports(reports, strict, fail_closed);
            decision.warnings.extend(manifest_errors);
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
                        redact_text(&e.to_string())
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
                        redact_text(&e.to_string())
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
                            redact_text(&e.to_string())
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
                    let (warned, failed) = report.effective_counts();
                    let gated = match audit_fail_on.map(String::as_str) {
                        Some("fail") => failed > 0,
                        // Unaudited overflow cannot count as a clean result.
                        Some("warn") => failed > 0 || warned > 0 || report.truncated_count > 0,
                        _ => false,
                    };
                    if gated {
                        ExitCode::FAILURE
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => fail(&redact_text(&e.to_string())),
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
                Err(e) => return fail(&redact_text(&e)),
            };
            if let Some(sarif_path) = sarif {
                if let Err(e) = std::fs::write(
                    &sarif_path,
                    crate::skill_scan::render_skill_scan_sarif(&report),
                ) {
                    return fail(&format!(
                        "failed to write SARIF report {}: {}",
                        sarif_path.display(),
                        redact_text(&e.to_string())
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
        Command::Setup { stack: true, .. } => {
            let script = r#"# With RustXNG and RustCrawl listening on loopback:
export MEKIKI_SEARCH_URL=http://127.0.0.1:29483
export MEKIKI_CRAWL_URL=http://127.0.0.1:8080
mekiki doctor
mekiki mcp"#;
            finish(
                Ok(serde_json::json!({"stack":script,"mcpServers":{"mekiki":{
                    "command":"mekiki","args":["mcp"],"env":{
                        "MEKIKI_SEARCH_URL":"http://127.0.0.1:29483",
                        "MEKIKI_CRAWL_URL":"http://127.0.0.1:8080"
                    }
                }}})),
                json,
                |_| format!("{script}\n"),
            )
        }
        Command::Setup { client, hook, .. } => match setup_snippets(&client, hook) {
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
                            Err(e) => fail(&redact_text(&e)),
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
                Err(e) => fail(&redact_text(&e)),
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
                for (service, configured, ready) in [
                    (
                        "rustxng",
                        report.search_url_configured,
                        report.search_url_ready,
                    ),
                    (
                        "rustcrawl",
                        report.crawl_url_configured,
                        report.crawl_url_ready,
                    ),
                ] {
                    println!(
                        "{service} configured: {configured}, ready: {}",
                        ready.map_or_else(|| "n/a".into(), |v| v.to_string())
                    );
                }
                println!("kernel_backend: {}", report.kernel_backend);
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
        "cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "requirements.txt"
            | "uv.lock"
            | "poetry.lock"
            | "composer.lock"
            | "gemfile.lock"
            | "cabal.project.freeze"
            | "mix.lock"
            | "pubspec.lock"
    ) {
        2 * 1024 * 1024
    } else {
        256 * 1024
    }
}

fn read_hook_stdin() -> Result<String, String> {
    use std::io::Read as _;

    let mut input = Vec::new();
    std::io::stdin()
        .take(MAX_HOOK_STDIN_BYTES as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|e| format!("failed to read hook stdin: {e}"))?;
    if input.len() > MAX_HOOK_STDIN_BYTES {
        return Err(HOOK_STDIN_TOO_LARGE.to_owned());
    }
    String::from_utf8(input).map_err(|e| format!("failed to read hook stdin: {e}"))
}

const MAX_HOOK_STDIN_BYTES: usize = 1024 * 1024;
const HOOK_STDIN_TOO_LARGE: &str = "hook stdin exceeds 1 MiB limit";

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
            redact_text(&e.to_string())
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
            package: redact_text(&path_str),
            status: VerifyStatus::Fail,
            risk_flags: vec!["unverified_remote_install".to_owned()],
            summary: format!(
                "remote requirements `{}` bypasses mekiki registry verification",
                redact_text(&path_str)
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
        // Unchecked packages: the file may be created before the installer runs.
        Ok(None) => {
            errors.push(format!(
                "requirements file not found: {}",
                redact_text(&path_str)
            ));
            return;
        }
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
                    package: redact_text(nested),
                    status: VerifyStatus::Fail,
                    risk_flags: vec!["unverified_remote_install".to_owned()],
                    summary: format!(
                        "remote requirements `{}` bypasses mekiki registry verification",
                        redact_text(nested)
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
                package: redact_text(override_url),
                status: VerifyStatus::Fail,
                risk_flags: vec!["custom_registry_override".to_owned()],
                summary: format!(
                    "custom registry override `{}` in requirements file bypasses mekiki registry verification",
                    redact_text(override_url)
                ),
            });
            continue;
        }
        if let Some(editable) = requirements_option_arg(line, &["-e", "--editable"])
            && is_remote_req_source(editable)
        {
            out.policy_blocks.push(BlockedPackage {
                ecosystem: "pypi".to_owned(),
                package: redact_text(editable),
                status: VerifyStatus::Fail,
                risk_flags: vec!["unverified_remote_install".to_owned()],
                summary: format!(
                    "remote URL install `{}` in requirements file bypasses mekiki registry verification",
                    redact_text(editable)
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
                package: redact_text(line),
                status: VerifyStatus::Fail,
                risk_flags: vec!["unverified_remote_install".to_owned()],
                summary: format!(
                    "remote URL install `{}` in requirements file bypasses mekiki registry verification",
                    redact_text(line)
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
        if format == "text" {
            // Parse gaps let the command through, so say what was not inspected.
            for report in &decision.checked {
                if report.ecosystem == UNPARSED_ECOSYSTEM {
                    eprintln!("warning: {}", report.summary);
                }
            }
        }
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

/// Allows the command; `--json` still receives a full decision document.
fn hook_pass(format: &str, json: bool, warnings: Vec<String>) -> ExitCode {
    let decision = HookDecision {
        allowed: true,
        blocked: Vec::new(),
        warnings,
        checked: Vec::new(),
    };
    emit_hook_decision(&decision, format, json)
}

fn hook_denial(source: &str, message: &str) -> HookDecision {
    HookDecision {
        allowed: false,
        blocked: vec![BlockedPackage {
            ecosystem: "hook".to_owned(),
            package: source.to_owned(),
            status: VerifyStatus::Fail,
            risk_flags: Vec::new(),
            summary: message.to_owned(),
        }],
        warnings: Vec::new(),
        checked: Vec::new(),
    }
}

fn hook_input_error(message: &str, fail_closed: bool, format: &str, json: bool) -> ExitCode {
    if !fail_closed {
        eprintln!("warning: {message}");
        return hook_pass(format, json, vec![message.to_owned()]);
    }
    emit_hook_decision(&hook_denial("stdin", message), format, json)
}

/// Denies with exit 2: hook hosts treat exit 1 as non-blocking.
fn hook_setup_error(message: &str, format: &str, json: bool) -> ExitCode {
    let decision = hook_denial("config", message);
    // The exit code below overrides the per-format one.
    let _ = emit_hook_decision(&decision, format, json);
    // Hosts that block on exit 2 read the reason from stderr.
    if format != "text" || json {
        eprint!("{}", format_block_message(&decision));
    }
    ExitCode::from(2)
}

/// Working directory the host reports for the command being checked.
fn hook_payload_cwd(raw: &str) -> Option<PathBuf> {
    let payload: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    let text =
        |value: &serde_json::Value| value.as_str().filter(|s| !s.is_empty()).map(PathBuf::from);
    let session = payload.get("cwd").and_then(text);
    let tool = payload.get("tool_input").and_then(|input| {
        [
            "cwd",
            "workdir",
            "working_directory",
            "dir_path",
            "directory",
        ]
        .iter()
        .find_map(|key| input.get(key).and_then(text))
    });
    match (session, tool) {
        (Some(session), Some(tool)) => Some(session.join(tool)),
        (session, tool) => tool.or(session),
    }
}

/// Anchors a requirements path where the shell would have opened it.
fn hook_manifest_path(path: &str, cwd: Option<&std::path::Path>) -> PathBuf {
    if is_remote_req_source(path) {
        return PathBuf::from(path);
    }
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    match cwd {
        Some(cwd) => cwd.join(path),
        None => PathBuf::from(path),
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
                    _ => redact_text(&package),
                };
                let summary = format!(
                    "target verification failed: {}",
                    redact_text(&err.to_string())
                );
                VerifyReport {
                    target: redacted_target,
                    ecosystem,
                    resolved_repo: None,
                    status: VerifyStatus::Fail,
                    checks: vec![VerifyCheck {
                        name: "validation".to_owned(),
                        status: VerifyStatus::Fail,
                        detail: summary.clone(),
                    }],
                    risk_flags: vec!["target_invalid".to_owned()],
                    summary,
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
    if let Some(u) = &cli.crawl_url {
        cfg.crawl_url = Some(u.clone());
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
                redact_text(&e.to_string())
            ));
        }
    };
    let token = match load_or_create_token(&token_path) {
        Ok(t) => t,
        Err(e) => {
            return fail(&format!(
                "token setup failed: {}",
                redact_text(&e.to_string())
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
    if let Err(e) = crate::mcp::http::serve(
        listener,
        router,
        HEADER_READ_TIMEOUT,
        SHUTDOWN_GRACE,
        shutdown,
    )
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
        if state.in_flight() > 0 {
            continue;
        }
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
        Err(e) => fail(&redact_text(&e.to_string())),
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("error: {}", redact_text(message));
    ExitCode::FAILURE
}

fn infer_genre(target: &str) -> &'static str {
    use crate::clients::scholar;
    let upper = target.to_ascii_uppercase();
    if ["CVE-", "GHSA-", "RUSTSEC-", "PYSEC-", "GO-", "HSEC-"]
        .iter()
        .any(|p| upper.starts_with(p))
        && target.matches('-').count() >= 2
        && target.chars().any(|c| c.is_ascii_digit())
    {
        "advisory"
    } else if scholar::detect_doi(target).is_some()
        || scholar::detect_arxiv_id(target).is_some()
        || scholar::detect_pmid(target).is_some()
    {
        "paper"
    } else {
        "oss"
    }
}

fn render_checks(checks: &[VerifyCheck], flags: &[String]) -> String {
    let mut out = String::new();
    for c in checks {
        let tag = match c.status {
            VerifyStatus::Pass => "[PASS]",
            VerifyStatus::Warn => "[WARN]",
            VerifyStatus::Fail => "[FAIL]",
        };
        out.push_str(&format!("  {tag} {} - {}\n", c.name, c.detail));
    }
    if !flags.is_empty() {
        out.push_str(&format!("Risk flags: {}\n", flags.join(", ")));
    }
    out
}

async fn paper(
    engine: &Engine,
    target: String,
    text: Option<String>,
    url: Option<String>,
    json: bool,
) -> ExitCode {
    finish(
        engine
            .verify_paper(PaperVerifyParams { target, text, url })
            .await,
        json,
        |r| {
            let mut out = format!("{} ({})\n", r.summary, r.recommended_action);
            if let Some(p) = &r.paper {
                out.push_str(&format!("{}\n", p.title));
            }
            out.push_str(&render_checks(&r.checks, &r.risk_flags));
            if let Some(f) = &r.forensics {
                out.push_str(&render_findings(f));
            }
            for link in &r.reproducible_checks {
                out.push_str(&format!("  {link}\n"));
            }
            out
        },
    )
}

async fn paper_citations(
    engine: &Engine,
    target: String,
    direction: &str,
    limit: usize,
    json: bool,
) -> ExitCode {
    finish(
        engine
            .paper_citations(PaperCitationParams {
                target,
                direction: direction.to_owned(),
                limit: Some(limit),
            })
            .await,
        json,
        |r: &PaperCitationResult| {
            let mut out = format!("{}\n", r.summary);
            for paper in &r.papers {
                out.push_str(&format!(
                    "  {}  {}{}\n",
                    paper.id,
                    paper.title,
                    paper
                        .doi
                        .as_deref()
                        .map(|d| format!("  doi:{d}"))
                        .unwrap_or_default()
                ));
            }
            for warning in &r.warnings {
                out.push_str(&format!("warning: {warning}\n"));
            }
            out
        },
    )
}

async fn model(engine: &Engine, id: String, kind: &str, json: bool) -> ExitCode {
    finish(
        engine
            .verify_model(ModelVerifyParams {
                id,
                kind: Some(kind.into()),
            })
            .await,
        json,
        |r| {
            format!(
                "{} ({})\n{}",
                r.summary,
                r.recommended_action,
                render_checks(&r.checks, &r.risk_flags)
            )
        },
    )
}

async fn advisory(engine: &Engine, id: String, json: bool) -> ExitCode {
    finish(
        engine.verify_advisory(AdvisoryVerifyParams { id }).await,
        json,
        |r| {
            let mut out = format!("{} ({})\n", r.summary, r.recommended_action);
            if let Some(summary) = r.advisory.as_ref().and_then(|a| a.summary.as_deref()) {
                out.push_str(&format!("{summary}\n"));
            }
            out.push_str(&render_checks(&r.checks, &r.risk_flags));
            out
        },
    )
}

fn read_artifact(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    const LIMIT: u64 = 16 * 1024 * 1024;
    let read_error = |e: std::io::Error| format!("Cannot read artifact: {e}");
    let meta = path.symlink_metadata().map_err(read_error)?;
    if !meta.is_file() {
        return Err("Expected a regular file. Symlinks are refused".into());
    }
    if meta.len() > LIMIT {
        return Err("Artifact exceeds 16 MiB".into());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(read_error)?;
    if !file.metadata().map_err(read_error)?.is_file() {
        return Err("Expected a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() as u64 > LIMIT {
        return Err("Artifact exceeds 16 MiB".into());
    }
    Ok(bytes)
}

fn verify_reagents_with_gencode(
    gencode_path: &std::path::Path,
    article: &forensics::jats::Article,
) -> Result<Vec<forensics::ForensicFinding>, String> {
    let read_error = |e: std::io::Error| format!("Cannot read GENCODE reference: {e}");
    let meta = gencode_path.symlink_metadata().map_err(read_error)?;
    if !meta.is_file() {
        return Err("Expected a regular GENCODE FASTA file. Symlinks are refused".into());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(gencode_path).map_err(read_error)?;
    if !file.metadata().map_err(read_error)?.is_file() {
        return Err("Expected a regular GENCODE FASTA file".into());
    }
    let is_gz = gencode_path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"));
    if is_gz {
        let reader = flate2::read::MultiGzDecoder::new(file);
        forensics::reagents::verify_targets(&article.paragraphs, &article.tables, reader)
            .map_err(read_error)
    } else {
        forensics::reagents::verify_targets(&article.paragraphs, &article.tables, file)
            .map_err(read_error)
    }
}

fn local_artifact(
    path: &std::path::Path,
    kind: &str,
    gencode: Option<&std::path::Path>,
) -> Result<ArtifactScrutinyReport, String> {
    let bytes = read_artifact(path)?;
    let source =
        crate::clients::clean(&path.file_name().unwrap_or_default().to_string_lossy(), 255).0;
    let kind = if kind == "auto" {
        match path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase()
            .as_str()
        {
            "xlsx" => "xlsx",
            "pdf" => "pdf",
            "png" | "jpg" | "jpeg" | "tif" | "tiff" | "gif" | "bmp" | "webp" => "image",
            "wasm" | "elf" | "so" | "dll" | "exe" | "dylib" => "binary",
            "pkl" | "pickle" | "pt" | "pth" | "ckpt" | "safetensors" | "gguf" => "model",
            "csv" | "tsv" => "csv",
            "xml" | "nxml" => "xml",
            "py" | "r" | "jl" => "code",
            _ if forensics::binary::detect_binary_format(&bytes).is_some() => "binary",
            _ if forensics::ml_artifact::detect_model_format(&source, &bytes).is_some() => "model",
            _ => "text",
        }
    } else {
        kind
    };
    match kind {
        "pdf" => forensics::scrutinize_pdf_bytes(&source, &bytes),
        "image" => forensics::scrutinize_image_bytes(&source, &bytes),
        "xlsx" => forensics::scrutinize_xlsx_bytes(&source, &bytes),
        "binary" => forensics::scrutinize_binary_bytes(&source, &bytes),
        "model" => forensics::scrutinize_model_bytes(&source, &bytes),
        _ => {
            let text = std::str::from_utf8(&bytes).map_err(|_| "Expected UTF-8 text")?;
            // Only articles get the JATS parser; it would skip other XML's text.
            let kind = match kind {
                "xml" if forensics::jats::is_article(text) => "jats",
                "xml" => "text",
                other => other,
            };
            Ok(match kind {
                "jats" => {
                    let (mut report, article) = forensics::examine_jats(&source, text);
                    if let Some(ref_path) = gencode {
                        let extra = verify_reagents_with_gencode(ref_path, &article)?;
                        report.checks_run.push("reagent_gencode".to_owned());
                        report = forensics::with_findings(report, extra);
                    }
                    report
                }
                "code" => {
                    if gencode.is_some() {
                        eprintln!("warning: --gencode only applies to JATS article XML files");
                    }
                    forensics::scrutinize_code(&source, &source, text)
                }
                "csv" => {
                    if gencode.is_some() {
                        eprintln!("warning: --gencode only applies to JATS article XML files");
                    }
                    forensics::scrutinize_csv(&source, text)
                }
                _ => {
                    if gencode.is_some() {
                        eprintln!("warning: --gencode only applies to JATS article XML files");
                    }
                    forensics::scrutinize_text(&source, text)
                }
            })
        }
    }
}

fn render_findings(report: &ArtifactScrutinyReport) -> String {
    let mut out = String::new();
    for f in &report.findings {
        out.push_str(&format!(
            "  [{}] {} at {}: {}\n",
            f.severity.as_str(),
            f.rule_id,
            f.location,
            f.detail
        ));
    }
    out
}

struct ScrutinizeOptions<'a> {
    kind: &'a str,
    profile: &'a str,
    gencode: Option<&'a std::path::Path>,
    sarif: Option<&'a std::path::Path>,
    fail_on: &'a str,
    json: bool,
}

async fn scrutinize(engine: &Engine, target: String, opts: ScrutinizeOptions<'_>) -> ExitCode {
    let ScrutinizeOptions {
        kind,
        profile,
        gencode,
        sarif,
        fail_on,
        json,
    } = opts;
    let profile = forensics::ScrutinyProfile::parse(profile).unwrap_or_default();
    {
        let path = std::path::Path::new(&target);
        if crate::imozuru::is_imozuru_topic_dir(path) {
            if gencode.is_some() {
                eprintln!("warning: --gencode only applies to JATS article XML files");
            }
            return scrutinize_imozuru(engine, path, profile, sarif, fail_on, json).await;
        }
        if path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            if gencode.is_some() {
                eprintln!("warning: --gencode only applies to single JATS article XML files");
            }
            return scrutinize_corpus(path, profile, sarif, fail_on, json);
        }
    }
    let url_report;
    let local_report;
    let report = if kind == "url" || target.starts_with("http://") || target.starts_with("https://")
    {
        if gencode.is_some() {
            eprintln!("warning: --gencode only applies to local JATS article XML files");
        }
        url_report = match engine
            .scrutinize_url(UrlScrutinyParams {
                url: target,
                max_bytes: None,
                profile,
            })
            .await
        {
            Ok(r) => r,
            Err(e) => return fail(&e.to_string()),
        };
        let code = finish(Ok(&url_report), json, |r| {
            let mut out = format!("{} ({})\n", r.summary, r.recommended_action);
            for w in &r.warnings {
                out.push_str(&format!("warning: {w}\n"));
            }
            for p in &r.verified_papers {
                out.push_str(&format!("  {}\n", p.summary));
            }
            for a in &r.verified_advisories {
                out.push_str(&format!("  {}\n", a.summary));
            }
            for t in &r.verified_trials {
                out.push_str(&format!("  {} found: {}\n", t.nct_id, t.exists));
            }
            if let Some(f) = &r.forensics {
                out.push_str(&format!("{}\n{}", f.summary, render_findings(f)));
            }
            out
        });
        if code != ExitCode::SUCCESS {
            return code;
        }
        let Some(report) = &url_report.forensics else {
            return ExitCode::FAILURE;
        };
        report
    } else {
        local_report = match local_artifact(std::path::Path::new(&target), kind, gencode) {
            Ok(r) => forensics::apply_profile(r, profile),
            Err(e) => return fail(&e),
        };
        let code = finish(Ok(&local_report), json, |r| {
            format!("{}\n{}", r.summary, render_findings(r))
        });
        if code != ExitCode::SUCCESS {
            return code;
        }
        &local_report
    };
    conclude(report, sarif, fail_on)
}

fn scrutinize_corpus(
    dir: &std::path::Path,
    profile: forensics::ScrutinyProfile,
    sarif: Option<&std::path::Path>,
    fail_on: &str,
    json: bool,
) -> ExitCode {
    let report = match forensics::corpus::scrutinize_corpus(dir, profile, read_artifact) {
        Ok(report) => report,
        Err(e) => return fail(&e),
    };
    let code = finish(Ok(&report), json, |r| {
        let mut out = format!("{}\n{}", r.summary, render_findings(&r.cross_file));
        for file in r.files.iter().filter(|f| !f.findings.is_empty()) {
            out.push_str(&format!("{}\n{}", file.source, render_findings(file)));
        }
        for skipped in &r.files_skipped {
            out.push_str(&format!("skipped: {} ({})\n", skipped.file, skipped.reason));
        }
        out
    });
    if code != ExitCode::SUCCESS {
        return code;
    }
    conclude(&report.merged(), sarif, fail_on)
}

/// Writes SARIF when requested and maps findings to the exit code.
fn conclude(
    report: &ArtifactScrutinyReport,
    sarif: Option<&std::path::Path>,
    fail_on: &str,
) -> ExitCode {
    if let Some(path) = sarif
        && let Err(e) = std::fs::write(path, forensics::render_forensic_sarif(report).to_string())
    {
        return fail(&format!("Failed to write SARIF: {e}"));
    }
    let threshold = match fail_on {
        "low" => ForensicSeverity::Low,
        "medium" => ForensicSeverity::Medium,
        "critical" => ForensicSeverity::Critical,
        _ => ForensicSeverity::High,
    };
    if report.findings.iter().any(|f| f.severity >= threshold) {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

async fn scrutinize_imozuru(
    engine: &Engine,
    dir: &std::path::Path,
    profile: forensics::ScrutinyProfile,
    sarif: Option<&std::path::Path>,
    fail_on: &str,
    json: bool,
) -> ExitCode {
    let mut report = match crate::imozuru::audit_imozuru_dir(dir) {
        Ok(report) => report,
        Err(e) => return fail(&e),
    };
    report.source_reports = std::mem::take(&mut report.source_reports)
        .into_iter()
        .map(|r| forensics::apply_profile(r, profile))
        .collect();
    if engine.cfg.privacy != PrivacyProfile::Offline {
        cross_verify_imozuru(engine, &mut report).await;
    } else if has_online_refs(&report.extracted_refs) {
        report
            .warnings
            .push("Online cross-verification of references skipped in offline mode".into());
    }
    crate::imozuru::refresh_verdict(&mut report);
    if let Some(path) = sarif {
        let value = crate::imozuru::render_imozuru_sarif(&report);
        if let Err(e) = std::fs::write(path, value.to_string()) {
            return fail(&format!("Failed to write SARIF: {e}"));
        }
    }
    let code = finish(Ok(&report), json, |r| {
        let mut out = format!(
            "{}\nrecommended_action: {}\n",
            r.summary, r.recommended_action
        );
        out.push_str(&format!(
            "files_scanned: {}\nquotes: {}/{}\n",
            r.files_scanned, r.quotes_matched, r.quotes_checked
        ));
        for m in &r.quote_mismatches {
            out.push_str(&format!(
                "  [MISMATCH] {} {}:{} {}\n",
                m.location, m.file, m.line, m.reason
            ));
        }
        for source in &r.source_reports {
            for finding in &source.findings {
                out.push_str(&format!(
                    "  [{}] {} at {}: {}\n",
                    finding.severity.as_str(),
                    finding.rule_id,
                    finding.location,
                    finding.detail
                ));
            }
        }
        for paper in &r.verified_papers {
            out.push_str(&format!("  {}\n", paper.summary));
        }
        for advisory in &r.verified_advisories {
            out.push_str(&format!("  {}\n", advisory.summary));
        }
        for trial in &r.verified_trials {
            out.push_str(&format!("  {} found: {}\n", trial.nct_id, trial.exists));
        }
        for warning in &r.warnings {
            out.push_str(&format!("warning: {warning}\n"));
        }
        out
    });
    if code != ExitCode::SUCCESS {
        return code;
    }
    let threshold = match fail_on {
        "low" => ForensicSeverity::Low,
        "medium" => ForensicSeverity::Medium,
        "critical" => ForensicSeverity::Critical,
        _ => ForensicSeverity::High,
    };
    let mismatched = !report.quote_mismatches.is_empty();
    let flagged = report
        .source_reports
        .iter()
        .flat_map(|report| &report.findings)
        .any(|finding| finding.severity >= threshold);
    if mismatched || flagged {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn has_online_refs(refs: &forensics::ExtractedRefs) -> bool {
    [
        &refs.dois,
        &refs.arxiv_ids,
        &refs.pmids,
        &refs.cve_ids,
        &refs.ghsa_ids,
        &refs.nct_ids,
    ]
    .iter()
    .any(|ids| !ids.is_empty())
}

async fn cross_verify_imozuru(engine: &Engine, report: &mut crate::imozuru::ImozuruAuditReport) {
    let mut paper_targets = Vec::new();
    // Bare digits are ambiguous to the paper lookup, so PMIDs carry a prefix.
    let pmids = report
        .extracted_refs
        .pmids
        .iter()
        .map(|id| format!("pmid:{id}"));
    for target in report
        .extracted_refs
        .dois
        .iter()
        .chain(&report.extracted_refs.arxiv_ids)
        .cloned()
        .chain(pmids)
    {
        if paper_targets.len() >= 5 {
            break;
        }
        if !paper_targets.contains(&target) {
            paper_targets.push(target);
        }
    }
    for target in paper_targets {
        match engine
            .verify_paper(PaperVerifyParams {
                target,
                text: None,
                url: None,
            })
            .await
        {
            Ok(result) => report.verified_papers.push(result),
            Err(_) => report
                .warnings
                .push("Unable to verify a referenced paper".into()),
        }
    }
    let mut advisories = Vec::new();
    for id in report
        .extracted_refs
        .cve_ids
        .iter()
        .chain(&report.extracted_refs.ghsa_ids)
    {
        if advisories.len() >= 5 {
            break;
        }
        if !advisories.contains(id) {
            advisories.push(id.clone());
        }
    }
    for id in advisories {
        match engine.verify_advisory(AdvisoryVerifyParams { id }).await {
            Ok(result) => report.verified_advisories.push(result),
            Err(_) => report
                .warnings
                .push("Unable to verify a referenced advisory".into()),
        }
    }
    let mut trial_ids = Vec::new();
    for raw in &report.extracted_refs.nct_ids {
        if trial_ids.len() >= 5 {
            break;
        }
        let Some(id) = crate::clients::scholar::normalize_nct_id(raw) else {
            continue;
        };
        if trial_ids.contains(&id) {
            continue;
        }
        if crate::security::validate_safe_arg(&id, &engine.cfg.policy.dlp).is_ok() {
            trial_ids.push(id);
        }
    }
    for id in trial_ids {
        match crate::clients::scholar::lookup_clinical_trial(
            &engine.cfg,
            engine.cache.as_ref(),
            &id,
        )
        .await
        {
            Ok(trial) => report.verified_trials.push(trial),
            Err(_) => report
                .warnings
                .push("Unable to verify a referenced clinical trial".into()),
        }
    }
}
