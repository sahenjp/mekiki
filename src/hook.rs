use crate::verify::{VerifyReport, VerifyStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookPackage {
    pub ecosystem: String,
    pub package: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedPackage {
    pub ecosystem: String,
    pub package: String,
    pub status: VerifyStatus,
    pub risk_flags: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookDecision {
    pub allowed: bool,
    pub blocked: Vec<BlockedPackage>,
    pub warnings: Vec<String>,
    pub checked: Vec<VerifyReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookPlan {
    pub targets: Vec<HookPackage>,
    pub policy_blocks: Vec<BlockedPackage>,
}

/// Parse a PreToolUse hook payload (or a bare command string) into the shell
/// command to inspect. Returns `Err` when the payload looks like JSON but
/// cannot be parsed, so callers can distinguish malformed input from
/// non-command tools.
pub fn parse_hook_stdin(input: &str) -> Result<Option<String>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with('{') {
        return Ok(Some(trimmed.to_owned()));
    }
    let value: Value =
        serde_json::from_str(trimmed).map_err(|_| "malformed hook JSON payload".to_owned())?;
    if let Some(tool_name) = value.get("tool_name").and_then(Value::as_str) {
        let shell_tool = [
            "bash",
            "shell",
            "run_command",
            "terminal",
            "exec",
            "sh",
            "zsh",
            "powershell",
            "cmd",
        ]
        .iter()
        .any(|name| tool_name.eq_ignore_ascii_case(name));
        if !shell_tool {
            return Ok(None);
        }
    }
    let tool_input = value.get("tool_input");
    let command = [
        tool_input.and_then(|v| v.get("command")),
        tool_input.and_then(|v| v.get("cmd")),
        value.get("command"),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    .map(str::trim)
    .find(|s| !s.is_empty())
    .map(str::to_owned);
    Ok(command)
}

pub fn extract_command_from_hook_stdin(input: &str) -> Option<String> {
    parse_hook_stdin(input).ok().flatten()
}

fn split_shell_segments(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                current.push(c);
                if c == '\\' && q != '\'' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if matches!(c, '\'' | '"') {
                    quote = Some(c);
                    current.push(c);
                } else if c == '\\' {
                    current.push(c);
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else if matches!(c, '\n' | ';' | '|' | '&') {
                    // consume both chars for && or ||, only the current char
                    // for single &, |, ;, and newline
                    if matches!(c, '&' | '|') && chars.peek() == Some(&c) {
                        chars.next();
                    }
                    let segment = current.trim();
                    if !segment.is_empty() {
                        out.push(segment.to_owned());
                    }
                    current.clear();
                } else {
                    current.push(c);
                }
            }
        }
    }
    let segment = current.trim();
    if !segment.is_empty() {
        out.push(segment.to_owned());
    }
    out
}

fn shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut active = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            Some('"') => {
                if c == '"' {
                    quote = None;
                } else if c == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else {
                    current.push(c);
                }
            }
            Some(_) => unreachable!(),
            None => {
                if c.is_whitespace() {
                    if active {
                        words.push(std::mem::take(&mut current));
                        active = false;
                    }
                } else if c == '\'' || c == '"' {
                    quote = Some(c);
                    active = true;
                } else if c == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                    active = true;
                } else {
                    current.push(c);
                    active = true;
                }
            }
        }
    }
    if active {
        words.push(current);
    }
    words
}

fn is_env_assignment(token: &str) -> bool {
    let Some((key, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = key.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn strip_leading_wrappers(words: &[String]) -> &[String] {
    let mut i = 0;
    loop {
        let start = i;
        while i < words.len() && is_env_assignment(&words[i]) {
            i += 1;
        }
        if i < words.len() && words[i] == "env" {
            i += 1;
            while i < words.len() {
                let token = &words[i];
                if token == "--" {
                    i += 1;
                    break;
                }
                if is_env_assignment(token) {
                    i += 1;
                    continue;
                }
                if matches!(token.as_str(), "-u" | "--unset") {
                    i += 2;
                    continue;
                }
                if token.starts_with('-') {
                    i += 1;
                    continue;
                }
                break;
            }
        }
        if i < words.len() && words[i] == "sudo" {
            i += 1;
            while i < words.len() {
                let token = &words[i];
                if token == "--" {
                    i += 1;
                    break;
                }
                if !token.starts_with('-') {
                    break;
                }
                let takes_value = matches!(
                    token.as_str(),
                    "-u" | "-g"
                        | "-h"
                        | "-p"
                        | "-C"
                        | "-T"
                        | "-R"
                        | "--user"
                        | "--group"
                        | "--host"
                        | "--prompt"
                        | "--chdir"
                        | "--role"
                        | "--type"
                );
                i += 1;
                if takes_value && i < words.len() {
                    i += 1;
                }
            }
        }
        if i == start {
            break;
        }
    }
    &words[i.min(words.len())..]
}

fn takes_option_value(token: &str, value_options: &[&str]) -> bool {
    value_options.contains(&token)
}

fn positional_args(args: &[String], value_options: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_next = false;
    let mut end_options = false;
    for token in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if !end_options && token == "--" {
            end_options = true;
            continue;
        }
        if !end_options && token.starts_with('-') {
            if takes_option_value(token, value_options) {
                skip_next = true;
            }
            continue;
        }
        out.push(token.clone());
    }
    out
}

fn is_local_or_remote_spec(token: &str) -> bool {
    token == "."
        || token == ".."
        || token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with('/')
        || token.starts_with("file:")
        || token.starts_with("git+")
        || token.starts_with("git://")
        || token.starts_with("hg+")
        || token.starts_with("svn+")
        || token.starts_with("bzr+")
        || token.starts_with("http://")
        || token.starts_with("https://")
        || token.ends_with(".whl")
        || token.ends_with(".tar.gz")
        || token.ends_with(".tgz")
}

fn push_unique(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    ecosystem: &str,
    package: &str,
) {
    let package = package.trim();
    if package.is_empty() || is_local_or_remote_spec(package) {
        return;
    }
    let key = (ecosystem.to_ascii_lowercase(), package.to_ascii_lowercase());
    if seen.insert(key) {
        out.push(HookPackage {
            ecosystem: ecosystem.to_owned(),
            package: package.to_owned(),
        });
    }
}

fn strip_npm_version(token: &str) -> &str {
    if let Some(scope_end) = token.strip_prefix('@').and_then(|_| token.find('/')) {
        if let Some(version_at) = token[scope_end..].rfind('@') {
            let idx = scope_end + version_at;
            &token[..idx]
        } else {
            token
        }
    } else if let Some(idx) = token.rfind('@')
        && idx > 0
    {
        &token[..idx]
    } else {
        token
    }
}

fn strip_cargo_version(token: &str) -> &str {
    token.rsplit_once('@').map_or(token, |(name, _)| name)
}

fn strip_python_requirement(token: &str) -> &str {
    token
        .split(['<', '>', '=', '!', '~', ';', '[', '@'])
        .next()
        .unwrap_or("")
        .trim()
}

fn strip_go_version(token: &str) -> &str {
    token.split_once('@').map_or(token, |(name, _)| name)
}

fn strip_composer_version(token: &str) -> &str {
    token.split_once(':').map_or(token, |(name, _)| name)
}

const NPM_VALUE_OPTIONS: &[&str] = &[
    "--registry",
    "--prefix",
    "--cwd",
    "--cache",
    "--userconfig",
    "--workspace",
    "-w",
    "--omit",
    "--include",
];

const CARGO_VALUE_OPTIONS: &[&str] = &[
    "--features",
    "-F",
    "--version",
    "--target",
    "--bin",
    "--registry",
    "--root",
    "--profile",
    "--package",
    "-p",
];

const CARGO_BINSTALL_VALUE_OPTIONS: &[&str] = &[
    "--version",
    "--manifest-path",
    "--root",
    "--registry",
    "--target",
    "--profile",
    "--strategy",
    "--bin",
];

const PYTHON_VALUE_OPTIONS: &[&str] = &[
    "-r",
    "--requirement",
    "-e",
    "--editable",
    "-c",
    "--constraint",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "-t",
    "--target",
    "--python",
    "--group",
    "-G",
    "--no-binary",
    "--only-binary",
    "--hash",
    "--platform",
    "--abi",
    "--implementation",
];

const RUBY_VALUE_OPTIONS: &[&str] = &["-v", "--version", "--source", "--group"];

const NPM_RUNNER_VALUE_OPTIONS: &[&str] =
    &["-p", "--package", "--registry", "--cache", "--userconfig"];

const PYPI_RUNNER_VALUE_OPTIONS: &[&str] = &[
    "--from",
    "--spec",
    "--with",
    "--index-url",
    "--python",
    "-p",
];

const REGISTRY_OVERRIDE_FLAGS: &[&str] =
    &["--registry", "--index-url", "--extra-index-url", "--source"];

const REGISTRY_OVERRIDE_ENV_KEYS: &[&str] = &[
    "npm_config_registry",
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "UV_INDEX_URL",
    "UV_DEFAULT_INDEX",
];

fn is_registry_override_env_key(key: &str) -> bool {
    REGISTRY_OVERRIDE_ENV_KEYS.contains(&key) || key.starts_with("CARGO_REGISTRIES_")
}

fn is_remote_spec(token: &str) -> bool {
    [
        "http://", "https://", "git+", "git://", "hg+", "svn+", "bzr+",
    ]
    .iter()
    .any(|prefix| token.starts_with(prefix))
}

/// Resolve the value of a space- or `=`-form option (`--flag value` or
/// `--flag=value`) if the token matches one of `flags`.
fn flag_value(token: &str, args: &[String], index: usize, flags: &[&str]) -> Option<String> {
    for flag in flags {
        if token == *flag {
            return args
                .get(index + 1)
                .filter(|value| !value.starts_with('-'))
                .cloned();
        }
        if let Some(rest) = token.strip_prefix(*flag)
            && rest.starts_with('=')
        {
            return Some(rest[1..].to_owned());
        }
    }
    None
}

/// Values of options that reference a remote source (e.g. cargo `--git`).
fn remote_flag_values(args: &[String], flags: &[&str]) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter_map(|(index, token)| flag_value(token, args, index, flags))
        .collect()
}

/// The first positional a package runner would treat as a package or command;
/// everything after it belongs to the executed tool.
fn runner_first_positional(args: &[String], value_options: &[&str]) -> Option<String> {
    let mut index = 0;
    let mut skip_next = false;
    while index < args.len() {
        let token = &args[index];
        if skip_next {
            skip_next = false;
            index += 1;
            continue;
        }
        if token == "--" {
            index += 1;
            continue;
        }
        if token.starts_with('-') {
            if value_options.contains(&token.as_str()) {
                skip_next = true;
            }
            index += 1;
            continue;
        }
        return Some(token.clone());
    }
    None
}

fn push_policy_block(
    blocks: &mut Vec<BlockedPackage>,
    seen: &mut BTreeSet<(String, String)>,
    ecosystem: &str,
    package: &str,
    risk_flag: &str,
    summary: String,
) {
    let package = package.trim();
    if package.is_empty() {
        return;
    }
    let key = (ecosystem.to_ascii_lowercase(), package.to_ascii_lowercase());
    if seen.insert(key) {
        blocks.push(BlockedPackage {
            ecosystem: ecosystem.to_owned(),
            package: package.to_owned(),
            status: VerifyStatus::Fail,
            risk_flags: vec![risk_flag.to_owned()],
            summary,
        });
    }
}

/// Flag installs that bypass the standard registry verification path: custom
/// registry/index overrides and remote URL or VCS installs. `scan_tokens`
/// holds the tokens that would be treated as package names.
fn detect_policy_blocks(
    ecosystem: &str,
    args: &[String],
    scan_tokens: &[String],
    env_overrides: &[String],
    blocks: &mut Vec<BlockedPackage>,
    seen: &mut BTreeSet<(String, String)>,
) {
    for token in env_overrides {
        if let Some((_, value)) = token.split_once('=') {
            push_policy_block(
                blocks,
                seen,
                ecosystem,
                value,
                "custom_registry_override",
                format!("custom registry override `{token}` bypasses mekiki registry verification"),
            );
        }
    }
    for (index, token) in args.iter().enumerate() {
        if let Some(value) = flag_value(token, args, index, REGISTRY_OVERRIDE_FLAGS) {
            push_policy_block(
                blocks,
                seen,
                ecosystem,
                &value,
                "custom_registry_override",
                format!(
                    "custom registry override `{token} {value}` bypasses mekiki registry verification"
                ),
            );
        }
    }
    for token in scan_tokens {
        if is_remote_spec(token) {
            push_policy_block(
                blocks,
                seen,
                ecosystem,
                token,
                "unverified_remote_install",
                format!("remote URL install `{token}` bypasses mekiki registry verification"),
            );
        }
    }
}

fn parse_npm_like(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    for token in positional_args(args, NPM_VALUE_OPTIONS) {
        push_unique(out, seen, "npm", strip_npm_version(&token));
    }
}

/// Parse one-shot package runners (`npx`, `bunx`, `pnpm/yarn dlx`, `npm exec`).
/// The package comes from the first positional (when no `-p`/`--package` was
/// given); tokens after `--` belong to the executed command, and the first
/// token after `--` is that command/package.
fn parse_npm_runner(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    let mut flag_packages: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = &args[index];
        if token == "--" {
            index += 1;
            continue;
        }
        if let Some(value) = token.strip_prefix("--package=").map(str::to_owned) {
            flag_packages.push(value);
            index += 1;
            continue;
        }
        if token == "-p" || token == "--package" {
            if let Some(package) = args.get(index + 1) {
                flag_packages.push(package.clone());
                index += 2;
                continue;
            }
            index += 1;
            continue;
        }
        if token.starts_with('-') {
            index += 1;
            continue;
        }
        if flag_packages.is_empty() {
            push_unique(out, seen, "npm", strip_npm_version(token));
        }
        break;
    }
    for package in flag_packages {
        push_unique(out, seen, "npm", strip_npm_version(&package));
    }
}

/// Parse one-shot Python runners (`pipx install/run`, `uvx`, `uv tool run/install`).
fn parse_pypi_runner(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    let mut flag_packages: Vec<String> = Vec::new();
    let mut index = 0;
    let mut skip_next = false;
    while index < args.len() {
        let token = &args[index];
        if skip_next {
            skip_next = false;
            index += 1;
            continue;
        }
        if token == "--" {
            index += 1;
            continue;
        }
        let inline_flag_package = ["--from=", "--spec=", "--with="]
            .iter()
            .find_map(|flag| token.strip_prefix(flag).map(str::to_owned));
        if let Some(package) = inline_flag_package {
            flag_packages.push(package);
            index += 1;
            continue;
        }
        if matches!(token.as_str(), "--from" | "--spec" | "--with") {
            if let Some(package) = args.get(index + 1) {
                flag_packages.push(package.clone());
                index += 2;
                continue;
            }
            index += 1;
            continue;
        }
        if token.starts_with('-') {
            index += 1;
            continue;
        }
        if flag_packages.is_empty() {
            push_unique(out, seen, "pypi", strip_python_requirement(token));
        }
        break;
    }
    for package in flag_packages {
        push_unique(out, seen, "pypi", strip_python_requirement(&package));
    }
}

/// Parse `cargo binstall <crate>[@version]`.
fn parse_cargo_binstall(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    let mut index = 0;
    let mut skip_next = false;
    while index < args.len() {
        let token = &args[index];
        if skip_next {
            skip_next = false;
            index += 1;
            continue;
        }
        if token == "--" {
            index += 1;
            continue;
        }
        if token.starts_with('-') {
            if CARGO_BINSTALL_VALUE_OPTIONS.contains(&token.as_str()) {
                skip_next = true;
            }
            index += 1;
            continue;
        }
        push_unique(out, seen, "crates", strip_cargo_version(token));
        break;
    }
}

fn parse_cargo(out: &mut Vec<HookPackage>, seen: &mut BTreeSet<(String, String)>, args: &[String]) {
    if args.iter().any(|t| {
        t == "--path" || t == "--git" || t.starts_with("--path=") || t.starts_with("--git=")
    }) {
        return;
    }
    for token in positional_args(args, CARGO_VALUE_OPTIONS) {
        push_unique(out, seen, "crates", strip_cargo_version(&token));
    }
}

fn parse_python(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    for token in positional_args(args, PYTHON_VALUE_OPTIONS) {
        push_unique(out, seen, "pypi", strip_python_requirement(&token));
    }
}

fn parse_go(out: &mut Vec<HookPackage>, seen: &mut BTreeSet<(String, String)>, args: &[String]) {
    for token in positional_args(args, &[]) {
        if matches!(token.as_str(), "./..." | "." | "std" | "all") {
            continue;
        }
        push_unique(out, seen, "go", strip_go_version(&token));
    }
}

fn parse_ruby(out: &mut Vec<HookPackage>, seen: &mut BTreeSet<(String, String)>, args: &[String]) {
    for token in positional_args(args, RUBY_VALUE_OPTIONS) {
        push_unique(out, seen, "rubygems", &token);
    }
}

fn parse_composer(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    for token in positional_args(args, &[]) {
        if token == "php"
            || token.starts_with("ext-")
            || token.starts_with("lib-")
            || token.starts_with("composer-")
        {
            continue;
        }
        push_unique(out, seen, "packagist", strip_composer_version(&token));
    }
}

fn parse_segment(
    segment: &str,
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    policy_blocks: &mut Vec<BlockedPackage>,
    policy_seen: &mut BTreeSet<(String, String)>,
) {
    let raw_words = shell_words(segment);
    let env_overrides: Vec<String> = raw_words
        .iter()
        .filter(|token| {
            token
                .split_once('=')
                .is_some_and(|(key, _)| is_registry_override_env_key(key))
        })
        .cloned()
        .collect();
    let words = strip_leading_wrappers(&raw_words);
    if words.len() < 2 {
        return;
    }
    let args = &words[1..];
    match words[0].as_str() {
        "npm" if matches!(args[0].as_str(), "install" | "i" | "add") => {
            let rest = &args[1..];
            detect_policy_blocks(
                "npm",
                rest,
                &positional_args(rest, NPM_VALUE_OPTIONS),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_npm_like(out, seen, rest);
        }
        "pnpm" | "yarn" | "bun" if args[0] == "add" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "npm",
                rest,
                &positional_args(rest, NPM_VALUE_OPTIONS),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_npm_like(out, seen, rest);
        }
        "pnpm" | "yarn" if args[0] == "dlx" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "npm",
                rest,
                &runner_first_positional(rest, NPM_RUNNER_VALUE_OPTIONS)
                    .into_iter()
                    .collect::<Vec<_>>(),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_npm_runner(out, seen, rest);
        }
        "npx" | "bunx" => {
            let rest = args;
            detect_policy_blocks(
                "npm",
                rest,
                &runner_first_positional(rest, NPM_RUNNER_VALUE_OPTIONS)
                    .into_iter()
                    .collect::<Vec<_>>(),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_npm_runner(out, seen, rest);
        }
        "npm" if args[0] == "exec" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "npm",
                rest,
                &runner_first_positional(rest, NPM_RUNNER_VALUE_OPTIONS)
                    .into_iter()
                    .collect::<Vec<_>>(),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_npm_runner(out, seen, rest);
        }
        "cargo" if matches!(args[0].as_str(), "add" | "install") => {
            let rest = &args[1..];
            let mut scan = positional_args(rest, CARGO_VALUE_OPTIONS);
            scan.extend(remote_flag_values(rest, &["--git"]));
            detect_policy_blocks(
                "crates",
                rest,
                &scan,
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_cargo(out, seen, rest);
        }
        "cargo" if args[0] == "binstall" => {
            let rest = &args[1..];
            let mut scan = positional_args(rest, CARGO_BINSTALL_VALUE_OPTIONS);
            scan.extend(remote_flag_values(rest, &["--git"]));
            detect_policy_blocks(
                "crates",
                rest,
                &scan,
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_cargo_binstall(out, seen, rest);
        }
        "pip" | "pip3" if args[0] == "install" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "pypi",
                rest,
                &positional_args(rest, PYTHON_VALUE_OPTIONS),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_python(out, seen, rest);
        }
        "python" | "python3"
            if args.len() >= 3 && args[0] == "-m" && args[1] == "pip" && args[2] == "install" =>
        {
            let rest = &args[3..];
            detect_policy_blocks(
                "pypi",
                rest,
                &positional_args(rest, PYTHON_VALUE_OPTIONS),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_python(out, seen, rest);
        }
        "uv" if args.len() >= 2 && args[0] == "pip" && args[1] == "install" => {
            let rest = &args[2..];
            detect_policy_blocks(
                "pypi",
                rest,
                &positional_args(rest, PYTHON_VALUE_OPTIONS),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_python(out, seen, rest);
        }
        "uv" if args.len() >= 2
            && args[0] == "tool"
            && matches!(args[1].as_str(), "run" | "install") =>
        {
            let rest = &args[2..];
            detect_policy_blocks(
                "pypi",
                rest,
                &runner_first_positional(rest, PYPI_RUNNER_VALUE_OPTIONS)
                    .into_iter()
                    .collect::<Vec<_>>(),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_pypi_runner(out, seen, rest);
        }
        "pipx" if matches!(args[0].as_str(), "install" | "run") => {
            let rest = &args[1..];
            detect_policy_blocks(
                "pypi",
                rest,
                &runner_first_positional(rest, PYPI_RUNNER_VALUE_OPTIONS)
                    .into_iter()
                    .collect::<Vec<_>>(),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_pypi_runner(out, seen, rest);
        }
        "uvx" => {
            let rest = args;
            detect_policy_blocks(
                "pypi",
                rest,
                &runner_first_positional(rest, PYPI_RUNNER_VALUE_OPTIONS)
                    .into_iter()
                    .collect::<Vec<_>>(),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_pypi_runner(out, seen, rest);
        }
        "uv" | "poetry" if args[0] == "add" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "pypi",
                rest,
                &positional_args(rest, PYTHON_VALUE_OPTIONS),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_python(out, seen, rest);
        }
        "go" if matches!(args[0].as_str(), "get" | "install") => {
            let rest = &args[1..];
            detect_policy_blocks(
                "go",
                rest,
                &positional_args(rest, &[]),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_go(out, seen, rest);
        }
        "gem" if args[0] == "install" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "rubygems",
                rest,
                &positional_args(rest, RUBY_VALUE_OPTIONS),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_ruby(out, seen, rest);
        }
        "bundle" if args[0] == "add" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "rubygems",
                rest,
                &positional_args(rest, RUBY_VALUE_OPTIONS),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_ruby(out, seen, rest);
        }
        "composer" if args[0] == "require" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "packagist",
                rest,
                &positional_args(rest, &[]),
                &env_overrides,
                policy_blocks,
                policy_seen,
            );
            parse_composer(out, seen, rest);
        }
        "dotnet" if args[0] == "add" => {
            if let Some(pos) = args.iter().position(|t| t == "package")
                && let Some(package) = args.get(pos + 1)
                && !package.starts_with('-')
            {
                push_unique(out, seen, "nuget", package);
            }
        }
        _ => {}
    }
}

pub fn extract_install_plan(command: &str) -> HookPlan {
    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();
    let mut policy_blocks = Vec::new();
    let mut policy_seen = BTreeSet::new();
    for segment in split_shell_segments(command) {
        parse_segment(
            &segment,
            &mut targets,
            &mut seen,
            &mut policy_blocks,
            &mut policy_seen,
        );
    }
    HookPlan {
        targets,
        policy_blocks,
    }
}

pub fn extract_install_targets(command: &str) -> Vec<HookPackage> {
    extract_install_plan(command).targets
}

const SEVERE_FLAGS: &[&str] = &[
    "target_missing",
    "slopsquatting_suspected",
    "slopsquat_suspect",
    "typosquatting_suspected",
    "deprecated_or_yanked",
    "known_vulnerabilities",
];

fn has_severe_flag(report: &VerifyReport) -> bool {
    report
        .risk_flags
        .iter()
        .any(|flag| SEVERE_FLAGS.contains(&flag.as_str()))
}

fn lookup_unavailable_only(report: &VerifyReport) -> bool {
    !has_severe_flag(report)
        && report.checks.iter().any(|check| {
            check.name == "existence" && check.status == VerifyStatus::Warn && {
                let detail = check.detail.to_ascii_lowercase();
                detail.contains("offline") || detail.contains("unavailable")
            }
        })
}

fn existence_unverified(report: &VerifyReport) -> bool {
    report
        .checks
        .iter()
        .any(|check| check.name == "existence" && check.status == VerifyStatus::Warn)
}

fn should_block(report: &VerifyReport, strict: bool, fail_closed: bool) -> bool {
    if report.status == VerifyStatus::Fail || has_severe_flag(report) {
        return true;
    }
    if fail_closed && existence_unverified(report) {
        return true;
    }
    strict
        && report.status != VerifyStatus::Pass
        && !(lookup_unavailable_only(report) && !fail_closed)
}

pub fn evaluate_hook_reports(
    reports: Vec<VerifyReport>,
    strict: bool,
    fail_closed: bool,
) -> HookDecision {
    let mut blocked = Vec::new();
    let mut warnings = Vec::new();
    for report in &reports {
        if should_block(report, strict, fail_closed) {
            blocked.push(BlockedPackage {
                ecosystem: report.ecosystem.clone(),
                package: report.target.clone(),
                status: report.status,
                risk_flags: report.risk_flags.clone(),
                summary: report.summary.clone(),
            });
        } else if report.status == VerifyStatus::Warn {
            warnings.push(report.summary.clone());
        }
    }
    HookDecision {
        allowed: blocked.is_empty(),
        blocked,
        warnings,
        checked: reports,
    }
}

pub fn format_block_message(decision: &HookDecision) -> String {
    if decision.blocked.is_empty() {
        return "no packages blocked".to_owned();
    }
    let mut out = "Blocked package installation:\n".to_owned();
    for package in &decision.blocked {
        let flags = if package.risk_flags.is_empty() {
            if package.summary.trim().is_empty() {
                "verification_failed".to_owned()
            } else {
                package.summary.trim().to_owned()
            }
        } else {
            package.risk_flags.join(", ")
        };
        out.push_str(&format!(
            "- {}/{}: {}\n",
            package.ecosystem, package.package, flags
        ));
    }
    out
}

pub fn format_claude_code_deny(decision: &HookDecision) -> String {
    serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": format_block_message(decision)
        }
    })
    .to_string()
}
