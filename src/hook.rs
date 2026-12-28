use crate::config::HookPolicy;
use crate::verify::{VerifyReport, VerifyStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use url::Url;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookManifestRef {
    pub ecosystem: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookPlan {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_files: Vec<HookManifestRef>,
    pub targets: Vec<HookPackage>,
    pub policy_blocks: Vec<BlockedPackage>,
}

const SHELL_TOOL_NAMES: &[&str] = &[
    "bash",
    "shell",
    "run_command",
    "run_shell_command",
    "execute_command",
    "shell_command",
    "bash_command",
    "terminal",
    "exec",
    "sh",
    "zsh",
    "powershell",
    "cmd",
];

fn quote_arg_for_shell(arg: &str) -> String {
    if arg.is_empty()
        || arg.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\'' | '"' | ';' | '|' | '&' | '$' | '`' | '(' | ')' | '<' | '>' | '\\' | '#'
                )
        })
    {
        format!("'{}'", arg.replace('\'', "'\\''"))
    } else {
        arg.to_owned()
    }
}

/// Extract the shell command from a hook payload field: either a plain
/// string or an array of command words joined with shell-safe spacing.
fn command_from_value(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Value::Array(items) => {
            let joined = items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(quote_arg_for_shell)
                .collect::<Vec<_>>()
                .join(" ");
            let trimmed = joined.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        _ => None,
    }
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
        let shell_tool = SHELL_TOOL_NAMES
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
        tool_input.and_then(|v| v.get("args")),
        value.get("command"),
    ]
    .into_iter()
    .flatten()
    .filter_map(command_from_value)
    .next();
    Ok(command)
}

pub fn extract_command_from_hook_stdin(input: &str) -> Option<String> {
    parse_hook_stdin(input).ok().flatten()
}

fn matching_paren(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut j = open;
    while j < chars.len() {
        let c = chars[j];
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            j += 1;
            continue;
        }
        match c {
            '\'' if !in_double => in_single = true,
            '"' => in_double = !in_double,
            '\\' => j += 1,
            '#' if !in_double && is_shell_comment_start(chars, j) => {
                j = shell_comment_end(chars, j);
                continue;
            }
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// `(` starts a subshell only in command position.
fn is_command_position(chars: &[char], index: usize) -> bool {
    index == 0
        || matches!(
            chars[index - 1],
            ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | '<' | '>'
        )
}

/// `{ ...; }` brace groups start with a standalone `{` word in command
/// position.
fn is_brace_group_start(chars: &[char], index: usize) -> bool {
    is_command_position(chars, index) && chars.get(index + 1).is_none_or(|c| c.is_whitespace())
}

fn matching_brace(chars: &[char], open: usize) -> Option<usize> {
    let mut groups = 0usize;
    let mut params = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut j = open + 1;
    while j < chars.len() {
        let c = chars[j];
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            j += 1;
            continue;
        }
        match c {
            '\'' if !in_double => in_single = true,
            '"' => in_double = !in_double,
            '\\' => j += 1,
            '#' if !in_double && is_shell_comment_start(chars, j) => {
                j = shell_comment_end(chars, j);
                continue;
            }
            '$' if chars.get(j + 1) == Some(&'{') => params += 1,
            '{' if is_brace_group_start(chars, j) => groups += 1,
            '}' if params > 0 => params -= 1,
            '}' => {
                if groups == 0 {
                    return Some(j);
                }
                groups -= 1;
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Extract the inner command strings hidden behind shell indirection:
/// command substitution `$(...)` and backticks, subshells `(...)`, and
/// brace groups `{ ...; }`. `sh -c`/`eval` scripts are unwrapped in
/// `parse_segment` where words are already quote-resolved.
fn extract_shell_indirections(command: &str) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    while i < chars.len() {
        let c = chars[i];
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\'' if !in_double => in_single = true,
            '"' => in_double = !in_double,
            '\\' => i += 1,
            '#' if !in_double && is_shell_comment_start(&chars, i) => {
                i = shell_comment_end(&chars, i);
                continue;
            }
            '`' => {
                if let Some(end) = (i + 1..chars.len()).find(|&j| chars[j] == '`') {
                    out.push(chars[i + 1..end].iter().collect());
                    i = end;
                }
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                if let Some(end) = matching_paren(&chars, i + 1) {
                    out.push(chars[i + 2..end].iter().collect());
                    i = end;
                } else {
                    i += 1;
                }
            }
            '(' if is_command_position(&chars, i) => {
                if let Some(end) = matching_paren(&chars, i) {
                    out.push(chars[i + 1..end].iter().collect());
                    i = end;
                }
            }
            '{' if is_brace_group_start(&chars, i) => {
                if let Some(end) = matching_brace(&chars, i) {
                    out.push(chars[i + 1..end].iter().collect());
                    i = end;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn is_escaped_char(chars: &[char], index: usize) -> bool {
    let mut backslashes = 0usize;
    while index
        .checked_sub(backslashes + 1)
        .is_some_and(|p| chars[p] == '\\')
    {
        backslashes += 1;
    }
    backslashes % 2 == 1
}

fn is_shell_comment_start(chars: &[char], index: usize) -> bool {
    index == 0
        || (matches!(
            chars[index - 1],
            ' ' | '\t' | '\n' | '\r' | ';' | '&' | '|' | '(' | ')' | '<' | '>'
        ) && !is_escaped_char(chars, index - 1))
}

fn shell_comment_end(chars: &[char], start: usize) -> usize {
    (start + 1..chars.len())
        .find(|&i| chars[i] == '\n')
        .unwrap_or(chars.len())
}

fn split_shell_segments(command: &str) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) => {
                current.push(c);
                if c == '\\' && q != '\'' {
                    if let Some(&next) = chars.get(i + 1) {
                        current.push(next);
                        i += 1;
                    }
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '#' && is_shell_comment_start(&chars, i) {
                    i = shell_comment_end(&chars, i);
                    continue;
                } else if matches!(c, '\'' | '"') {
                    quote = Some(c);
                    current.push(c);
                } else if c == '\\' {
                    current.push(c);
                    if let Some(&next) = chars.get(i + 1) {
                        current.push(next);
                        i += 1;
                    }
                } else if c == '(' {
                    // Copy `(...)` spans (subshells, `$(...)`, `<(...)`)
                    // verbatim so separators inside are not treated as
                    // belonging to the outer command.
                    if let Some(end) = matching_paren(&chars, i) {
                        current.extend(&chars[i..=end]);
                        i = end;
                    } else {
                        current.push(c);
                    }
                } else if c == '`' {
                    if let Some(end) = (i + 1..chars.len()).find(|&j| chars[j] == '`') {
                        current.extend(&chars[i..=end]);
                        i = end;
                    } else {
                        current.push(c);
                    }
                } else if matches!(c, '\n' | ';' | '|' | '&') {
                    let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
                    let next = chars.get(i + 1).copied();
                    let prev_unescaped = i
                        .checked_sub(1)
                        .is_some_and(|p| !is_escaped_char(&chars, p));
                    let doubled_redirection_operator = |operator: char| {
                        i >= 2
                            && chars.get(i - 2) == Some(&operator)
                            && !is_escaped_char(&chars, i - 2)
                    };
                    let preceded_by_redirection = match prev {
                        Some('>') => prev_unescaped && !doubled_redirection_operator('>'),
                        Some('<') => prev_unescaped && !doubled_redirection_operator('<'),
                        _ => false,
                    };
                    let followed_by_output_redirection = next == Some('>');
                    let redirection_ampersand =
                        c == '&' && (preceded_by_redirection || followed_by_output_redirection);
                    let noclobber_pipe = c == '|'
                        && prev == Some('>')
                        && prev_unescaped
                        && !doubled_redirection_operator('>');
                    if redirection_ampersand || noclobber_pipe {
                        current.push(c);
                    } else {
                        // consume both chars for &&, ||, and |&, only the current
                        // char for single &, |, ;, and newline
                        if (matches!(c, '&' | '|') && next == Some(c))
                            || (c == '|' && next == Some('&'))
                        {
                            i += 1;
                        }
                        let segment = current.trim();
                        if !segment.is_empty() {
                            out.push(segment.to_owned());
                        }
                        current.clear();
                    }
                } else {
                    current.push(c);
                }
            }
        }
        i += 1;
    }
    let segment = current.trim();
    if !segment.is_empty() {
        out.push(segment.to_owned());
    }
    out
}

fn redirection_operator_len(chars: &[char], index: usize) -> Option<usize> {
    match chars.get(index) {
        Some('<' | '>') if chars.get(index + 1) == Some(&'(') => None,
        Some('>') => Some(match chars.get(index + 1) {
            Some('>') | Some('|') | Some('&') => 2,
            _ => 1,
        }),
        Some('<') => Some(match (chars.get(index + 1), chars.get(index + 2)) {
            (Some('<'), Some('<')) | (Some('<'), Some('-')) => 3,
            (Some('<'), _) | (Some('&'), _) | (Some('>'), _) => 2,
            _ => 1,
        }),
        Some('&') if chars.get(index + 1) == Some(&'>') => {
            Some(if chars.get(index + 2) == Some(&'>') {
                3
            } else {
                2
            })
        }
        _ => None,
    }
}

fn is_version_constraint_operator(chars: &[char], index: usize, current: &str) -> bool {
    matches!(chars.get(index), Some('<' | '>'))
        && chars.get(index + 1) == Some(&'=')
        && current.chars().last().is_some_and(|c| !c.is_ascii_digit())
}

fn is_expansion_start(chars: &[char], i: usize) -> bool {
    chars[i] == '`'
        || (chars[i] == '$'
            && chars.get(i + 1).is_some_and(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '_' | '{' | '(' | '@' | '*' | '#' | '?' | '-' | '$' | '!')
            }))
}

fn consume_quoted(chars: &[char], start: usize, current: &mut String) -> (usize, bool) {
    let quote = chars[start];
    let mut i = start + 1;
    let mut expansion = false;
    while i < chars.len() {
        let c = chars[i];
        if c == quote {
            return (i + 1, expansion);
        }
        if quote == '"' && c == '\\' {
            if let Some(next) = chars.get(i + 1) {
                current.push(*next);
                i += 2;
            } else {
                i += 1;
            }
        } else {
            expansion |= quote == '"' && is_expansion_start(chars, i);
            current.push(c);
            i += 1;
        }
    }
    (i, expansion)
}

fn skip_quoted(chars: &[char], start: usize) -> usize {
    let quote = chars[start];
    let mut i = start + 1;
    while i < chars.len() {
        let c = chars[i];
        if c == quote {
            return i + 1;
        }
        if quote == '"' && c == '\\' && i + 1 < chars.len() {
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn skip_shell_word(chars: &[char], start: usize) -> usize {
    let mut i = start;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || redirection_operator_len(chars, i).is_some() {
            break;
        }
        if matches!(c, '<' | '>') && chars.get(i + 1) == Some(&'(') {
            i = matching_paren(chars, i + 1).map_or(i + 2, |end| end + 1);
        } else if matches!(c, '\'' | '"') {
            i = skip_quoted(chars, i);
        } else if c == '`' {
            i = (i + 1..chars.len())
                .find(|&j| chars[j] == '`')
                .map_or(chars.len(), |end| end + 1);
        } else if c == '$' && chars.get(i + 1) == Some(&'(') {
            i = matching_paren(chars, i + 1).map_or(i + 2, |end| end + 1);
        } else if c == '$' && chars.get(i + 1) == Some(&'{') {
            i = matching_brace(chars, i + 1).map_or(i + 2, |end| end + 1);
        } else if c == '\\' {
            i += if i + 1 < chars.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }
    i
}

fn push_shell_word(words: &mut Vec<String>, current: &mut String) {
    words.push(std::mem::take(current));
}

fn is_redirection_fd_prefix(token: &str) -> bool {
    if !token.is_empty() && token.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    let Some(name) = token.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn shell_words(input: &str) -> (Vec<String>, Vec<usize>) {
    let chars: Vec<char> = input.chars().collect();
    let mut words = Vec::new();
    let mut expanded = Vec::new();
    let mut current = String::new();
    let mut active = false;
    let mut quoted_or_escaped = false;
    let mut skip_next_word = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            if active {
                push_shell_word(&mut words, &mut current);
                active = false;
                quoted_or_escaped = false;
            }
            i += 1;
            continue;
        }
        if skip_next_word {
            skip_next_word = false;
            i = skip_shell_word(&chars, i);
            continue;
        }
        if matches!(c, '\'' | '"') {
            active = true;
            quoted_or_escaped = true;
            let (end, expansion) = consume_quoted(&chars, i, &mut current);
            if expansion && expanded.last() != Some(&words.len()) {
                expanded.push(words.len());
            }
            i = end;
            continue;
        }
        if c == '\\' {
            active = true;
            quoted_or_escaped = true;
            if let Some(next) = chars.get(i + 1) {
                current.push(*next);
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(operator_len) = redirection_operator_len(&chars, i) {
            if is_version_constraint_operator(&chars, i, &current) {
                current.push(c);
                active = true;
                i += 1;
                continue;
            }
            if active && (quoted_or_escaped || !is_redirection_fd_prefix(&current)) {
                push_shell_word(&mut words, &mut current);
            } else {
                current.clear();
            }
            active = false;
            quoted_or_escaped = false;
            i += operator_len;
            if i < chars.len() && !chars[i].is_whitespace() {
                if redirection_operator_len(&chars, i).is_none() {
                    i = skip_shell_word(&chars, i);
                }
            } else {
                skip_next_word = true;
            }
            continue;
        }
        if is_expansion_start(&chars, i) {
            if expanded.last() != Some(&words.len()) {
                expanded.push(words.len());
            }
            let end = match (c, chars.get(i + 1)) {
                ('`', _) => (i + 1..chars.len()).find(|&j| chars[j] == '`'),
                ('$', Some('(')) => matching_paren(&chars, i + 1),
                ('$', Some('{')) => matching_brace(&chars, i + 1),
                _ => None,
            };
            if let Some(end) = end {
                current.extend(&chars[i..=end]);
                active = true;
                i = end + 1;
                continue;
            }
        }
        current.push(c);
        active = true;
        i += 1;
    }
    if active {
        push_shell_word(&mut words, &mut current);
    }
    (words, expanded)
}

fn is_env_assignment(token: &str) -> bool {
    let Some((key, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = key.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Normalize a command head: strip the directory part and Windows
/// extensions, and lowercase, so `/usr/bin/npm`, `npm.cmd`, `NPM`, and
/// `./node_modules/.bin/npm` all resolve to `npm` (version suffixes such
/// as `pip3.12` are preserved).
fn normalize_command_head(word: &str) -> String {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let stem = name
        .strip_suffix(".cmd")
        .or_else(|| name.strip_suffix(".exe"))
        .or_else(|| name.strip_suffix(".bat"))
        .unwrap_or(name);
    stem.to_ascii_lowercase()
}

const SUDO_WRAPPER_VALUE_OPTIONS: &[&str] = &[
    "-u", "-g", "-h", "-p", "-C", "-T", "-R", "--user", "--group", "--host", "--prompt", "--chdir",
    "--role", "--type",
];

const ENV_WRAPPER_VALUE_OPTIONS: &[&str] = &["-u", "--unset", "-S", "--split-string"];

const NICE_WRAPPER_VALUE_OPTIONS: &[&str] = &["-n", "--adjustment"];

const XARGS_WRAPPER_VALUE_OPTIONS: &[&str] = &[
    "-n",
    "--max-args",
    "-d",
    "--delimiter",
    "-s",
    "--max-chars",
    "-E",
    "--eof",
    "-P",
    "--max-procs",
    "-I",
    "--replace",
];

/// Wrappers that run the following command unchanged: (value-taking option
/// list, whether env assignments may follow). `{` is stripped so `{ ...;
/// }` groups fall through to normal parsing.
fn wrapper_spec(head: &str) -> Option<(&'static [&'static str], bool)> {
    match head {
        "env" => Some((ENV_WRAPPER_VALUE_OPTIONS, true)),
        "sudo" => Some((SUDO_WRAPPER_VALUE_OPTIONS, false)),
        "nice" => Some((NICE_WRAPPER_VALUE_OPTIONS, false)),
        "xargs" => Some((XARGS_WRAPPER_VALUE_OPTIONS, false)),
        "command" | "exec" | "nohup" | "time" | "corepack" | "{" => Some((&[], false)),
        _ => None,
    }
}

fn strip_leading_wrappers<'a>(words: &'a [String], expanded: &[usize]) -> &'a [String] {
    let mut i = 0;
    loop {
        while i < words.len() && is_env_assignment(&words[i]) {
            i += 1;
        }
        if expanded.contains(&i) {
            break;
        }
        let Some((value_options, env_style)) = words
            .get(i)
            .and_then(|w| wrapper_spec(&normalize_command_head(w)))
        else {
            break;
        };
        i += 1;
        while i < words.len() {
            let token = words[i].as_str();
            if token == "--" {
                i += 1;
                break;
            }
            if env_style && is_env_assignment(token) {
                i += 1;
                continue;
            }
            if token.starts_with('-') {
                i += 1;
                if value_options.contains(&token) && i < words.len() {
                    i += 1;
                }
                continue;
            }
            break;
        }
    }
    &words[i.min(words.len())..]
}

fn takes_option_value(token: &str, value_options: &[&str]) -> bool {
    value_options.contains(&token)
}

fn positional_args(args: &[String], value_options: &[&str]) -> Vec<String> {
    positional_args_with_values(args, value_options, |_, _| None)
}

fn positional_args_with_values(
    args: &[String],
    value_options: &[&str],
    include_value: impl Fn(&str, Option<&String>) -> Option<String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut end_options = false;
    let mut tokens = args.iter();
    while let Some(token) = tokens.next() {
        if !end_options && token == "--" {
            end_options = true;
            continue;
        }
        if !end_options && token.starts_with('-') {
            let value = takes_option_value(token, value_options)
                .then(|| tokens.next())
                .flatten();
            out.extend(include_value(token, value));
            continue;
        }
        out.push(token.clone());
    }
    out
}

fn is_scp_git_remote(token: &str) -> bool {
    let Some((user, rest)) = token.split_once('@') else {
        return false;
    };
    if user.is_empty() || user.contains('/') || user.contains(':') {
        return false;
    }
    let lower_rest = rest.to_ascii_lowercase();
    !lower_rest.starts_with("npm:") && rest.contains(':') && !rest.contains(char::is_whitespace)
}

fn is_local_or_remote_spec(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    token == "."
        || token == ".."
        || token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with('/')
        || lower.starts_with("file:")
        || lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || lower.starts_with("hg+")
        || lower.starts_with("svn+")
        || lower.starts_with("bzr+")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || is_scp_git_remote(token)
        || lower.ends_with(".whl")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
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

fn strip_redirection_suffix(token: &str) -> &str {
    token.split(['<', '>']).next().unwrap_or(token)
}

fn strip_npm_version(token: &str) -> &str {
    let token = strip_redirection_suffix(token);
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
    let token = strip_redirection_suffix(token);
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
    let token = strip_redirection_suffix(token);
    token.split_once('@').map_or(token, |(name, _)| name)
}

fn strip_composer_version(token: &str) -> &str {
    let token = strip_redirection_suffix(token);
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
    "--tag",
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
    "--timeout",
    "--retries",
    "--proxy",
    "--upgrade-strategy",
    "--platform",
    "--python-version",
    "--implementation",
    "--abi",
    "--trusted-host",
];

const GO_VALUE_OPTIONS: &[&str] = &["-tags"];
const COMPOSER_VALUE_OPTIONS: &[&str] = &["--working-dir", "-d"];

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

const REGISTRY_OVERRIDE_FLAGS: &[&str] = &[
    "--registry",
    "--index-url",
    "--extra-index-url",
    "--source",
    "--index",
    "--default-index",
];

const PYTHON_REGISTRY_OVERRIDE_FLAGS: &[&str] = &["--find-links", "-f", "-i"];

/// npm/pnpm config files that can silently redirect the registry.
const NPM_CONFIG_FILE_FLAGS: &[&str] = &["--userconfig", "--globalconfig"];

/// uv registry override flags accepted anywhere in the argument list,
/// including before the subcommand.
const UV_INDEX_OVERRIDE_FLAGS: &[&str] = &["--index", "--default-index"];

const REGISTRY_OVERRIDE_ENV_KEYS: &[&str] = &[
    "npm_config_registry",
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "PIP_FIND_LINKS",
    "UV_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "GOPROXY",
    "GOSUMDB",
    "GOPRIVATE",
];

const UNTRUSTED_EXEC_ENV_KEYS: &[&str] = &["LD_PRELOAD", "BASH_ENV"];

fn is_untrusted_exec_env_key(key: &str) -> bool {
    UNTRUSTED_EXEC_ENV_KEYS.contains(&key)
}

fn is_registry_override_env_key(key: &str) -> bool {
    if REGISTRY_OVERRIDE_ENV_KEYS
        .iter()
        .any(|k| k.eq_ignore_ascii_case(key))
    {
        return true;
    }
    const CARGO_PREFIX: &str = "CARGO_REGISTRIES_";
    key.get(..CARGO_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(CARGO_PREFIX))
}

fn is_remote_spec(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    [
        "http://",
        "https://",
        "git+",
        "git://",
        "github:",
        "gitlab:",
        "bitbucket:",
        "hg+",
        "svn+",
        "bzr+",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
        || is_scp_git_remote(token)
}

/// Schemes that, when they appear after the `@` in a package spec, make the
/// install an unverified remote-source install (`pkg@https://...`,
/// `pkg@git+...`, `pkg@github:...`, `pkg@file:...`, PEP 508 `pkg @ ...`).
const REMOTE_SOURCE_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "git+",
    "git://",
    "github:",
    "gitlab:",
    "bitbucket:",
    "file:",
    "hg+",
    "svn+",
    "bzr+",
];

/// Detect a remote source smuggled into the version/spec slot of a package
/// token. Returns the source substring (`https://evil.com/x.tgz`), so the
/// decoy package name is never verified in its place.
fn remote_source_in_version(token: &str) -> Option<String> {
    if is_scp_git_remote(token) {
        return Some(token.trim().to_owned());
    }
    let mut rest = token;
    while let Some(at) = rest.find('@') {
        let candidate = rest[at + 1..].trim_start();
        let lower = candidate.to_ascii_lowercase();
        if REMOTE_SOURCE_SCHEMES
            .iter()
            .any(|scheme| lower.starts_with(scheme))
        {
            return Some(candidate.trim_end().to_owned());
        }
        rest = &rest[at + 1..];
    }
    None
}

/// npm alias install `alias@npm:real-pkg` (or `@scope/alias@npm:real`):
/// the package that actually gets installed is the aliased target, not the
/// decoy alias name.
fn npm_alias_target(token: &str) -> Option<&str> {
    let index = token.find("@npm:")?;
    if index == 0 {
        return None;
    }
    Some(&token[index + "@npm:".len()..])
}

/// Resolves npm aliases and excludes remote sources handled by policy.
fn npm_name_from_token(token: &str) -> Option<String> {
    if remote_source_in_version(token).is_some() {
        return None;
    }
    let resolved = npm_alias_target(token).unwrap_or(token);
    Some(strip_npm_version(resolved).to_owned())
}

/// Same rule for Python requirement tokens (PEP 508 direct references).
fn python_name_from_token(token: &str) -> Option<String> {
    if remote_source_in_version(token).is_some() {
        return None;
    }
    Some(strip_python_requirement(token).to_owned())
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

/// Package tokens a runner can install: explicit package flags when present,
/// otherwise the first positional command/package.
fn runner_scan_tokens(
    args: &[String],
    value_options: &[&str],
    package_flags: &[&str],
    inline_package_prefixes: &[&str],
) -> Vec<String> {
    let mut flag_packages = Vec::new();
    let mut first_positional = None;
    let mut index = 0;
    let mut skip_next = false;
    let mut after_ddash = false;
    while index < args.len() {
        let token = &args[index];
        if skip_next {
            skip_next = false;
            index += 1;
            continue;
        }
        if after_ddash {
            if flag_packages.is_empty() {
                first_positional = Some(token.clone());
            }
            break;
        }
        if token == "--" {
            after_ddash = true;
            index += 1;
            continue;
        }
        let inline_package = inline_package_prefixes
            .iter()
            .find_map(|prefix| token.strip_prefix(prefix).map(str::to_owned));
        if let Some(package) = inline_package {
            flag_packages.push(package);
            index += 1;
            continue;
        }
        if package_flags.contains(&token.as_str()) {
            if let Some(package) = args.get(index + 1) {
                flag_packages.push(package.clone());
                index += 2;
                continue;
            }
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
        if flag_packages.is_empty() {
            first_positional = Some(token.clone());
        }
        break;
    }
    if flag_packages.is_empty() {
        first_positional.into_iter().collect()
    } else {
        flag_packages
    }
}

fn push_policy_block(
    blocks: &mut Vec<BlockedPackage>,
    seen: &mut BTreeSet<(String, String)>,
    ecosystem: &str,
    package: &str,
    risk_flag: &str,
    summary: String,
) {
    let package = crate::security::scrub_secrets(package.trim());
    if package.is_empty() {
        return;
    }
    let key = (ecosystem.to_ascii_lowercase(), package.to_ascii_lowercase());
    if seen.insert(key) {
        blocks.push(BlockedPackage {
            ecosystem: ecosystem.to_owned(),
            package,
            status: VerifyStatus::Fail,
            risk_flags: vec![risk_flag.to_owned()],
            summary: crate::security::scrub_secrets(&summary),
        });
    }
}

fn normalized_policy_package_name(ecosystem: &str, package: &str) -> String {
    let normalized = package.trim().to_ascii_lowercase();
    if ecosystem.eq_ignore_ascii_case("pypi") {
        normalized.replace(['_', '.'], "-")
    } else {
        normalized
    }
}

fn scan_target_name(ecosystem: &str, token: &str) -> Option<String> {
    let token = token.trim();
    if token.is_empty() || is_local_or_remote_spec(token) {
        return None;
    }
    let name = match ecosystem.to_ascii_lowercase().as_str() {
        "npm" => npm_name_from_token(token)?,
        "pypi" => python_name_from_token(token)?,
        "crates" => {
            if remote_source_in_version(token).is_some() {
                return None;
            }
            strip_cargo_version(token).to_owned()
        }
        "go" => {
            if matches!(token, "./..." | "." | "std" | "all")
                || remote_source_in_version(token).is_some()
            {
                return None;
            }
            strip_go_version(token).to_owned()
        }
        "rubygems" => strip_redirection_suffix(token).to_owned(),
        "packagist" => {
            if token == "php"
                || token.starts_with("ext-")
                || token.starts_with("lib-")
                || token.starts_with("composer-")
            {
                return None;
            }
            strip_composer_version(token).to_owned()
        }
        "hackage" | "opam" => token
            .split_once("==")
            .or_else(|| {
                token.rsplit_once('-').filter(|(_, version)| {
                    version.starts_with(|c: char| c.is_ascii_digit())
                        && version.chars().all(|c| c.is_ascii_digit() || c == '.')
                })
            })
            .map_or(token, |(name, _)| name)
            .to_owned(),
        "maven" => token.splitn(3, ':').take(2).collect::<Vec<_>>().join(":"),
        "hex" => token.split(':').next().unwrap_or(token).to_owned(),
        "pub" => token
            .strip_prefix("dev:")
            .or_else(|| token.strip_prefix("override:"))
            .unwrap_or(token)
            .split(':')
            .next()
            .unwrap_or(token)
            .to_owned(),
        "conan" => token.split('/').next().unwrap_or(token).to_owned(),
        "vcpkg" => token.split(['[', ':']).next().unwrap_or(token).to_owned(),
        _ => strip_redirection_suffix(token).to_owned(),
    };
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

fn path_matches_prefix(prefix_path: &str, candidate_path: &str) -> bool {
    if prefix_path == "/" {
        return true;
    }
    let prefix = prefix_path.trim_end_matches('/');
    if prefix.is_empty() {
        return true;
    }
    candidate_path == prefix
        || candidate_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn trusted_url_matches(url_prefix: &str, override_url: &str) -> bool {
    let url_prefix = url_prefix.trim();
    if !url_prefix
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
        || url_prefix.contains('@')
    {
        return false;
    }
    let Ok(prefix) = Url::parse(url_prefix) else {
        return false;
    };
    let Ok(candidate) = Url::parse(override_url.trim()) else {
        return false;
    };
    if prefix.scheme() != "https" || candidate.scheme() != "https" {
        return false;
    }
    if !prefix.username().is_empty()
        || prefix.password().is_some()
        || !candidate.username().is_empty()
        || candidate.password().is_some()
    {
        return false;
    }
    let Some(prefix_host) = prefix.host_str() else {
        return false;
    };
    let Some(candidate_host) = candidate.host_str() else {
        return false;
    };
    prefix_host.eq_ignore_ascii_case(candidate_host)
        && prefix.port_or_known_default() == candidate.port_or_known_default()
        && path_matches_prefix(prefix.path(), candidate.path())
}

fn trusted_registries_cover_segment(
    ecosystem: &str,
    override_urls: &[String],
    scan_tokens: &[String],
    policy: &HookPolicy,
) -> bool {
    if override_urls.is_empty() {
        return false;
    }
    let target_names: Vec<String> = scan_tokens
        .iter()
        .filter_map(|token| scan_target_name(ecosystem, token))
        .collect();
    if target_names.is_empty() {
        return false;
    }
    let mut allowed_packages = BTreeSet::new();
    for override_url in override_urls {
        let mut url_matched = false;
        for entry in &policy.trusted_registries {
            if !entry.ecosystem.trim().eq_ignore_ascii_case(ecosystem)
                || entry.packages.is_empty()
                || !trusted_url_matches(&entry.url_prefix, override_url)
            {
                continue;
            }
            url_matched = true;
            allowed_packages.extend(
                entry
                    .packages
                    .iter()
                    .map(|package| normalized_policy_package_name(ecosystem, package)),
            );
        }
        if !url_matched {
            return false;
        }
    }
    target_names
        .iter()
        .all(|target| allowed_packages.contains(&normalized_policy_package_name(ecosystem, target)))
}

fn npm_runner_scan_tokens(args: &[String]) -> Vec<String> {
    runner_scan_tokens(
        args,
        NPM_RUNNER_VALUE_OPTIONS,
        &["-p", "--package"],
        &["--package="],
    )
}

fn pypi_runner_scan_tokens(args: &[String]) -> Vec<String> {
    runner_scan_tokens(
        args,
        PYPI_RUNNER_VALUE_OPTIONS,
        &["--from", "--spec", "--with"],
        &["--from=", "--spec=", "--with="],
    )
}

fn python_install_tokens(args: &[String]) -> Vec<String> {
    positional_args_with_values(args, PYTHON_VALUE_OPTIONS, |option, value| match option {
        "-e" | "--editable" => value.cloned(),
        _ => option
            .strip_prefix("--editable=")
            .or_else(|| option.strip_prefix("-e="))
            .or_else(|| option.strip_prefix("-e"))
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
    })
}

/// Flag installs that bypass the standard registry verification path: custom
/// registry/index overrides and remote URL or VCS installs. `scan_tokens`
/// holds the tokens that would be treated as package names.
fn detect_policy_blocks(
    ecosystem: &str,
    args: &[String],
    scan_tokens: &[String],
    env_overrides: &[String],
    policy: &HookPolicy,
    blocks: &mut Vec<BlockedPackage>,
    seen: &mut BTreeSet<(String, String)>,
) {
    let mut override_urls = Vec::new();
    for token in env_overrides {
        if let Some((_, value)) = token.split_once('=') {
            override_urls.push(value.trim().to_owned());
        }
    }
    let is_pypi = ecosystem.eq_ignore_ascii_case("pypi");
    if is_pypi
        && args
            .iter()
            .take_while(|token| *token != "--")
            .any(|token| token == "--trusted-host" || token.starts_with("--trusted-host="))
    {
        push_policy_block(
            blocks,
            seen,
            ecosystem,
            "--trusted-host",
            "insecure_tls_bypass",
            "pip --trusted-host permits insecure connections to the selected host".to_owned(),
        );
    }
    for (index, token) in args.iter().enumerate() {
        if let Some(value) = flag_value(token, args, index, REGISTRY_OVERRIDE_FLAGS).or_else(|| {
            is_pypi
                .then(|| flag_value(token, args, index, PYTHON_REGISTRY_OVERRIDE_FLAGS))
                .flatten()
        }) {
            override_urls.push(value.trim().to_owned());
        }
    }
    let has_pypi_requirement_file = is_pypi
        && args.iter().any(|t| {
            t == "-r"
                || t == "--requirement"
                || t.starts_with("--requirement=")
                || t.starts_with("-r=")
                || (t.starts_with("-r") && t.len() > 2)
        });
    let registry_override_trusted = !has_pypi_requirement_file
        && trusted_registries_cover_segment(ecosystem, &override_urls, scan_tokens, policy);

    if !registry_override_trusted {
        for token in env_overrides {
            if let Some((_, value)) = token.split_once('=') {
                push_policy_block(
                    blocks,
                    seen,
                    ecosystem,
                    value,
                    "custom_registry_override",
                    format!(
                        "custom registry override `{token}` bypasses mekiki registry verification"
                    ),
                );
            }
        }
        for (index, token) in args.iter().enumerate() {
            if let Some(value) =
                flag_value(token, args, index, REGISTRY_OVERRIDE_FLAGS).or_else(|| {
                    is_pypi
                        .then(|| flag_value(token, args, index, PYTHON_REGISTRY_OVERRIDE_FLAGS))
                        .flatten()
                })
            {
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
    }
    for (index, token) in args.iter().enumerate() {
        if let Some(value) = flag_value(token, args, index, NPM_CONFIG_FILE_FLAGS) {
            push_policy_block(
                blocks,
                seen,
                ecosystem,
                &value,
                "custom_registry_override",
                format!(
                    "custom config file override `{token} {value}` bypasses mekiki registry verification"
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
        } else if let Some(source) = remote_source_in_version(token) {
            push_policy_block(
                blocks,
                seen,
                ecosystem,
                &source,
                "unverified_remote_install",
                format!("remote source install `{token}` bypasses mekiki registry verification"),
            );
        }
    }
}

/// Flag `<pm> config set <key> <value>` commands that persist a registry or
/// index override (`npm config set registry ...`, `pip config set
/// global.index-url ...`). `args` starts after `config set`.
fn detect_config_set_poisoning(
    ecosystem: &str,
    args: &[String],
    key_markers: &[&str],
    blocks: &mut Vec<BlockedPackage>,
    seen: &mut BTreeSet<(String, String)>,
) {
    let positionals: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|t| !t.starts_with('-'))
        .collect();
    let key = positionals
        .first()
        .copied()
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(value) = positionals.get(1)
        && key_markers.iter().any(|marker| key.contains(marker))
    {
        push_policy_block(
            blocks,
            seen,
            ecosystem,
            value,
            "custom_registry_override",
            format!(
                "`config set {key} {value}` persists a registry override that bypasses mekiki registry verification"
            ),
        );
    }
}

fn parse_npm_like(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    for token in positional_args(args, NPM_VALUE_OPTIONS) {
        if let Some(name) = npm_name_from_token(&token) {
            push_unique(out, seen, "npm", &name);
        }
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
    for token in npm_runner_scan_tokens(args) {
        if let Some(name) = npm_name_from_token(&token) {
            push_unique(out, seen, "npm", &name);
        }
    }
}

/// Parse one-shot Python runners (`pipx install/run`, `uvx`, `uv tool run/install`).
fn parse_pypi_runner(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    for token in pypi_runner_scan_tokens(args) {
        if let Some(name) = python_name_from_token(&token) {
            push_unique(out, seen, "pypi", &name);
        }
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
        if remote_source_in_version(token).is_some() {
            return;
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
        if remote_source_in_version(&token).is_some() {
            continue;
        }
        push_unique(out, seen, "crates", strip_cargo_version(&token));
    }
}

fn parse_python(plan: &mut PlanCollector, args: &[String], requirements: bool) {
    if requirements {
        let mut tokens = args.iter().map(String::as_str);
        while let Some(token) = tokens.next() {
            let path = match token {
                "--" => break,
                "-r" | "--requirement" => tokens.next(),
                flag if takes_option_value(flag, PYTHON_VALUE_OPTIONS) => {
                    tokens.next();
                    continue;
                }
                _ => token
                    .strip_prefix("--requirement=")
                    .or_else(|| token.strip_prefix("-r="))
                    .or_else(|| token.strip_prefix("-r")),
            };
            if let Some(path) = path.filter(|p| !p.is_empty()) {
                plan.manifest_files.push(HookManifestRef {
                    ecosystem: "pypi".to_owned(),
                    path: path.to_owned(),
                });
            }
        }
    }
    for token in python_install_tokens(args) {
        if let Some(name) = python_name_from_token(&token) {
            push_unique(&mut plan.targets, &mut plan.seen, "pypi", &name);
        }
    }
}

fn parse_go(out: &mut Vec<HookPackage>, seen: &mut BTreeSet<(String, String)>, args: &[String]) {
    for token in positional_args(args, GO_VALUE_OPTIONS) {
        if matches!(token.as_str(), "./..." | "." | "std" | "all") {
            continue;
        }
        if remote_source_in_version(&token).is_some() {
            continue;
        }
        push_unique(out, seen, "go", strip_go_version(&token));
    }
}

fn parse_ruby(out: &mut Vec<HookPackage>, seen: &mut BTreeSet<(String, String)>, args: &[String]) {
    for token in positional_args(args, RUBY_VALUE_OPTIONS) {
        push_unique(out, seen, "rubygems", strip_redirection_suffix(&token));
    }
}

fn parse_composer(
    out: &mut Vec<HookPackage>,
    seen: &mut BTreeSet<(String, String)>,
    args: &[String],
) {
    for token in positional_args(args, COMPOSER_VALUE_OPTIONS) {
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

const MAVEN_VALUE_OPTIONS: &[&str] = &[
    "-f",
    "--file",
    "-s",
    "--settings",
    "-gs",
    "--global-settings",
    "-Dartifact",
];
const CONAN_VALUE_OPTIONS: &[&str] = &[
    "--requires",
    "--tool-requires",
    "-of",
    "--output-folder",
    "-r",
    "--remote",
    "-pr",
    "--profile",
    "-s",
    "--settings",
    "-o",
    "--options",
];

fn parse_additional_install(
    head: &str,
    args: &[String],
    full_args: &[String],
    env_overrides: &[String],
    plan: &mut PlanCollector,
    policy: &HookPolicy,
) {
    let verb = args[0].as_str();
    let rest = &args[1..];
    let (ecosystem, scan) = match (head, verb) {
        ("cabal", "install" | "v2-install") | ("stack", "install") => {
            ("hackage", positional_args(rest, &[]))
        }
        ("mix", "deps.get") => ("hex", Vec::new()),
        ("mix", "archive.install" | "escript.install") => {
            let packages = positional_args(rest, &[]);
            let source = match packages.as_slice() {
                [source, package, ..] if source == "github" => Some(format!("github:{package}")),
                [source, package, ..] if matches!(source.as_str(), "hex" | "git") => {
                    Some(package.clone())
                }
                [package, ..] => Some(package.clone()),
                [] => None,
            };
            ("hex", source.into_iter().collect())
        }
        ("dart" | "flutter", "pub") if rest.first().is_some_and(|arg| arg == "add") => {
            let rest = &rest[1..];
            let mut scan = positional_args(rest, &["--git-url", "--git-ref", "--git-path"]);
            scan.extend(remote_flag_values(rest, &["--git-url"]));
            ("pub", scan)
        }
        ("conan", "install") => {
            let mut scan = positional_args(rest, CONAN_VALUE_OPTIONS);
            scan.retain(|path| !path.ends_with("conanfile.txt") && !path.ends_with("conanfile.py"));
            scan.extend(remote_flag_values(rest, &["--requires", "--tool-requires"]));
            ("conan", scan)
        }
        ("vcpkg", "install") => (
            "vcpkg",
            positional_args(rest, &["--triplet", "--host-triplet"]),
        ),
        ("opam", "install") => ("opam", positional_args(rest, &[])),
        ("mvn", "dependency:get") => ("maven", remote_flag_values(full_args, &["-Dartifact"])),
        _ => return,
    };
    let names: Vec<_> = scan
        .iter()
        .filter_map(|token| scan_target_name(ecosystem, token))
        .collect();
    let before = plan.policy_blocks.len();
    detect_policy_blocks(
        ecosystem,
        rest,
        &scan,
        env_overrides,
        policy,
        &mut plan.policy_blocks,
        &mut plan.policy_seen,
    );
    if names.is_empty() && before == plan.policy_blocks.len() {
        push_policy_block(
            &mut plan.policy_blocks,
            &mut plan.policy_seen,
            ecosystem,
            &format!("{head} {verb}"),
            "unverified_manifest_install",
            "install command has no explicit package target to verify".to_owned(),
        );
    }
    for name in names {
        push_unique(&mut plan.targets, &mut plan.seen, ecosystem, &name);
    }
}

#[derive(Default)]
struct PlanCollector {
    manifest_files: Vec<HookManifestRef>,
    targets: Vec<HookPackage>,
    seen: BTreeSet<(String, String)>,
    policy_blocks: Vec<BlockedPackage>,
    policy_seen: BTreeSet<(String, String)>,
}

/// Maximum levels of shell indirection (`sh -c`, `eval`, `$(...)`, ...).
const MAX_INDIRECTION_DEPTH: usize = 4;

/// pip-style heads: `pip`, `pip3`, `pip3.12`, ...
fn is_pip_head(head: &str) -> bool {
    head == "pip"
        || head.strip_prefix("pip").is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
}

/// python-style heads: `python`, `python3`, `python3.12`, ...
fn is_python_head(head: &str) -> bool {
    head == "python"
        || head
            .strip_prefix("python")
            .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

fn package_manager_verb_count(head: &str, args: &[String]) -> usize {
    match (head, args.first().map(String::as_str)) {
        (h, Some("-m")) if is_python_head(h) => 3,
        ("uv", Some("pip" | "tool"))
        | ("dart" | "flutter", Some("pub"))
        | ("yarn", Some("global"))
        | ("dotnet", Some("add"))
        | ("npm" | "pnpm" | "yarn", Some("config")) => 2,
        (h, Some("config")) if is_pip_head(h) => 2,
        (
            "npm" | "pnpm" | "yarn" | "bun" | "deno" | "npx" | "bunx" | "cargo" | "uv" | "pipx"
            | "uvx" | "poetry" | "go" | "gem" | "bundle" | "composer" | "dotnet" | "cabal"
            | "stack" | "mix" | "dart" | "flutter" | "conan" | "vcpkg" | "opam" | "mvn",
            _,
        ) => 1,
        (h, _) if is_pip_head(h) => 1,
        _ => 0,
    }
}

fn leading_option_count(
    args: &[String],
    value_options: &[&str],
    start: usize,
    expanded: &[usize],
) -> usize {
    let mut count = 0;
    while let Some(option) = args.get(count) {
        if !option.starts_with('-') || expanded.contains(&(start + count)) {
            break;
        }
        count += 1 + usize::from(takes_option_value(option, value_options));
    }
    count.min(args.len())
}

/// Matches `-c` or combined short flag clusters containing `c` (e.g. `-lc`, `-ec`),
/// skipping values taken by common shell options such as `-o pipefail`.
fn shell_c_script(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        if token == "--" {
            return None;
        }
        if matches!(
            token.as_str(),
            "-o" | "-O" | "+o" | "+O" | "--rcfile" | "--init-file"
        ) {
            i += 2;
            continue;
        }
        if token == "-c"
            || (token.starts_with('-')
                && !token.starts_with("--")
                && token.len() > 1
                && token[1..].bytes().all(|b| b.is_ascii_alphabetic())
                && token[1..].contains('c'))
        {
            return args.get(i + 1).map(String::as_str);
        }
        if !token.starts_with('-') && !token.starts_with('+') {
            return None;
        }
        i += 1;
    }
    None
}

fn is_stdin_exec_segment(words: &[String]) -> bool {
    let trimmed = strip_leading_wrappers(words, &[]);
    let Some(first) = trimmed.first() else {
        return false;
    };
    let head = normalize_command_head(first);
    if !matches!(
        head.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "ash"
            | "fish"
            | "python"
            | "python3"
            | "node"
            | "perl"
            | "ruby"
            | "powershell"
            | "pwsh"
    ) && !is_python_head(&head)
    {
        return false;
    }
    let args = &trimmed[1..];
    args.is_empty() || args == ["-"] || args == ["-s"] || args == ["-s", "--"]
}

fn is_pipe_exec_source_segment(words: &[String]) -> bool {
    let trimmed = strip_leading_wrappers(words, &[]);
    let Some(first) = trimmed.first() else {
        return false;
    };
    let head = normalize_command_head(first);
    let args = &trimmed[1..];
    matches!(head.as_str(), "curl" | "wget")
        || (head == "base64" && args.iter().any(|a| a == "-d" || a == "--decode"))
        || (head == "xxd" && args.iter().any(|a| a == "-r"))
}

fn check_remote_pipe_exec(segments: &[String], plan: &mut PlanCollector) {
    let parsed: Vec<Vec<String>> = segments.iter().map(|s| shell_words(s).0).collect();
    for pair in parsed.windows(2) {
        if is_pipe_exec_source_segment(&pair[0]) && is_stdin_exec_segment(&pair[1]) {
            let preview = format!("{} | {}", pair[0].join(" "), pair[1].join(" "));
            push_policy_block(
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
                "shell",
                &preview,
                "unverified_remote_exec",
                format!(
                    "remote script execution `{}` bypasses mekiki verification",
                    crate::security::scrub_secrets(&preview)
                ),
            );
        }
    }
    // Check `eval $(curl ...)` / `eval $(wget ...)` on parsed command heads only.
    for words in &parsed {
        let trimmed = strip_leading_wrappers(words, &[]);
        if trimmed.len() >= 2
            && normalize_command_head(&trimmed[0]) == "eval"
            && trimmed[1..].iter().any(|w| {
                let lower = w.to_ascii_lowercase();
                lower.contains("$(curl") || lower.contains("$(wget")
            })
        {
            let preview = trimmed.join(" ");
            push_policy_block(
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
                "shell",
                &preview,
                "unverified_remote_exec",
                format!(
                    "remote script execution `{}` bypasses mekiki verification",
                    crate::security::scrub_secrets(&preview)
                ),
            );
        }
    }
}

/// Scan a command string: parse every shell segment, then recursively scan
/// the commands hidden behind shell indirection, up to a fixed depth. Env
/// assignments observed in outer segments stay in scope for inner commands.
fn scan_command(
    command: &str,
    depth: usize,
    inherited_env: &[String],
    plan: &mut PlanCollector,
    policy: &HookPolicy,
) {
    let segments = split_shell_segments(command);
    check_remote_pipe_exec(&segments, plan);
    for segment in segments {
        parse_segment(&segment, depth, inherited_env, plan, policy);
    }
    let inners = extract_shell_indirections(command);
    if depth >= MAX_INDIRECTION_DEPTH {
        if !inners.is_empty() {
            push_policy_block(
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
                "shell",
                "nested_indirection",
                "indirection_depth_exceeded",
                "shell indirection nesting exceeded maximum inspection depth".to_owned(),
            );
        }
        return;
    }
    for inner in inners {
        scan_command(&inner, depth + 1, inherited_env, plan, policy);
    }
}

fn parse_segment(
    segment: &str,
    depth: usize,
    inherited_env: &[String],
    plan: &mut PlanCollector,
    policy: &HookPolicy,
) {
    let (raw_words, expanded) = shell_words(segment);
    for token in &raw_words {
        let Some((key, _)) = token.split_once('=') else {
            break;
        };
        if is_untrusted_exec_env_key(key) {
            push_policy_block(
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
                "shell",
                key,
                "untrusted_exec_env",
                format!("environment override `{key}` can hijack command execution"),
            );
        }
    }
    let mut env_overrides: Vec<String> = inherited_env.to_vec();
    env_overrides.extend(
        raw_words
            .iter()
            .filter(|token| {
                token
                    .split_once('=')
                    .is_some_and(|(key, _)| is_registry_override_env_key(key))
            })
            .cloned(),
    );
    let words = strip_leading_wrappers(&raw_words, &expanded);
    let Some(first) = words.first() else {
        return;
    };
    let head_index = raw_words.len() - words.len();
    let command = normalize_command_head(first);
    let (head, full_args) = match (command.as_str(), &words[1..]) {
        (h, [flag, module, rest @ ..]) if is_python_head(h) && flag == "-m" && module == "pip" => {
            ("pip", rest)
        }
        (h, args) => (h, args),
    };
    let args_start = raw_words.len() - full_args.len();
    let option_values = match head {
        "composer" => COMPOSER_VALUE_OPTIONS,
        "mvn" => MAVEN_VALUE_OPTIONS,
        "npm" | "pnpm" | "yarn" | "bun" => NPM_VALUE_OPTIONS,
        "npx" | "bunx" => NPM_RUNNER_VALUE_OPTIONS,
        "go" => GO_VALUE_OPTIONS,
        h if is_pip_head(h) => PYTHON_VALUE_OPTIONS,
        _ => &[],
    };
    let skip = if is_python_head(head) {
        0
    } else {
        leading_option_count(full_args, option_values, args_start, &expanded)
    };
    let verb_start = args_start + skip;
    let verb_count = package_manager_verb_count(head, &full_args[skip..]);
    if expanded
        .iter()
        .any(|i| *i == head_index || (verb_start..verb_start + verb_count).contains(i))
    {
        push_policy_block(
            &mut plan.policy_blocks,
            &mut plan.policy_seen,
            "shell",
            "command_or_package_manager_verb",
            "unresolved_shell_expansion",
            "shell expansion prevents verification of the command or package-manager verb"
                .to_owned(),
        );
        return;
    }
    let install_after_options = full_args.get(skip).is_some_and(|verb| match head {
        "npm" | "pnpm" | "yarn" | "bun" => matches!(verb.as_str(), "add" | "install" | "i"),
        h if is_pip_head(h) => verb == "install",
        _ => false,
    });
    let args = if matches!(head, "composer" | "mvn") || install_after_options {
        &full_args[skip..]
    } else {
        full_args
    };
    if args.is_empty() {
        return;
    }

    // `uv --default-index <url>` / `uv --index <url>` before the subcommand
    // hide the install target from this parser, so they always remain blocks.
    // Flags after `pip install`/`add` are evaluated by the subcommand branch
    // and can be covered by a scoped trusted registry entry.
    if head == "uv" {
        let subcommand_end = args
            .iter()
            .position(|token| matches!(token.as_str(), "pip" | "add" | "tool"))
            .unwrap_or(args.len());
        let global_args = &args[..subcommand_end];
        for (index, token) in global_args.iter().enumerate() {
            if let Some(value) = flag_value(token, global_args, index, UV_INDEX_OVERRIDE_FLAGS) {
                push_policy_block(
                    &mut plan.policy_blocks,
                    &mut plan.policy_seen,
                    "pypi",
                    &value,
                    "custom_registry_override",
                    format!(
                        "custom registry override `{token} {value}` bypasses mekiki registry verification"
                    ),
                );
            }
        }
    }

    match head {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish"
            if shell_c_script(args).is_some() =>
        {
            if let Some(script) = shell_c_script(args) {
                if depth >= MAX_INDIRECTION_DEPTH {
                    push_policy_block(
                        &mut plan.policy_blocks,
                        &mut plan.policy_seen,
                        "shell",
                        "nested_indirection",
                        "indirection_depth_exceeded",
                        "shell indirection nesting exceeded maximum inspection depth".to_owned(),
                    );
                } else {
                    scan_command(script, depth + 1, &env_overrides, plan, policy);
                }
            }
        }
        "eval" => {
            if depth >= MAX_INDIRECTION_DEPTH {
                push_policy_block(
                    &mut plan.policy_blocks,
                    &mut plan.policy_seen,
                    "shell",
                    "nested_indirection",
                    "indirection_depth_exceeded",
                    "shell indirection nesting exceeded maximum inspection depth".to_owned(),
                );
            } else {
                let script = args.join(" ");
                scan_command(&script, depth + 1, &env_overrides, plan, policy);
            }
        }
        "npm" | "pnpm" | "yarn" if args[0] == "config" && args.len() >= 2 && args[1] == "set" => {
            detect_config_set_poisoning(
                "npm",
                &args[2..],
                &["registry"],
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
        }
        h if is_pip_head(h) && args[0] == "config" && args.len() >= 2 && args[1] == "set" => {
            detect_config_set_poisoning(
                "pypi",
                &args[2..],
                &["index-url"],
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
        }
        "npm" | "pnpm" | "yarn" | "bun" if matches!(args[0].as_str(), "add" | "install" | "i") => {
            let rest = &args[1..];
            let options = [&full_args[..skip], rest].concat();
            detect_policy_blocks(
                "npm",
                &options,
                &positional_args(rest, NPM_VALUE_OPTIONS),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_npm_like(&mut plan.targets, &mut plan.seen, rest);
        }
        "yarn" if args[0] == "global" && args.len() >= 2 && args[1] == "add" => {
            let rest = &args[2..];
            detect_policy_blocks(
                "npm",
                rest,
                &positional_args(rest, NPM_VALUE_OPTIONS),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_npm_like(&mut plan.targets, &mut plan.seen, rest);
        }
        "deno" if args[0] == "add" => {
            for token in positional_args(&args[1..], &[]) {
                if let Some(name) = token.strip_prefix("npm:") {
                    push_unique(
                        &mut plan.targets,
                        &mut plan.seen,
                        "npm",
                        strip_npm_version(name),
                    );
                }
            }
        }
        "pnpm" | "yarn" if args[0] == "dlx" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "npm",
                rest,
                &npm_runner_scan_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_npm_runner(&mut plan.targets, &mut plan.seen, rest);
        }
        "npx" | "bunx" => {
            let rest = args;
            detect_policy_blocks(
                "npm",
                rest,
                &npm_runner_scan_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_npm_runner(&mut plan.targets, &mut plan.seen, rest);
        }
        "npm" if args[0] == "exec" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "npm",
                rest,
                &npm_runner_scan_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_npm_runner(&mut plan.targets, &mut plan.seen, rest);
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
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_cargo(&mut plan.targets, &mut plan.seen, rest);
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
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_cargo_binstall(&mut plan.targets, &mut plan.seen, rest);
        }
        h if is_pip_head(h) && args[0] == "install" => {
            let rest = &args[1..];
            let options = [&full_args[..skip], rest].concat();
            detect_policy_blocks(
                "pypi",
                &options,
                &python_install_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_python(plan, rest, true);
        }
        "uv" if args.len() >= 2 && args[0] == "pip" && args[1] == "install" => {
            let rest = &args[2..];
            detect_policy_blocks(
                "pypi",
                rest,
                &python_install_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_python(plan, rest, true);
        }
        "uv" if args.len() >= 2
            && args[0] == "tool"
            && matches!(args[1].as_str(), "run" | "install") =>
        {
            let rest = &args[2..];
            detect_policy_blocks(
                "pypi",
                rest,
                &pypi_runner_scan_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_pypi_runner(&mut plan.targets, &mut plan.seen, rest);
        }
        "pipx" if matches!(args[0].as_str(), "install" | "run") => {
            let rest = &args[1..];
            detect_policy_blocks(
                "pypi",
                rest,
                &pypi_runner_scan_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_pypi_runner(&mut plan.targets, &mut plan.seen, rest);
        }
        "uvx" => {
            let rest = args;
            detect_policy_blocks(
                "pypi",
                rest,
                &pypi_runner_scan_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_pypi_runner(&mut plan.targets, &mut plan.seen, rest);
        }
        "uv" | "poetry" if args[0] == "add" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "pypi",
                rest,
                &python_install_tokens(rest),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_python(plan, rest, head == "uv");
        }
        "go" if matches!(args[0].as_str(), "get" | "install") => {
            let rest = &args[1..];
            detect_policy_blocks(
                "go",
                rest,
                &positional_args(rest, GO_VALUE_OPTIONS),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_go(&mut plan.targets, &mut plan.seen, rest);
        }
        "gem" if args[0] == "install" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "rubygems",
                rest,
                &positional_args(rest, RUBY_VALUE_OPTIONS),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_ruby(&mut plan.targets, &mut plan.seen, rest);
        }
        "bundle" if args[0] == "add" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "rubygems",
                rest,
                &positional_args(rest, RUBY_VALUE_OPTIONS),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_ruby(&mut plan.targets, &mut plan.seen, rest);
        }
        "composer" if args[0] == "require" => {
            let rest = &args[1..];
            detect_policy_blocks(
                "packagist",
                rest,
                &positional_args(rest, COMPOSER_VALUE_OPTIONS),
                &env_overrides,
                policy,
                &mut plan.policy_blocks,
                &mut plan.policy_seen,
            );
            parse_composer(&mut plan.targets, &mut plan.seen, rest);
        }
        "dotnet" if args[0] == "add" => {
            if let Some(pos) = args.iter().position(|t| t == "package")
                && let Some(package) = args.get(pos + 1)
                && !package.starts_with('-')
            {
                push_unique(
                    &mut plan.targets,
                    &mut plan.seen,
                    "nuget",
                    strip_redirection_suffix(package),
                );
            }
        }
        _ => parse_additional_install(head, args, full_args, &env_overrides, plan, policy),
    }
}

pub fn extract_install_plan_with_policy(command: &str, policy: &HookPolicy) -> HookPlan {
    let mut plan = PlanCollector::default();
    scan_command(command, 0, &[], &mut plan, policy);
    HookPlan {
        targets: plan.targets,
        manifest_files: plan.manifest_files,
        policy_blocks: plan.policy_blocks,
    }
}

pub fn extract_install_plan(command: &str) -> HookPlan {
    extract_install_plan_with_policy(command, &HookPolicy::default())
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
    crate::security::scrub_secrets(&out)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn has_block(plan: &HookPlan, flag: &str) -> bool {
        plan.policy_blocks
            .iter()
            .any(|block| block.risk_flags.iter().any(|f| f == flag))
    }

    fn assert_target(command: &str, ecosystem: &str, package: &str) {
        let plan = extract_install_plan(command);
        assert_eq!(
            plan.targets,
            [HookPackage {
                ecosystem: ecosystem.into(),
                package: package.into()
            }],
            "{command}"
        );
        assert!(
            plan.policy_blocks.is_empty(),
            "{command}: {:?}",
            plan.policy_blocks
        );
    }

    #[test]
    fn eval_stops_at_the_shell_indirection_limit() {
        let command = format!(
            "{}npm install lodash",
            "eval ".repeat(MAX_INDIRECTION_DEPTH)
        );
        assert_target(&command, "npm", "lodash");
        let command = format!("{}npm install lodash", "eval ".repeat(1024));
        let plan = extract_install_plan(&command);
        assert!(plan.targets.is_empty());
        assert!(has_block(&plan, "indirection_depth_exceeded"));
    }

    #[test]
    fn unresolved_shell_expansions_block_command_heads_and_verbs() {
        for command in [
            "npm${IFS}install lodash",
            "$COMMAND",
            "sudo env MODE=ci $COMMAND install lodash",
            "npm $VERB lodash",
            "npm --tag latest $VERB lodash",
            "npm `printf install` lodash",
            "npm \"${VERB}\" lodash",
            "python -m pip $VERB requests",
            "python -m pip --timeout 5 $VERB requests",
            "uv pip ${VERB} requests",
            "flutter pub $VERB dio",
        ] {
            assert!(
                has_block(&extract_install_plan(command), "unresolved_shell_expansion"),
                "{command}"
            );
        }
        for command in [
            "'$COMMAND' install lodash",
            "npm '$VERB' lodash",
            r"npm \$VERB lodash",
            "echo $MESSAGE",
        ] {
            assert!(
                !has_block(&extract_install_plan(command), "unresolved_shell_expansion"),
                "{command}"
            );
        }
    }

    #[test]
    fn pip_editable_values_reach_remote_and_package_checks() {
        for command in [
            "pip install -e git+https://example.invalid/project.git#egg=project",
            "pip install --editable https://example.invalid/project.tar.gz",
            "pip3 install --editable=git+https://example.invalid/project.git",
            "python -m pip install -egit+https://example.invalid/project.git",
            "uv pip install -e 'project @ https://example.invalid/project.tar.gz'",
        ] {
            let plan = extract_install_plan(command);
            assert!(has_block(&plan, "unverified_remote_install"), "{command}");
            assert!(plan.targets.is_empty(), "{command}");
        }
        assert_target("pip install -e project", "pypi", "project");
        assert_target(
            "pip install --editable ./project requests",
            "pypi",
            "requests",
        );
    }

    #[test]
    fn shell_comments_only_start_at_unquoted_word_boundaries() {
        assert_target("npm install lodash # pin for CI", "npm", "lodash");
        assert_target(
            "npm install lodash # ; npm install ignored\n",
            "npm",
            "lodash",
        );
        assert_target(
            "npm install lodash # `npm install ignored`",
            "npm",
            "lodash",
        );
        assert_target("npm install 'lodash#literal'", "npm", "lodash#literal");
        assert_target(r"npm install lodash\#literal", "npm", "lodash#literal");
        assert_target("npm install lodash#literal", "npm", "lodash#literal");
        assert_target("echo hello # ignored\nnpm install lodash", "npm", "lodash");
        let from_array = parse_hook_stdin(
            r##"{"tool_name":"Bash","tool_input":{"command":["npm","install","#literal"]}}"##,
        )
        .unwrap()
        .unwrap();
        assert_target(&from_array, "npm", "#literal");
    }

    #[test]
    fn option_values_are_not_reported_as_packages() {
        assert_target(
            "pip install --timeout 5 --retries 3 --proxy proxy.example.invalid --upgrade-strategy only-if-needed --platform any --python-version 3.12 --implementation cp --abi abi3 requests",
            "pypi",
            "requests",
        );
        assert_target("npm install --tag next lodash", "npm", "lodash");
        assert_target("npm --tag next install lodash", "npm", "lodash");
        assert_target("pip --timeout 5 install requests", "pypi", "requests");
        assert_target(
            "go get -tags integration example.invalid/team/project",
            "go",
            "example.invalid/team/project",
        );
        assert_target(
            "composer require --working-dir vendor acme/tool",
            "packagist",
            "acme/tool",
        );
        assert_target(
            "composer -d vendor require acme/tool",
            "packagist",
            "acme/tool",
        );
    }

    #[test]
    fn pip_trusted_host_emits_an_insecure_tls_policy_block() {
        for command in [
            "pip install --trusted-host pypi.example.invalid requests",
            "pip --trusted-host pypi.example.invalid install requests",
            "python -m pip install --trusted-host=pypi.example.invalid requests",
            "python -m pip --trusted-host pypi.example.invalid install requests",
        ] {
            let plan = extract_install_plan(command);
            assert!(has_block(&plan, "insecure_tls_bypass"), "{command}");
            assert_eq!(plan.targets.len(), 1, "{command}");
            assert_eq!(plan.targets[0].package, "requests", "{command}");
        }
        let plan = extract_install_plan("pip install -- --trusted-host");
        assert!(!has_block(&plan, "insecure_tls_bypass"));
    }

    #[test]
    fn additional_package_manager_install_commands_resolve_package_names() {
        for (command, ecosystem, package) in [
            ("cabal install aeson", "hackage", "aeson"),
            ("cabal v2-install aeson-2.2.0", "hackage", "aeson"),
            ("stack install text", "hackage", "text"),
            ("mix archive.install hex phx_new 1.8.0", "hex", "phx_new"),
            ("mix escript.install hex ex_doc", "hex", "ex_doc"),
            ("dart pub add dio:^5.0.0", "pub", "dio"),
            ("flutter pub add dev:mockito", "pub", "mockito"),
            ("conan install --requires=fmt/11.0.0", "conan", "fmt"),
            ("vcpkg install zlib:x64-linux", "vcpkg", "zlib"),
            ("opam install dune", "opam", "dune"),
            (
                "mvn dependency:get -Dartifact=com.google.guava:guava:33.0.0",
                "maven",
                "com.google.guava:guava",
            ),
            (
                "mvn -q -Dartifact=com.google.guava:guava:33.0.0 dependency:get",
                "maven",
                "com.google.guava:guava",
            ),
        ] {
            assert_target(command, ecosystem, package);
        }
        let plan = extract_install_plan("mix deps.get --only prod");
        assert!(has_block(&plan, "unverified_manifest_install"));
    }
}
