use crate::audit::{UNVERIFIED_SOURCE_ECOSYSTEM, unverified_report};
use crate::config::HookPolicy;
use crate::verify::{VerifyReport, VerifyStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::rc::Rc;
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
                    '\'' | '"'
                        | ';'
                        | '|'
                        | '&'
                        | '$'
                        | '`'
                        | '('
                        | ')'
                        | '<'
                        | '>'
                        | '\\'
                        | '#'
                        | '{'
                        | '}'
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

/// Longest command that is parsed; the rest is flagged instead of inspected.
const MAX_COMMAND_BYTES: usize = 64 * 1024;

/// Marker ecosystem for input that could not be resolved to a package. It rides
/// the normal target list so `evaluate_hook_reports` can apply the run mode.
pub(crate) const UNPARSED_ECOSYSTEM: &str = "shell-parse";

/// Maximum levels of shell indirection (`sh -c`, `eval`, `$(...)`, ...).
const MAX_INDIRECTION_DEPTH: usize = 4;

#[derive(Debug, Default, Clone)]
struct Word {
    text: String,
    /// Holds a `$...` or backtick expansion the shell resolves at run time.
    expanded: bool,
    /// Holds an unquoted `{a,b}` or `{1..3}` brace expansion.
    brace: bool,
}

#[derive(Debug, Default)]
struct Heredoc {
    body: String,
    /// Unquoted delimiters let the shell run substitutions inside the body.
    expands: bool,
}

#[derive(Debug, Default)]
struct SimpleCommand {
    words: Vec<Word>,
    /// Stdin is the previous command's stdout.
    piped: bool,
    /// Scripts inside `$(...)`, backticks, and process substitutions.
    subs: Vec<String>,
    subshell: Option<String>,
    heredocs: Vec<Heredoc>,
    herestrings: Vec<String>,
    stdin_redirected: bool,
    stdin_file: Option<String>,
    stdout_file: Option<String>,
}

#[derive(Clone, Copy)]
enum Frame {
    Paren,
    /// Parentheses of `((...))`, where `<<` is a shift rather than a heredoc.
    Arith,
    Brace,
    Double,
    Backtick,
}

#[derive(Clone, Copy)]
enum Redirect {
    Output,
    Input,
    HereString,
    Heredoc { strip_tabs: bool },
    Discard,
}

fn is_word_boundary(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>'
    )
}

fn find_char(chars: &[char], from: usize, needle: char) -> Option<usize> {
    (from..chars.len()).find(|&i| chars[i] == needle)
}

fn ansi_c_end(chars: &[char], mut i: usize) -> Option<usize> {
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 2,
            '\'' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// Decodes the body of a `$'...'` string.
fn decode_ansi_c(chars: &[char]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' || i + 1 >= chars.len() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let escape = chars[i + 1];
        i += 2;
        let (radix, max_digits) = match escape {
            'x' => (16, 2),
            'u' => (16, 4),
            'U' => (16, 8),
            '0'..='7' => {
                i -= 1;
                (8, 3)
            }
            other => {
                out.push(match other {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    'a' => '\x07',
                    'b' => '\x08',
                    'e' | 'E' => '\x1b',
                    'f' => '\x0c',
                    'v' => '\x0b',
                    same => same,
                });
                continue;
            }
        };
        let digits: String = chars[i..]
            .iter()
            .take(max_digits)
            .take_while(|c| c.is_digit(radix))
            .collect();
        i += digits.len();
        if let Some(c) = u32::from_str_radix(&digits, radix)
            .ok()
            .and_then(char::from_u32)
        {
            out.push(c);
        }
    }
    out
}

/// Returns the heredoc delimiter at `i`, the index after it, and whether the
/// body expands (an unquoted delimiter).
fn heredoc_delimiter(chars: &[char], mut i: usize) -> (String, usize, bool) {
    let mut delimiter = String::new();
    let mut expands = true;
    while chars.get(i).is_some_and(|c| matches!(c, ' ' | '\t')) {
        i += 1;
    }
    while i < chars.len() && !is_word_boundary(chars[i]) {
        if matches!(chars[i], '\'' | '"' | '\\') {
            expands = false;
        } else {
            delimiter.push(chars[i]);
        }
        i += 1;
    }
    (delimiter, i, expands)
}

/// Returns a heredoc body and the index after its terminator line.
fn read_heredoc(
    chars: &[char],
    mut i: usize,
    delimiter: &str,
    strip_tabs: bool,
    expands: bool,
) -> (String, usize) {
    let mut body = String::new();
    let mut line = String::new();
    while i < chars.len() {
        let end = find_char(chars, i, '\n').unwrap_or(chars.len());
        let segment = &chars[i..end];
        line.extend(segment);
        i = (end + 1).min(chars.len());
        // An expanding body joins backslash-newline before matching the terminator.
        let escapes = segment.iter().rev().take_while(|&&c| c == '\\').count();
        if expands && escapes % 2 == 1 {
            line.pop();
            continue;
        }
        let mut candidate = line.trim_end_matches('\r');
        if strip_tabs {
            candidate = candidate.trim_start_matches('\t');
        }
        if candidate == delimiter {
            return (body, i);
        }
        body.push_str(&line);
        body.push('\n');
        line.clear();
    }
    body.push_str(&line);
    (body, i)
}

/// Whether the `(` at `i` is the second half of an arithmetic `((`.
fn opens_arithmetic(chars: &[char], i: usize) -> bool {
    i >= 1
        && chars[i - 1] == '('
        && (i < 2 || matches!(chars[i - 2], '$' | ' ' | '\t' | '\n' | ';' | '&' | '|'))
}

/// Whether the reserved word `keyword` starts at `i` in command position.
fn keyword_at(chars: &[char], i: usize, keyword: &str) -> bool {
    let mut end = i;
    for expected in keyword.chars() {
        if chars.get(end) != Some(&expected) {
            return false;
        }
        end += 1;
    }
    if chars.get(end).is_some_and(|&c| !is_word_boundary(c)) {
        return false;
    }
    let mut at = i;
    while at > 0 && matches!(chars[at - 1], ' ' | '\t') {
        at -= 1;
    }
    if at == 0 || matches!(chars[at - 1], '(' | ')' | ';' | '&' | '|' | '\n' | '{') {
        return true;
    }
    if at == i {
        return false;
    }
    // `in esac` closes an empty `case`; `in case` never opens one.
    let preceding: &[&str] = if keyword == "esac" {
        &["then", "do", "else", "in"]
    } else {
        &["then", "do", "else"]
    };
    preceding.iter().any(|word| {
        at >= word.len()
            && chars[at - word.len()..at].iter().copied().eq(word.chars())
            && (at == word.len() || is_word_boundary(chars[at - word.len() - 1]))
    })
}

/// Finds the character closing a construct opened just before `start`.
/// A single forward pass with an explicit stack keeps this linear.
fn find_close(chars: &[char], start: usize, outer: Frame) -> Option<usize> {
    let mut stack = vec![outer];
    let mut heredocs: Vec<(String, bool, bool)> = Vec::new();
    // Stack depth of each open `case`, whose pattern `)` closes nothing.
    let mut cases: Vec<usize> = Vec::new();
    let mut i = start;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match (*stack.last()?, c) {
            (_, '\\') => i += 1,
            (Frame::Paren, ')') if cases.last() == Some(&stack.len()) => {}
            (Frame::Paren, 'c') if keyword_at(chars, i, "case") => cases.push(stack.len()),
            (Frame::Paren, 'e')
                if cases.last() == Some(&stack.len()) && keyword_at(chars, i, "esac") =>
            {
                cases.pop();
            }
            (Frame::Double, '"')
            | (Frame::Backtick, '`')
            | (Frame::Paren | Frame::Arith, ')')
            | (Frame::Brace, '}') => {
                stack.pop();
                if stack.is_empty() {
                    return Some(i);
                }
            }
            (Frame::Backtick, _) => {}
            (_, '$') if next == Some('(') => {
                stack.push(Frame::Paren);
                i += 1;
            }
            (_, '$') if next == Some('{') => {
                stack.push(Frame::Brace);
                i += 1;
            }
            (_, '`') => stack.push(Frame::Backtick),
            (Frame::Double, _) => {}
            (_, '"') => stack.push(Frame::Double),
            (_, '\'') => i = find_char(chars, i + 1, '\'')?,
            (_, '$') if next == Some('\'') => i = ansi_c_end(chars, i + 2)?,
            (Frame::Arith, '(') => stack.push(Frame::Arith),
            (Frame::Paren, '(') => stack.push(if opens_arithmetic(chars, i) {
                Frame::Arith
            } else {
                Frame::Paren
            }),
            (Frame::Paren, '#') if i == 0 || is_word_boundary(chars[i - 1]) => {
                i = find_char(chars, i, '\n').unwrap_or(chars.len());
                continue;
            }
            (Frame::Paren, '<') if next == Some('<') => {
                if chars.get(i + 2) == Some(&'<') {
                    i += 2;
                } else {
                    let strip = chars.get(i + 2) == Some(&'-');
                    let (delimiter, end, expands) =
                        heredoc_delimiter(chars, i + 2 + usize::from(strip));
                    // A numeric "delimiter" is an arithmetic shift.
                    if delimiter.starts_with(|c: char| !c.is_ascii_digit()) {
                        heredocs.push((delimiter, strip, expands));
                    }
                    i = end;
                    continue;
                }
            }
            (Frame::Paren, '\n') if !heredocs.is_empty() => {
                i += 1;
                for (delimiter, strip, expands) in heredocs.drain(..) {
                    i = read_heredoc(chars, i, &delimiter, strip, expands).1;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Whether `inner` is one parenthesized group, as in `$((...))` arithmetic.
fn is_arithmetic(inner: &[char]) -> bool {
    inner.first() == Some(&'(')
        && find_close(inner, 1, Frame::Arith) == Some(inner.len().saturating_sub(1))
}

/// Collects `$(...)` and backtick scripts from text that is not a command.
fn embedded_substitutions(chars: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let found = match chars[i] {
            '\\' => {
                i += 2;
                continue;
            }
            // Arithmetic is not a script, but may contain substitutions.
            '$' if chars.get(i + 1) == Some(&'(') && chars.get(i + 2) == Some(&'(') => {
                i += 3;
                continue;
            }
            '$' if chars.get(i + 1) == Some(&'(') => Some((i + 2, Frame::Paren)),
            '`' => Some((i + 1, Frame::Backtick)),
            _ => None,
        };
        if let Some((start, frame)) = found {
            // Stop at the first unmatched opener to avoid rescanning the rest.
            let Some(end) = find_close(chars, start, frame) else {
                out.push(chars[start..].iter().collect());
                break;
            };
            out.push(chars[start..end].iter().collect());
            i = end;
        }
        i += 1;
    }
    out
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

fn is_reserved_prefix(word: &str) -> bool {
    matches!(
        word,
        "if" | "then"
            | "elif"
            | "else"
            | "fi"
            | "do"
            | "done"
            | "while"
            | "until"
            | "esac"
            | "!"
            | "{"
            | "}"
    )
}

struct Lexed {
    commands: Vec<SimpleCommand>,
    unterminated: bool,
}

struct Lexer<'a> {
    chars: &'a [char],
    pos: usize,
    commands: Vec<SimpleCommand>,
    current: SimpleCommand,
    word: Option<Word>,
    quoted: bool,
    brace: u8,
    redirect: Option<Redirect>,
    /// Owning command index, delimiter, strip tabs, expands.
    pending: Vec<(usize, String, bool, bool)>,
    unterminated: bool,
    has_case: bool,
}

fn lex(script: &str) -> Lexed {
    let chars: Vec<char> = script.chars().collect();
    let mut lexer = Lexer {
        chars: &chars,
        pos: 0,
        commands: Vec::new(),
        current: SimpleCommand::default(),
        word: None,
        quoted: false,
        brace: 0,
        redirect: None,
        pending: Vec::new(),
        unterminated: false,
        has_case: false,
    };
    lexer.run();
    Lexed {
        commands: lexer.commands,
        unterminated: lexer.unterminated,
    }
}

impl Lexer<'_> {
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn word(&mut self) -> &mut Word {
        self.word.get_or_insert_with(Word::default)
    }

    fn push_range(&mut self, start: usize, end: usize) {
        let chars = self.chars;
        self.word().text.extend(&chars[start..end]);
    }

    fn plain(&mut self, c: char) {
        let previous_dot = self.word.as_ref().is_some_and(|w| w.text.ends_with('.'));
        match c {
            '{' if self.brace == 0 => self.brace = 1,
            ',' if self.brace == 1 => self.brace = 2,
            '.' if self.brace == 1 && previous_dot => self.brace = 2,
            '}' if self.brace == 2 => self.word().brace = true,
            _ => {}
        }
        self.word().text.push(c);
        self.pos += 1;
    }

    fn end_word(&mut self) {
        let quoted = std::mem::take(&mut self.quoted);
        self.brace = 0;
        let Some(word) = self.word.take() else {
            return;
        };
        match self.redirect.take() {
            Some(Redirect::HereString) => self.current.herestrings.push(word.text),
            Some(Redirect::Heredoc { strip_tabs }) => {
                self.pending
                    .push((self.commands.len(), word.text, strip_tabs, !quoted));
            }
            Some(Redirect::Output) => self.current.stdout_file = Some(word.text),
            Some(Redirect::Input) => {
                self.current.stdin_redirected = true;
                self.current.stdin_file = Some(word.text);
            }
            Some(Redirect::Discard) => {}
            None => {
                self.has_case |= word.text == "case";
                self.current.words.push(word);
            }
        }
    }

    fn end_command(&mut self, pipe: bool) {
        self.end_word();
        self.redirect = None;
        let current = &self.current;
        let empty = current.words.is_empty()
            && current.subs.is_empty()
            && current.subshell.is_none()
            && current.herestrings.is_empty()
            && current.stdout_file.is_none()
            && !self
                .pending
                .last()
                .is_some_and(|p| p.0 == self.commands.len());
        if empty {
            self.current.piped |= pipe;
        } else {
            let next = SimpleCommand {
                piped: pipe,
                ..SimpleCommand::default()
            };
            self.commands
                .push(std::mem::replace(&mut self.current, next));
        }
    }

    fn newline(&mut self) {
        self.end_command(false);
        self.pos += 1;
        for (owner, delimiter, strip_tabs, expands) in std::mem::take(&mut self.pending) {
            let (body, next) = read_heredoc(self.chars, self.pos, &delimiter, strip_tabs, expands);
            self.pos = next;
            if let Some(command) = self.commands.get_mut(owner) {
                command.heredocs.push(Heredoc { body, expands });
            }
        }
    }

    /// Returns the closer of an opener; after one miss every opener is literal.
    fn closer(&mut self, start: usize, frame: Frame) -> Option<usize> {
        if self.unterminated {
            return None;
        }
        let end = find_close(self.chars, start, frame);
        self.unterminated = end.is_none();
        end
    }

    fn backtick(&mut self) {
        let start = self.pos;
        if let Some(end) = self.closer(start + 1, Frame::Backtick) {
            let script = self.chars[start + 1..end].iter().collect();
            self.current.subs.push(script);
            self.push_range(start, end + 1);
            self.word().expanded = true;
            self.pos = end + 1;
        } else {
            self.word().text.push('`');
            self.pos += 1;
        }
    }

    fn dollar(&mut self, in_double: bool) {
        let start = self.pos;
        let chars = self.chars;
        match self.peek(1) {
            Some(open @ ('(' | '{')) => {
                let frame = if open == '(' {
                    Frame::Paren
                } else {
                    Frame::Brace
                };
                if let Some(end) = self.closer(start + 2, frame) {
                    let inner = &chars[start + 2..end];
                    if open == '{' || is_arithmetic(inner) {
                        self.current.subs.extend(embedded_substitutions(inner));
                    } else {
                        self.current.subs.push(inner.iter().collect());
                    }
                    self.push_range(start, end + 1);
                    self.word().expanded = true;
                    self.pos = end + 1;
                    return;
                }
                self.word().text.push('$');
            }
            Some('\'') if !in_double => {
                if let Some(end) = ansi_c_end(chars, start + 2) {
                    let decoded = decode_ansi_c(&chars[start + 2..end]);
                    self.word().text.push_str(&decoded);
                    self.quoted = true;
                    self.pos = end + 1;
                } else {
                    self.unterminated = true;
                    self.pos = chars.len();
                }
                return;
            }
            Some('"') if !in_double => {
                self.pos += 1;
                return;
            }
            Some(c) => {
                self.word().expanded |= c.is_ascii_alphanumeric() || "_@*#?-$!".contains(c);
                self.word().text.push('$');
            }
            None => self.word().text.push('$'),
        }
        self.pos += 1;
    }

    fn double_quoted(&mut self) {
        self.quoted = true;
        self.word();
        self.pos += 1;
        while let Some(c) = self.peek(0) {
            match c {
                '"' => {
                    self.pos += 1;
                    return;
                }
                '\\' => match self.peek(1) {
                    Some('\n') => self.pos += 2,
                    Some(next @ ('$' | '`' | '"' | '\\')) => {
                        self.word().text.push(next);
                        self.pos += 2;
                    }
                    _ => {
                        self.word().text.push('\\');
                        self.pos += 1;
                    }
                },
                '$' => self.dollar(true),
                '`' => self.backtick(),
                _ => {
                    self.word().text.push(c);
                    self.pos += 1;
                }
            }
        }
        self.unterminated = true;
    }

    fn redirection(&mut self, c: char) {
        let next = self.peek(1);
        if c != '&' && next == Some('(') {
            if let Some(end) = self.closer(self.pos + 2, Frame::Paren) {
                let script = self.chars[self.pos + 2..end].iter().collect();
                self.current.subs.push(script);
                self.current.stdin_redirected |= matches!(self.redirect, Some(Redirect::Input));
                self.push_range(self.pos, end + 1);
                self.pos = end + 1;
            } else {
                self.plain(c);
            }
            return;
        }
        // Keep `pkg>=1.0` whole; `2>=x` is still a redirection.
        if c != '&'
            && next == Some('=')
            && self
                .word
                .as_ref()
                .and_then(|w| w.text.chars().last())
                .is_some_and(|last| !last.is_ascii_digit())
        {
            self.plain(c);
            return;
        }
        if !self.quoted
            && self
                .word
                .as_ref()
                .is_some_and(|w| is_redirection_fd_prefix(&w.text))
        {
            self.word = None;
            self.brace = 0;
        } else {
            self.end_word();
        }
        let third = self.peek(2);
        let (length, kind) = match c {
            '&' => (if third == Some('>') { 3 } else { 2 }, Redirect::Output),
            '>' => match next {
                Some('>' | '|') => (2, Redirect::Output),
                Some('&') => (2, Redirect::Discard),
                _ => (1, Redirect::Output),
            },
            _ => match (next, third) {
                (Some('<'), Some('<')) => (3, Redirect::HereString),
                (Some('<'), Some('-')) => (3, Redirect::Heredoc { strip_tabs: true }),
                (Some('<'), _) => (2, Redirect::Heredoc { strip_tabs: false }),
                (Some('&' | '>'), _) => (2, Redirect::Discard),
                _ => (1, Redirect::Input),
            },
        };
        self.redirect = Some(kind);
        self.pos += length;
    }

    fn open_paren(&mut self) {
        // `name=(a b)` is an array, not a subshell.
        if self.word.as_ref().is_some_and(|w| w.text.ends_with('='))
            && let Some(end) = self.closer(self.pos + 1, Frame::Paren)
        {
            let inner = &self.chars[self.pos + 1..end];
            self.current.subs.extend(embedded_substitutions(inner));
            self.push_range(self.pos, end + 1);
            self.pos = end + 1;
            return;
        }
        // `((...))` evaluates arithmetic rather than running a command.
        if self.peek(1) == Some('(')
            && let Some(end) = self.closer(self.pos + 1, Frame::Paren)
            && is_arithmetic(&self.chars[self.pos + 1..end])
        {
            let inner = &self.chars[self.pos + 1..end];
            self.current.subs.extend(embedded_substitutions(inner));
            self.end_word();
            self.pos = end + 1;
            return;
        }
        let mut next = self.pos + 1;
        while self
            .chars
            .get(next)
            .is_some_and(|c| matches!(c, ' ' | '\t'))
        {
            next += 1;
        }
        // `name()` declares a function; the body is parsed as ordinary commands.
        if self.chars.get(next) == Some(&')') {
            self.word = None;
            self.current.words.clear();
            self.pos = next + 1;
            return;
        }
        self.end_word();
        let command_position = self.current.subshell.is_none()
            && self
                .current
                .words
                .iter()
                .all(|w| is_reserved_prefix(&w.text) || w.text == "time");
        if command_position && let Some(end) = self.closer(self.pos + 1, Frame::Paren) {
            self.current.subshell = Some(self.chars[self.pos + 1..end].iter().collect());
            self.pos = end + 1;
            return;
        }
        self.end_command(false);
        self.pos += 1;
    }

    fn run(&mut self) {
        while let Some(c) = self.peek(0) {
            match c {
                '\\' => match self.peek(1) {
                    Some('\n') => self.pos += 2,
                    // Bash escapes the CR only, so the newline still ends the command.
                    Some('\r') if self.peek(2) == Some('\n') => self.pos += 2,
                    Some(next) => {
                        self.word().text.push(next);
                        self.quoted = true;
                        self.pos += 2;
                    }
                    None => self.pos += 1,
                },
                '\'' => {
                    self.quoted = true;
                    self.word();
                    let end = find_char(self.chars, self.pos + 1, '\'');
                    self.unterminated |= end.is_none();
                    let end = end.unwrap_or(self.chars.len());
                    self.push_range(self.pos + 1, end);
                    self.pos = end + 1;
                }
                '"' => self.double_quoted(),
                '$' => self.dollar(false),
                '`' => self.backtick(),
                ' ' | '\t' | '\r' => {
                    self.end_word();
                    self.pos += 1;
                }
                '\n' => self.newline(),
                '#' if self.word.is_none() => {
                    self.pos = find_char(self.chars, self.pos, '\n').unwrap_or(self.chars.len());
                }
                ';' => {
                    self.end_command(false);
                    self.pos += 1;
                    while matches!(self.peek(0), Some(';' | '&')) {
                        self.pos += 1;
                    }
                }
                '&' if self.peek(1) == Some('>') => self.redirection(c),
                '&' => {
                    self.end_command(false);
                    self.pos += if self.peek(1) == Some('&') { 2 } else { 1 };
                }
                '|' if self.peek(1) == Some('|') => {
                    self.end_command(false);
                    self.pos += 2;
                }
                '|' => {
                    self.end_command(true);
                    self.pos += if self.peek(1) == Some('&') { 2 } else { 1 };
                }
                '<' | '>' => self.redirection(c),
                '(' => self.open_paren(),
                ')' => {
                    self.end_word();
                    // Inside `case`, a stray `)` ends a pattern, not a command.
                    if self.has_case {
                        self.current.words.clear();
                    } else {
                        self.end_command(false);
                    }
                    self.pos += 1;
                }
                _ => self.plain(c),
            }
        }
        self.end_command(false);
    }
}

fn is_env_assignment(token: &str) -> bool {
    let Some((key, _)) = token.split_once('=') else {
        return false;
    };
    let key = key.strip_suffix('+').unwrap_or(key);
    let mut chars = key.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Normalize a command head: strip the directory part and Windows
/// extensions, and lowercase, so `/usr/bin/npm`, `npm.cmd`, `NPM.CMD`, and
/// `./node_modules/.bin/npm` all resolve to `npm` (version suffixes such
/// as `pip3.12` are preserved).
fn normalize_command_head(word: &str) -> String {
    let name = word
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_ascii_lowercase();
    [".cmd", ".exe", ".bat", ".ps1"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .map(str::to_owned)
        .unwrap_or(name)
}

/// pip-style heads: `pip`, `pip3`, `pip3.12`, ...
fn is_pip_head(head: &str) -> bool {
    head == "pip"
        || head.strip_prefix("pip").is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
}

/// python-style heads: `python`, `python3`, `python3.12`, `py`, ...
fn is_python_head(head: &str) -> bool {
    head == "py"
        || head
            .strip_prefix("python")
            .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

fn is_shell_head(head: &str) -> bool {
    matches!(
        head,
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish"
    )
}

/// Options of one tool that consume a value.
#[derive(Clone, Copy)]
struct OptionSpec {
    long: &'static [&'static str],
    short_values: &'static str,
    short_flags: &'static str,
    /// Options whose value is itself a package spec.
    spec_values: &'static [&'static str],
}

const fn options(long: &'static [&'static str]) -> OptionSpec {
    OptionSpec {
        long,
        short_values: "",
        short_flags: "",
        spec_values: &[],
    }
}

const NPM_OPTIONS: OptionSpec = options(&[
    "--registry",
    "--prefix",
    "--cwd",
    "--dir",
    "-C",
    "--cache",
    "--userconfig",
    "--globalconfig",
    "--workspace",
    "-w",
    "--omit",
    "--include",
    "--tag",
    "--loglevel",
    "--location",
    "--before",
    "--otp",
    "--save-prefix",
    "--install-strategy",
    "--cache-folder",
    "--modules-folder",
    "--mutex",
    "--config",
    "-c",
]);

// pnpm `-w` is the boolean `--workspace-root`.
const PNPM_OPTIONS: OptionSpec = options(&[
    "--registry",
    "--prefix",
    "--cwd",
    "--dir",
    "-C",
    "--cache",
    "--userconfig",
    "--globalconfig",
    "--filter",
    "-F",
    "--tag",
    "--loglevel",
    "--reporter",
    "--store-dir",
    "--virtual-store-dir",
    "--workspace-concurrency",
]);

const NPM_RUNNER_OPTIONS: OptionSpec = options(&[
    "-p",
    "--package",
    "--registry",
    "--cache",
    "--userconfig",
    "--prefix",
    "--workspace",
    "-w",
    "--loglevel",
    "-c",
    "--call",
]);

const CARGO_OPTIONS: OptionSpec = OptionSpec {
    long: &[
        "--features",
        "-F",
        "--version",
        "--vers",
        "--target",
        "--targets",
        "--bin",
        "--registry",
        "--root",
        "--profile",
        "--package",
        "-p",
        "-j",
        "--jobs",
        "--target-dir",
        "--config",
        "--color",
        "--message-format",
        "--branch",
        "--tag",
        "--rev",
        "--git",
        "--path",
        "--index",
        "--manifest-path",
        "--rename",
        "--example",
        "-Z",
        "-C",
        "--lockfile-path",
        "--strategy",
        "--disable-strategies",
        "--pkg-url",
        "--bin-dir",
        "--pkg-fmt",
        "--install-path",
        "--log-level",
        "--rate-limit",
        "--root-certificates",
        "--github-token",
    ],
    short_values: "FpjZ",
    short_flags: "qvfy",
    spec_values: &[],
};

const PYTHON_VALUE_OPTIONS: &[&str] = &[
    "-r",
    "--requirement",
    "-e",
    "--editable",
    "-c",
    "--constraint",
    "--constraints",
    "-i",
    "--index-url",
    "--extra-index-url",
    "--index",
    "--default-index",
    "-f",
    "--find-links",
    "--pypi-url",
    "-t",
    "--target",
    "--python",
    "-p",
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
    "--allow-insecure-host",
    "--config-settings",
    "--config-setting",
    "-C",
    "--progress-bar",
    "--cache-dir",
    "--config-file",
    "--directory",
    "--project",
    "-P",
    "--log",
    "--prefix",
    "--root",
    "--src",
    "--report",
    "-d",
    "--dest",
    "-w",
    "--wheel-dir",
    "--exists-action",
    "--use-feature",
    "--use-deprecated",
    "--root-user-action",
    "--cert",
    "--client-cert",
    "--global-option",
    "--build-option",
    "--install-option",
    "--keyring-provider",
    "--python-preference",
    "--resolution",
    "--prerelease",
    "--index-strategy",
    "--link-mode",
    "--exclude-newer",
    "--override",
    "--overrides",
    "--build-constraint",
    "--extra",
    "--extras",
    "-E",
    "--markers",
    "--marker",
    "-m",
    "--optional",
    "--bounds",
    "--branch",
    "--tag",
    "--rev",
    "--package",
    "--script",
    "--source",
    "--upgrade-package",
    "--reinstall-package",
    "--color",
    "-o",
    "--output-file",
];

const PYTHON_OPTIONS: OptionSpec = OptionSpec {
    long: PYTHON_VALUE_OPTIONS,
    short_values: "rceiftCdwGpmEPo",
    short_flags: "qvUIDnhVs",
    spec_values: &["-e", "--editable"],
};

const PYPI_RUNNER_OPTIONS: OptionSpec = OptionSpec {
    long: &[
        "--from",
        "--spec",
        "--with",
        "--with-requirements",
        "--with-editable",
        "--index-url",
        "--extra-index-url",
        "--index",
        "--default-index",
        "--find-links",
        "-f",
        "-i",
        "--python",
        "-p",
        "--constraint",
        "--constraints",
        "-c",
        "--overrides",
        "--cache-dir",
        "--directory",
        "--project",
        "--env-file",
        "--keyring-provider",
        "--resolution",
        "--prerelease",
        "--exclude-newer",
        "--link-mode",
        "--color",
        "--config-file",
        "--allow-insecure-host",
        "--trusted-host",
        "--config-setting",
        "-C",
        "--refresh-package",
        "--upgrade-package",
        "-P",
        "--python-preference",
        "--pip-args",
        "--suffix",
        "--backend",
        "--preinstall",
        "--torch-backend",
        "--extra",
        "--group",
        "--package",
        "--module",
        "-m",
    ],
    short_values: "ifpcCPm",
    short_flags: "qvnU",
    spec_values: &[],
};

const GO_OPTIONS: OptionSpec = options(&[
    "-tags", "-o", "-mod", "-ldflags", "-gcflags", "-p", "-C", "-exec", "-modfile", "-overlay",
]);

const RUBY_OPTIONS: OptionSpec = options(&[
    "-v",
    "--version",
    "--source",
    "-s",
    "--group",
    "-g",
    "--gem",
    "-i",
    "--install-dir",
    "-n",
    "--bindir",
    "--platform",
    "--document",
    "--build-flags",
    "-P",
    "--trust-policy",
    "--git",
    "--github",
    "--path",
    "--branch",
    "--ref",
    "--require",
    "--glob",
    "-a",
    "--add",
    "-r",
    "--remove",
]);

const COMPOSER_OPTIONS: OptionSpec = options(&[
    "--working-dir",
    "-d",
    "--repository",
    "--repository-url",
    "--stability",
    "-s",
]);

const DOTNET_OPTIONS: OptionSpec = options(&[
    "--version",
    "-v",
    "--source",
    "-s",
    "--framework",
    "-f",
    "--tool-path",
    "--add-source",
    "--configfile",
    "--package-directory",
    "--arch",
    "-a",
    "--verbosity",
]);

const PUB_OPTIONS: OptionSpec = options(&[
    "--git-url",
    "--git-ref",
    "--git-path",
    "--hosted-url",
    "--hosted",
    "--path",
    "--sdk",
    "--source",
    "--directory",
    "-C",
]);

const OPAM_OPTIONS: OptionSpec = options(&[
    "--switch",
    "--root",
    "--color",
    "-j",
    "--jobs",
    "--criteria",
]);

const MAVEN_OPTIONS: OptionSpec = options(&[
    "-f",
    "--file",
    "-s",
    "--settings",
    "-gs",
    "--global-settings",
    "-Dartifact",
    "-l",
    "--log-file",
    "-pl",
    "--projects",
    "-P",
    "-T",
]);

const CONAN_OPTIONS: OptionSpec = options(&[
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
]);

const VCPKG_OPTIONS: OptionSpec = options(&[
    "--triplet",
    "--host-triplet",
    "--vcpkg-root",
    "--overlay-ports",
    "--overlay-triplets",
]);

const DENO_OPTIONS: OptionSpec = options(&[
    "--root",
    "--name",
    "-n",
    "--config",
    "-c",
    "--import-map",
    "--log-level",
    "-L",
]);

/// Long pip options whose unambiguous abbreviations change the package source.
const PIP_SOURCE_OPTIONS: &[&str] = &[
    "--index-url",
    "--extra-index-url",
    "--find-links",
    "--pypi-url",
    "--trusted-host",
    "--requirement",
    "--editable",
];

/// Expands pip's optparse abbreviations (`--extra-index`, `--index-u`).
fn canonical_pip_option(name: &str) -> &str {
    if name.len() < 4 || !name.starts_with("--") || name == "--index" {
        return name;
    }
    let mut matches = PIP_SOURCE_OPTIONS
        .iter()
        .filter(|option| option.starts_with(name));
    match (matches.next(), matches.next()) {
        (Some(option), None) => option,
        _ => name,
    }
}

type Options = Vec<(String, Option<String>)>;

#[derive(Default)]
struct Parsed {
    options: Options,
    positionals: Vec<String>,
    /// Index of the first positional, where a runner's command begins.
    command_index: usize,
}

impl Parsed {
    fn values(&self, names: &[&str]) -> Vec<String> {
        option_values(&self.options, names)
    }
}

fn option_values(options: &Options, names: &[&str]) -> Vec<String> {
    options
        .iter()
        .filter(|(name, _)| names.contains(&name.as_str()))
        .filter_map(|(_, value)| value.clone())
        .collect()
}

/// Splits arguments into options and positionals. `runner` stops at the first
/// positional because later words belong to the executed program.
fn parse_args(args: &[String], spec: OptionSpec, pip: bool, runner: bool) -> Parsed {
    let mut parsed = Parsed {
        command_index: args.len(),
        ..Parsed::default()
    };
    let mut index = 0;
    let mut end_options = false;
    while index < args.len() {
        let token = args[index].as_str();
        if !end_options && token == "--" {
            end_options = true;
            index += 1;
            continue;
        }
        if end_options || !token.starts_with('-') || token == "-" {
            if runner {
                parsed.command_index = index;
                parsed.positionals.extend_from_slice(&args[index..]);
                break;
            }
            parsed.positionals.push(token.to_owned());
            index += 1;
            continue;
        }
        index += 1;
        let (raw_name, inline) = match token.split_once('=') {
            Some((name, value))
                if token.starts_with("--")
                    || token.starts_with("-D")
                    || spec.long.contains(&name) =>
            {
                (name, Some(value.to_owned()))
            }
            _ => (token, None),
        };
        let mut name = if pip {
            canonical_pip_option(raw_name)
        } else {
            raw_name
        }
        .to_owned();
        let mut value = inline;
        let mut takes_next = value.is_none() && spec.long.contains(&name.as_str());
        if !takes_next && value.is_none() && !token.starts_with("--") {
            // Short clusters such as `-qr req.txt` or `-ihttp://host`.
            for (offset, letter) in token.char_indices().skip(1) {
                if spec.short_values.contains(letter) {
                    let rest = &token[offset + letter.len_utf8()..];
                    name = format!("-{letter}");
                    if rest.is_empty() {
                        takes_next = true;
                    } else {
                        value = Some(rest.strip_prefix('=').unwrap_or(rest).to_owned());
                    }
                    break;
                }
                if !spec.short_flags.contains(letter) {
                    break;
                }
            }
        }
        if takes_next && let Some(next) = args.get(index) {
            value = Some(next.clone());
            index += 1;
        }
        if spec.spec_values.contains(&name.as_str())
            && let Some(value) = &value
        {
            parsed.positionals.push(value.clone());
        }
        parsed.options.push((name, value));
    }
    parsed
}

#[derive(Default)]
struct Install {
    ecosystem: &'static str,
    specs: Vec<String>,
    manifests: Vec<String>,
    options: Options,
    /// Installs from a local path, so there is nothing to look up.
    local: bool,
    /// Blocks as `unverified_manifest_install` when no package is named.
    needs_target: bool,
}

#[derive(Default)]
struct Action {
    /// The verb was understood, even if it installs nothing.
    known: bool,
    install: Option<Install>,
    /// Ecosystem, key, and value of a persisted registry override.
    poison: Option<(&'static str, String, String)>,
    /// Index into the verb arguments where a runner invokes a package manager.
    handoff: Option<usize>,
    script: Option<String>,
    unresolved: bool,
}

fn install(ecosystem: &'static str, specs: Vec<String>, options: Options) -> Action {
    Action {
        known: true,
        install: Some(Install {
            ecosystem,
            specs,
            options,
            ..Install::default()
        }),
        ..Action::default()
    }
}

fn known() -> Action {
    Action {
        known: true,
        ..Action::default()
    }
}

fn poisoned(ecosystem: &'static str, key: &str, value: Option<String>) -> Action {
    Action {
        known: true,
        poison: value.map(|value| (ecosystem, key.to_owned(), value)),
        ..Action::default()
    }
}

fn is_package_manager(head: &str) -> bool {
    is_pip_head(head)
        || matches!(
            head,
            "npm"
                | "pnpm"
                | "yarn"
                | "bun"
                | "deno"
                | "npx"
                | "bunx"
                | "pnpx"
                | "pipx"
                | "uv"
                | "uvx"
                | "poetry"
                | "cargo"
                | "cargo-binstall"
                | "go"
                | "gem"
                | "bundle"
                | "composer"
                | "dotnet"
                | "cabal"
                | "stack"
                | "mix"
                | "dart"
                | "flutter"
                | "conan"
                | "vcpkg"
                | "opam"
                | "mvn"
        )
}

/// Options accepted before the verb.
fn global_options(head: &str) -> OptionSpec {
    match head {
        "npm" | "yarn" | "bun" => NPM_OPTIONS,
        "pnpm" => PNPM_OPTIONS,
        "cargo" => CARGO_OPTIONS,
        "go" => GO_OPTIONS,
        "uv" | "poetry" | "pipx" => PYTHON_OPTIONS,
        "composer" => COMPOSER_OPTIONS,
        "opam" => OPAM_OPTIONS,
        "mvn" => MAVEN_OPTIONS,
        "deno" => DENO_OPTIONS,
        h if is_pip_head(h) => PYTHON_OPTIONS,
        _ => options(&[]),
    }
}

/// Number of words that form the verb, for unresolved-expansion checks.
fn verb_word_count(head: &str, args: &[String]) -> usize {
    match (head, args.first().map(String::as_str)) {
        (_, None) => 0,
        ("uv", Some("pip" | "tool"))
        | ("dart" | "flutter", Some("pub"))
        | ("yarn", Some("global"))
        | ("dotnet", Some("add" | "tool" | "package"))
        | ("npm" | "pnpm" | "yarn", Some("config")) => 2,
        (h, Some("config")) if is_pip_head(h) => 2,
        _ => 1,
    }
}

fn config_pair(positionals: &[String]) -> Option<(String, String)> {
    let first = positionals.first()?;
    if let Some((key, value)) = first.split_once('=') {
        return Some((key.to_ascii_lowercase(), value.to_owned()));
    }
    Some((first.to_ascii_lowercase(), positionals.get(1)?.clone()))
}

fn config_poison(ecosystem: &'static str, positionals: &[String], markers: &[&str]) -> Action {
    match config_pair(positionals) {
        Some((key, value)) if markers.iter().any(|m| key.contains(m)) => {
            poisoned(ecosystem, &key, Some(value))
        }
        _ => known(),
    }
}

/// Maps `create foo` to the initializer package that gets downloaded.
fn initializer_package(spec: &str) -> String {
    let name = strip_npm_version(spec);
    match name.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, rest)) => format!("@{scope}/create-{rest}"),
            None => format!("@{scoped}/create"),
        },
        None => format!("create-{name}"),
    }
}

fn npm_runner(args: &[String], globals: Options) -> Action {
    let parsed = parse_args(args, NPM_RUNNER_OPTIONS, false, true);
    let mut specs = parsed.values(&["-p", "--package"]);
    let script = parsed.values(&["-c", "--call"]).into_iter().next();
    let mut handoff = None;
    if let Some(command) = parsed.positionals.first() {
        if specs.is_empty() {
            specs.push(command.clone());
        }
        if is_package_manager(&normalize_command_head(command)) {
            handoff = Some(parsed.command_index);
        }
    }
    let mut action = install("npm", specs, [globals, parsed.options].concat());
    action.handoff = handoff;
    action.script = script;
    action
}

/// `uvx`, `uv tool run`, and `pipx run`.
fn pypi_runner(args: &[String], globals: Options) -> Action {
    let parsed = parse_args(args, PYPI_RUNNER_OPTIONS, false, true);
    let mut specs = parsed.values(&["--from", "--spec"]);
    let mut handoff = None;
    if let Some(command) = parsed.positionals.first() {
        if specs.is_empty() {
            specs.push(command.clone());
        }
        if is_package_manager(&normalize_command_head(command)) {
            handoff = Some(parsed.command_index);
        }
    }
    specs.extend(with_values(&parsed));
    let manifests = parsed.values(&["--with-requirements"]);
    let mut action = install("pypi", specs, [globals, parsed.options].concat());
    if let Some(install) = &mut action.install {
        install.manifests = manifests;
    }
    action.handoff = handoff;
    action
}

fn with_values(parsed: &Parsed) -> Vec<String> {
    parsed
        .values(&["--with", "--preinstall", "--with-editable"])
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::to_owned)
        .collect()
}

const NPM_INSTALL_VERBS: &[&str] = &[
    "install",
    "i",
    "in",
    "ins",
    "inst",
    "insta",
    "instal",
    "isnt",
    "isnta",
    "isntal",
    "isntall",
    "add",
    "a",
    "it",
    "install-test",
    "update",
    "up",
    "upgrade",
    "udpate",
];

/// Verbs whose later words belong to scripts or queries, not to an install.
const NON_INSTALL_VERBS: &[&str] = &[
    "run",
    "run-script",
    "test",
    "t",
    "start",
    "exec",
    "view",
    "info",
    "show",
    "search",
    "help",
    "explain",
    "why",
    "ls",
    "list",
    "uninstall",
    "remove",
    "rm",
    "un",
    "build",
    "check",
    "publish",
    "ci",
];

/// Re-classifies a nested verb, keeping the runner index relative to `args`.
fn classify_js_at(head: &str, args: &[String], at: usize, globals: Options) -> Action {
    let Some((verb, rest)) = args.get(at..).and_then(<[String]>::split_first) else {
        return known();
    };
    // One level of nesting is real syntax; more would recurse without bound.
    if matches!(verb.as_str(), "global" | "workspace" | "workspaces") {
        return known();
    }
    let mut action = classify_js(head, verb, rest, globals);
    action.handoff = action.handoff.map(|index| index + at + 1);
    action
}

fn classify_js(head: &str, verb: &str, args: &[String], globals: Options) -> Action {
    let spec = if head == "pnpm" {
        PNPM_OPTIONS
    } else {
        NPM_OPTIONS
    };
    let parsed = || parse_args(args, spec, false, false);
    match (head, verb) {
        (_, "config" | "conf" | "c") if head != "bun" => {
            let positionals = parsed().positionals;
            match positionals.split_first() {
                Some((sub, rest)) if sub == "set" => config_poison("npm", rest, &["registry"]),
                _ => known(),
            }
        }
        (_, "set") if head != "bun" => config_poison("npm", &parsed().positionals, &["registry"]),
        ("npm", "exec" | "x") | ("pnpm" | "yarn", "dlx") | ("bun", "x") => {
            npm_runner(args, globals)
        }
        (_, "init" | "create" | "innit") | ("bun", "c") => {
            let parsed = parse_args(args, NPM_RUNNER_OPTIONS, false, true);
            let Some(name) = parsed.positionals.first() else {
                return known();
            };
            // bun and npm treat `owner/repo` templates as GitHub sources.
            let spec = if name.contains('/') && !name.starts_with('@') {
                format!("github:{name}")
            } else {
                initializer_package(name)
            };
            install("npm", vec![spec], globals)
        }
        ("yarn", "global") => classify_js_at(head, args, 0, globals),
        ("yarn", "workspace") => classify_js_at(head, args, 1, globals),
        ("yarn", "workspaces") => match args.iter().position(|a| a == "add" || a == "install") {
            Some(at) => classify_js_at(head, args, at, globals),
            None => known(),
        },
        _ if NPM_INSTALL_VERBS.contains(&verb) => {
            let parsed = parsed();
            install(
                "npm",
                parsed.positionals,
                [globals, parsed.options].concat(),
            )
        }
        _ if NON_INSTALL_VERBS.contains(&verb) => known(),
        _ => Action::default(),
    }
}

fn classify_python(args: &[String], globals: Options, manifests: bool) -> Action {
    let parsed = parse_args(args, PYTHON_OPTIONS, true, false);
    let files = if manifests {
        parsed.values(&["-r", "--requirement"])
    } else {
        Vec::new()
    };
    let mut action = install(
        "pypi",
        parsed.positionals,
        [globals, parsed.options].concat(),
    );
    if let Some(install) = &mut action.install {
        install.manifests = files;
    }
    action
}

fn classify_pip(verb: &str, args: &[String], globals: Options) -> Action {
    match verb {
        "install" | "download" | "wheel" => classify_python(args, globals, true),
        "config" => {
            let positionals = parse_args(args, PYTHON_OPTIONS, true, false).positionals;
            match positionals.split_first() {
                Some((sub, rest)) if sub == "set" => {
                    config_poison("pypi", rest, &["index-url", "find-links", "trusted-host"])
                }
                _ => known(),
            }
        }
        "uninstall" | "list" | "show" | "freeze" | "check" | "search" => known(),
        _ => Action::default(),
    }
}

fn classify_uv(verb: &str, args: &[String], globals: Options) -> Action {
    let (sub, rest) = match args.split_first() {
        Some((sub, rest)) => (sub.as_str(), rest),
        None => ("", args),
    };
    let mut action = match (verb, sub) {
        ("pip", "install") => classify_python(rest, globals, true),
        ("pip", "sync") => {
            let parsed = parse_args(rest, PYTHON_OPTIONS, true, false);
            let mut action = install("pypi", Vec::new(), [globals, parsed.options].concat());
            if let Some(install) = &mut action.install {
                install.manifests = parsed.positionals;
            }
            action
        }
        ("tool", "run") => pypi_runner(rest, globals),
        ("tool", "install" | "upgrade") => {
            let parsed = parse_args(rest, PYPI_RUNNER_OPTIONS, false, false);
            let mut specs = parsed.values(&["--from"]);
            if specs.is_empty() {
                specs.clone_from(&parsed.positionals);
            }
            specs.extend(with_values(&parsed));
            install("pypi", specs, [globals, parsed.options].concat())
        }
        ("add", _) => return classify_python(args, globals, true),
        ("run", _) => {
            let mut action = pypi_runner(args, globals);
            // The command of `uv run` is a local program unless it is a package manager.
            if let Some(install) = &mut action.install {
                install.specs = with_values(&parse_args(args, PYPI_RUNNER_OPTIONS, false, true));
            }
            return action;
        }
        ("pip" | "tool" | "sync" | "lock" | "venv" | "build", _) => return known(),
        _ => return Action::default(),
    };
    // `rest` starts after the sub-verb.
    action.handoff = action.handoff.map(|index| index + 1);
    action
}

fn classify_cargo(verb: &str, args: &[String], globals: Options) -> Action {
    if !matches!(verb, "add" | "install" | "binstall") {
        return if NON_INSTALL_VERBS.contains(&verb) {
            known()
        } else {
            Action::default()
        };
    }
    let parsed = parse_args(args, CARGO_OPTIONS, false, false);
    let git = parsed.values(&["--git"]);
    let local = parsed.options.iter().any(|(name, _)| name == "--path");
    // With `--git` or `--path`, positionals name crates inside that source.
    let specs = if !git.is_empty() {
        git
    } else if local {
        Vec::new()
    } else {
        parsed.positionals
    };
    let mut action = install("crates", specs, [globals, parsed.options].concat());
    if let Some(install) = &mut action.install {
        install.local = local;
    }
    action
}

fn classify_go(verb: &str, args: &[String], globals: Options) -> Action {
    let parsed = parse_args(args, GO_OPTIONS, false, verb == "run");
    match verb {
        "get" | "install" => install("go", parsed.positionals, [globals, parsed.options].concat()),
        "run" => match parsed.positionals.first() {
            Some(package) if package.contains('@') => install(
                "go",
                vec![package.clone()],
                [globals, parsed.options].concat(),
            ),
            _ => known(),
        },
        "env" if parsed.options.iter().any(|(name, _)| name == "-w") => {
            let pair = parsed
                .positionals
                .iter()
                .filter_map(|pair| pair.split_once('='))
                .find(|(key, _)| env_key_ecosystem(key) == Some("go"));
            match pair {
                Some((key, value)) => poisoned("go", key, Some(value.to_owned())),
                None => known(),
            }
        }
        "env" | "build" | "test" | "vet" | "mod" | "fmt" | "list" => known(),
        _ => Action::default(),
    }
}

fn classify_dotnet(verb: &str, args: &[String], globals: Options) -> Action {
    let parsed = parse_args(args, DOTNET_OPTIONS, false, false);
    let words = &parsed.positionals;
    let first = words.first().map(String::as_str);
    let specs = match (verb, first) {
        ("add", _) => words
            .iter()
            .position(|w| w == "package")
            .and_then(|at| words.get(at + 1))
            .cloned()
            .into_iter()
            .collect(),
        ("package", Some("add")) | ("tool", Some("install" | "update")) => words[1..].to_vec(),
        ("nuget", Some("add")) => return poisoned("nuget", "source", words.get(2).cloned()),
        ("build" | "run" | "test" | "restore" | "publish", _) => return known(),
        _ => return Action::default(),
    };
    install("nuget", specs, [globals, parsed.options].concat())
}

fn classify_pub(args: &[String], globals: Options) -> Action {
    let parsed = parse_args(args, PUB_OPTIONS, false, false);
    let words = &parsed.positionals;
    let mut specs: Vec<String> = match words.first().map(String::as_str) {
        Some("add") => words[1..].to_vec(),
        Some("global") if words.get(1).is_some_and(|w| w == "activate") => {
            words.get(2).cloned().into_iter().collect()
        }
        _ => return known(),
    };
    specs.extend(parsed.values(&["--git-url"]));
    let local = parsed.values(&["--source"]).iter().any(|s| s == "path")
        || parsed
            .options
            .iter()
            .any(|(name, _)| name == "--path" || name == "--sdk");
    let specs = if local { Vec::new() } else { specs };
    let mut action = install("pub", specs, [globals, parsed.options].concat());
    if let Some(install) = &mut action.install {
        install.local = local;
    }
    action
}

/// Installers whose bare form pulls unnamed dependencies from a manifest.
fn manifest_installer(ecosystem: &'static str, specs: Vec<String>, options: Options) -> Action {
    let mut action = install(ecosystem, specs, options);
    if let Some(install) = &mut action.install {
        install.needs_target = true;
    }
    action
}

/// Resolves the verb and its arguments into what the command would install.
fn classify(head: &str, verb: &str, args: &[String], globals: Options) -> Action {
    let parse = |spec: OptionSpec| parse_args(args, spec, false, false);
    let with_globals = |parsed: Options| [globals.clone(), parsed].concat();
    let first = args.first().map(String::as_str);
    match head {
        "npm" | "pnpm" | "yarn" | "bun" => classify_js(head, verb, args, globals),
        h if is_pip_head(h) => classify_pip(verb, args, globals),
        "uv" => classify_uv(verb, args, globals),
        "cargo" => classify_cargo(verb, args, globals),
        "go" => classify_go(verb, args, globals),
        "deno" => {
            let parsed = parse(DENO_OPTIONS);
            let mut words = parsed.positionals;
            match verb {
                "add" | "install" | "i" => {}
                "run" | "x" => words.truncate(1),
                _ => return Action::default(),
            }
            let unresolved = words.iter().any(|w| w.starts_with("jsr:"));
            let specs = words
                .iter()
                .filter_map(|w| {
                    w.strip_prefix("npm:")
                        .map(str::to_owned)
                        .or_else(|| w.contains("://").then(|| w.clone()))
                })
                .collect();
            let mut action = install("npm", specs, with_globals(parsed.options));
            action.unresolved = unresolved;
            action
        }
        "pipx" => match verb {
            "install" => {
                let parsed = parse(PYPI_RUNNER_OPTIONS);
                let mut specs = parsed.values(&["--spec"]);
                if specs.is_empty() {
                    specs.clone_from(&parsed.positionals);
                }
                specs.extend(with_values(&parsed));
                install("pypi", specs, with_globals(parsed.options))
            }
            "run" => pypi_runner(args, globals),
            "inject" => {
                let parsed = parse(PYPI_RUNNER_OPTIONS);
                let specs = parsed.positionals.into_iter().skip(1).collect();
                install("pypi", specs, with_globals(parsed.options))
            }
            "runpip" => match args.get(1..).and_then(<[String]>::split_first) {
                Some((verb, rest)) => classify_pip(verb, rest, globals),
                None => known(),
            },
            _ => Action::default(),
        },
        "poetry" => match (verb, first) {
            ("add", _) => classify_python(args, globals, false),
            ("source", Some("add")) => poisoned(
                "pypi",
                "source",
                parse(PYTHON_OPTIONS).positionals.get(2).cloned(),
            ),
            _ => Action::default(),
        },
        "gem" => {
            let parsed = parse_args(args, RUBY_OPTIONS, false, verb == "exec");
            match verb {
                "install" | "i" | "update" => {
                    install("rubygems", parsed.positionals, with_globals(parsed.options))
                }
                "exec" => {
                    let mut specs = parsed.values(&["-g", "--gem"]);
                    if specs.is_empty() {
                        specs.extend(parsed.positionals.first().cloned());
                    }
                    install("rubygems", specs, with_globals(parsed.options))
                }
                "sources" => poisoned(
                    "rubygems",
                    "source",
                    parsed.values(&["-a", "--add"]).into_iter().next(),
                ),
                "build" | "list" | "uninstall" => known(),
                _ => Action::default(),
            }
        }
        "bundle" if verb == "add" => {
            let parsed = parse(RUBY_OPTIONS);
            let git = parsed.values(&["--git", "--github"]);
            let local = parsed.options.iter().any(|(name, _)| name == "--path");
            let specs = if git.is_empty() {
                parsed.positionals
            } else {
                git.into_iter().map(|url| format!("git+{url}")).collect()
            };
            let mut action = install("rubygems", specs, with_globals(parsed.options));
            if let Some(install) = &mut action.install {
                install.local = local;
            }
            action
        }
        "composer" => {
            let parsed = parse(COMPOSER_OPTIONS);
            let words = parsed.positionals;
            match verb {
                "require" | "req" => install("packagist", words, with_globals(parsed.options)),
                "create-project" => install(
                    "packagist",
                    words.into_iter().take(1).collect(),
                    with_globals(parsed.options),
                ),
                "global" => match args.split_first() {
                    Some((verb, rest)) if verb == "require" || verb == "req" => {
                        classify(head, verb, rest, globals)
                    }
                    _ => known(),
                },
                "config" => {
                    let key = words.first().filter(|key| key.starts_with("repo"));
                    poisoned(
                        "packagist",
                        key.map_or("", String::as_str),
                        key.and_then(|_| words.last().cloned()),
                    )
                }
                "install" | "update" | "dump-autoload" => known(),
                _ => Action::default(),
            }
        }
        "dotnet" => classify_dotnet(verb, args, globals),
        "dart" | "flutter" if verb == "pub" => classify_pub(args, globals),
        "cabal" | "stack" if verb == "install" || (head == "cabal" && verb == "v2-install") => {
            let parsed = parse(options(&[]));
            manifest_installer("hackage", parsed.positionals, with_globals(parsed.options))
        }
        "mix" if verb == "deps.get" => manifest_installer("hex", Vec::new(), globals),
        "mix" if matches!(verb, "archive.install" | "escript.install") => {
            let parsed = parse(options(&[]));
            let source = match parsed.positionals.as_slice() {
                [source, package, ..] if source == "github" => Some(format!("github:{package}")),
                [source, package, ..] if matches!(source.as_str(), "hex" | "git") => {
                    Some(package.clone())
                }
                [package, ..] => Some(package.clone()),
                [] => None,
            };
            let specs = source.into_iter().collect();
            manifest_installer("hex", specs, with_globals(parsed.options))
        }
        "conan" if verb == "install" => {
            let parsed = parse(CONAN_OPTIONS);
            let mut specs = parsed.values(&["--requires", "--tool-requires"]);
            specs.extend(
                parsed
                    .positionals
                    .into_iter()
                    .filter(|p| !p.ends_with("conanfile.txt") && !p.ends_with("conanfile.py")),
            );
            manifest_installer("conan", specs, with_globals(parsed.options))
        }
        "vcpkg" if verb == "install" => {
            let parsed = parse(VCPKG_OPTIONS);
            manifest_installer("vcpkg", parsed.positionals, with_globals(parsed.options))
        }
        "opam" => {
            let parsed = parse(OPAM_OPTIONS);
            match (verb, first) {
                ("install", _) => {
                    manifest_installer("opam", parsed.positionals, with_globals(parsed.options))
                }
                ("pin", Some("add")) => {
                    let words = parsed.positionals.get(1..).unwrap_or_default();
                    // `pin add name URL` installs from the URL, not the registry.
                    let spec = words
                        .iter()
                        .find(|w| is_local_or_remote_spec(w))
                        .or_else(|| words.first());
                    install(
                        "opam",
                        spec.cloned().into_iter().collect(),
                        with_globals(parsed.options),
                    )
                }
                _ => Action::default(),
            }
        }
        "mvn" if verb == "dependency:get" => {
            let options = with_globals(parse(MAVEN_OPTIONS).options);
            let specs = option_values(&options, &["-Dartifact"]);
            manifest_installer("maven", specs, options)
        }
        _ => Action::default(),
    }
}

const REMOTE_PREFIXES: &[&str] = &[
    "git+",
    "github:",
    "gitlab:",
    "bitbucket:",
    "gist:",
    "hg+",
    "svn+",
    "bzr+",
];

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

fn is_remote_spec(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.contains("://")
        || REMOTE_PREFIXES.iter().any(|p| lower.starts_with(p))
        || is_scp_git_remote(token)
}

const ARCHIVE_SUFFIXES: &[&str] = &[
    ".whl", ".tar.gz", ".tgz", ".tar.bz2", ".zip", ".crate", ".gem", ".nupkg",
];

fn is_local_archive(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    !is_remote_spec(token) && ARCHIVE_SUFFIXES.iter().any(|s| lower.ends_with(s))
}

fn is_local_path(token: &str) -> bool {
    matches!(token, "." | "..")
        || ["./", "../", "/", "~/", ".\\", ".["]
            .iter()
            .any(|prefix| token.starts_with(prefix))
        || token.ends_with('/')
        || token.to_ascii_lowercase().starts_with("file:")
}

fn is_local_or_remote_spec(token: &str) -> bool {
    is_local_path(token) || is_remote_spec(token) || is_local_archive(token)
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

/// Platform requirements have no vendor prefix; `composer-x/y` is a package.
fn is_composer_platform(package: &str) -> bool {
    let lower = strip_composer_version(package).to_ascii_lowercase();
    !lower.contains('/')
        && (matches!(
            lower.as_str(),
            "php" | "composer" | "composer-plugin-api" | "composer-runtime-api"
        ) || ["php-", "ext-", "lib-"]
            .iter()
            .any(|prefix| lower.starts_with(prefix)))
}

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
        let has_scheme = lower.split_once("://").is_some_and(|(scheme, _)| {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        });
        if has_scheme
            || lower.starts_with("file:")
            || REMOTE_PREFIXES.iter().any(|p| lower.starts_with(p))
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

fn scan_target_name(ecosystem: &str, token: &str) -> Option<String> {
    let token = token.trim();
    if token.is_empty()
        || remote_source_in_version(token).is_some()
        || is_local_or_remote_spec(token)
    {
        return None;
    }
    let name = match ecosystem {
        "npm" => strip_npm_version(npm_alias_target(token).unwrap_or(token)).to_owned(),
        "pypi" => strip_python_requirement(token).to_owned(),
        "crates" => strip_cargo_version(token).to_owned(),
        "go" => {
            if matches!(token, "std" | "all") {
                return None;
            }
            strip_go_version(token).to_owned()
        }
        "rubygems" => strip_composer_version(token).to_owned(),
        "packagist" => {
            if is_composer_platform(token) {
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
    (!name.is_empty() && !is_local_or_remote_spec(name)).then(|| name.to_owned())
}

/// Specs that name no registry package, so ignoring them is not a parse gap.
fn is_inert_spec(ecosystem: &str, spec: &str) -> bool {
    is_local_path(spec)
        || is_local_archive(spec)
        || (ecosystem == "go" && matches!(spec, "std" | "all"))
        || (ecosystem == "packagist" && is_composer_platform(spec))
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
    override_urls: &[&str],
    specs: &[String],
    policy: &HookPolicy,
) -> bool {
    if override_urls.is_empty() {
        return false;
    }
    let target_names: Vec<String> = specs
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

const UNTRUSTED_EXEC_ENV_KEYS: &[&str] = &["LD_PRELOAD", "BASH_ENV"];

/// Ecosystem whose package source an environment variable redirects.
fn env_key_ecosystem(key: &str) -> Option<&'static str> {
    let key = key.to_ascii_uppercase();
    if key.starts_with("CARGO_REGISTRIES_") || key.starts_with("CARGO_SOURCE_") {
        return Some("crates");
    }
    Some(match key.as_str() {
        "CARGO_REGISTRY_DEFAULT" | "CARGO_REGISTRY_INDEX" => "crates",
        "NPM_CONFIG_REGISTRY"
        | "NPM_CONFIG_USERCONFIG"
        | "NPM_CONFIG_GLOBALCONFIG"
        | "PNPM_CONFIG_REGISTRY"
        | "YARN_REGISTRY"
        | "YARN_NPM_REGISTRY_SERVER"
        | "BUN_CONFIG_REGISTRY" => "npm",
        "PIP_INDEX_URL"
        | "PIP_EXTRA_INDEX_URL"
        | "PIP_FIND_LINKS"
        | "PIP_CONFIG_FILE"
        | "PIP_TRUSTED_HOST"
        | "UV_INDEX"
        | "UV_INDEX_URL"
        | "UV_DEFAULT_INDEX"
        | "UV_EXTRA_INDEX_URL"
        | "UV_FIND_LINKS"
        | "UV_CONFIG_FILE"
        | "UV_INSECURE_HOST" => "pypi",
        "GOPROXY" | "GOSUMDB" | "GOPRIVATE" | "GOINSECURE" | "GONOSUMDB" | "GONOPROXY" => "go",
        "PUB_HOSTED_URL" => "pub",
        "HEX_MIRROR" | "HEX_REPO_URL" | "HEX_API_URL" => "hex",
        _ => return None,
    })
}

fn is_insecure_env_key(key: &str) -> bool {
    ["PIP_TRUSTED_HOST", "UV_INSECURE_HOST", "GOINSECURE"]
        .iter()
        .any(|k| k.eq_ignore_ascii_case(key))
}

fn is_config_file_env_key(key: &str) -> bool {
    [
        "PIP_CONFIG_FILE",
        "UV_CONFIG_FILE",
        "NPM_CONFIG_USERCONFIG",
        "NPM_CONFIG_GLOBALCONFIG",
    ]
    .iter()
    .any(|k| k.eq_ignore_ascii_case(key))
}

fn is_registry_flag(ecosystem: &str, name: &str) -> bool {
    let shared = matches!(
        name,
        "--registry" | "--index-url" | "--extra-index-url" | "--index" | "--default-index"
    );
    shared
        || (name == "--source" && ecosystem != "pub")
        || match ecosystem {
            "npm" => name.starts_with("--@") && name.ends_with(":registry"),
            "pypi" => matches!(name, "--find-links" | "-f" | "-i" | "--pypi-url"),
            "nuget" => matches!(name, "-s" | "--add-source"),
            "rubygems" => name == "-s",
            "pub" => matches!(name, "--hosted-url" | "--hosted"),
            "packagist" => matches!(name, "--repository" | "--repository-url"),
            "maven" => matches!(name, "-DremoteRepositories" | "-DrepoUrl"),
            _ => false,
        }
}

/// Shell state carried from earlier commands in the same script.
#[derive(Debug, Clone, Default)]
struct Session {
    /// Registry-related variables only.
    env: Vec<(String, String)>,
    cwd: Option<String>,
    /// Files fetched from the network by this script.
    downloads: Vec<String>,
    /// Path and known content of files this script writes.
    written: Rc<Vec<(String, Rc<str>)>>,
}

impl Session {
    fn set_env(&mut self, key: &str, value: &str) {
        if env_key_ecosystem(key).is_none() {
            return;
        }
        self.unset_env(key);
        self.env.push((key.to_owned(), value.to_owned()));
    }

    fn unset_env(&mut self, key: &str) {
        self.env.retain(|(k, _)| k != key);
    }

    fn resolve_path(&self, path: &str) -> String {
        match &self.cwd {
            Some(cwd) if !is_remote_spec(path) && !path.starts_with(['/', '~']) => {
                format!("{cwd}/{path}")
            }
            _ => path.to_owned(),
        }
    }
}

struct Wrapper {
    value_options: &'static [&'static str],
    /// Arguments that precede the wrapped command, such as a duration.
    positionals: usize,
}

fn wrapper_spec(head: &str) -> Option<Wrapper> {
    let value_options: &'static [&'static str] = match head {
        "env" => &["-u", "--unset", "-C", "--chdir"],
        "sudo" => &[
            "-u",
            "-g",
            "-h",
            "-p",
            "-C",
            "-T",
            "-R",
            "-D",
            "-U",
            "-r",
            "-t",
            "--user",
            "--group",
            "--host",
            "--prompt",
            "--close-from",
            "--command-timeout",
            "--chroot",
            "--chdir",
            "--other-user",
            "--role",
            "--type",
        ],
        "doas" => &["-u", "-C", "-a"],
        "nice" => &["-n", "--adjustment"],
        "xargs" => &[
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
            "-a",
            "--arg-file",
            "-L",
            "--max-lines",
        ],
        "timeout" => &["-s", "--signal", "-k", "--kill-after"],
        "stdbuf" => &["-i", "--input", "-o", "--output", "-e", "--error"],
        "ionice" => &[
            "-c",
            "--class",
            "-n",
            "--classdata",
            "-p",
            "--pid",
            "-P",
            "--pgid",
            "-u",
            "--uid",
        ],
        "time" => &["-o", "--output", "-f", "--format"],
        "exec" => &["-a"],
        "command" | "nohup" | "corepack" | "setsid" | "builtin" | "coproc" | "busybox" => &[],
        _ => return None,
    };
    Some(Wrapper {
        value_options,
        positionals: usize::from(head == "timeout"),
    })
}

/// A command with reserved words, assignments, and wrappers peeled off.
#[derive(Default)]
struct Invocation {
    start: usize,
    env: Vec<(String, String)>,
    wrapped: bool,
    /// `xargs` appends arguments that are not visible in the command.
    stdin_args: bool,
    /// Script formed by `env -S`.
    split: Option<String>,
    chdir: Option<String>,
}

/// Whether a short-option cluster such as `-Eu` takes the next word as a value.
fn cluster_takes_next(option: &str, takes_value: impl Fn(char) -> bool) -> bool {
    let Some(cluster) = option.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
        return false;
    };
    cluster
        .char_indices()
        .find(|&(_, c)| takes_value(c))
        .is_some_and(|(at, c)| at > 0 && at + c.len_utf8() == cluster.len())
}

/// Splits `env` options such as `-S`, `-iS` or `-vSnpm` into the attached script.
fn env_split_cluster(option: &str) -> Option<&str> {
    let cluster = option.strip_prefix('-')?;
    let at = cluster.find('S')?;
    cluster[..at]
        .chars()
        .all(|c| matches!(c, 'i' | '0' | 'v'))
        .then(|| &cluster[at + 1..])
}

fn unwrap_invocation(words: &[Word]) -> Invocation {
    let mut out = Invocation::default();
    let mut i = 0;
    while i < words.len() {
        let token = words[i].text.as_str();
        if is_reserved_prefix(token) {
            i += 1;
            continue;
        }
        if token == "function" {
            i += 2;
            continue;
        }
        // Loop word lists and case subjects are data, not commands.
        if matches!(token, "for" | "select" | "case") {
            i = words.len();
            break;
        }
        if is_env_assignment(token) {
            if let Some((key, value)) = token.split_once('=') {
                let key = key.strip_suffix('+').unwrap_or(key);
                out.env.push((key.to_owned(), value.to_owned()));
            }
            i += 1;
            continue;
        }
        if words[i].expanded {
            break;
        }
        let head = normalize_command_head(token);
        let Some(wrapper) = wrapper_spec(&head) else {
            break;
        };
        // `command -v npm` only looks the name up.
        if head == "command"
            && words
                .get(i + 1)
                .is_some_and(|w| w.text == "-v" || w.text == "-V")
        {
            i = words.len();
            break;
        }
        out.wrapped = true;
        out.stdin_args |= head == "xargs";
        i += 1;
        while i < words.len() {
            let option = words[i].text.as_str();
            if option == "--" {
                i += 1;
                break;
            }
            if option == "-" {
                i += 1;
                continue;
            }
            if !option.starts_with('-') {
                break;
            }
            let value = words.get(i + 1).map(|w| w.text.clone());
            if head == "env" {
                let split = match env_split_cluster(option) {
                    Some("") => {
                        i += 1;
                        value.clone()
                    }
                    Some(attached) => Some(attached.to_owned()),
                    None if option == "--split-string" => {
                        i += 1;
                        value.clone()
                    }
                    None => option.strip_prefix("--split-string=").map(str::to_owned),
                };
                if let Some(mut script) = split {
                    for word in words.get(i + 1..).unwrap_or_default() {
                        script.push(' ');
                        script.push_str(&quote_arg_for_shell(&word.text));
                    }
                    out.split = Some(script);
                    out.start = words.len();
                    return out;
                }
            }
            if (head == "env" && matches!(option, "-C" | "--chdir"))
                || (head == "sudo" && matches!(option, "-D" | "--chdir"))
            {
                out.chdir.clone_from(&value);
            } else if let Some(dir) = option.strip_prefix("--chdir=") {
                out.chdir = Some(dir.to_owned());
            }
            let takes_next = wrapper.value_options.contains(&option)
                || cluster_takes_next(option, |c| {
                    wrapper
                        .value_options
                        .iter()
                        .any(|o| o.len() == 2 && o.ends_with(c))
                });
            i += 1 + usize::from(takes_next);
        }
        i += wrapper.positionals;
        // `coproc NAME { cmd; }`
        if head == "coproc" && words.get(i + 1).is_some_and(|w| w.text == "{") {
            i += 1;
        }
    }
    out.start = i.min(words.len());
    out
}

/// Head and arguments of a command after wrappers.
fn command_parts(words: &[Word]) -> Option<(String, Vec<String>)> {
    let invocation = unwrap_invocation(words);
    let (head, args) = words.get(invocation.start..)?.split_first()?;
    Some((
        normalize_command_head(&head.text),
        args.iter().map(|w| w.text.clone()).collect(),
    ))
}

/// Matches `-c` or combined short flag clusters containing `c` (e.g. `-lc`, `-ec`),
/// skipping values taken by common shell options such as `-o pipefail`.
fn shell_c_script(args: &[String]) -> Option<&str> {
    let mut command_flag = false;
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == "--" {
            return args.get(i + 1).filter(|_| command_flag).map(String::as_str);
        }
        if matches!(
            token,
            "-o" | "-O" | "+o" | "+O" | "--rcfile" | "--init-file"
        ) {
            i += 2;
            continue;
        }
        if token.starts_with('-') || token.starts_with('+') {
            command_flag |= token.len() > 1
                && !token.starts_with("--")
                && token[1..].bytes().all(|b| b.is_ascii_alphabetic())
                && token[1..].contains('c');
            i += 1;
            continue;
        }
        return command_flag.then_some(token);
    }
    None
}

/// Whether an interpreter would execute its standard input.
fn reads_stdin_script(head: &str, args: &[String]) -> bool {
    if matches!(head, "source" | ".") {
        return args.first().is_some_and(|a| a == "/dev/stdin");
    }
    if matches!(head, "iex" | "invoke-expression") {
        return true;
    }
    let shell = is_shell_head(head) || matches!(head, "powershell" | "pwsh");
    if !shell && !is_python_head(head) && !matches!(head, "node" | "perl" | "ruby") {
        return false;
    }
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == "-" || token == "/dev/stdin" || (shell && token == "-s") {
            return true;
        }
        if shell && matches!(token, "-o" | "+o") {
            i += 2;
            continue;
        }
        if !token.starts_with('-') {
            return false;
        }
        let inline_script = if shell {
            !token.starts_with("--") && token.contains('c')
        } else {
            ["-c", "-m", "-e"].iter().any(|f| token.starts_with(f))
        };
        if inline_script {
            return false;
        }
        i += 1;
    }
    true
}

fn downloaded_name(path: &str) -> &str {
    path.strip_prefix("./").unwrap_or(path)
}

/// Files a `curl` or `wget` invocation writes.
fn download_outputs(head: &str, args: &[String]) -> Vec<String> {
    if !matches!(head, "curl" | "wget") {
        return Vec::new();
    }
    let basename = || {
        args.iter()
            .rfind(|a| a.contains("://"))
            .and_then(|url| url.split(['?', '#']).next())
            .and_then(|url| url.trim_end_matches('/').rsplit('/').next())
            .map(str::to_owned)
    };
    let output_flag = if head == "curl" { 'o' } else { 'O' };
    let mut out = Vec::new();
    let mut explicit = false;
    for (index, token) in args.iter().enumerate() {
        let short = token.starts_with('-') && !token.starts_with("--");
        let attached = token
            .find(output_flag)
            .filter(|_| short)
            .map(|at| &token[at + 1..]);
        if token == "--output" || token == "--output-document" || attached == Some("") {
            out.extend(args.get(index + 1).cloned());
            explicit = true;
        } else if let Some(path) = token
            .strip_prefix("--output=")
            .or_else(|| token.strip_prefix("--output-document="))
            .or(attached)
        {
            out.push(path.to_owned());
            explicit = true;
        } else if head == "curl" && (token == "--remote-name" || short && token.contains('O')) {
            out.extend(basename());
        }
    }
    if head == "wget" && !explicit {
        out.extend(basename());
    }
    out.retain(|path| path != "-" && path != "/dev/null");
    out
}

fn command_fetches(command: &SimpleCommand, session: &Session, depth: usize) -> bool {
    if let Some((head, args)) = command_parts(&command.words) {
        let fetch = match head.as_str() {
            "curl" | "wget" | "fetch" | "irm" | "iwr" | "invoke-webrequest"
            | "invoke-restmethod" => true,
            "base64" => args.iter().any(|a| a == "-d" || a == "--decode"),
            "xxd" => args.iter().any(|a| a == "-r"),
            "cat" => args
                .iter()
                .any(|a| session.downloads.iter().any(|d| d == downloaded_name(a))),
            _ => false,
        };
        if fetch {
            return true;
        }
    }
    command
        .subs
        .iter()
        .chain(&command.subshell)
        .any(|script| script_fetches(script, session, depth + 1))
}

fn script_fetches(script: &str, session: &Session, depth: usize) -> bool {
    depth <= MAX_INDIRECTION_DEPTH
        && lex(script)
            .commands
            .iter()
            .any(|command| command_fetches(command, session, depth))
}

/// Whether a command runs content that came from the network.
fn runs_remote_content(command: &SimpleCommand, session: &Session) -> bool {
    let Some((head, args)) = command_parts(&command.words) else {
        return false;
    };
    let fetched = || {
        command
            .subs
            .iter()
            .any(|script| script_fetches(script, session, 0))
    };
    let downloaded = |path: &str| session.downloads.iter().any(|d| d == downloaded_name(path));
    let interpreter = is_shell_head(&head)
        || is_python_head(&head)
        || matches!(head.as_str(), "node" | "perl" | "ruby" | "source" | ".");
    if interpreter {
        let script = args.iter().find(|a| !a.starts_with('-'));
        if script.is_some_and(|s| downloaded(s) || s.starts_with("<(") && fetched()) {
            return true;
        }
        if is_shell_head(&head)
            && shell_c_script(&args).is_some_and(|s| s.contains("$(") || s.contains('`'))
            && fetched()
        {
            return true;
        }
        if reads_stdin_script(&head, &args)
            && (command.stdin_redirected || !command.herestrings.is_empty())
            && fetched()
        {
            return true;
        }
    }
    if head == "eval" && fetched() {
        return true;
    }
    let program = unwrap_invocation(&command.words).start;
    command.words.get(program).is_some_and(|w| {
        (w.text.starts_with("./") || w.text.starts_with('/')) && downloaded(&w.text)
    })
}

fn command_text(command: &SimpleCommand) -> String {
    let words: Vec<&str> = command.words.iter().map(|w| w.text.as_str()).collect();
    words.join(" ")
}

/// Whether a remote or container launcher hands its stdin to a shell.
fn forwards_stdin_to_shell(head: &str, args: &[String]) -> bool {
    let reads_stdin =
        |head: &str, args: &[String]| is_shell_head(head) && reads_stdin_script(head, args);
    match head {
        "ssh" => {
            let mut at = 0;
            while let Some(option) = args.get(at).filter(|a| a.starts_with('-')) {
                let takes_value = |c| "bcDEeFIiJLlmOopQRSWw".contains(c);
                let takes_next = option.len() == 2 && option[1..].chars().all(takes_value)
                    || cluster_takes_next(option, takes_value);
                at += 1 + usize::from(takes_next);
            }
            let Some(remote) = args.get(at + 1..) else {
                return false;
            };
            // Without a remote command the login shell reads stdin.
            remote.is_empty()
                || lex(&remote.join(" ")).commands.first().is_some_and(|c| {
                    command_parts(&c.words).is_some_and(|(h, a)| reads_stdin(&h, &a))
                })
        }
        "docker" | "podman" | "nerdctl" | "kubectl" | "oc" | "lxc" => args
            .iter()
            .position(|a| a == "exec" || a == "run")
            .is_some_and(|verb| {
                (verb + 1..args.len())
                    .any(|at| reads_stdin(&normalize_command_head(&args[at]), &args[at + 1..]))
            }),
        _ => false,
    }
}

/// Text printed by `echo` or `printf`, with its flags dropped.
fn printed_text(args: &[String]) -> String {
    let words: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .skip_while(|a| matches!(*a, "-n" | "-e" | "-E" | "-ne" | "-en" | "--"))
        .collect();
    words.join(" ").replace("\\n", "\n")
}

/// Heredoc and here-string text of a command, else what was piped into it.
fn stdin_text(command: &SimpleCommand, piped: Option<String>) -> Option<String> {
    if command.heredocs.is_empty() && command.herestrings.is_empty() {
        return piped;
    }
    let parts: Vec<&str> = command
        .heredocs
        .iter()
        .map(|h| h.body.as_str())
        .chain(command.herestrings.iter().map(String::as_str))
        .collect();
    Some(parts.join("\n"))
}

/// Script file a command asks a shell to run.
fn executed_script(command: &SimpleCommand) -> Option<&str> {
    let start = unwrap_invocation(&command.words).start;
    let (program, args) = command.words.get(start..)?.split_first()?;
    let head = normalize_command_head(&program.text);
    if matches!(head.as_str(), "source" | ".") {
        return args.first().map(|a| a.text.as_str());
    }
    if is_shell_head(&head) {
        let mut at = 0;
        while let Some(token) = args.get(at).map(|a| a.text.as_str()) {
            if matches!(token, "-o" | "-O" | "+o" | "+O") {
                at += 2;
            } else if token.starts_with('-') || token.starts_with('+') {
                // `-c` runs a string, so no operand is a script file.
                if !token.starts_with("--") && token.contains('c') {
                    return None;
                }
                at += 1;
            } else {
                return Some(token);
            }
        }
        return command.stdin_file.as_deref();
    }
    program.text.contains('/').then_some(program.text.as_str())
}

/// Heads whose arguments mention package managers without running them.
const INERT_HEADS: &[&str] = &[
    "echo",
    "printf",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "ack",
    "man",
    "which",
    "type",
    "whereis",
    "ls",
    "cat",
    "git",
    "gh",
    "sed",
    "awk",
    "logger",
    "help",
    "info",
    "read",
    "test",
    "[",
    "[[",
    "history",
    "apropos",
    "code",
    "vim",
    "vi",
    "nvim",
    "nano",
    "less",
    "more",
    "head",
    "tail",
    "wc",
    "sort",
    "uniq",
    "tee",
    "diff",
    "alias",
    "print",
    "notify-send",
    "tldr",
    "brew",
    "apt",
    "apt-get",
    "pacman",
    "dnf",
    "yum",
    "apk",
    "zypper",
    "winget",
    "choco",
    "scoop",
    "mkdir",
    "touch",
    "rm",
    "cp",
    "mv",
    "tar",
    "pkill",
    "pgrep",
    "kill",
];

fn is_install_verb(verb: &str) -> bool {
    matches!(
        verb,
        "install" | "i" | "add" | "get" | "require" | "binstall" | "dlx"
    )
}

/// Whether `words` contain an install verb followed by something to install.
fn has_install_operand(words: &[String]) -> bool {
    words
        .iter()
        .position(|w| is_install_verb(w))
        .is_some_and(|at| words[at + 1..].iter().any(|w| !w.starts_with('-')))
}

/// Spots a package-manager install behind a wrapper this parser does not know.
fn hides_install(words: &[String]) -> bool {
    // Walk backwards so each word is inspected once.
    let mut operand_follows = false;
    let mut install_follows = false;
    for word in words.iter().rev() {
        let hidden = match normalize_command_head(word).as_str() {
            "npx" | "bunx" | "pnpx" | "uvx" => operand_follows,
            head => install_follows && is_package_manager(head),
        };
        if hidden {
            return true;
        }
        install_follows |= operand_follows && is_install_verb(word);
        operand_follows |= !word.starts_with('-');
    }
    false
}

struct Scanner<'a> {
    manifest_files: Vec<HookManifestRef>,
    targets: Vec<HookPackage>,
    seen: BTreeSet<(String, String)>,
    policy_blocks: Vec<BlockedPackage>,
    policy_seen: BTreeSet<(String, String)>,
    policy: &'a HookPolicy,
    /// Bytes of written scripts that may still be read back.
    replay_budget: usize,
}

impl Scanner<'_> {
    fn block(&mut self, ecosystem: &str, package: &str, flag: &str, summary: String) {
        push_policy_block(
            &mut self.policy_blocks,
            &mut self.policy_seen,
            ecosystem,
            package,
            flag,
            summary,
        );
    }

    fn unparsed(&mut self, reason: &str) {
        push_unique(
            &mut self.targets,
            &mut self.seen,
            UNPARSED_ECOSYSTEM,
            reason,
        );
    }

    fn unresolved_expansion(&mut self) {
        self.block(
            "shell",
            "command_or_package_manager_verb",
            "unresolved_shell_expansion",
            "shell expansion prevents verification of the command or package-manager verb"
                .to_owned(),
        );
    }

    fn depth_exceeded(&mut self) {
        self.block(
            "shell",
            "nested_indirection",
            "indirection_depth_exceeded",
            "shell indirection nesting exceeded maximum inspection depth".to_owned(),
        );
    }

    fn untrusted_env(&mut self, key: &str) {
        if UNTRUSTED_EXEC_ENV_KEYS.contains(&key) {
            self.block(
                "shell",
                key,
                "untrusted_exec_env",
                format!("environment override `{key}` can hijack command execution"),
            );
        }
    }

    fn remote_exec(&mut self, preview: &str) {
        let preview: String = preview.chars().take(200).collect();
        let summary = format!(
            "remote script execution `{}` bypasses mekiki verification",
            crate::security::scrub_secrets(&preview)
        );
        self.block("shell", &preview, "unverified_remote_exec", summary);
    }

    fn override_block(&mut self, ecosystem: &str, value: &str, shown: &str) {
        self.block(
            ecosystem,
            value,
            "custom_registry_override",
            format!("custom registry override `{shown}` bypasses mekiki registry verification"),
        );
    }

    /// Returns the content written to `path`, within the replay budget.
    fn replay(&mut self, path: &str, session: &Session) -> Vec<Rc<str>> {
        let mut out = Vec::new();
        for (_, body) in session
            .written
            .iter()
            .filter(|(written, _)| written == downloaded_name(path))
        {
            // The fixed part bounds the number of replays of tiny scripts.
            let Some(left) = self.replay_budget.checked_sub(body.len() + 32) else {
                self.depth_exceeded();
                break;
            };
            self.replay_budget = left;
            out.push(Rc::clone(body));
        }
        out
    }

    /// Returns what a command prints, when the script itself determines it.
    fn known_output(
        &mut self,
        command: &SimpleCommand,
        piped: Option<String>,
        session: &Session,
    ) -> Option<String> {
        let (head, args) = command_parts(&command.words)?;
        match head.as_str() {
            "echo" | "printf" => Some(printed_text(&args)),
            "tee" => stdin_text(command, piped),
            "cat" => {
                let files: Vec<&String> = args
                    .iter()
                    .filter(|a| *a == "-" || !a.starts_with('-'))
                    .collect();
                if files.iter().all(|f| *f == "-") {
                    return stdin_text(command, piped);
                }
                let content: Vec<Rc<str>> = files
                    .iter()
                    .flat_map(|file| self.replay(file, session))
                    .collect();
                (!content.is_empty()).then(|| {
                    let parts: Vec<&str> = content.iter().map(AsRef::as_ref).collect();
                    parts.join("\n")
                })
            }
            _ => None,
        }
    }

    /// Scans scripts a shell reads from a file or a process substitution.
    fn shell_inputs(&mut self, command: &SimpleCommand, depth: usize, session: &Session) {
        if let Some(path) = executed_script(command) {
            for body in self.replay(path, session) {
                self.nested(&body, depth, &mut session.clone());
            }
        }
        let Some((head, args)) = command_parts(&command.words) else {
            return;
        };
        if !is_shell_head(&head) && !matches!(head.as_str(), "source" | ".") {
            return;
        }
        for word in args.iter().chain(&command.stdin_file) {
            let Some(inner) = word.strip_prefix("<(").and_then(|w| w.strip_suffix(')')) else {
                continue;
            };
            let printed: Vec<String> = lex(inner)
                .commands
                .iter()
                .filter_map(|c| self.known_output(c, None, session))
                .collect();
            if !printed.is_empty() {
                self.nested(&printed.join("\n"), depth, &mut session.clone());
            }
        }
    }

    fn nested(&mut self, script: &str, depth: usize, session: &mut Session) {
        if depth >= MAX_INDIRECTION_DEPTH {
            self.depth_exceeded();
        } else {
            self.script(script, depth + 1, session);
        }
    }

    fn nested_words(&mut self, words: &[Word], depth: usize, session: &mut Session) {
        if depth >= MAX_INDIRECTION_DEPTH {
            self.depth_exceeded();
        } else {
            self.words(words, depth + 1, session);
        }
    }

    fn script(&mut self, script: &str, depth: usize, session: &mut Session) {
        let lexed = lex(script);
        if lexed.unterminated {
            self.unparsed("unterminated_shell_syntax");
        }
        let commands = lexed.commands;
        let stdin_shell = |command: &SimpleCommand| {
            command_parts(&command.words).is_some_and(|(head, args)| {
                (is_shell_head(&head) || matches!(head.as_str(), "source" | "."))
                    && reads_stdin_script(&head, &args)
                    || forwards_stdin_to_shell(&head, &args)
            })
        };
        // Whether a command's stdout eventually reaches a shell.
        let mut feeds_shell = vec![false; commands.len()];
        for i in (0..commands.len().saturating_sub(1)).rev() {
            let next = &commands[i + 1];
            feeds_shell[i] = next.piped && (stdin_shell(next) || feeds_shell[i + 1]);
        }
        let mut pipeline_fetched = false;
        let mut any_fetched = false;
        let mut piped_text: Option<String> = None;
        for (index, command) in commands.iter().enumerate() {
            if !command.piped {
                pipeline_fetched = false;
                piped_text = None;
            }
            for inner in command.subs.iter().chain(&command.subshell) {
                self.nested(inner, depth, &mut session.clone());
            }

            let parts = command_parts(&command.words);
            if command.piped
                && pipeline_fetched
                && parts
                    .as_ref()
                    .is_some_and(|(head, args)| reads_stdin_script(head, args))
            {
                let source = index
                    .checked_sub(1)
                    .map_or_else(String::new, |i| command_text(&commands[i]));
                self.remote_exec(&format!("{source} | {}", command_text(command)));
            }
            if runs_remote_content(command, session) {
                self.remote_exec(&command_text(command));
            }

            // Heredocs and here-strings are scripts only when a shell reads them.
            let is_shell = stdin_shell(command);
            for heredoc in &command.heredocs {
                if is_shell || feeds_shell[index] {
                    self.nested(&heredoc.body, depth, &mut session.clone());
                } else if heredoc.expands {
                    let chars: Vec<char> = heredoc.body.chars().collect();
                    for inner in embedded_substitutions(&chars) {
                        self.nested(&inner, depth, &mut session.clone());
                    }
                }
            }
            let piped = piped_text.take();
            if is_shell {
                for text in command.herestrings.iter().chain(&piped) {
                    self.nested(text, depth, &mut session.clone());
                }
            }
            self.shell_inputs(command, depth, session);
            let output = self.known_output(command, piped, session);
            if let Some(text) = output.as_deref().filter(|t| !t.is_empty()) {
                let text: Rc<str> = Rc::from(text);
                let tee_files = parts
                    .iter()
                    .filter(|(head, _)| head == "tee")
                    .flat_map(|(_, args)| args.iter().filter(|a| !a.starts_with('-')));
                for path in command.stdout_file.iter().chain(tee_files) {
                    Rc::make_mut(&mut session.written)
                        .push((downloaded_name(path).to_owned(), Rc::clone(&text)));
                }
            }
            piped_text = output.filter(|_| command.stdout_file.is_none());

            self.words(&command.words, depth, session);

            let fetches = command_fetches(command, session, 0);
            any_fetched |= fetches;
            pipeline_fetched |= fetches;
            // A group or loop closer may forward output of an earlier fetch.
            if command
                .words
                .first()
                .is_some_and(|w| matches!(w.text.as_str(), "}" | "done" | "fi" | "esac"))
            {
                pipeline_fetched |= any_fetched;
            }
            if let Some((head, args)) = &parts {
                let written = download_outputs(head, args);
                session
                    .downloads
                    .extend(written.iter().map(|p| downloaded_name(p).to_owned()));
                if fetches && let Some(path) = &command.stdout_file {
                    session.downloads.push(downloaded_name(path).to_owned());
                }
            }
        }
    }

    fn words(&mut self, words: &[Word], depth: usize, session: &mut Session) {
        let invocation = unwrap_invocation(words);
        for (key, _) in &invocation.env {
            self.untrusted_env(key);
        }
        let mut scope = session.clone();
        for (key, value) in &invocation.env {
            scope.set_env(key, value);
        }
        if let Some(dir) = &invocation.chdir {
            scope.cwd = Some(scope.resolve_path(dir));
        }
        if let Some(script) = &invocation.split {
            self.nested(script, depth, &mut scope);
            return;
        }
        let Some((first, args)) = words
            .get(invocation.start..)
            .and_then(<[Word]>::split_first)
        else {
            // Bare assignments stay in effect for later commands.
            if !invocation.wrapped {
                session.env = scope.env;
            }
            return;
        };
        if first.expanded || first.brace {
            self.unresolved_expansion();
            return;
        }
        let head = normalize_command_head(&first.text);
        let texts: Vec<String> = args.iter().map(|w| w.text.clone()).collect();
        match head.as_str() {
            "export" | "declare" | "typeset" | "readonly" => {
                for (key, value) in texts.iter().filter_map(|t| t.split_once('=')) {
                    let key = key.strip_suffix('+').unwrap_or(key);
                    self.untrusted_env(key);
                    session.set_env(key, value);
                }
            }
            "unset" => {
                for name in &texts {
                    session.unset_env(name);
                }
            }
            "cd" | "pushd" => {
                let target = args
                    .iter()
                    .find(|a| a.text == "-" || !a.text.starts_with('-'));
                session.cwd = target
                    .filter(|a| !a.expanded && a.text != "-")
                    .map(|a| session.resolve_path(a.text.trim_end_matches('/')));
            }
            h if is_shell_head(h) => {
                if let Some(script) = shell_c_script(&texts) {
                    self.nested(script, depth, &mut scope);
                }
            }
            "eval" => {
                self.nested(&texts.join(" "), depth, &mut scope);
                session.env = scope.env;
            }
            "su" | "runuser" => {
                let script = texts.iter().enumerate().find_map(|(i, t)| {
                    if t == "-c" || t == "--command" {
                        texts.get(i + 1).map(String::as_str)
                    } else {
                        t.strip_prefix("--command=")
                    }
                });
                if let Some(script) = script {
                    self.nested(script, depth, &mut scope);
                } else if let Some(at) = texts.iter().position(|t| t == "--") {
                    self.nested_words(&args[at + 1..], depth, &mut scope);
                }
            }
            "find" => {
                let mut rest = args;
                while let Some(at) = rest
                    .iter()
                    .position(|a| matches!(a.text.as_str(), "-exec" | "-execdir" | "-ok"))
                {
                    rest = &rest[at + 1..];
                    let end = rest
                        .iter()
                        .position(|a| a.text == ";" || a.text == "+")
                        .unwrap_or(rest.len());
                    self.nested_words(&rest[..end], depth, &mut scope);
                    rest = &rest[end..];
                }
            }
            "trap" => {
                if let Some(script) = texts.iter().find(|t| *t != "--")
                    && !script.starts_with('-')
                {
                    self.nested(script, depth, &mut scope);
                }
            }
            "cmd" => {
                if let Some(at) = texts
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("/c") || t.eq_ignore_ascii_case("/k"))
                {
                    self.nested(&texts[at + 1..].join(" "), depth, &mut scope);
                }
            }
            "powershell" | "pwsh" => {
                for (at, flag) in texts.iter().enumerate() {
                    let flag = flag.to_ascii_lowercase();
                    let Some(name) = flag.strip_prefix(['-', '/']) else {
                        continue;
                    };
                    if !name.is_empty() && "command".starts_with(name) {
                        self.nested(&texts[at + 1..].join(" "), depth, &mut scope);
                        break;
                    }
                    if name == "e" || name.starts_with("enc") {
                        self.unparsed("encoded_command");
                        break;
                    }
                }
            }
            _ => self.package_command(head, args, texts, invocation.stdin_args, depth, &scope),
        }
    }

    fn package_command(
        &mut self,
        mut head: String,
        mut args: &[Word],
        mut texts: Vec<String>,
        stdin_args: bool,
        depth: usize,
        scope: &Session,
    ) {
        if is_python_head(&head) {
            let mut at = 0;
            let module = loop {
                let Some(option) = texts.get(at) else {
                    return;
                };
                let Some(cluster) = option.strip_prefix('-').filter(|c| !c.is_empty()) else {
                    return;
                };
                if cluster.starts_with('-') {
                    at += 1;
                    continue;
                }
                // The first of these letters ends the flags of a cluster.
                let Some(letter) = cluster.find(['m', 'c', 'W', 'X']) else {
                    at += 1;
                    continue;
                };
                let rest = &cluster[letter + 1..];
                match &cluster[letter..=letter] {
                    "m" if rest.is_empty() => {
                        at += 1;
                        break texts.get(at).cloned();
                    }
                    "m" => break Some(rest.to_owned()),
                    "c" => return,
                    _ => at += 1 + usize::from(rest.is_empty()),
                }
            };
            let Some(module) = module else {
                return;
            };
            if args.get(at).is_some_and(|w| w.expanded || w.brace) {
                self.unresolved_expansion();
                return;
            }
            head = module.to_ascii_lowercase();
            if !(is_pip_head(&head) || matches!(head.as_str(), "pipx" | "uv" | "poetry")) {
                return;
            }
            args = &args[at + 1..];
            texts.drain(..=at);
        }
        if !is_package_manager(&head) {
            if !INERT_HEADS.contains(&head.as_str()) && hides_install(&texts) {
                self.unparsed("unparsed_install_command");
            }
            return;
        }

        // Runners take their own options where other tools take global ones.
        let (skip, action) = if matches!(head.as_str(), "npx" | "bunx" | "pnpx" | "uvx") {
            if args.first().is_some_and(|w| w.expanded || w.brace) {
                self.unresolved_expansion();
                return;
            }
            let action = if head == "uvx" {
                pypi_runner(&texts, Vec::new())
            } else {
                npm_runner(&texts, Vec::new())
            };
            (0, action)
        } else if head == "cargo-binstall" {
            let skip = usize::from(texts.first().is_some_and(|t| t == "binstall"));
            (skip, classify_cargo("binstall", &texts[skip..], Vec::new()))
        } else {
            let spec = global_options(&head);
            let mut skip = 0;
            while let Some(word) = args.get(skip) {
                let toolchain = head == "cargo" && word.text.starts_with('+');
                if !(word.text.starts_with('-') || toolchain) || word.expanded {
                    break;
                }
                skip += 1 + usize::from(spec.long.contains(&word.text.as_str()));
            }
            let skip = skip.min(args.len());
            let verb_end = (skip + verb_word_count(&head, &texts[skip..])).min(args.len());
            if args[skip..verb_end].iter().any(|w| w.expanded || w.brace) {
                self.unresolved_expansion();
                return;
            }
            let globals = parse_args(&texts[..skip], spec, is_pip_head(&head), false).options;
            let Some(verb) = texts.get(skip) else {
                return;
            };
            let action = classify(&head, verb, &texts[skip + 1..], globals);
            // An unknown global option may have shifted the real verb.
            if !action.known
                && skip > 0
                && !NON_INSTALL_VERBS.contains(&verb.as_str())
                && has_install_operand(&texts[skip..])
            {
                self.unparsed("unparsed_install_command");
            }
            (skip + 1, action)
        };

        if let Some((ecosystem, key, value)) = &action.poison {
            self.block(
                ecosystem,
                value,
                "custom_registry_override",
                format!(
                    "`config set {key} {value}` persists a registry override that bypasses mekiki registry verification"
                ),
            );
        }
        if action.unresolved {
            self.unparsed("unparsed_install_command");
        }
        if let Some(install) = &action.install {
            let verb = texts.get(skip.saturating_sub(1)).map_or("", String::as_str);
            self.apply(install, &format!("{head} {verb}"), stdin_args, scope);
        }
        if let Some(script) = &action.script {
            self.nested(script, depth, &mut scope.clone());
        }
        if let Some(at) = action.handoff {
            let start = (skip + at).min(args.len());
            self.nested_words(&args[start..], depth, &mut scope.clone());
        }
    }

    /// Turns one resolved install into targets, manifests, and policy blocks.
    fn apply(&mut self, install: &Install, label: &str, stdin_args: bool, scope: &Session) {
        let ecosystem = install.ecosystem;
        let blocks_before = self.policy_blocks.len();
        let mut overrides: Vec<(&str, String)> = Vec::new();
        for (key, value) in &scope.env {
            if env_key_ecosystem(key) != Some(ecosystem) {
                continue;
            }
            let shown = format!("{key}={value}");
            if is_insecure_env_key(key) {
                self.block(
                    ecosystem,
                    key,
                    "insecure_tls_bypass",
                    format!("`{shown}` permits insecure connections to the selected host"),
                );
            } else if is_config_file_env_key(key) {
                self.override_block(ecosystem, value, &shown);
            } else {
                overrides.push((value, shown));
            }
        }
        for (name, value) in &install.options {
            if ecosystem == "pypi"
                && matches!(name.as_str(), "--trusted-host" | "--allow-insecure-host")
            {
                self.block(
                    ecosystem,
                    name,
                    "insecure_tls_bypass",
                    format!("pip {name} permits insecure connections to the selected host"),
                );
                continue;
            }
            let Some(value) = value.as_deref().filter(|v| !v.starts_with('-')) else {
                continue;
            };
            let shown = format!("{name} {value}");
            if matches!(name.as_str(), "--userconfig" | "--globalconfig") {
                self.override_block(ecosystem, value, &shown);
            } else if is_registry_flag(ecosystem, name) {
                overrides.push((value, shown));
            }
        }
        let urls: Vec<&str> = overrides.iter().map(|(value, _)| value.trim()).collect();
        let trusted = install.manifests.is_empty()
            && trusted_registries_cover_segment(ecosystem, &urls, &install.specs, self.policy);
        if !trusted {
            for (value, shown) in &overrides {
                self.override_block(ecosystem, value, shown);
            }
        }

        let mut resolved = install.local || self.policy_blocks.len() > blocks_before;
        for spec in &install.specs {
            if let Some(source) = remote_source_in_version(spec) {
                self.block(
                    ecosystem,
                    &source,
                    "unverified_remote_install",
                    format!("remote source install `{spec}` bypasses mekiki registry verification"),
                );
                resolved = true;
            } else if is_remote_spec(spec) {
                self.block(
                    ecosystem,
                    spec,
                    "unverified_remote_install",
                    format!("remote URL install `{spec}` bypasses mekiki registry verification"),
                );
                resolved = true;
            } else if let Some(name) = scan_target_name(ecosystem, spec) {
                push_unique(&mut self.targets, &mut self.seen, ecosystem, &name);
                resolved = true;
            } else if is_local_archive(spec) {
                self.unparsed("local_archive_install");
                resolved = true;
            }
        }
        for path in install.manifests.iter().filter(|p| !p.is_empty()) {
            self.manifest_files.push(HookManifestRef {
                ecosystem: ecosystem.to_owned(),
                path: scope.resolve_path(path),
            });
            resolved = true;
        }
        if resolved {
            return;
        }
        if install.needs_target {
            self.block(
                ecosystem,
                label,
                "unverified_manifest_install",
                "install command has no explicit package target to verify".to_owned(),
            );
        } else if install.specs.iter().any(|s| !is_inert_spec(ecosystem, s))
            || (stdin_args && install.specs.is_empty())
        {
            self.unparsed("unparsed_install_command");
        }
    }
}

pub fn extract_install_plan_with_policy(command: &str, policy: &HookPolicy) -> HookPlan {
    let mut scanner = Scanner {
        manifest_files: Vec::new(),
        targets: Vec::new(),
        seen: BTreeSet::new(),
        policy_blocks: Vec::new(),
        policy_seen: BTreeSet::new(),
        policy,
        replay_budget: 4 * MAX_COMMAND_BYTES,
    };
    let mut end = command.len().min(MAX_COMMAND_BYTES);
    while !command.is_char_boundary(end) {
        end -= 1;
    }
    if end < command.len() {
        scanner.unparsed("command_too_large");
    }
    let inspected = &command[..end];
    scanner.script(inspected, 0, &mut Session::default());
    // A host that normalizes CRLF turns `\<CR><LF>` into a continuation.
    if inspected.contains("\\\r\n") {
        let joined = inspected.replace("\\\r\n", "");
        scanner.script(&joined, 0, &mut Session::default());
    }
    HookPlan {
        targets: scanner.targets,
        manifest_files: scanner.manifest_files,
        policy_blocks: scanner.policy_blocks,
    }
}

pub fn extract_install_plan(command: &str) -> HookPlan {
    extract_install_plan_with_policy(command, &HookPolicy::default())
}

pub fn extract_install_targets(command: &str) -> Vec<HookPackage> {
    let mut targets = extract_install_plan(command).targets;
    targets.retain(|target| target.ecosystem != UNPARSED_ECOSYSTEM);
    targets
}

/// Rebuilds the report for a parse gap from its marker target.
fn unparsed_report(reason: &str) -> VerifyReport {
    let (reason, detail) = match reason {
        "command_too_large" => (
            "command_too_large",
            "command exceeds 64 KiB; the remainder was not inspected",
        ),
        "unterminated_shell_syntax" => (
            "unterminated_shell_syntax",
            "unterminated quote or grouping; the command could not be fully parsed",
        ),
        "local_archive_install" => (
            "local_archive_install",
            "local package archive cannot be verified against a registry",
        ),
        "encoded_command" => (
            "encoded_command",
            "encoded PowerShell command cannot be inspected",
        ),
        _ => (
            "unparsed_install_command",
            "install command could not be resolved to a package",
        ),
    };
    VerifyReport {
        target: reason.to_owned(),
        ecosystem: UNPARSED_ECOSYSTEM.to_owned(),
        resolved_repo: None,
        status: VerifyStatus::Warn,
        checks: Vec::new(),
        risk_flags: vec![reason.to_owned()],
        summary: format!("WARN: {detail}"),
    }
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
    if report.ecosystem == UNPARSED_ECOSYSTEM {
        // Padding must not push an install past the inspected prefix.
        if report.target == "command_too_large" {
            return true;
        }
        return strict || fail_closed;
    }
    if report.ecosystem == UNVERIFIED_SOURCE_ECOSYSTEM {
        // Index and TLS overrides block as they do on the command line.
        return match report.target.split(':').next() {
            Some("custom-index" | "trusted-host") => true,
            Some("followed-include") => false,
            _ => strict || fail_closed,
        };
    }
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
    let reports: Vec<VerifyReport> = reports
        .into_iter()
        .map(|report| match report.ecosystem.as_str() {
            UNPARSED_ECOSYSTEM => unparsed_report(&report.target),
            UNVERIFIED_SOURCE_ECOSYSTEM => unverified_report(&report.target),
            _ => report,
        })
        .collect();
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
