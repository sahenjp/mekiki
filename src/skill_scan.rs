use crate::hook::extract_install_plan;
use crate::security::{
    PromptSeverity, is_bidi_control, is_invisible_char, scan_prompt_injection, scrub_secrets,
    strip_ansi_escapes,
};
use crate::typosquat::find_typosquat_match;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

pub const MAX_SKILL_FILES: usize = 100;
pub const MAX_SKILL_FILE_BYTES: usize = 512 * 1024;
pub const MAX_SKILL_TOTAL_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SKILL_DEPTH: usize = 5;
pub const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkillVerdict {
    Pass,
    Warn,
    Fail,
}

impl SkillVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFileInput {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFinding {
    pub rule_id: String,
    pub category: String,
    pub severity: PromptSeverity,
    pub file: String,
    pub line: usize,
    pub excerpt: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TyposquatWarning {
    pub ecosystem: String,
    pub package: String,
    pub resembles: String,
    pub kind: String,
    pub file: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillScanReport {
    pub source: String,
    pub verdict: SkillVerdict,
    pub risk_score: u32,
    pub recommended_action: String,
    pub sha256: String,
    pub files_scanned: usize,
    pub obfuscation_indicators: Vec<String>,
    pub frontmatter_warnings: Vec<String>,
    pub extracted_commands: Vec<String>,
    pub typosquat_warnings: Vec<TyposquatWarning>,
    pub findings: Vec<SkillFinding>,
    pub summary: String,
}

fn redacted(text: &str) -> String {
    let (plain, _) = strip_ansi_escapes(text);
    let visible: String = plain
        .chars()
        .filter(|&c| !is_invisible_char(c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    scrub_secrets(&visible)
}

#[derive(Default)]
struct Scan {
    indicators: BTreeSet<String>,
    warnings: Vec<String>,
    commands: Vec<String>,
    typosquats: Vec<TyposquatWarning>,
    findings: Vec<SkillFinding>,
}

impl Scan {
    fn finish(self, source: &str, sha256: String, files_scanned: usize) -> SkillScanReport {
        let mut score = 0u32;
        let mut severe = false;
        for f in &self.findings {
            severe |= f.severity >= PromptSeverity::High;
            score = (score
                + match f.severity {
                    PromptSeverity::Critical => 40,
                    PromptSeverity::High => 25,
                    PromptSeverity::Medium => 10,
                    PromptSeverity::Low => 3,
                })
            .min(100);
        }
        let (verdict, action) = if severe || score >= 40 {
            (SkillVerdict::Fail, "reject")
        } else if !self.findings.is_empty() || !self.warnings.is_empty() {
            (SkillVerdict::Warn, "review_warnings")
        } else {
            (SkillVerdict::Pass, "allow")
        };
        SkillScanReport {
            source: redacted(source),
            verdict,
            risk_score: score,
            recommended_action: action.into(),
            sha256,
            files_scanned,
            obfuscation_indicators: self.indicators.into_iter().collect(),
            summary: format!(
                "{} | {files_scanned} files, {} findings, {} frontmatter warnings, risk {score}/100",
                verdict.label(),
                self.findings.len(),
                self.warnings.len()
            ),
            frontmatter_warnings: self.warnings,
            extracted_commands: self.commands,
            typosquat_warnings: self.typosquats,
            findings: self.findings,
        }
    }

    fn file(&mut self, path: &str, bytes: &[u8], inline: bool) {
        let name = path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(path)
            .to_ascii_lowercase();
        let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
        let file = redacted(path);
        if name.starts_with('.')
            && !matches!(
                name.as_str(),
                ".gitignore" | ".gitkeep" | ".editorconfig" | ".gitattributes"
            )
        {
            self.findings.push(SkillFinding {
                rule_id: "unexpected_hidden_file".into(),
                category: "file_layout".into(),
                severity: PromptSeverity::Medium,
                file: file.clone(),
                line: 1,
                excerpt: file.clone(),
                remediation: "Review the hidden file and remove it if unnecessary.".into(),
            });
        }
        let binary = is_binary(ext, bytes);
        let text = if binary && !inline {
            None
        } else {
            std::str::from_utf8(bytes).ok()
        };
        if binary || text.is_none() {
            let severity = if matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "webp" | "ico" | "pdf")
            {
                PromptSeverity::Medium
            } else {
                PromptSeverity::High
            };
            self.findings.push(SkillFinding {
                rule_id: "unexpected_binary_artifact".into(),
                category: "file_layout".into(),
                severity,
                file: file.clone(),
                line: 1,
                excerpt: format!("{} bytes of binary or non-UTF-8 data", bytes.len()),
                remediation: "Replace opaque files with reviewable UTF-8 source.".into(),
            });
        }
        let Some(text) = text else { return };
        let header_end = if name == "skill.md" {
            frontmatter(&file, text, &mut self.warnings)
        } else {
            0
        };
        for f in scan_prompt_injection(text) {
            let indicator = match f.rule_id.split(':').next().unwrap_or_default() {
                "html_comment" => Some("html_comment_payload"),
                "hidden_html" => Some("hidden_html_payload"),
                "base64" => Some("base64_payload"),
                _ if f.category == "obfuscation" => Some(f.rule_id.as_str()),
                _ => None,
            };
            if let Some(id) = indicator {
                self.indicators.insert(id.into());
            }
            let line = finding_line(text, &f.rule_id, f.line);
            let severity = match f.severity {
                PromptSeverity::Medium if line <= header_end => PromptSeverity::High,
                PromptSeverity::High if line <= header_end => PromptSeverity::Critical,
                other => other,
            };
            self.findings.push(SkillFinding {
                rule_id: f.rule_id,
                category: f.category,
                severity,
                file: file.clone(),
                line,
                excerpt: redacted(&f.excerpt),
                remediation: f.remediation,
            });
        }
        let ext = if ext.is_empty() {
            shebang_extension(text)
        } else {
            ext
        };
        self.script(&file, ext, text);
        match ext {
            "sh" | "bash" | "zsh" => self.commands(&file, text, false),
            "md" | "markdown" | "mdx" => self.commands(&file, text, true),
            _ => {}
        }
    }

    fn command(&mut self, file: &str, line: usize, command: &str) {
        let plan = extract_install_plan(command);
        if self.commands.len() >= 30 && plan.policy_blocks.is_empty() && plan.targets.is_empty() {
            return;
        }
        let excerpt = redacted(command);
        if self.commands.len() < 30 {
            self.commands.push(excerpt.clone());
        }
        for block in plan.policy_blocks {
            for flag in block.risk_flags {
                self.findings.push(SkillFinding {
                    rule_id: format!("hook_policy_block:{flag}"),
                    category: "install_policy".into(),
                    severity: PromptSeverity::High,
                    file: file.into(),
                    line,
                    excerpt: excerpt.chars().take(160).collect(),
                    remediation: "Use a verified package from a trusted registry.".into(),
                });
            }
        }
        for pkg in plan.targets {
            if let Some(hit) = find_typosquat_match(&pkg.ecosystem, &pkg.package) {
                self.typosquats.push(TyposquatWarning {
                    ecosystem: pkg.ecosystem,
                    package: redacted(&pkg.package),
                    resembles: hit.target.into(),
                    kind: format!("{:?}", hit.kind),
                    file: file.into(),
                });
                self.findings.push(SkillFinding {
                    rule_id: "skill_typosquat_suspected".into(),
                    category: "typosquat".into(),
                    severity: PromptSeverity::High,
                    file: file.into(),
                    line,
                    excerpt: excerpt.chars().take(160).collect(),
                    remediation: format!(
                        "Check the package identity against {} before installation.",
                        hit.target
                    ),
                });
            }
        }
    }

    fn commands(&mut self, file: &str, text: &str, markdown: bool) {
        enum Fence {
            Shell,
            Untagged,
            Other,
        }
        static INSTALL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"^(?:sudo\s+)?(?:curl|wget|install|npx|",
                r"(?:(?:python[23]?\s+-m\s+|uv\s+)?pip[23]?|pipx|npm|pnpm|yarn|bun|",
                r"uv|cargo|go|gem|bundle|composer|brew|apt(?:-get)?|deno|dotnet)",
                r"\s+(?:install|i|add|ci|get|require|tool\s+install)|",
                r"(?:cabal\s+(?:v2-)?install|(?:stack|conan|vcpkg|opam)\s+install|",
                r"mix\s+(?:deps\.get|archive\.install|escript\.install)|",
                r"(?:dart|flutter)\s+pub\s+add|mvn\s+dependency:get))\b"
            ))
            .unwrap()
        });
        let mut fence: Option<(&str, Fence)> = None;
        let mut continued = String::new();
        let mut start = 0;
        for (index, raw) in text.lines().enumerate() {
            let mut cmd = raw.trim();
            if markdown {
                if let Some((marker, ref language)) = fence {
                    if let Some(rest) = cmd.strip_prefix(marker)
                        && rest.trim_matches(marker.as_bytes()[0] as char).is_empty()
                    {
                        if !continued.is_empty() {
                            self.command(file, start, &continued);
                            continued.clear();
                        }
                        fence = None;
                        continue;
                    }
                    if matches!(language, Fence::Other) {
                        continue;
                    }
                    cmd = cmd
                        .strip_prefix("$ ")
                        .or_else(|| cmd.strip_prefix("% "))
                        .unwrap_or(cmd)
                        .trim_start();
                    if matches!(language, Fence::Untagged)
                        && continued.is_empty()
                        && !INSTALL.is_match(cmd)
                    {
                        continue;
                    }
                } else {
                    if cmd.starts_with("```") || cmd.starts_with("~~~") {
                        let rest = cmd.trim_start_matches(cmd.as_bytes()[0] as char);
                        let marker = &cmd[..cmd.len() - rest.len()];
                        let lang = rest
                            .split_whitespace()
                            .next()
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        let mode = match lang.as_str() {
                            "sh" | "bash" | "zsh" | "shell" | "console" => Fence::Shell,
                            "" => Fence::Untagged,
                            _ => Fence::Other,
                        };
                        fence = Some((marker, mode));
                    }
                    continue;
                }
            }
            if cmd.is_empty() || cmd.starts_with('#') {
                continue;
            }
            if continued.is_empty() {
                start = index + 1;
            }
            if let Some(part) = cmd.strip_suffix('\\') {
                continued.push_str(part);
            } else if continued.is_empty() {
                self.command(file, start, cmd);
            } else {
                continued.push_str(cmd);
                self.command(file, start, &continued);
                continued.clear();
            }
        }
        if !continued.is_empty() {
            self.command(file, start, &continued);
        }
    }

    fn script(&mut self, file: &str, ext: &str, text: &str) {
        let language = match ext {
            "py" => "python",
            "js" | "mjs" | "cjs" | "ts" => "javascript",
            "sh" | "bash" | "zsh" | "ps1" => "shell",
            "rb" | "pl" => "ruby_perl",
            _ => return,
        };
        let lines: Vec<_> = text.lines().collect();
        for rule in SCRIPT_RULES.iter().filter(|r| r.language == language) {
            let mut last = 0;
            let mut line = 1;
            let mut checked_line = 0;
            for hit in rule.pattern.find_iter(text) {
                line += text[last..hit.start()]
                    .bytes()
                    .filter(|&b| b == b'\n')
                    .count();
                last = hit.start();
                if line == checked_line {
                    continue;
                }
                checked_line = line;
                let excerpt = lines[line - 1];
                if let Some(context) = &rule.context
                    && !nearby_context(&lines, line - 1, context, language == "python")
                {
                    continue;
                }
                self.findings.push(SkillFinding {
                    rule_id: rule.id.into(),
                    category: "helper_script".into(),
                    severity: rule.severity,
                    file: file.into(),
                    line,
                    excerpt: redacted(excerpt.trim()).chars().take(160).collect(),
                    remediation: rule.remediation.into(),
                });
            }
        }
    }
}

fn nearby_context(lines: &[&str], index: usize, context: &Regex, python: bool) -> bool {
    let same_scope = |line: &&str| {
        !python
            || !["def ", "async def ", "class "]
                .iter()
                .any(|prefix| line.trim_start().starts_with(prefix))
    };
    let before = lines[..index]
        .iter()
        .copied()
        .rev()
        .take(5)
        .take_while(same_scope);
    let after = lines[index + 1..]
        .iter()
        .copied()
        .take(5)
        .take_while(same_scope);
    context.is_match(lines[index]) || before.chain(after).any(|s| context.is_match(s))
}

struct ScriptRule {
    language: &'static str,
    id: &'static str,
    severity: PromptSeverity,
    pattern: Regex,
    context: Option<Regex>,
    remediation: &'static str,
}

static SCRIPT_RULES: LazyLock<Vec<ScriptRule>> = LazyLock::new(|| {
    use PromptSeverity::{High, Medium};
    let direct = "Use fixed executable names and validated arguments without a shell.";
    let dynamic = "Replace dynamic code execution with explicit, reviewed operations.";
    let encoded = "Review decoded data and keep it separate from execution and network calls.";
    let rules = [
        (
            "python",
            "python_subprocess_shell",
            High,
            r"\bsubprocess\.\w+\s*\([^;]{0,512}?\bshell\s*=\s*True\b",
            None,
            direct,
        ),
        (
            "python",
            "python_os_shell",
            High,
            r"\bos\.(?:system|popen)\s*\(",
            None,
            direct,
        ),
        (
            "python",
            "python_dynamic_exec",
            High,
            r"\b(?:exec|eval|__import__)\s*\(",
            None,
            dynamic,
        ),
        (
            "python",
            "python_base64_payload",
            High,
            r"\bbase64\.b64decode\s*\(",
            Some(r"\b(?:(?:exec|eval|urlopen)\s*\(|requests\.)"),
            encoded,
        ),
        (
            "python",
            "python_sensitive_upload",
            High,
            r"\b(?:requests\.post\s*\(|urllib\.request\.(?:Request|urlopen)\s*\()",
            Some(
                r"\bos\.environ\b|\.ssh/|\.aws/|\.env\b|\.netrc\b|\.npmrc\b|id_(?:rsa|ed25519)|credentials\.json|/etc/(?:passwd|shadow)",
            ),
            "Remove environment variables and sensitive files from outbound requests.",
        ),
        (
            "javascript",
            "js_child_process",
            Medium,
            r"\bchild_process\b",
            None,
            direct,
        ),
        (
            "javascript",
            "js_exec_sync",
            High,
            r"\bexecSync\s*\(",
            None,
            direct,
        ),
        (
            "javascript",
            "js_dynamic_exec",
            High,
            r"\b(?:eval|new\s+Function)\s*\(",
            None,
            dynamic,
        ),
        (
            "javascript",
            "js_base64_payload",
            High,
            r#"\bBuffer\.from\s*\([^;]{0,512}?,\s*['"]base64['"]"#,
            Some(r"\b(?:exec(?:Sync)?|eval)\s*\("),
            encoded,
        ),
        (
            "shell",
            "shell_network_exec",
            High,
            r"\b(?:nc|netcat)\b[^\n;|]*\s-e\b|/dev/tcp/",
            None,
            "Remove remote shell or direct TCP access.",
        ),
        (
            "shell",
            "powershell_expression",
            High,
            r"(?i)\b(?:Invoke-Expression|IEX)\b",
            None,
            dynamic,
        ),
        (
            "shell",
            "powershell_base64",
            Medium,
            r"(?i)\bFromBase64String\b",
            None,
            encoded,
        ),
        (
            "shell",
            "shell_chmod_tmp",
            High,
            r#"\bchmod\s+\+x\s+['"]?/tmp(?:/|\b)"#,
            None,
            "Do not make temporary downloads executable.",
        ),
        (
            "ruby_perl",
            "script_dynamic_exec",
            High,
            r"\b(?:eval|exec|system)\s*\(",
            None,
            dynamic,
        ),
    ];
    rules
        .into_iter()
        .map(
            |(language, id, severity, pattern, context, remediation)| ScriptRule {
                language,
                id,
                severity,
                pattern: Regex::new(pattern).unwrap(),
                context: context.map(|s| Regex::new(s).unwrap()),
                remediation,
            },
        )
        .collect()
});

fn finding_line(text: &str, id: &str, line: usize) -> usize {
    // The guard assigns file-wide indicators to line one.
    let matches: fn(char) -> bool = match id.split(':').next() {
        Some("unicode_tag_smuggling" | "unicode_tag") => {
            |c| ('\u{E0020}'..='\u{E007E}').contains(&c)
        }
        Some("unicode_bidi_override") => is_bidi_control,
        Some("ansi_escape_sequence") => |c| c == '\x1b',
        Some("invisible_unicode_obfuscation") => |c| {
            is_invisible_char(c) && !is_bidi_control(c) && !('\u{E0000}'..='\u{E007F}').contains(&c)
        },
        _ => return line,
    };
    text.lines()
        .position(|s| s.chars().any(matches))
        .map_or(line, |i| i + 1)
}

fn frontmatter(file: &str, text: &str, warnings: &mut Vec<String>) -> usize {
    let mut lines = text.trim_start_matches('\u{feff}').lines();
    if !lines.next().is_some_and(|s| s.trim_end() == "---") {
        warnings.push(format!(
            "{file}: missing frontmatter (name and description)"
        ));
        return 0;
    }
    let mut name = String::new();
    let mut description = String::new();
    let mut active: Option<&mut String> = None;
    let mut end = 0;
    for (index, raw) in lines.enumerate() {
        if raw.trim_end() == "---" {
            end = index + 2;
            break;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if raw.starts_with(char::is_whitespace) {
            if let Some(value) = &mut active {
                if !value.is_empty() {
                    value.push(' ');
                }
                value.push_str(trimmed);
            }
            continue;
        }
        active = None;
        if let Some((key, value)) = raw.split_once(':') {
            let dest = match key.trim().trim_matches(['"', '\'']) {
                "name" => &mut name,
                "description" => &mut description,
                _ => continue,
            };
            let value = value.trim();
            let value = if value.starts_with(['"', '\'']) {
                value.trim_matches(['"', '\''])
            } else {
                let value = value.split_once(" #").map_or(value, |(v, _)| v).trim();
                if value.starts_with('#')
                    || matches!(value, ">" | "|" | ">-" | "|-" | ">+" | "|+" | "null" | "~")
                {
                    ""
                } else {
                    value
                }
            };
            *dest = value.trim().into();
            active = Some(dest);
        }
    }
    if end == 0 {
        warnings.push(format!("{file}: unterminated frontmatter"));
    }
    for (key, value) in [("name", name.as_str()), ("description", &description)] {
        if value.is_empty() {
            warnings.push(format!("{file}: missing {key}"));
        }
    }
    if description.chars().count() > 1024 {
        warnings.push(format!("{file}: description exceeds 1024 characters"));
    }
    end
}

fn shebang_extension(text: &str) -> &'static str {
    let Some(line) = text.lines().next().and_then(|line| line.strip_prefix("#!")) else {
        return "";
    };
    let mut words = line.split_whitespace();
    let Some(mut interpreter) = words.next().and_then(|word| word.rsplit('/').next()) else {
        return "";
    };
    if interpreter == "env" {
        let Some(word) = words.find(|word| !word.starts_with('-') && !word.contains('=')) else {
            return "";
        };
        interpreter = word.rsplit('/').next().unwrap_or(word);
    }
    let name = interpreter.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    match name {
        "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "fish" => "sh",
        "python" | "pypy" => "py",
        "node" | "deno" | "bun" => "js",
        "ruby" => "rb",
        "perl" => "pl",
        "pwsh" => "ps1",
        _ => "",
    }
}

fn is_pe_executable(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"MZ") || bytes.len() < 0x40 {
        return false;
    }
    let offset = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]);
    usize::try_from(offset)
        .ok()
        .and_then(|offset| bytes.get(offset..))
        .is_some_and(|header| header.starts_with(b"PE\0\0"))
}

fn is_binary(ext: &str, bytes: &[u8]) -> bool {
    matches!(ext, "exe" | "dll" | "so" | "dylib" | "bin")
        || bytes.starts_with(b"\x7fELF")
        || is_pe_executable(bytes)
        || matches!(
            bytes.get(..4),
            Some(
                b"\xfe\xed\xfa\xce"
                    | b"\xfe\xed\xfa\xcf"
                    | b"\xce\xfa\xed\xfe"
                    | b"\xcf\xfa\xed\xfe"
                    | b"\xca\xfe\xba\xbe"
            )
        )
}

fn scan_bytes(source: &str, mut files: Vec<(&str, &[u8])>, inline: bool) -> SkillScanReport {
    files.sort_unstable();
    let mut hash = Sha256::new();
    let mut scan = Scan::default();
    for &(path, bytes) in &files {
        for field in [path.as_bytes(), bytes] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        scan.file(path, bytes, inline);
    }
    scan.finish(source, hex::encode(hash.finalize()), files.len())
}

pub fn scan_skill_files(source: &str, files: &[SkillFileInput]) -> SkillScanReport {
    scan_bytes(
        source,
        files
            .iter()
            .map(|f| (f.path.as_str(), f.content.as_bytes()))
            .collect(),
        true,
    )
}

#[derive(Default)]
struct SkillTree {
    files: Vec<(String, Vec<u8>)>,
    skipped_dirs: Vec<String>,
    bytes: usize,
}

impl SkillTree {
    fn visit(&mut self, path: &Path, relative: &str, depth: usize) -> Result<(), String> {
        let error = |e: std::io::Error| format!("{}: {e}", path.display());
        let meta = path.symlink_metadata().map_err(error)?;
        if meta.is_symlink() {
            return Err(format!("Refusing symlink: {}", path.display()));
        }
        if meta.is_dir() {
            if !relative.is_empty()
                && let Some(dir_name) = relative.rsplit('/').next()
                && SKIP_DIRS.contains(&dir_name)
            {
                if dir_name != "__pycache__" {
                    self.skipped_dirs.push(relative.to_owned());
                }
                return Ok(());
            }
            if depth > MAX_SKILL_DEPTH {
                return Err(format!(
                    "Skill exceeds directory depth limit of {MAX_SKILL_DEPTH}"
                ));
            }
            for entry in fs::read_dir(path).map_err(error)? {
                let entry = entry.map_err(error)?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| "Non-UTF-8 skill filename")?;
                let child = if relative.is_empty() {
                    name
                } else {
                    format!("{relative}/{name}")
                };
                self.visit(&entry.path(), &child, depth + 1)?;
            }
            return Ok(());
        }
        if !meta.is_file() {
            return Err(format!("Refusing non-regular file: {}", path.display()));
        }
        if self.files.len() >= MAX_SKILL_FILES {
            return Err(format!("Skill exceeds limit of {MAX_SKILL_FILES} files"));
        }
        let name = if relative.is_empty() {
            path.file_name()
                .and_then(|s| s.to_str())
                .ok_or("Invalid skill filename")?
        } else {
            relative
        };
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut bytes = Vec::new();
        options
            .open(path)
            .map_err(error)?
            .take((MAX_SKILL_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(error)?;
        if bytes.len() > MAX_SKILL_FILE_BYTES {
            return Err(format!(
                "{name} exceeds limit of {MAX_SKILL_FILE_BYTES} bytes per file"
            ));
        }
        self.bytes += bytes.len();
        if self.bytes > MAX_SKILL_TOTAL_BYTES {
            return Err(format!(
                "Skill exceeds limit of {MAX_SKILL_TOTAL_BYTES} total bytes"
            ));
        }
        self.files.push((name.into(), bytes));
        Ok(())
    }
}

pub fn scan_skill_path(path: &Path) -> Result<SkillScanReport, String> {
    let mut tree = SkillTree::default();
    tree.visit(path, "", 0)?;
    let files = tree
        .files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    let mut report = scan_bytes(&path.to_string_lossy(), files, false);
    if tree.skipped_dirs.is_empty() {
        return Ok(report);
    }
    let skipped_count = tree.skipped_dirs.len();
    tree.skipped_dirs.sort_unstable();
    for dir in tree.skipped_dirs {
        let safe_dir = redacted(&dir);
        report.findings.push(SkillFinding {
            rule_id: "skipped_directory".into(),
            category: "file_layout".into(),
            severity: PromptSeverity::Medium,
            file: safe_dir.clone(),
            line: 1,
            excerpt: format!("directory `{safe_dir}` skipped from scan and sha256"),
            remediation: if dir.rsplit('/').next() == Some(".git") {
                "Inspect Git hooks and other metadata separately before trusting this digest."
            } else {
                "Inspect skipped dependency or build directories separately."
            }
            .into(),
        });
    }
    if report.verdict == SkillVerdict::Pass {
        report.verdict = SkillVerdict::Warn;
        report.recommended_action = "review_warnings".into();
        report.risk_score = (10 * skipped_count.min(10)) as u32;
    }
    report.summary = format!(
        "{} | {} files, {} findings, {} frontmatter warnings, risk {}/100",
        report.verdict.label(),
        report.files_scanned,
        report.findings.len(),
        report.frontmatter_warnings.len(),
        report.risk_score
    );
    Ok(report)
}

fn code_span(text: &str) -> String {
    let visible = redacted(text);
    let width = visible.split(|c| c != '`').map(str::len).max().unwrap_or(0) + 1;
    let fence = "`".repeat(width);
    format!("{fence} {visible} {fence}")
}

pub fn render_skill_scan_markdown(report: &SkillScanReport) -> String {
    let mut out = format!(
        "# Skill scan of {}\n\n**{}**\n\nRecommended action {}  \nSHA-256 {}\n",
        code_span(&report.source),
        report.summary,
        code_span(&report.recommended_action),
        code_span(&report.sha256)
    );
    if !report.obfuscation_indicators.is_empty() {
        let _ = writeln!(
            out,
            "\nObfuscation indicators {}",
            code_span(&report.obfuscation_indicators.join(", "))
        );
    }
    if !report.findings.is_empty() {
        out.push_str("\n## Findings\n\n");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "- **{}** {} at {} (line {}) {}. {}",
                f.severity.as_str(),
                code_span(&f.rule_id),
                code_span(&f.file),
                f.line,
                code_span(&f.excerpt),
                f.remediation
            );
        }
    }
    for (heading, items) in [
        ("Frontmatter warnings", &report.frontmatter_warnings),
        ("Extracted commands", &report.extracted_commands),
    ] {
        if !items.is_empty() {
            let _ = writeln!(out, "\n## {heading}\n");
            for item in items {
                let _ = writeln!(out, "- {}", code_span(item));
            }
        }
    }
    out
}

fn artifact_uri(path: &str) -> String {
    let mut uri = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/') {
            uri.push(byte as char);
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}

pub fn render_skill_scan_sarif(report: &SkillScanReport) -> String {
    let mut rules = BTreeSet::new();
    let mut results = Vec::new();
    for f in &report.findings {
        let rule = format!("mekiki/{}", f.rule_id);
        rules.insert(rule.clone());
        let level = match f.severity {
            PromptSeverity::Critical | PromptSeverity::High => "error",
            PromptSeverity::Medium => "warning",
            PromptSeverity::Low => "note",
        };
        results.push(json!({
            "ruleId": rule, "level": level,
            "message": {"text": format!("{} ({})", f.remediation, f.excerpt)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": artifact_uri(&f.file)},
                "region": {"startLine": f.line.max(1)}
            }}]
        }));
    }
    for warning in &report.frontmatter_warnings {
        let rule = "mekiki/skill_frontmatter";
        rules.insert(rule.into());
        results.push(json!({
            "ruleId": rule, "level": "warning", "message": {"text": warning}
        }));
    }
    let rules: Vec<_> = rules
        .into_iter()
        .map(|id| {
            json!({
                "id": id, "shortDescription": {"text": "mekiki skill scan finding"}
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "mekiki", "version": env!("CARGO_PKG_VERSION"),
                "informationUri": env!("CARGO_PKG_REPOSITORY"), "rules": rules
            }},
            "results": results
        }]
    }))
    .expect("SARIF contains only JSON values")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensionless_shebang_selects_helper_script_checks() {
        let files = [
            SkillFileInput {
                path: "setup".into(),
                content: "#!/usr/bin/env -S python3 -u\nos.system(command)\n".into(),
            },
            SkillFileInput {
                path: "install".into(),
                content: "#!/bin/sh\npip install reqeusts\n".into(),
            },
        ];
        let report = scan_skill_files("test", &files);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.file == "setup" && f.rule_id == "python_os_shell")
        );
        assert!(
            report
                .typosquat_warnings
                .iter()
                .any(|w| w.file == "install" && w.resembles == "requests")
        );
    }

    #[test]
    fn git_directory_is_reported_as_outside_the_digest() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("note.txt"), "example").unwrap();
        let before = scan_skill_path(root.path()).unwrap();
        let hooks = root.path().join(".git/hooks");
        fs::create_dir_all(&hooks).unwrap();
        fs::write(hooks.join("pre-commit"), "#!/bin/sh\ntrue").unwrap();
        let after = scan_skill_path(root.path()).unwrap();
        assert_eq!(before.sha256, after.sha256);
        assert_eq!(before.files_scanned, after.files_scanned);
        assert_eq!(after.verdict, SkillVerdict::Warn);
        assert!(after.findings.iter().any(|f| f.file == ".git"
            && f.rule_id == "skipped_directory"
            && f.remediation.contains("Git hooks")));
        fs::write(root.path().join(".unexpected"), "example").unwrap();
        let with_other_warning = scan_skill_path(root.path()).unwrap();
        assert!(with_other_warning.summary.contains("2 findings"));
    }

    #[test]
    fn pe_offsets_are_bounds_checked() {
        let mut file = [0u8; 68];
        file[..2].copy_from_slice(b"MZ");
        file[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!is_pe_executable(&file));
        file[60..64].copy_from_slice(&64u32.to_le_bytes());
        file[64..].copy_from_slice(b"PE\0\0");
        assert!(is_pe_executable(&file));
        assert!(!is_pe_executable(&file[..67]));
    }
}
