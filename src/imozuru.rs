use crate::clients::scholar::ClinicalTrialInfo;
use crate::engine::scrutinize::{AdvisoryVerifyReport, PaperVerifyReport};
use crate::forensics::{self, ArtifactScrutinyReport, ExtractedRefs};
use crate::verify::VerifyStatus;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

const MAX_SOURCE_DEPTH: usize = 3;
const MAX_SOURCE_FILES: usize = 100;
const MAX_SOURCE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SOURCE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_META_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REFS_PER_KIND: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteMismatch {
    pub location: String,
    pub file: String,
    pub line: usize,
    pub end: Option<usize>,
    pub text: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImozuruAuditReport {
    pub topic_dir: String,
    pub verdict: VerifyStatus,
    pub recommended_action: String,
    pub files_scanned: usize,
    pub quotes_checked: usize,
    pub quotes_matched: usize,
    pub quote_mismatches: Vec<QuoteMismatch>,
    pub source_reports: Vec<ArtifactScrutinyReport>,
    pub extracted_refs: ExtractedRefs,
    pub verified_papers: Vec<PaperVerifyReport>,
    pub verified_advisories: Vec<AdvisoryVerifyReport>,
    pub verified_trials: Vec<ClinicalTrialInfo>,
    pub warnings: Vec<String>,
    pub summary: String,
}

fn read_regular_file(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("metadata failed: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("symlink refused".into());
    }
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > cap {
        return Err(format!("exceeds {} MiB limit", cap / (1024 * 1024)));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("open failed: {e}"))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("metadata failed: {e}"))?;
    if !opened.is_file() {
        return Err("not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read failed: {e}"))?;
    if bytes.len() as u64 > cap {
        return Err(format!("exceeds {} MiB limit", cap / (1024 * 1024)));
    }
    Ok(bytes)
}

fn safe_source_path(sources_dir: &Path, file: &str) -> Result<PathBuf, String> {
    if file.is_empty() || file.contains('\0') || file.contains('\\') {
        return Err("invalid source file path".into());
    }
    if file.split('/').any(|part| part == "..") {
        return Err("path traversal in source file path".into());
    }
    let relative = Path::new(file);
    if relative.is_absolute() {
        return Err("absolute source file path".into());
    }
    let root_meta =
        fs::symlink_metadata(sources_dir).map_err(|e| format!("sources unavailable: {e}"))?;
    if root_meta.file_type().is_symlink() {
        return Err("sources directory is a symlink".into());
    }
    if !root_meta.is_dir() {
        return Err("sources is not a directory".into());
    }
    let root = fs::canonicalize(sources_dir).map_err(|e| format!("sources canonicalize: {e}"))?;
    let mut current = sources_dir.to_path_buf();
    let mut normal_parts = 0usize;
    for component in relative.components() {
        match component {
            Component::Normal(part) => {
                normal_parts += 1;
                current.push(part);
                let meta = fs::symlink_metadata(&current)
                    .map_err(|e| format!("source path unavailable: {e}"))?;
                if meta.file_type().is_symlink() {
                    return Err("symlink in source path".into());
                }
            }
            Component::CurDir => {}
            _ => return Err("unsafe source file path component".into()),
        }
    }
    if normal_parts == 0 {
        return Err("empty source file path".into());
    }
    let final_meta =
        fs::symlink_metadata(&current).map_err(|e| format!("source file unavailable: {e}"))?;
    if !final_meta.is_file() {
        return Err("source path is not a regular file".into());
    }
    let canonical = fs::canonicalize(&current).map_err(|e| format!("source canonicalize: {e}"))?;
    if canonical == root || !canonical.starts_with(&root) {
        return Err("source path escapes sources directory".into());
    }
    Ok(current)
}

fn collect_source_paths(
    dir: &Path,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
    warnings: &mut Vec<String>,
) {
    let read_dir = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            warnings.push(format!("failed to read source directory: {e}"));
            return;
        }
    };
    let mut entries: Vec<_> = read_dir.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if out.len() >= MAX_SOURCE_FILES {
            warnings.push(format!(
                "sources file limit reached ({MAX_SOURCE_FILES}); remaining files skipped"
            ));
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() {
            continue;
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                warnings.push(format!("failed to inspect source entry {rel}: {e}"));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            warnings.push(format!("skipped symlink in sources: {rel}"));
            continue;
        }
        if meta.is_dir() {
            if depth >= MAX_SOURCE_DEPTH || rel.split('/').count() >= MAX_SOURCE_DEPTH {
                warnings.push(format!("skipped deep source directory: {rel}"));
                continue;
            }
            collect_source_paths(&path, &rel, depth + 1, out, warnings);
        } else if meta.is_file() {
            if rel.split('/').count() > MAX_SOURCE_DEPTH {
                warnings.push(format!("skipped deep source file: {rel}"));
                continue;
            }
            out.push((rel, path));
        } else {
            warnings.push(format!("skipped non-regular source entry: {rel}"));
        }
    }
}

fn scrutinize_source(
    label: &str,
    path: &Path,
    bytes: &[u8],
) -> Result<ArtifactScrutinyReport, String> {
    let ext = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let filename = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(label);
    match ext.as_str() {
        "pdf" => forensics::scrutinize_pdf_bytes(label, bytes),
        "png" | "jpg" | "jpeg" | "webp" | "tif" | "tiff" => {
            forensics::scrutinize_image_bytes(label, bytes)
        }
        "xml" | "nxml" | "jats" => {
            let text = String::from_utf8_lossy(bytes);
            if forensics::jats::is_article(&text) {
                Ok(forensics::scrutinize_jats(label, &text))
            } else {
                Ok(forensics::scrutinize_text(label, &text))
            }
        }
        "xlsx" => forensics::scrutinize_xlsx_bytes(label, bytes),
        "csv" | "tsv" => {
            let text = String::from_utf8_lossy(bytes);
            Ok(forensics::scrutinize_csv(label, &text))
        }
        "py" | "r" | "jl" | "js" | "jsx" | "ts" | "tsx" | "sh" | "bash" | "zsh" | "rs" | "go"
        | "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "java" | "kt" | "rb" | "php" | "swift"
        | "m" | "sql" | "lua" => {
            let text = String::from_utf8_lossy(bytes);
            Ok(forensics::scrutinize_code(label, filename, &text))
        }
        _ => {
            let text = String::from_utf8_lossy(bytes);
            Ok(forensics::scrutinize_text(label, &text))
        }
    }
}

fn scan_sources(topic: &Path, warnings: &mut Vec<String>) -> Vec<ArtifactScrutinyReport> {
    let sources = topic.join("sources");
    let meta = match fs::symlink_metadata(&sources) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            warnings.push("sources directory not found".into());
            return Vec::new();
        }
        Err(e) => {
            warnings.push(format!("failed to inspect sources directory: {e}"));
            return Vec::new();
        }
    };
    if meta.file_type().is_symlink() {
        warnings.push("sources directory is a symlink; skipped".into());
        return Vec::new();
    }
    if !meta.is_dir() {
        warnings.push("sources is not a directory; skipped".into());
        return Vec::new();
    }
    let mut files = Vec::new();
    collect_source_paths(&sources, "", 0, &mut files, warnings);
    if files.is_empty() {
        warnings.push("sources directory contains no files".into());
    }
    let mut total = 0u64;
    let mut reports = Vec::new();
    for (rel, path) in files {
        let bytes = match read_regular_file(&path, MAX_SOURCE_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(e) => {
                warnings.push(format!("skipped source file {rel}: {e}"));
                continue;
            }
        };
        if total.saturating_add(bytes.len() as u64) > MAX_SOURCE_TOTAL_BYTES {
            warnings
                .push("sources total size limit reached (64 MiB); remaining files skipped".into());
            break;
        }
        total += bytes.len() as u64;
        match scrutinize_source(&rel, &path, &bytes) {
            Ok(report) => reports.push(report),
            Err(e) => warnings.push(format!("forensic scan failed for {rel}: {e}")),
        }
    }
    reports
}

fn read_topic_file(
    topic: &Path,
    name: &str,
    cap: u64,
    warnings: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let path = topic.join(name);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            warnings.push(format!("skipped symlink: {name}"));
            None
        }
        Ok(meta) if meta.is_file() => match read_regular_file(&path, cap) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                warnings.push(format!("skipped {name}: {e}"));
                None
            }
        },
        Ok(_) => {
            warnings.push(format!("skipped non-regular file: {name}"));
            None
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            warnings.push(format!("failed to inspect {name}: {e}"));
            None
        }
    }
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || ('\u{ff10}'..='\u{ff19}').contains(&c)
        || ('\u{ff21}'..='\u{ff3a}').contains(&c)
        || ('\u{ff41}'..='\u{ff5a}').contains(&c)
        || matches!(c, '%' | '\u{ff05}' | '\u{00b0}')
}

fn starts_signed_number(piece: &str) -> bool {
    let mut chars = piece.chars();
    match chars.next() {
        Some('.') | Some('\u{ff0e}') => chars.next().is_some_and(|c| c.is_numeric()),
        Some(c) => c.is_numeric(),
        None => false,
    }
}

fn after_minus(region: &str, at: usize) -> bool {
    let before = &region[..at];
    let stripped = before.trim_end();
    let Some(last) = stripped.chars().next_back() else {
        return false;
    };
    if !matches!(last, '-' | '\u{2212}' | '\u{ff0d}' | '\u{2013}') {
        return false;
    }
    if last == '\u{2013}' && stripped.len() != before.len() {
        return false;
    }
    let head = &stripped[..stripped.len() - last.len_utf8()];
    let previous = head.chars().next_back();
    !previous.is_some_and(is_word_char)
}

/// Normalize whitespace and bullet markers for verbatim quote matching.
fn norm_for_match(input: &str) -> String {
    let mut transformed = String::with_capacity(input.len());
    for (idx, line) in input.split('\n').enumerate() {
        if idx > 0 {
            transformed.push('\n');
        }
        let trimmed = line.trim_start();
        let handled = if let Some(rest) = trimmed.strip_prefix('*') {
            if rest.chars().next().is_some_and(char::is_whitespace) {
                transformed.push(' ');
                transformed.push_str(rest.trim_start());
                true
            } else {
                false
            }
        } else if let Some(rest) = trimmed.strip_prefix('-') {
            let mut chars = rest.trim_start().chars();
            let negative_number = match chars.next() {
                Some('.') | Some('\u{ff0e}') => chars.next().is_some_and(|c| c.is_numeric()),
                Some(c) => c.is_numeric(),
                None => false,
            };
            if !negative_number && rest.chars().next().is_some_and(char::is_whitespace) {
                transformed.push(' ');
                transformed.push_str(rest.trim_start());
                true
            } else {
                false
            }
        } else {
            false
        };
        if !handled {
            transformed.push_str(line);
        }
    }
    transformed.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn pieces_in_order(pieces: &[String], region: &str) -> bool {
    let mut pos = 0usize;
    for piece in pieces {
        let number = starts_signed_number(piece);
        let mut at = region[pos..].find(piece.as_str()).map(|idx| pos + idx);
        while let Some(found) = at {
            let mut before = region[..found].chars().rev();
            let mut after = region[found + piece.len()..].chars();
            let touches_number = |first: Option<char>, second: Option<char>| {
                first.is_some_and(char::is_numeric)
                    || (matches!(first, Some('.' | ',' | '．'))
                        && second.is_some_and(char::is_numeric))
            };
            if (number
                && (after_minus(region, found) || touches_number(before.next(), before.next())))
                || (piece.ends_with(char::is_numeric) && touches_number(after.next(), after.next()))
            {
                let next = found + piece.len();
                at = region[next..].find(piece.as_str()).map(|idx| next + idx);
            } else {
                break;
            }
        }
        let Some(found) = at else {
            return false;
        };
        pos = found + piece.len();
    }
    true
}

fn verify_quote(sources_dir: &Path, quote: &Value) -> Result<bool, String> {
    let file = quote
        .get("file")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing or invalid file".to_owned())?;
    let line_raw = quote
        .get("line")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing or invalid line".to_owned())?;
    if line_raw == 0 {
        return Err("line must be >= 1".into());
    }
    let line = usize::try_from(line_raw).map_err(|_| "line out of range".to_owned())?;
    let end = match quote.get("end") {
        None | Some(Value::Null) => line,
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or_else(|| "invalid end line".to_owned())?;
            usize::try_from(raw).map_err(|_| "end line out of range".to_owned())?
        }
    };
    if end < line {
        return Err("end line precedes line".into());
    }
    let text = quote
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing or invalid text".to_owned())?;
    let path = safe_source_path(sources_dir, file)?;
    let bytes = read_regular_file(&path, MAX_SOURCE_FILE_BYTES)?;
    let content = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = content.split('\n').collect();
    if end > lines.len() {
        return Err(format!(
            "end line {end} exceeds source length {}",
            lines.len()
        ));
    }
    let start = line.saturating_sub(2).max(1);
    let window_end = (end + 2).min(lines.len());
    let window = &lines[start - 1..window_end];
    let mut regions = vec![norm_for_match(&window.join(" "))];
    if path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
    {
        regions.push(norm_for_match(&window.join("\n")));
    }
    let pieces: Vec<String> = text
        .split('\u{2026}')
        .map(norm_for_match)
        .filter(|piece| !piece.is_empty())
        .collect();
    Ok(!pieces.is_empty()
        && regions
            .iter()
            .any(|region| pieces_in_order(&pieces, region)))
}

#[derive(Default)]
struct QuoteAudit {
    warnings: Vec<String>,
    checked: usize,
    matched: usize,
    mismatches: Vec<QuoteMismatch>,
}

fn record_quote(sources_dir: &Path, quote: &Value, location: String, audit: &mut QuoteAudit) {
    audit.checked += 1;
    let file = quote
        .get("file")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let line = quote
        .get("line")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(0);
    let end = quote
        .get("end")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok());
    let text = quote
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let text = if text.len() > 500 {
        let mut end = 497;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &text[..end])
    } else {
        text
    };
    match verify_quote(sources_dir, quote) {
        Ok(true) => audit.matched += 1,
        Ok(false) => audit.mismatches.push(QuoteMismatch {
            location,
            file,
            line,
            end,
            text,
            reason: "quoted text not found in source lines".into(),
        }),
        Err(reason) => audit.mismatches.push(QuoteMismatch {
            location,
            file,
            line,
            end,
            text,
            reason,
        }),
    }
}

fn process_quote_list(
    quotes: Option<&Value>,
    location: &str,
    sources_dir: &Path,
    audit: &mut QuoteAudit,
) {
    let Some(quotes) = quotes else { return };
    let Some(items) = quotes.as_array() else {
        audit.warnings.push(format!("{location} must be an array"));
        return;
    };
    for (idx, quote) in items.iter().enumerate() {
        record_quote(sources_dir, quote, format!("{location}[{idx}]"), audit);
    }
}

fn process_sentences(
    sentences: Option<&Value>,
    location: &str,
    sources_dir: &Path,
    audit: &mut QuoteAudit,
) {
    let Some(sentences) = sentences else { return };
    let Some(items) = sentences.as_array() else {
        audit.warnings.push(format!("{location} must be an array"));
        return;
    };
    for (idx, sentence) in items.iter().enumerate() {
        process_quote_list(
            sentence.get("quotes"),
            &format!("{location}[{idx}].quotes"),
            sources_dir,
            audit,
        );
    }
}

fn audit_extracts(value: &Value, sources_dir: &Path, audit: &mut QuoteAudit) {
    for section in ["claims", "disagreements"] {
        let Some(items) = value.get(section) else {
            continue;
        };
        let Some(items) = items.as_array() else {
            audit
                .warnings
                .push(format!("extracts.{section} must be an array"));
            continue;
        };
        for (idx, item) in items.iter().enumerate() {
            process_quote_list(
                item.get("quotes"),
                &format!("extracts.{section}[{idx}].quotes"),
                sources_dir,
                audit,
            );
        }
    }
}

fn audit_digest(value: &Value, sources_dir: &Path, audit: &mut QuoteAudit) {
    if let Some(levels) = value.get("levels") {
        for key in ["lv1", "lv2", "lv3"] {
            let Some(level) = levels.get(key) else {
                continue;
            };
            process_sentences(
                level.get("summary"),
                &format!("digest.levels.{key}.summary"),
                sources_dir,
                audit,
            );
            if let Some(terms) = level.get("terms").and_then(Value::as_array) {
                for (idx, term) in terms.iter().enumerate() {
                    process_sentences(
                        term.get("sentences"),
                        &format!("digest.levels.{key}.terms[{idx}].sentences"),
                        sources_dir,
                        audit,
                    );
                }
            }
            if let Some(answers) = level.get("answers").and_then(Value::as_array) {
                for (idx, answer) in answers.iter().enumerate() {
                    process_sentences(
                        answer.get("sentences"),
                        &format!("digest.levels.{key}.answers[{idx}].sentences"),
                        sources_dir,
                        audit,
                    );
                }
            }
            if let Some(quiz) = level.get("quiz").and_then(Value::as_array) {
                for (idx, item) in quiz.iter().enumerate() {
                    process_sentences(
                        item.get("answer"),
                        &format!("digest.levels.{key}.quiz[{idx}].answer"),
                        sources_dir,
                        audit,
                    );
                }
            }
        }
    }
    process_sentences(
        value.get("people_places"),
        "digest.people_places",
        sources_dir,
        audit,
    );
}

fn merge_field(target: &mut Vec<String>, extra: &[String]) {
    let mut seen: BTreeSet<String> = target
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect();
    for item in extra {
        if target.len() >= MAX_REFS_PER_KIND {
            break;
        }
        let key = item.to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key) {
            target.push(item.clone());
        }
    }
}

fn merge_refs(target: &mut ExtractedRefs, extra: &ExtractedRefs) {
    merge_field(&mut target.dois, &extra.dois);
    merge_field(&mut target.arxiv_ids, &extra.arxiv_ids);
    merge_field(&mut target.nct_ids, &extra.nct_ids);
    merge_field(&mut target.pmids, &extra.pmids);
    merge_field(&mut target.cve_ids, &extra.cve_ids);
    merge_field(&mut target.ghsa_ids, &extra.ghsa_ids);
    merge_field(&mut target.github_slugs, &extra.github_slugs);
}

fn collect_metadata_refs(topic: &Path, report: &mut ImozuruAuditReport) {
    for name in ["map.md", "queries.jsonl", "fetch-log.jsonl"] {
        let Some(bytes) = read_topic_file(topic, name, MAX_META_FILE_BYTES, &mut report.warnings)
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let refs = forensics::extract_verifiable_refs(&text);
        merge_refs(&mut report.extracted_refs, &refs);
    }
}

/// Recompute the overall verdict, action, and summary from report fields.
pub fn refresh_verdict(report: &mut ImozuruAuditReport) {
    let mut status = VerifyStatus::Pass;
    let absorb = |candidate: VerifyStatus, status: &mut VerifyStatus| {
        *status = match (*status, candidate) {
            (VerifyStatus::Fail, _) | (_, VerifyStatus::Fail) => VerifyStatus::Fail,
            (VerifyStatus::Warn, _) | (_, VerifyStatus::Warn) => VerifyStatus::Warn,
            _ => VerifyStatus::Pass,
        };
    };
    if !report.quote_mismatches.is_empty() {
        status = VerifyStatus::Fail;
    }
    for source in &report.source_reports {
        absorb(source.verdict, &mut status);
    }
    for paper in &report.verified_papers {
        absorb(paper.status, &mut status);
    }
    for advisory in &report.verified_advisories {
        absorb(advisory.status, &mut status);
    }
    for trial in &report.verified_trials {
        if !trial.exists {
            absorb(VerifyStatus::Fail, &mut status);
        } else if trial.prompt_injection_suspected {
            absorb(VerifyStatus::Warn, &mut status);
        }
    }
    if !report.warnings.is_empty() {
        absorb(VerifyStatus::Warn, &mut status);
    }
    report.verdict = status;
    report.recommended_action = match status {
        VerifyStatus::Pass => "accept",
        VerifyStatus::Warn => "review_warnings",
        VerifyStatus::Fail => "reject",
    }
    .to_owned();
    let findings: usize = report
        .source_reports
        .iter()
        .map(|source| source.findings.len())
        .sum();
    report.summary = format!(
        "Audited imozuru topic `{}`: {} source file(s), {}/{} quote(s) matched, {} mismatch(es), {} forensic finding(s), {} online verification(s); verdict={:?}.",
        report.topic_dir,
        report.files_scanned,
        report.quotes_matched,
        report.quotes_checked,
        report.quote_mismatches.len(),
        findings,
        report.verified_papers.len()
            + report.verified_advisories.len()
            + report.verified_trials.len(),
        report.verdict
    );
}

/// Check whether a local path looks like an imozuru topic directory.
pub fn is_imozuru_topic_dir(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    ["sources", "map.md", "extracts.json", "digest.json"]
        .iter()
        .any(|name| fs::symlink_metadata(path.join(name)).is_ok())
}

/// Audit an imozuru topic directory offline: verify quotes, sweep sources,
/// and extract corpus-wide identifiers.
pub fn audit_imozuru_dir(dir: impl AsRef<Path>) -> Result<ImozuruAuditReport, String> {
    let topic = dir.as_ref();
    let meta = fs::symlink_metadata(topic).map_err(|e| format!("topic directory error: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("expected a local topic directory".into());
    }
    let mut report = ImozuruAuditReport {
        topic_dir: topic.to_string_lossy().into_owned(),
        verdict: VerifyStatus::Pass,
        recommended_action: "accept".into(),
        files_scanned: 0,
        quotes_checked: 0,
        quotes_matched: 0,
        quote_mismatches: Vec::new(),
        source_reports: Vec::new(),
        extracted_refs: ExtractedRefs::default(),
        verified_papers: Vec::new(),
        verified_advisories: Vec::new(),
        verified_trials: Vec::new(),
        warnings: Vec::new(),
        summary: String::new(),
    };
    let reports = scan_sources(topic, &mut report.warnings);
    report.files_scanned = reports.len();
    for source in &reports {
        merge_refs(&mut report.extracted_refs, &source.extracted_refs);
    }
    report.source_reports = reports;
    collect_metadata_refs(topic, &mut report);

    let sources_dir = topic.join("sources");
    let mut quotes = QuoteAudit::default();
    if let Some(bytes) = read_topic_file(
        topic,
        "extracts.json",
        MAX_META_FILE_BYTES,
        &mut report.warnings,
    ) {
        let text = String::from_utf8_lossy(&bytes);
        match serde_json::from_str::<Value>(&text) {
            Ok(value) => audit_extracts(&value, &sources_dir, &mut quotes),
            Err(e) => report.warnings.push(format!("invalid extracts.json: {e}")),
        }
    }
    if let Some(bytes) = read_topic_file(
        topic,
        "digest.json",
        MAX_META_FILE_BYTES,
        &mut report.warnings,
    ) {
        let text = String::from_utf8_lossy(&bytes);
        match serde_json::from_str::<Value>(&text) {
            Ok(value) => audit_digest(&value, &sources_dir, &mut quotes),
            Err(e) => report.warnings.push(format!("invalid digest.json: {e}")),
        }
    }
    report.warnings.extend(quotes.warnings);
    report.quotes_checked = quotes.checked;
    report.quotes_matched = quotes.matched;
    report.quote_mismatches = quotes.mismatches;

    refresh_verdict(&mut report);
    Ok(report)
}

fn location_line(location: &str) -> Option<u64> {
    let start = location.find("line ")? + "line ".len();
    let digits: String = location[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Render an imozuru audit report as deterministic SARIF 2.1.0.
pub fn render_imozuru_sarif(report: &ImozuruAuditReport) -> Value {
    let mut rule_meta: BTreeMap<String, (String, String)> = BTreeMap::new();
    for source in &report.source_reports {
        for finding in &source.findings {
            rule_meta.entry(finding.rule_id.clone()).or_insert((
                finding.category.clone(),
                finding.severity.as_str().to_owned(),
            ));
        }
    }
    if !report.quote_mismatches.is_empty() {
        rule_meta
            .entry("imozuru_quote_mismatch".to_owned())
            .or_insert(("quote_integrity".to_owned(), "high".to_owned()));
    }
    let rule_ids: Vec<String> = rule_meta.keys().cloned().collect();
    let mut rule_indices: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, id) in rule_ids.iter().enumerate() {
        rule_indices.insert(id.as_str(), idx);
    }
    let rules: Vec<Value> = rule_ids
        .iter()
        .filter_map(|id| rule_meta.get(id).map(|meta| (id, meta)))
        .map(|(id, (category, severity))| {
            json!({
                "id": id,
                "name": id,
                "shortDescription": {"text": format!("{} forensic rule", category)},
                "properties": {
                    "category": category,
                    "defaultSeverity": severity,
                },
            })
        })
        .collect();
    let mut results = Vec::new();
    for source in &report.source_reports {
        for finding in &source.findings {
            let uri = format!("sources/{}", source.source);
            let mut physical = json!({"artifactLocation": {"uri": uri}});
            if let Some(line) = location_line(&finding.location) {
                physical["region"] = json!({"startLine": line});
            }
            let fingerprint_input = format!(
                "{}|{}|{}|{}|{}",
                source.sha256,
                finding.rule_id,
                finding.location,
                finding.detail,
                finding.severity.as_str()
            );
            let rule_index = rule_indices
                .get(finding.rule_id.as_str())
                .copied()
                .unwrap_or(0);
            results.push(json!({
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index,
                "level": match finding.severity {
                    forensics::ForensicSeverity::Info | forensics::ForensicSeverity::Low => "note",
                    forensics::ForensicSeverity::Medium => "warning",
                    forensics::ForensicSeverity::High | forensics::ForensicSeverity::Critical => "error",
                },
                "message": {
                    "text": format!(
                        "[{}][{}] {}: {}",
                        finding.severity.as_str(),
                        finding.category,
                        finding.location,
                        finding.detail
                    ),
                },
                "locations": [{"physicalLocation": physical}],
                "partialFingerprints": {
                    "mekikiForensic/v1": forensics::sha256_hex(fingerprint_input.as_bytes()),
                },
                "properties": {
                    "category": finding.category,
                    "severity": finding.severity.as_str(),
                    "location": finding.location,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                },
            }));
        }
    }
    for mismatch in &report.quote_mismatches {
        let uri = if mismatch.file.is_empty() {
            report.topic_dir.clone()
        } else {
            format!("sources/{}", mismatch.file)
        };
        let mut physical = json!({"artifactLocation": {"uri": uri}});
        if mismatch.line > 0 {
            physical["region"] = json!({"startLine": mismatch.line});
        }
        let quote_excerpt = crate::clients::clean(&mismatch.text, 500).0;
        let fingerprint_input = format!(
            "sources/{}|{}|{}|{}",
            mismatch.file, mismatch.location, mismatch.line, mismatch.reason
        );
        let rule_index = rule_indices
            .get("imozuru_quote_mismatch")
            .copied()
            .unwrap_or(0);
        results.push(json!({
            "ruleId": "imozuru_quote_mismatch",
            "ruleIndex": rule_index,
            "level": "error",
            "message": {
                "text": format!(
                    "[high][quote_integrity] {} ({}/{}): {}",
                    mismatch.location, mismatch.file, mismatch.line, mismatch.reason
                ),
            },
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {
                "mekikiForensic/v1": forensics::sha256_hex(fingerprint_input.as_bytes()),
            },
            "properties": {
                "category": "quote_integrity",
                "severity": "high",
                "location": mismatch.location,
                "file": mismatch.file,
                "line": mismatch.line,
                "end": mismatch.end,
                "quote": quote_excerpt,
                "remediation": "Restore the verbatim quote or correct its source file and line.",
            },
        }));
    }
    let refs_value = serde_json::to_value(&report.extracted_refs).unwrap_or(Value::Null);
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mekiki-imozuru",
                    "version": env!("CARGO_PKG_VERSION"),
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/sahenjp/mekiki",
                    "rules": rules,
                },
            },
            "results": results,
            "properties": {
                "topicDir": report.topic_dir,
                "verdict": format!("{:?}", report.verdict),
                "recommendedAction": report.recommended_action,
                "filesScanned": report.files_scanned,
                "quotesChecked": report.quotes_checked,
                "quotesMatched": report.quotes_matched,
                "quoteMismatchCount": report.quote_mismatches.len(),
                "extractedRefs": refs_value,
            },
        }],
    })
}

/// Build one `queries.jsonl` record from the report's extracted references.
pub fn export_imozuru_query(report: &ImozuruAuditReport, query: &str, round: u64) -> Value {
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |title: String, url: String| {
        if seen.insert(url.clone()) {
            hits.push(json!({"title": title, "url": url}));
        }
    };
    for doi in &report.extracted_refs.dois {
        push(doi.clone(), format!("https://doi.org/{doi}"));
    }
    for id in &report.extracted_refs.arxiv_ids {
        push(id.clone(), format!("https://arxiv.org/abs/{id}"));
    }
    for slug in &report.extracted_refs.github_slugs {
        push(slug.clone(), format!("https://github.com/{slug}"));
    }
    for cve in &report.extracted_refs.cve_ids {
        push(
            cve.clone(),
            format!("https://nvd.nist.gov/vuln/detail/{cve}"),
        );
    }
    for ghsa in &report.extracted_refs.ghsa_ids {
        push(
            ghsa.clone(),
            format!("https://github.com/advisories/{ghsa}"),
        );
    }
    for nct in &report.extracted_refs.nct_ids {
        push(
            nct.clone(),
            format!("https://clinicaltrials.gov/study/{nct}"),
        );
    }
    for pmid in &report.extracted_refs.pmids {
        push(
            pmid.clone(),
            format!("https://pubmed.ncbi.nlm.nih.gov/{pmid}/"),
        );
    }
    json!({
        "round": round,
        "by": "mekiki",
        "method": "mekiki",
        "query": query,
        "hits": hits,
    })
}

pub fn imozuru_query_record(report: &ImozuruAuditReport, query: &str, round: u64) -> Value {
    export_imozuru_query(report, query, round)
}
