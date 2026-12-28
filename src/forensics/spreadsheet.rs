use crate::forensics::code_llm::extract_verifiable_refs;
use crate::forensics::stats::{check_benford, scan_numeric_columns};
use crate::forensics::{
    ArtifactScrutinyReport, ForensicFinding, ForensicSeverity, build_report, common_text_findings,
    sha256_hex,
};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Cursor, Read};
use std::sync::OnceLock;
use zip::ZipArchive;

const MAX_XLSX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_XLSX_COMPRESSION_RATIO: u64 = 50;
const XLSX_RATIO_MIN_BYTES: u64 = 4096;
const MAX_XLSX_ENTRIES: usize = 4096;

fn detect_delimiter(text: &str) -> char {
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut comma = 0usize;
    let mut tab = 0usize;
    let mut semi = 0usize;
    let mut in_quotes = false;
    for c in line.chars() {
        if c == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            match c {
                ',' => comma += 1,
                '\t' => tab += 1,
                ';' => semi += 1,
                _ => {}
            }
        }
    }
    if tab > comma && tab >= semi {
        '\t'
    } else if semi > comma && semi > tab {
        ';'
    } else {
        ','
    }
}

fn parse_delimited_rows(text: &str, delimiter: char) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    let mut started = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            started = true;
        } else if c == '"' && field.is_empty() {
            in_quotes = true;
            started = true;
        } else if c == delimiter {
            row.push(std::mem::take(&mut field));
            started = true;
        } else if c == '\n' || c == '\r' {
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            if started || !field.is_empty() || !row.is_empty() {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            started = false;
        } else {
            field.push(c);
            started = true;
        }
    }
    if started || !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn parse_csv_columns(csv_text: &str) -> (Vec<(String, Vec<f64>)>, usize) {
    let delimiter = detect_delimiter(csv_text);
    let rows = parse_delimited_rows(csv_text, delimiter);
    if rows.is_empty() {
        return (Vec::new(), 0);
    }
    let header_len = rows.first().map(|r| r.len()).unwrap_or(0);
    let max_cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    let mut names: Vec<String> = Vec::with_capacity(max_cols);
    for j in 0..max_cols {
        let name = rows[0]
            .get(j)
            .map(|s| s.trim().trim_start_matches('\u{feff}').to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("col{}", j + 1));
        let _ = header_len;
        names.push(name);
    }
    let mut columns: Vec<(String, Vec<f64>)> =
        names.into_iter().map(|name| (name, Vec::new())).collect();
    let mut numeric_cells = 0usize;
    for row in rows.iter().skip(1) {
        for (j, (_, values)) in columns.iter_mut().enumerate() {
            let Some(cell) = row.get(j) else { continue };
            let trimmed = cell.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(value) = trimmed.parse::<f64>()
                && value.is_finite()
            {
                values.push(value);
                numeric_cells += 1;
            }
        }
    }
    (columns, numeric_cells)
}

/// Audit CSV/TSV data for numeric forensics and embedded text risks.
pub fn scrutinize_csv(source: &str, csv_text: &str) -> ArtifactScrutinyReport {
    let (columns, numeric_cells) = parse_csv_columns(csv_text);
    let mut findings = scan_numeric_columns(&columns);
    for (name, values) in &columns {
        if let Some(mut finding) = check_benford(values) {
            finding.location = format!("column {name}");
            finding.evidence["column"] = serde_json::json!(name);
            findings.push(finding);
        }
    }
    findings.extend(common_text_findings(csv_text, ""));
    let refs = extract_verifiable_refs(csv_text);
    let checks = vec![
        "sha256".to_owned(),
        "csv_parse".to_owned(),
        "numeric_columns".to_owned(),
        "benford".to_owned(),
        "llm_leakage".to_owned(),
        "prompt_injection".to_owned(),
        "secret_scrub".to_owned(),
        "reference_extraction".to_owned(),
    ];
    build_report(
        source,
        "csv",
        sha256_hex(csv_text.as_bytes()),
        checks,
        findings,
        refs,
        numeric_cells,
    )
}

fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        let mut entity = String::new();
        let mut closed = false;
        while let Some(&next) = chars.peek() {
            chars.next();
            if next == ';' {
                closed = true;
                break;
            }
            if entity.len() > 16 || next == '&' {
                break;
            }
            entity.push(next);
        }
        if !closed {
            out.push('&');
            out.push_str(&entity);
            continue;
        }
        let decoded = match entity.as_str() {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => {
                if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    None
                }
            }
        };
        if let Some(ch) = decoded {
            out.push(ch);
        } else {
            out.push('&');
            out.push_str(&entity);
            out.push(';');
        }
    }
    out
}

fn parse_attrs(raw: &str) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..i]).to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        let value = if quote == b'"' || quote == b'\'' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let value = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            if i < bytes.len() {
                i += 1;
            }
            value
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                i += 1;
            }
            String::from_utf8_lossy(&bytes[start..i]).into_owned()
        };
        attrs.insert(name, xml_unescape(&value));
    }
    attrs
}

fn attr_truthy(value: Option<&String>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()),
        Some(ref v) if v == "1" || v == "true" || v == "yes"
    )
}

fn col_to_letters(mut index: u32) -> String {
    if index == 0 {
        return "A".to_owned();
    }
    let mut letters = Vec::new();
    while index > 0 {
        let rem = ((index - 1) % 26) as u8;
        letters.push((b'A' + rem) as char);
        index = (index - 1) / 26;
    }
    letters.iter().rev().collect()
}

fn parse_cell_coord(coord: &str) -> Option<(String, u32)> {
    let cleaned: String = coord.trim().chars().filter(|c| *c != '$').collect();
    let split = cleaned
        .char_indices()
        .find(|(_, c)| c.is_ascii_digit())
        .map(|(i, _)| i)?;
    let col = cleaned[..split].trim().to_ascii_uppercase();
    let row = cleaned[split..].trim().parse::<u32>().ok()?;
    if col.is_empty() || !col.bytes().all(|b| b.is_ascii_uppercase()) || row == 0 {
        return None;
    }
    Some((col, row))
}

fn shared_ref_span(reference: &str) -> usize {
    let Some((start, end)) = reference.split_once(':') else {
        return 1;
    };
    let Some((col_a, row_a)) = parse_cell_coord(start) else {
        return 1;
    };
    let Some((col_b, row_b)) = parse_cell_coord(end) else {
        return 1;
    };
    if col_a != col_b {
        return 1;
    }
    (row_b.abs_diff(row_a) as usize + 1).min(100_000)
}

struct XlsxRegexes {
    sheet_tag: Regex,
    rel_tag: Regex,
    si_block: Regex,
    text_tag: Regex,
    cell_block: Regex,
    formula_tag: Regex,
    value_tag: Regex,
    row_tag: Regex,
    col_tag: Regex,
}

fn xlsx_regexes() -> &'static XlsxRegexes {
    static RE: OnceLock<XlsxRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let prefix = r"(?:[A-Za-z_][A-Za-z0-9_.-]*:)?";
        let sheet_tag =
            Regex::new(&format!(r"<{prefix}sheet\b([^>]*)>")).expect("valid sheet regex");
        let rel_tag = Regex::new(&format!(r"<{prefix}Relationship\b([^>]*)>"))
            .expect("valid relationship regex");
        let si_block = Regex::new(&format!(r"(?s)<{prefix}si\b[^>]*>(.*?)</{prefix}si>"))
            .expect("valid shared string block regex");
        let text_tag = Regex::new(&format!(r"(?s)<{prefix}t\b[^>]*>(.*?)</{prefix}t>"))
            .expect("valid text regex");
        let cell_block = Regex::new(&format!(
            r"(?s)<{prefix}c\b([^>]*?)(?:/>|>(.*?)</{prefix}c>)"
        ))
        .expect("valid cell regex");
        let formula_tag = Regex::new(&format!(
            r"(?s)<{prefix}f\b([^>]*?)(?:/>|>(.*?)</{prefix}f>)"
        ))
        .expect("valid formula regex");
        let value_tag = Regex::new(&format!(
            r"(?s)<{prefix}v\b([^>]*?)(?:/>|>(.*?)</{prefix}v>)"
        ))
        .expect("valid value regex");
        let row_tag = Regex::new(&format!(r"<{prefix}row\b([^>]*)>")).expect("valid row regex");
        let col_tag = Regex::new(&format!(r"<{prefix}col\b([^>]*)>")).expect("valid col regex");
        XlsxRegexes {
            sheet_tag,
            rel_tag,
            si_block,
            text_tag,
            cell_block,
            formula_tag,
            value_tag,
            row_tag,
            col_tag,
        }
    })
}

fn normalize_zip_target(target: &str) -> String {
    let trimmed = target.trim().replace('\\', "/");
    let trimmed = trimmed.trim_start_matches('/');
    let joined = if trimmed.starts_with("xl/") {
        trimmed.to_owned()
    } else {
        format!("xl/{trimmed}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for segment in joined.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn read_xlsx_archive(bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>, String> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("invalid xlsx zip archive: {e}"))?;
    let entry_count = archive.len();
    if entry_count > MAX_XLSX_ENTRIES {
        return Err(format!(
            "xlsx archive has too many entries ({entry_count} > {MAX_XLSX_ENTRIES})"
        ));
    }
    let mut total = 0usize;
    let mut entries = HashMap::new();
    for index in 0..entry_count {
        let mut file = archive
            .by_index(index)
            .map_err(|e| format!("failed to read xlsx entry {index}: {e}"))?;
        let raw_name = file
            .name()
            .map(|n| n.into_owned())
            .unwrap_or_else(|_| format!("entry-{index}"));
        let name = raw_name.trim_start_matches('/').to_owned();
        let uncompressed = file.size();
        let compressed = file.compressed_size();
        if uncompressed > MAX_XLSX_TOTAL_BYTES as u64 {
            return Err(format!(
                "xlsx entry `{name}` exceeds the 16 MiB uncompressed cap"
            ));
        }
        if uncompressed > XLSX_RATIO_MIN_BYTES {
            let ratio_bomb = if compressed == 0 {
                true
            } else {
                uncompressed > compressed.saturating_mul(MAX_XLSX_COMPRESSION_RATIO)
            };
            if ratio_bomb {
                return Err(format!(
                    "xlsx entry `{name}` exceeds the 50x compression ratio cap"
                ));
            }
        }
        let remaining = MAX_XLSX_TOTAL_BYTES - total;
        if uncompressed as usize > remaining {
            return Err("xlsx uncompressed data exceeds the 16 MiB total cap".to_owned());
        }
        let mut buffer = Vec::with_capacity((uncompressed as usize).min(remaining));
        let mut limited = (&mut file).take(remaining as u64 + 1);
        limited
            .read_to_end(&mut buffer)
            .map_err(|e| format!("failed to extract xlsx entry `{name}`: {e}"))?;
        if buffer.len() > remaining {
            return Err("xlsx uncompressed data exceeds the 16 MiB total cap".to_owned());
        }
        total += buffer.len();
        if buffer.len() as u64 > XLSX_RATIO_MIN_BYTES
            && compressed > 0
            && buffer.len() as u64 > compressed.saturating_mul(MAX_XLSX_COMPRESSION_RATIO)
        {
            return Err(format!(
                "xlsx entry `{name}` exceeds the 50x compression ratio cap"
            ));
        }
        entries.entry(name).or_insert(buffer);
    }
    Ok(entries)
}

struct SheetMeta {
    name: String,
    state: String,
    rel_id: Option<String>,
    index: usize,
}

fn parse_workbook_sheets(xml: &str) -> Vec<SheetMeta> {
    let re = xlsx_regexes();
    let mut sheets = Vec::new();
    for caps in re.sheet_tag.captures_iter(xml) {
        let attrs = parse_attrs(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        let index = sheets.len();
        let name = attrs
            .get("name")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Sheet{}", index + 1));
        let state = attrs
            .get("state")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_owned();
        let rel_id = attrs
            .get("r:id")
            .cloned()
            .or_else(|| attrs.get("id").cloned());
        sheets.push(SheetMeta {
            name,
            state,
            rel_id,
            index,
        });
    }
    sheets
}

fn parse_relationship_targets(xml: &str) -> HashMap<String, String> {
    let re = xlsx_regexes();
    let mut targets = HashMap::new();
    for caps in re.rel_tag.captures_iter(xml) {
        let attrs = parse_attrs(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        if let (Some(id), Some(target)) = (attrs.get("id"), attrs.get("target")) {
            targets.insert(id.clone(), normalize_zip_target(target));
        }
    }
    targets
}

fn parse_shared_strings(xml: &str) -> Vec<String> {
    let re = xlsx_regexes();
    let mut strings = Vec::new();
    for caps in re.si_block.captures_iter(xml) {
        let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let mut value = String::new();
        for text_caps in re.text_tag.captures_iter(inner) {
            if let Some(text) = text_caps.get(1) {
                value.push_str(&xml_unescape(text.as_str()));
            }
        }
        strings.push(value);
    }
    strings
}

#[derive(Debug, Clone)]
struct FormulaCell {
    coord: String,
    col: String,
    text: String,
    shared_span: usize,
    cached_numeric: Option<f64>,
}

#[derive(Debug)]
struct ParsedSheet {
    name: String,
    numeric_columns: BTreeMap<String, Vec<f64>>,
    numeric_cells: BTreeMap<String, f64>,
    formula_cells: Vec<FormulaCell>,
    hidden_rows: Vec<u32>,
    hidden_cols: Vec<String>,
    cell_texts: Vec<String>,
    numeric_cell_count: usize,
}

fn find_tag_inner<'a>(inner: &'a str, regex: &Regex) -> Option<(String, Option<&'a str>)> {
    let caps = regex.captures(inner)?;
    let attrs = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_owned();
    Some((attrs, caps.get(2).map(|m| m.as_str())))
}

fn parse_sheet_xml(name: &str, xml: &str, shared_strings: &[String]) -> ParsedSheet {
    let re = xlsx_regexes();
    let mut numeric_columns: BTreeMap<String, Vec<(u32, f64)>> = BTreeMap::new();
    let mut numeric_cells: BTreeMap<String, f64> = BTreeMap::new();
    let mut formula_cells = Vec::new();
    let mut cell_texts = Vec::new();
    let mut numeric_cell_count = 0usize;

    for caps in re.cell_block.captures_iter(xml) {
        let attrs = parse_attrs(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let Some(coord_raw) = attrs.get("r") else {
            continue;
        };
        let Some((col, row)) = parse_cell_coord(coord_raw) else {
            continue;
        };
        let coord = format!("{col}{row}");
        let cell_type = attrs
            .get("t")
            .map(|s| s.as_str())
            .unwrap_or("n")
            .to_ascii_lowercase();

        let value_info = find_tag_inner(inner, &re.value_tag);
        let value_text_raw = value_info
            .as_ref()
            .and_then(|(_, v)| *v)
            .map(xml_unescape)
            .map(|s| s.trim().to_owned());
        let cached_numeric = value_text_raw
            .as_deref()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite());

        match cell_type.as_str() {
            "s" => {
                if let Some(index) = value_text_raw
                    .as_deref()
                    .and_then(|v| v.parse::<usize>().ok())
                    && let Some(text) = shared_strings.get(index)
                {
                    cell_texts.push(text.clone());
                }
            }
            "inlinestr" => {
                let mut text = String::new();
                for text_caps in re.text_tag.captures_iter(inner) {
                    if let Some(t) = text_caps.get(1) {
                        text.push_str(&xml_unescape(t.as_str()));
                    }
                }
                if !text.is_empty() {
                    cell_texts.push(text);
                }
            }
            "str" => {
                if let Some(text) = value_text_raw
                    && !text.is_empty()
                {
                    cell_texts.push(text);
                }
            }
            "b" | "e" | "d" => {}
            _ => {
                if let Some(value) = cached_numeric {
                    numeric_cells.insert(coord.clone(), value);
                    numeric_columns
                        .entry(col.clone())
                        .or_default()
                        .push((row, value));
                    numeric_cell_count += 1;
                }
            }
        }

        if let Some((formula_attrs_raw, formula_inner)) = find_tag_inner(inner, &re.formula_tag) {
            let formula_attrs = parse_attrs(&formula_attrs_raw);
            let text = formula_inner
                .map(xml_unescape)
                .unwrap_or_default()
                .trim()
                .trim_start_matches('=')
                .trim()
                .to_owned();
            let is_shared = formula_attrs
                .get("t")
                .is_some_and(|v| v.eq_ignore_ascii_case("shared"))
                || formula_attrs.contains_key("si");
            let shared_span = if is_shared {
                formula_attrs
                    .get("ref")
                    .map(|r| shared_ref_span(r))
                    .unwrap_or(1)
            } else {
                1
            };
            formula_cells.push(FormulaCell {
                coord,
                col,
                text,
                shared_span,
                cached_numeric,
            });
        }
    }

    let mut hidden_rows = BTreeSet::new();
    for caps in re.row_tag.captures_iter(xml) {
        let attrs = parse_attrs(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        if attr_truthy(attrs.get("hidden"))
            && let Some(r) = attrs.get("r").and_then(|v| v.parse::<u32>().ok())
        {
            hidden_rows.insert(r);
        }
    }
    let mut hidden_cols_set = BTreeSet::new();
    for caps in re.col_tag.captures_iter(xml) {
        let attrs = parse_attrs(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        let width_zero = attrs
            .get("width")
            .is_some_and(|v| v.trim().parse::<f64>().is_ok_and(|w| w == 0.0));
        if attr_truthy(attrs.get("hidden")) || width_zero {
            let min = attrs
                .get("min")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(1);
            let max = attrs
                .get("max")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(min);
            let label = if min == max {
                col_to_letters(min)
            } else {
                format!("{}:{}", col_to_letters(min), col_to_letters(max.max(min)))
            };
            hidden_cols_set.insert(label);
        }
    }

    let numeric_columns = numeric_columns
        .into_iter()
        .map(|(col, mut points)| {
            points.sort_by_key(|(row, _)| *row);
            (col, points.into_iter().map(|(_, v)| v).collect())
        })
        .collect();

    ParsedSheet {
        name: name.to_owned(),
        numeric_columns,
        numeric_cells,
        formula_cells,
        hidden_rows: hidden_rows.into_iter().collect(),
        hidden_cols: hidden_cols_set.into_iter().collect(),
        cell_texts,
        numeric_cell_count,
    }
}

fn ref_key(col: &str, row: &str) -> String {
    format!("{col}{row}").to_ascii_uppercase()
}

fn is_rng_formula(compact_upper: &str) -> bool {
    [
        "RAND(",
        "RANDBETWEEN(",
        "NORMINV(",
        "NORM.S.INV(",
        "NORM.INV(",
        "RANDARRAY(",
    ]
    .iter()
    .any(|token| compact_upper.contains(token))
}

struct SimpleFormulaMatch {
    matched: bool,
    computed: Option<f64>,
}

fn eval_simple_formula(formula: &str, cells: &BTreeMap<String, f64>) -> SimpleFormulaMatch {
    let compact: String = formula
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    if compact.is_empty() {
        return SimpleFormulaMatch {
            matched: false,
            computed: None,
        };
    }
    let bin_ref = Regex::new(r"^\$?([A-Z]{1,3})\$?(\d+)([+\-*/])([+-]?(?:\d+(?:\.\d+)?|\.\d+))$")
        .expect("valid simple formula regex");
    if let Some(caps) = bin_ref.captures(&compact) {
        let col = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let row = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let op = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let rhs = caps.get(4).and_then(|m| m.as_str().parse::<f64>().ok());
        let lhs = cells.get(&ref_key(col, row)).copied();
        let computed = match (lhs, rhs) {
            (Some(a), Some(b)) => match op {
                "+" => Some(a + b),
                "-" => Some(a - b),
                "*" => Some(a * b),
                "/" if b != 0.0 => Some(a / b),
                _ => None,
            },
            _ => None,
        };
        return SimpleFormulaMatch {
            matched: true,
            computed,
        };
    }
    let bin_num = Regex::new(r"^([+-]?(?:\d+(?:\.\d+)?|\.\d+))([+\-*/])\$?([A-Z]{1,3})\$?(\d+)$")
        .expect("valid reverse formula regex");
    if let Some(caps) = bin_num.captures(&compact) {
        let lhs = caps.get(1).and_then(|m| m.as_str().parse::<f64>().ok());
        let op = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let col = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let row = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let rhs = cells.get(&ref_key(col, row)).copied();
        let computed = match (lhs, rhs) {
            (Some(a), Some(b)) => match op {
                "+" => Some(a + b),
                "-" => Some(a - b),
                "*" => Some(a * b),
                "/" if b != 0.0 => Some(a / b),
                _ => None,
            },
            _ => None,
        };
        return SimpleFormulaMatch {
            matched: true,
            computed,
        };
    }
    let copy_ref = Regex::new(r"^\$?([A-Z]{1,3})\$?(\d+)$").expect("valid copy formula regex");
    if let Some(caps) = copy_ref.captures(&compact) {
        let col = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let row = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        return SimpleFormulaMatch {
            matched: true,
            computed: cells.get(&ref_key(col, row)).copied(),
        };
    }
    SimpleFormulaMatch {
        matched: false,
        computed: None,
    }
}

fn analyze_sheet_formulas(sheet: &ParsedSheet, findings: &mut Vec<ForensicFinding>) {
    struct ColumnFormulaSummary {
        first_coord: String,
        rng_count: usize,
        simple_count: usize,
        total_with_text: usize,
        rng_samples: Vec<String>,
        simple_samples: Vec<String>,
    }
    let mut by_col: BTreeMap<String, ColumnFormulaSummary> = BTreeMap::new();
    for cell in &sheet.formula_cells {
        let compact: String = cell
            .text
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_uppercase();
        let rng = !compact.is_empty() && is_rng_formula(&compact);
        let simple = if cell.text.trim().is_empty() {
            SimpleFormulaMatch {
                matched: false,
                computed: None,
            }
        } else {
            eval_simple_formula(&cell.text, &sheet.numeric_cells)
        };
        if let Some(cached) = cell.cached_numeric
            && simple.matched
            && let Some(computed) = simple.computed
        {
            let tol = 1e-6 * (1.0 + cached.abs().max(computed.abs()));
            if (cached - computed).abs() > tol {
                findings.push(ForensicFinding {
                    rule_id: "xlsx_formula_cached_mismatch".to_owned(),
                    category: "spreadsheet".to_owned(),
                    severity: ForensicSeverity::High,
                    location: format!("{}!{}", sheet.name, cell.coord),
                    detail: format!(
                        "Formula `{}` in {}!{} should evaluate to {computed:.10} but cached value is {cached:.10}.",
                        cell.text, sheet.name, cell.coord
                    ),
                    evidence: serde_json::json!({
                        "sheet": sheet.name,
                        "cell": cell.coord,
                        "formula": cell.text,
                        "cached_value": cached,
                        "recomputed_value": computed,
                        "tolerance": tol,
                    }),
                    remediation: "Recompute the workbook and verify whether the cached value was edited.".to_owned(),
                });
            }
        }
        if cell.text.trim().is_empty() {
            continue;
        }
        let span = cell.shared_span.max(1);
        let summary = by_col
            .entry(cell.col.clone())
            .or_insert_with(|| ColumnFormulaSummary {
                first_coord: cell.coord.clone(),
                rng_count: 0,
                simple_count: 0,
                total_with_text: 0,
                rng_samples: Vec::new(),
                simple_samples: Vec::new(),
            });
        summary.total_with_text += span;
        if rng {
            summary.rng_count += span;
            if summary.rng_samples.len() < 5 {
                summary
                    .rng_samples
                    .push(format!("{}: {}", cell.coord, cell.text));
            }
        } else if simple.matched {
            summary.simple_count += span;
            if summary.simple_samples.len() < 5 {
                summary
                    .simple_samples
                    .push(format!("{}: {}", cell.coord, cell.text));
            }
        }
    }

    for (col, summary) in by_col {
        if summary.rng_count > 0 {
            findings.push(ForensicFinding {
                rule_id: "xlsx_rng_formula_column".to_owned(),
                category: "spreadsheet".to_owned(),
                severity: ForensicSeverity::High,
                location: format!("{}!{}", sheet.name, summary.first_coord),
                detail: format!(
                    "Column {col} in sheet `{}` contains {} volatile RNG/normal-quantile formula cell(s).",
                    sheet.name, summary.rng_count
                ),
                evidence: serde_json::json!({
                    "sheet": sheet.name,
                    "column": col,
                    "rng_formula_count": summary.rng_count,
                    "sample_formulas": summary.rng_samples,
                }),
                remediation: "Replace volatile RNG formulas with fixed raw observations if the column is reported as data.".to_owned(),
            });
        }
        if summary.simple_count >= 2
            && summary.total_with_text > 0
            && summary.simple_count * 2 >= summary.total_with_text
        {
            findings.push(ForensicFinding {
                rule_id: "xlsx_formula_generated_column".to_owned(),
                category: "spreadsheet".to_owned(),
                severity: ForensicSeverity::High,
                location: format!("{}!{}", sheet.name, summary.first_coord),
                detail: format!(
                    "Column {col} in sheet `{}` is filled by {} simple arithmetic/copy formula(s) across rows.",
                    sheet.name, summary.simple_count
                ),
                evidence: serde_json::json!({
                    "sheet": sheet.name,
                    "column": col,
                    "simple_formula_count": summary.simple_count,
                    "formulas_with_text": summary.total_with_text,
                    "sample_formulas": summary.simple_samples,
                }),
                remediation: "Check whether the column is raw data or a formula fill sequence such as A2+1 or B2*1.05.".to_owned(),
            });
        }
    }
}

/// Audit an XLSX workbook with bounded zip extraction and XML scanning.
pub fn scrutinize_xlsx_bytes(source: &str, bytes: &[u8]) -> Result<ArtifactScrutinyReport, String> {
    if bytes.is_empty() {
        return Err("xlsx input is empty".to_owned());
    }
    let entries = read_xlsx_archive(bytes)?;
    let workbook_xml = entries
        .get("xl/workbook.xml")
        .ok_or_else(|| "xlsx archive is missing xl/workbook.xml".to_owned())?;
    let workbook_text = String::from_utf8_lossy(workbook_xml);
    let sheet_metas = parse_workbook_sheets(&workbook_text);
    if sheet_metas.is_empty() {
        return Err("xlsx workbook contains no sheets".to_owned());
    }
    let rel_targets = entries
        .get("xl/_rels/workbook.xml.rels")
        .map(|xml| parse_relationship_targets(&String::from_utf8_lossy(xml)))
        .unwrap_or_default();
    let shared_strings = entries
        .get("xl/sharedStrings.xml")
        .map(|xml| parse_shared_strings(&String::from_utf8_lossy(xml)))
        .unwrap_or_default();

    let mut findings = Vec::new();
    let mut parsed_sheets = Vec::new();
    let mut total_numeric_cells = 0usize;
    let mut total_formula_cells = 0usize;
    for meta in &sheet_metas {
        let path = meta
            .rel_id
            .as_ref()
            .and_then(|id| rel_targets.get(id).cloned())
            .unwrap_or_else(|| format!("xl/worksheets/sheet{}.xml", meta.index + 1));
        let Some(sheet_xml) = entries.get(&path) else {
            continue;
        };
        let sheet_text = String::from_utf8_lossy(sheet_xml);
        let hidden = matches!(
            meta.state.to_ascii_lowercase().as_str(),
            "hidden" | "veryhidden"
        );
        let parsed = parse_sheet_xml(&meta.name, &sheet_text, &shared_strings);
        if hidden {
            findings.push(ForensicFinding {
                rule_id: "xlsx_hidden_sheet".to_owned(),
                category: "spreadsheet".to_owned(),
                severity: ForensicSeverity::Medium,
                location: format!("sheet {}", meta.name),
                detail: format!(
                    "Sheet `{}` is marked hidden in the workbook metadata (state = {}).",
                    meta.name, meta.state
                ),
                evidence: serde_json::json!({
                    "sheet": meta.name,
                    "state": meta.state,
                    "sheet_index": meta.index,
                }),
                remediation:
                    "Confirm whether the hidden sheet contains relevant data or exclusions."
                        .to_owned(),
            });
        }
        if !parsed.hidden_rows.is_empty() {
            let rows_preview: Vec<u32> = parsed.hidden_rows.iter().copied().take(50).collect();
            findings.push(ForensicFinding {
                rule_id: "xlsx_hidden_rows".to_owned(),
                category: "spreadsheet".to_owned(),
                severity: ForensicSeverity::Medium,
                location: format!("{}!rows {:?}", parsed.name, rows_preview),
                detail: format!(
                    "Sheet `{}` has {} hidden row(s).",
                    parsed.name,
                    parsed.hidden_rows.len()
                ),
                evidence: serde_json::json!({
                    "sheet": parsed.name,
                    "hidden_row_count": parsed.hidden_rows.len(),
                    "hidden_rows": rows_preview,
                }),
                remediation: "Inspect hidden rows for excluded observations or altered figures."
                    .to_owned(),
            });
        }
        if !parsed.hidden_cols.is_empty() {
            findings.push(ForensicFinding {
                rule_id: "xlsx_hidden_columns".to_owned(),
                category: "spreadsheet".to_owned(),
                severity: ForensicSeverity::Medium,
                location: format!("{}!cols {}", parsed.name, parsed.hidden_cols.join(",")),
                detail: format!(
                    "Sheet `{}` has {} hidden column range(s).",
                    parsed.name,
                    parsed.hidden_cols.len()
                ),
                evidence: serde_json::json!({
                    "sheet": parsed.name,
                    "hidden_columns": parsed.hidden_cols,
                }),
                remediation: "Inspect hidden columns for excluded observations or altered figures."
                    .to_owned(),
            });
        }
        analyze_sheet_formulas(&parsed, &mut findings);
        total_numeric_cells += parsed.numeric_cell_count;
        total_formula_cells += parsed.formula_cells.len();
        parsed_sheets.push(parsed);
    }
    if parsed_sheets.is_empty() {
        return Err("xlsx archive contains no readable worksheet XML".to_owned());
    }

    let mut all_columns: Vec<(String, Vec<f64>)> = Vec::new();
    let mut all_text = Vec::new();
    for sheet in &parsed_sheets {
        for (col, values) in &sheet.numeric_columns {
            all_columns.push((format!("{}!{col}", sheet.name), values.clone()));
        }
        all_text.extend(sheet.cell_texts.iter().cloned());
    }
    findings.extend(scan_numeric_columns(&all_columns));
    for (name, values) in &all_columns {
        if let Some(mut finding) = check_benford(values) {
            finding.location = format!("column {name}");
            finding.evidence["column"] = serde_json::json!(name);
            findings.push(finding);
        }
    }
    if !all_text.is_empty() {
        let text = all_text.join("\n");
        findings.extend(common_text_findings(&text, "cell text"));
    }
    let refs_text = all_text.join("\n");
    let refs = extract_verifiable_refs(&refs_text);
    let checks = vec![
        "sha256".to_owned(),
        "xlsx_zip_safety".to_owned(),
        "xlsx_xml_scan".to_owned(),
        "xlsx_formulas".to_owned(),
        "xlsx_formula_cache".to_owned(),
        "xlsx_hidden_structures".to_owned(),
        "numeric_columns".to_owned(),
        "benford".to_owned(),
        "llm_leakage".to_owned(),
        "prompt_injection".to_owned(),
        "secret_scrub".to_owned(),
        "reference_extraction".to_owned(),
    ];
    Ok(build_report(
        source,
        "xlsx",
        sha256_hex(bytes),
        checks,
        findings,
        refs,
        total_numeric_cells + total_formula_cells,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::VerifyStatus;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in files {
                writer.start_file(*name, options).expect("start file");
                writer.write_all(data).expect("write file");
            }
            writer.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    fn minimal_xlsx(
        sheet_xml: &str,
        workbook_extra: &str,
        extra_files: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let workbook = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" {workbook_extra}/></sheets>
</workbook>"#
        );
        let rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
        let mut files: Vec<(&str, &[u8])> = vec![
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ];
        files.extend_from_slice(extra_files);
        build_zip(&files)
    }

    #[test]
    fn csv_clean_control_and_duplicate_detection() {
        let clean = "subject,a,b,c\ns1,1.3,4.2,2.1\ns2,2.9,7.4,9.8\ns3,3.1,1.2,4.4\ns4,4.7,9.8,6.6\ns5,5.2,3.3,8.8\n";
        let report = scrutinize_csv("data.csv", clean);
        assert_eq!(report.verdict, VerifyStatus::Pass, "{:?}", report.findings);
        assert_eq!(report.artifact_kind, "csv");

        let duplicate = "x,y\n1.0,1.0\n2.5,2.5\n4.2,4.2\n7.7,7.7\n9.1,9.1\n";
        let report = scrutinize_csv("dup.csv", duplicate);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "column_exact_duplicate")
        );
        assert_eq!(report.verdict, VerifyStatus::Fail);
    }

    #[test]
    fn csv_quoted_and_tsv_parsing() {
        let tsv = "name\tvalue\n\"a, b\"\t1.5\nc\t2.5\nd\t3.5\ne\t4.5\nf\t5.5\n";
        let report = scrutinize_csv("data.tsv", tsv);
        assert_eq!(report.stats_checked, 5);
        assert_eq!(
            report.extracted_refs,
            crate::forensics::ExtractedRefs::default()
        );
    }

    #[test]
    fn xlsx_clean_control() {
        let sheet = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>value</t></is></c></row>
<row r="2"><c r="A2"><v>1</v></c><c r="B2"><v>4.2</v></c></row>
<row r="3"><c r="A3"><v>2</v></c><c r="B3"><v>7.1</v></c></row>
<row r="4"><c r="A4"><v>3</v></c><c r="B4"><v>1.9</v></c></row>
<row r="5"><c r="A5"><v>4</v></c><c r="B5"><v>8.4</v></c></row>
</sheetData>
</worksheet>"#;
        let bytes = minimal_xlsx(sheet, "", &[]);
        let report = scrutinize_xlsx_bytes("book.xlsx", &bytes).expect("valid xlsx");
        assert_eq!(report.verdict, VerifyStatus::Pass, "{:?}", report.findings);
        assert_eq!(report.artifact_kind, "xlsx");
    }

    #[test]
    fn xlsx_detects_formula_rng_hidden_and_cached_mismatch() {
        let sheet = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<cols><col min="2" max="2" hidden="1"/></cols>
<sheetData>
<row r="1"><c r="A1"><v>1</v></c><c r="B1"><v>1</v></c><c r="C1"><v>5</v></c></row>
<row r="2" hidden="1"><c r="A2"><v>2</v></c><c r="B2"><f>A2+1</f><v>4</v></c><c r="C2"><f>RAND()</f><v>0.5</v></c></row>
<row r="3"><c r="A3"><v>3</v></c><c r="B3"><f>A3+1</f><v>4</v></c><c r="C3"><f>RANDBETWEEN(1,10)</f><v>3</v></c></row>
<row r="4"><c r="A4"><v>4</v></c><c r="B4"><f>A4+1</f><v>5</v></c><c r="C4"><f>NORMINV(RAND(),0,1)</f><v>1.2</v></c></row>
<row r="5"><c r="A5"><v>5</v></c><c r="B5"><f>A5+1</f><v>6</v></c><c r="C5"><f>RAND()</f><v>0.3</v></c></row>
</sheetData>
</worksheet>"#;
        let bytes = minimal_xlsx(sheet, r#"state="hidden""#, &[]);
        let report = scrutinize_xlsx_bytes("book.xlsx", &bytes).expect("valid xlsx");
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"xlsx_hidden_sheet"), "{ids:?}");
        assert!(ids.contains(&"xlsx_hidden_rows"), "{ids:?}");
        assert!(ids.contains(&"xlsx_hidden_columns"), "{ids:?}");
        assert!(ids.contains(&"xlsx_formula_generated_column"), "{ids:?}");
        assert!(ids.contains(&"xlsx_rng_formula_column"), "{ids:?}");
        assert!(ids.contains(&"xlsx_formula_cached_mismatch"), "{ids:?}");
        assert_eq!(report.verdict, VerifyStatus::Fail);
    }

    #[test]
    fn xlsx_duplicate_columns_across_sheets() {
        let sheet = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1"><c r="A1"><v>1.0</v></c></row>
<row r="2"><c r="A2"><v>4.2</v></c></row>
<row r="3"><c r="A3"><v>2.7</v></c></row>
<row r="4"><c r="A4"><v>8.1</v></c></row>
<row r="5"><c r="A5"><v>5.5</v></c></row>
</sheetData>
</worksheet>"#;
        let sheet2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1"><c r="B1"><v>1.0</v></c></row>
<row r="2"><c r="B2"><v>4.2</v></c></row>
<row r="3"><c r="B3"><v>2.7</v></c></row>
<row r="4"><c r="B4"><v>8.1</v></c></row>
<row r="5"><c r="B5"><v>5.5</v></c></row>
</sheetData>
</worksheet>"#;
        let workbook = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="One" sheetId="1" r:id="rId1"/><sheet name="Two" sheetId="2" r:id="rId2"/></sheets>
</workbook>"#;
        let rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#;
        let bytes = build_zip(&[
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
            ("xl/worksheets/sheet2.xml", sheet2.as_bytes()),
        ]);
        let report = scrutinize_xlsx_bytes("dup.xlsx", &bytes).expect("valid xlsx");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "column_exact_duplicate")
        );
    }

    #[test]
    fn xlsx_shared_strings_and_zip_guards() {
        let strings =
            r#"<sst><si><t>alpha</t></si><si><r><t>be</t></r><r><t>ta</t></r></si></sst>"#;
        let sheet = r#"<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row></sheetData></worksheet>"#;
        let bytes = minimal_xlsx(sheet, "", &[("xl/sharedStrings.xml", strings.as_bytes())]);
        let report = scrutinize_xlsx_bytes("s.xlsx", &bytes).expect("valid xlsx");
        assert_eq!(report.stats_checked, 0);

        assert!(scrutinize_xlsx_bytes("bad.xlsx", b"not a zip").is_err());
        let bomb_sheet = format!("<worksheet>{}</worksheet>", "A".repeat(200_000));
        let bomb = minimal_xlsx(&bomb_sheet, "", &[]);
        // A 200k repetitive XML compresses far above 50x, so the bounded reader must reject it.
        assert!(scrutinize_xlsx_bytes("bomb.xlsx", &bomb).is_err());
    }

    #[test]
    fn xlsx_shared_formula_column_detected() {
        let sheet = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1"><c r="A1"><v>1</v></c><c r="B1"><v>2</v></c></row>
<row r="2"><c r="A2"><v>2</v></c><c r="B2"><f t="shared" si="0" ref="B1:B5">A1+1</f><v>2</v></c></row>
<row r="3"><c r="A3"><v>3</v></c><c r="B3"><f t="shared" si="0"/><v>3</v></c></row>
<row r="4"><c r="A4"><v>4</v></c><c r="B4"><f t="shared" si="0"/><v>4</v></c></row>
<row r="5"><c r="A5"><v>5</v></c><c r="B5"><f t="shared" si="0"/><v>5</v></c></row>
</sheetData>
</worksheet>"#;
        let bytes = minimal_xlsx(sheet, "", &[]);
        let report = scrutinize_xlsx_bytes("shared.xlsx", &bytes).expect("valid xlsx");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "xlsx_formula_generated_column"),
            "{:?}",
            report.findings
        );
    }
}
