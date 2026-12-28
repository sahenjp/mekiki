use crate::forensics::code_llm::extract_verifiable_refs;
use crate::forensics::{
    ArtifactScrutinyReport, ForensicFinding, ForensicSeverity, build_report, common_text_findings,
    sha256_hex,
};
use std::collections::BTreeMap;
use std::io::Read;

const MAX_DECODED_CONTENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_OBJECTS: usize = 100_000;

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= last_start {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_token_pos(haystack: &[u8], token: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    while start < haystack.len() {
        let rel = find_subslice(&haystack[start..], token)?;
        let pos = start + rel;
        let end = pos + token.len();
        let prev_ok =
            pos == 0 || (!haystack[pos - 1].is_ascii_alphanumeric() && haystack[pos - 1] != b'_');
        let next_ok = end >= haystack.len()
            || (!haystack[end].is_ascii_alphanumeric() && haystack[end] != b'_');
        if prev_ok && next_ok {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn dict_has_token(dict: &[u8], token: &[u8]) -> bool {
    find_token_pos(dict, token).is_some()
}

fn dict_is_image(dict: &[u8]) -> bool {
    let Some(pos) = find_token_pos(dict, b"/Subtype") else {
        return false;
    };
    let mut i = pos + b"/Subtype".len();
    while i < dict.len() && dict[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &dict[i..];
    if !rest.starts_with(b"/Image") {
        return false;
    }
    let end = b"/Image".len();
    end >= rest.len() || (!rest[end].is_ascii_alphanumeric() && rest[end] != b'_')
}

fn dict_image_dim(dict: &[u8], key: &[u8]) -> Option<u32> {
    let pos = find_token_pos(dict, key)?;
    let mut i = pos + key.len();
    while i < dict.len() && dict[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < dict.len() && dict[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    std::str::from_utf8(&dict[start..i])
        .ok()?
        .parse::<u32>()
        .ok()
}

fn parse_direct_length(dict: &[u8]) -> Option<usize> {
    let pos = find_token_pos(dict, b"/Length")?;
    let mut i = pos + b"/Length".len();
    while i < dict.len() && dict[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < dict.len() && dict[i].is_ascii_digit() {
        i += 1;
    }
    if start == i {
        return None;
    }
    let value = std::str::from_utf8(&dict[start..i])
        .ok()?
        .parse::<usize>()
        .ok()?;
    let mut probe = i;
    while probe < dict.len() && dict[probe].is_ascii_whitespace() {
        probe += 1;
    }
    if probe < dict.len() && dict[probe].is_ascii_digit() {
        let mut p2 = probe;
        while p2 < dict.len() && dict[p2].is_ascii_digit() {
            p2 += 1;
        }
        while p2 < dict.len() && dict[p2].is_ascii_whitespace() {
            p2 += 1;
        }
        if p2 < dict.len() && dict[p2] == b'R' {
            return None;
        }
    }
    Some(value)
}

fn find_stream_keyword(bytes: &[u8], start: usize, end: usize) -> Option<usize> {
    let limit = end.min(bytes.len());
    let mut search = start;
    while search < limit {
        let rel = find_subslice(&bytes[search..limit], b"stream")?;
        let pos = search + rel;
        let prev_ok = pos == 0 || bytes[pos - 1].is_ascii_whitespace() || bytes[pos - 1] == b'>';
        let after = pos + b"stream".len();
        let next_ok = after < bytes.len()
            && (bytes[after] == b'\r'
                || bytes[after] == b'\n'
                || bytes[after] == b' '
                || bytes[after] == b'\t');
        if prev_ok && next_ok {
            return Some(pos);
        }
        search = pos + 1;
    }
    None
}

struct PdfObject {
    number: u64,
    dict: Vec<u8>,
    stream: Option<Vec<u8>>,
}

fn parse_pdf_objects(bytes: &[u8]) -> Vec<PdfObject> {
    let mut objects = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() && objects.len() < MAX_OBJECTS {
        let Some(rel) = find_subslice(&bytes[pos..], b"obj") else {
            break;
        };
        let keyword_pos = pos + rel;
        if keyword_pos == 0
            || !bytes[keyword_pos - 1].is_ascii_whitespace()
            || keyword_pos + 3 >= bytes.len()
            || !(bytes[keyword_pos + 3].is_ascii_whitespace()
                || bytes[keyword_pos + 3] == b'<'
                || bytes[keyword_pos + 3] == b'[')
        {
            pos = keyword_pos + 3;
            continue;
        }
        let mut j = keyword_pos;
        while j > 0 && bytes[j - 1].is_ascii_whitespace() {
            j -= 1;
        }
        let gen_end = j;
        while j > 0 && bytes[j - 1].is_ascii_digit() {
            j -= 1;
        }
        if j == gen_end {
            pos = keyword_pos + 3;
            continue;
        }
        while j > 0 && bytes[j - 1].is_ascii_whitespace() {
            j -= 1;
        }
        let num_end = j;
        while j > 0 && bytes[j - 1].is_ascii_digit() {
            j -= 1;
        }
        if j == num_end {
            pos = keyword_pos + 3;
            continue;
        }
        let Ok(num_str) = std::str::from_utf8(&bytes[j..num_end]) else {
            pos = keyword_pos + 3;
            continue;
        };
        let Ok(number) = num_str.parse::<u64>() else {
            pos = keyword_pos + 3;
            continue;
        };
        let content_start = keyword_pos + 3;
        let endobj_pos =
            find_subslice(&bytes[content_start..], b"endobj").map(|r| content_start + r);
        let search_end = endobj_pos.unwrap_or(bytes.len());
        if let Some(stream_pos) = find_stream_keyword(bytes, content_start, search_end) {
            let dict = bytes[content_start..stream_pos].to_vec();
            let mut stream_start = stream_pos + b"stream".len();
            while stream_start < bytes.len()
                && (bytes[stream_start] == b'\r' || bytes[stream_start] == b'\n')
            {
                stream_start += 1;
            }
            let direct_length = parse_direct_length(&dict);
            let mut resolved: Option<(usize, usize)> = None;
            if let Some(length) = direct_length
                && let Some(candidate_end) = stream_start.checked_add(length)
                && candidate_end <= bytes.len()
            {
                let mut probe = candidate_end;
                while probe < bytes.len()
                    && (bytes[probe] == b'\r'
                        || bytes[probe] == b'\n'
                        || bytes[probe] == b' '
                        || bytes[probe] == b'\t')
                {
                    probe += 1;
                }
                if bytes[probe..].starts_with(b"endstream") {
                    resolved = Some((candidate_end, probe));
                }
            }
            if resolved.is_none()
                && let Some(rel_end) = find_subslice(&bytes[stream_start..], b"endstream")
            {
                let marker = stream_start + rel_end;
                let mut data_end = marker;
                while data_end > stream_start
                    && (bytes[data_end - 1] == b'\n' || bytes[data_end - 1] == b'\r')
                {
                    data_end -= 1;
                }
                resolved = Some((data_end, marker));
            }
            if let Some((stream_end, endstream_pos)) = resolved {
                let stream = bytes[stream_start..stream_end].to_vec();
                let after = endstream_pos + b"endstream".len();
                let next_pos = find_subslice(&bytes[after..], b"endobj")
                    .map(|r| after + r + b"endobj".len())
                    .unwrap_or(after);
                objects.push(PdfObject {
                    number,
                    dict,
                    stream: Some(stream),
                });
                pos = next_pos;
            } else {
                pos = endobj_pos.map(|p| p + 6).unwrap_or(content_start);
            }
        } else if let Some(endobj) = endobj_pos {
            objects.push(PdfObject {
                number,
                dict: bytes[content_start..endobj].to_vec(),
                stream: None,
            });
            pos = endobj + 6;
        } else {
            break;
        }
    }
    objects
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn parse_literal_string(bytes: &[u8], i: &mut usize) -> Option<Vec<u8>> {
    if *i >= bytes.len() || bytes[*i] != b'(' {
        return None;
    }
    *i += 1;
    let mut depth = 1usize;
    let mut out = Vec::new();
    while *i < bytes.len() {
        let b = bytes[*i];
        *i += 1;
        if b == b'\\' {
            if *i >= bytes.len() {
                break;
            }
            let escaped = bytes[*i];
            *i += 1;
            match escaped {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'(' => out.push(b'('),
                b')' => out.push(b')'),
                b'\\' => out.push(b'\\'),
                b'\r' => {
                    if *i < bytes.len() && bytes[*i] == b'\n' {
                        *i += 1;
                    }
                }
                b'\n' => {}
                b'0'..=b'7' => {
                    let mut value = u32::from(escaped - b'0');
                    for _ in 0..2 {
                        if *i < bytes.len() && (b'0'..=b'7').contains(&bytes[*i]) {
                            value = value * 8 + u32::from(bytes[*i] - b'0');
                            *i += 1;
                        } else {
                            break;
                        }
                    }
                    out.push((value & 0xff) as u8);
                }
                other => out.push(other),
            }
        } else if b == b'(' {
            depth += 1;
            out.push(b);
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                break;
            }
            out.push(b);
        } else {
            out.push(b);
        }
    }
    Some(out)
}

fn parse_hex_string(bytes: &[u8], i: &mut usize) -> Option<Vec<u8>> {
    if *i >= bytes.len() || bytes[*i] != b'<' {
        return None;
    }
    *i += 1;
    let mut nibbles = Vec::new();
    while *i < bytes.len() {
        let b = bytes[*i];
        *i += 1;
        if b == b'>' {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        let value = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => continue,
        };
        nibbles.push(value);
    }
    if nibbles.len() % 2 == 1 {
        nibbles.push(0);
    }
    let mut out = Vec::with_capacity(nibbles.len() / 2);
    for pair in nibbles.chunks(2) {
        if let [hi, lo] = pair {
            out.push((hi << 4) | lo);
        }
    }
    Some(out)
}

fn parse_array_strings(bytes: &[u8], i: &mut usize) -> Option<Vec<Vec<u8>>> {
    let mut strings = Vec::new();
    while *i < bytes.len() {
        let b = bytes[*i];
        if b.is_ascii_whitespace() {
            *i += 1;
            continue;
        }
        if b == b'%' {
            while *i < bytes.len() && bytes[*i] != b'\n' && bytes[*i] != b'\r' {
                *i += 1;
            }
            continue;
        }
        if b == b']' {
            *i += 1;
            return Some(strings);
        }
        if b == b'(' {
            if let Some(value) = parse_literal_string(bytes, i) {
                strings.push(value);
            }
        } else if b == b'<' {
            if *i + 1 < bytes.len() && bytes[*i + 1] == b'<' {
                *i += 2;
            } else if let Some(value) = parse_hex_string(bytes, i) {
                strings.push(value);
            } else {
                *i += 1;
            }
        } else if b == b'[' {
            *i += 1;
            let _ = parse_array_strings(bytes, i);
        } else if b == b'/' {
            *i += 1;
            while *i < bytes.len()
                && !bytes[*i].is_ascii_whitespace()
                && !matches!(
                    bytes[*i],
                    b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'/' | b'%'
                )
            {
                *i += 1;
            }
        } else {
            *i += 1;
        }
    }
    None
}

fn decode_pdf_string(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        let mut i = 2usize;
        while i + 1 < bytes.len() {
            units.push(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn append_text_chunk(text: &mut String, bytes: &[u8]) {
    let decoded = decode_pdf_string(bytes);
    if decoded.is_empty() {
        return;
    }
    text.push_str(&decoded);
    if !text.chars().last().is_some_and(|c| c.is_whitespace()) {
        text.push(' ');
    }
}

fn printable_snippet(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(220)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn pdf_location(object: Option<u64>) -> String {
    match object {
        Some(number) => format!("page/obj {number}"),
        None => "content stream".to_owned(),
    }
}

fn scan_content_stream(
    content: &[u8],
    object_number: Option<u64>,
    findings: &mut Vec<ForensicFinding>,
) -> String {
    let len = content.len();
    let mut i = 0usize;
    let mut text = String::new();
    let mut last_string: Option<Vec<u8>> = None;
    let mut last_array: Option<Vec<Vec<u8>>> = None;
    let mut recent_numbers: Vec<f64> = Vec::new();
    let mut fill_white = false;
    let mut has_rect = false;
    let mut last_text_offset: Option<usize> = None;
    let mut occlusion_count = 0usize;

    while i < len {
        let b = content[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < len && content[i] != b'\n' && content[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            if let Some(value) = parse_literal_string(content, &mut i) {
                last_string = Some(value);
                last_array = None;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'<' {
            if i + 1 < len && content[i + 1] == b'<' {
                i += 2;
                continue;
            }
            if let Some(value) = parse_hex_string(content, &mut i) {
                last_string = Some(value);
                last_array = None;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'>' || b == b']' || b == b')' || b == b'{' || b == b'}' {
            i += 1;
            continue;
        }
        if b == b'[' {
            i += 1;
            if let Some(values) = parse_array_strings(content, &mut i) {
                last_array = Some(values);
                last_string = None;
            }
            continue;
        }
        if b == b'/' {
            i += 1;
            while i < len
                && !content[i].is_ascii_whitespace()
                && !matches!(
                    content[i],
                    b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'/' | b'%' | b'{' | b'}'
                )
            {
                i += 1;
            }
            continue;
        }
        let token_start = i;
        while i < len
            && !content[i].is_ascii_whitespace()
            && !matches!(
                content[i],
                b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'/' | b'%' | b'{' | b'}'
            )
        {
            i += 1;
        }
        if i == token_start {
            i += 1;
            continue;
        }
        let token = &content[token_start..i];
        if let Ok(s) = std::str::from_utf8(token)
            && let Ok(number) = s.parse::<f64>()
        {
            recent_numbers.push(number);
            if recent_numbers.len() > 32 {
                recent_numbers.remove(0);
            }
            continue;
        }
        match token {
            b"Tj" | b"'" | b"\"" => {
                if let Some(value) = last_string.take() {
                    append_text_chunk(&mut text, &value);
                }
                last_array = None;
                last_text_offset = Some(token_start);
            }
            b"TJ" => {
                if let Some(values) = last_array.take() {
                    for value in values {
                        let decoded = decode_pdf_string(&value);
                        text.push_str(&decoded);
                    }
                    if !text.chars().last().is_some_and(|c| c.is_whitespace()) {
                        text.push(' ');
                    }
                }
                last_string = None;
                last_text_offset = Some(token_start);
            }
            b"Td" | b"TD" | b"T*" | b"ET" => {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            b"rg" => {
                let white = recent_numbers.len() >= 3
                    && recent_numbers[recent_numbers.len() - 3..]
                        .iter()
                        .all(|v| (*v - 1.0).abs() < 1e-9);
                fill_white = white;
            }
            b"g" => {
                fill_white = recent_numbers
                    .last()
                    .is_some_and(|v| (*v - 1.0).abs() < 1e-9);
            }
            b"re" => {
                has_rect = true;
            }
            b"f" | b"f*" => {
                if fill_white
                    && has_rect
                    && occlusion_count < 8
                    && let Some(text_offset) = last_text_offset
                    && token_start > text_offset
                    && token_start - text_offset <= 2048
                {
                    let start = token_start.saturating_sub(160);
                    let end = (token_start + 40).min(len);
                    let snippet = printable_snippet(&content[start..end]);
                    findings.push(ForensicFinding {
                        rule_id: "pdf_white_rectangle_occlusion".to_owned(),
                        category: "pdf_xray".to_owned(),
                        severity: ForensicSeverity::Medium,
                        location: pdf_location(object_number),
                        detail: format!(
                            "White fill rectangle drawn {} byte(s) after a text operator, visually covering preceding content.",
                            token_start - text_offset
                        ),
                        evidence: serde_json::json!({
                            "object": object_number,
                            "fill_offset": token_start,
                            "last_text_offset": text_offset,
                            "distance_bytes": token_start - text_offset,
                            "white_fill": true,
                            "sequence_snippet": snippet,
                        }),
                        remediation: "Inspect the page rendering for text or figures obscured by white rectangles.".to_owned(),
                    });
                    occlusion_count += 1;
                }
                has_rect = false;
            }
            b"n" | b"S" | b"s" | b"B" | b"B*" | b"b" | b"b*" => {
                has_rect = false;
            }
            _ => {}
        }
        recent_numbers.clear();
    }
    text
}

fn looks_like_content_stream(content: &[u8]) -> bool {
    find_subslice(content, b"BT").is_some()
        || find_subslice(content, b"Tj").is_some()
        || find_subslice(content, b"TJ").is_some()
        || find_subslice(content, b"Td").is_some()
        || find_subslice(content, b" re").is_some()
}

fn decode_content_stream(dict: &[u8], stream: &[u8], budget: &mut usize) -> Option<Vec<u8>> {
    if *budget == 0 {
        return None;
    }
    let flate = dict_has_token(dict, b"/FlateDecode");
    if flate {
        let mut decoder = flate2::read::ZlibDecoder::new(stream);
        let mut out = Vec::new();
        let limit = *budget;
        let mut limited = (&mut decoder).take(limit as u64 + 1);
        if limited.read_to_end(&mut out).is_err() {
            return None;
        }
        if out.len() > limit {
            out.truncate(limit);
        }
        *budget = budget.saturating_sub(out.len());
        Some(out)
    } else if dict_has_token(dict, b"/Filter") {
        None
    } else {
        let take = stream.len().min(*budget);
        *budget -= take;
        Some(stream[..take].to_vec())
    }
}

fn extract_metadata_string(dict: &[u8], key: &[u8]) -> Option<String> {
    let pos = find_token_pos(dict, key)?;
    let mut i = pos + key.len();
    skip_ws(dict, &mut i);
    if i >= dict.len() {
        return None;
    }
    let bytes = if dict[i] == b'(' {
        parse_literal_string(dict, &mut i)?
    } else if dict[i] == b'<' && (i + 1 >= dict.len() || dict[i + 1] != b'<') {
        parse_hex_string(dict, &mut i)?
    } else {
        return None;
    };
    let value = decode_pdf_string(&bytes).trim().to_owned();
    (!value.is_empty()).then_some(value)
}

/// Audit PDF bytes for duplicate images, white-rectangle occlusion, and threats.
pub fn scrutinize_pdf_bytes(source: &str, bytes: &[u8]) -> Result<ArtifactScrutinyReport, String> {
    if bytes.is_empty() {
        return Err("pdf input is empty".to_owned());
    }
    let header_window = &bytes[..bytes.len().min(1024)];
    if find_subslice(header_window, b"%PDF-").is_none() {
        return Err("not a PDF: missing %PDF- header".to_owned());
    }
    let objects = parse_pdf_objects(bytes);
    let mut findings = Vec::new();
    struct ImageRecord {
        object: u64,
        bytes: usize,
        width: Option<u32>,
        height: Option<u32>,
    }
    let mut image_groups: BTreeMap<String, Vec<ImageRecord>> = BTreeMap::new();
    let mut decoded_budget = MAX_DECODED_CONTENT_BYTES;
    let mut content_text = String::new();
    let mut metadata_text = String::new();

    for object in &objects {
        let dict = &object.dict;
        let is_image = dict_is_image(dict);
        if is_image
            && let Some(stream) = &object.stream
            && !stream.is_empty()
        {
            let hash = sha256_hex(stream);
            let width = dict_image_dim(dict, b"/Width");
            let height = dict_image_dim(dict, b"/Height");
            image_groups.entry(hash).or_default().push(ImageRecord {
                object: object.number,
                bytes: stream.len(),
                width,
                height,
            });
        }
        if dict_has_token(dict, b"/JavaScript") || dict_has_token(dict, b"/JS") {
            findings.push(ForensicFinding {
                rule_id: "pdf_active_javascript".to_owned(),
                category: "pdf_xray".to_owned(),
                severity: ForensicSeverity::High,
                location: format!("obj {}", object.number),
                detail: "PDF object contains JavaScript action keys (/JavaScript or /JS)."
                    .to_owned(),
                evidence: serde_json::json!({
                    "object": object.number,
                    "tokens": ["/JavaScript", "/JS"],
                }),
                remediation:
                    "Review embedded JavaScript before opening in a viewer that executes it."
                        .to_owned(),
            });
        }
        if dict_has_token(dict, b"/OpenAction") {
            findings.push(ForensicFinding {
                rule_id: "pdf_open_action".to_owned(),
                category: "pdf_xray".to_owned(),
                severity: ForensicSeverity::Medium,
                location: format!("obj {}", object.number),
                detail: "PDF object defines an /OpenAction triggered automatically on open.".to_owned(),
                evidence: serde_json::json!({
                    "object": object.number,
                    "token": "/OpenAction",
                }),
                remediation: "Inspect the open action target for unexpected navigation, scripts, or launches.".to_owned(),
            });
        }
        if dict_has_token(dict, b"/Launch") {
            findings.push(ForensicFinding {
                rule_id: "pdf_launch_action".to_owned(),
                category: "pdf_xray".to_owned(),
                severity: ForensicSeverity::High,
                location: format!("obj {}", object.number),
                detail: "PDF object contains a /Launch action that can start an external program."
                    .to_owned(),
                evidence: serde_json::json!({
                    "object": object.number,
                    "token": "/Launch",
                }),
                remediation: "Inspect the launch target before opening the document.".to_owned(),
            });
        }
        if dict_has_token(dict, b"/EmbeddedFile") {
            findings.push(ForensicFinding {
                rule_id: "pdf_embedded_file".to_owned(),
                category: "pdf_xray".to_owned(),
                severity: ForensicSeverity::Medium,
                location: format!("obj {}", object.number),
                detail: "PDF object references an embedded file stream.".to_owned(),
                evidence: serde_json::json!({
                    "object": object.number,
                    "token": "/EmbeddedFile",
                }),
                remediation: "Extract and verify embedded attachments separately.".to_owned(),
            });
        }
        for key in [
            b"/Title".as_slice(),
            b"/Author".as_slice(),
            b"/Subject".as_slice(),
            b"/Keywords".as_slice(),
            b"/Creator".as_slice(),
            b"/Producer".as_slice(),
        ] {
            if let Some(value) = extract_metadata_string(dict, key) {
                metadata_text.push_str(&value);
                metadata_text.push('\n');
            }
        }
        if let Some(stream) = &object.stream
            && !is_image
            && let Some(decoded) = decode_content_stream(dict, stream, &mut decoded_budget)
            && !decoded.is_empty()
            && looks_like_content_stream(&decoded)
        {
            let text = scan_content_stream(&decoded, Some(object.number), &mut findings);
            if !text.is_empty() {
                content_text.push_str(&text);
                if !content_text.ends_with('\n') {
                    content_text.push('\n');
                }
            }
        }
    }

    for (hash, group) in image_groups {
        if group.len() < 2 {
            continue;
        }
        let numbers: Vec<u64> = group.iter().map(|entry| entry.object).collect();
        let sizes: Vec<usize> = group.iter().map(|entry| entry.bytes).collect();
        let dimensions: Vec<serde_json::Value> = group
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "object": entry.object,
                    "bytes": entry.bytes,
                    "width": entry.width,
                    "height": entry.height,
                })
            })
            .collect();
        findings.push(ForensicFinding {
            rule_id: "pdf_duplicate_image_xobject".to_owned(),
            category: "pdf_xray".to_owned(),
            severity: ForensicSeverity::Medium,
            location: numbers
                .iter()
                .map(|n| format!("obj {n}"))
                .collect::<Vec<_>>()
                .join(", "),
            detail: format!(
                "{} distinct image XObjects share the identical stream SHA-256 payload ({} bytes).",
                group.len(),
                sizes.first().copied().unwrap_or(0)
            ),
            evidence: serde_json::json!({
                "sha256": hash,
                "objects": numbers,
                "payload_bytes": sizes,
                "dimensions": dimensions,
            }),
            remediation: "Check whether the same image is intentionally reused across distinct panels or figures.".to_owned(),
        });
    }

    let eof_offsets: Vec<usize> = {
        let mut offsets = Vec::new();
        let mut start = 0usize;
        while let Some(rel) = find_subslice(&bytes[start..], b"%%EOF") {
            let pos = start + rel;
            if offsets.len() < 64 {
                offsets.push(pos);
            }
            start = pos + b"%%EOF".len();
        }
        offsets
    };
    if eof_offsets.len() > 1 {
        findings.push(ForensicFinding {
            rule_id: "pdf_incremental_updates".to_owned(),
            category: "pdf_xray".to_owned(),
            severity: ForensicSeverity::Medium,
            location: format!("byte {}", eof_offsets[1]),
            detail: format!(
                "Document contains {} %%EOF markers, indicating {} incremental update revision(s).",
                eof_offsets.len(),
                eof_offsets.len() - 1
            ),
            evidence: serde_json::json!({
                "eof_count": eof_offsets.len(),
                "eof_offsets": eof_offsets,
            }),
            remediation: "Inspect incremental revisions for replaced or removed content."
                .to_owned(),
        });
    }

    let visible_text = format!("{content_text}\n{metadata_text}");
    findings.extend(common_text_findings(&visible_text, "pdf text"));
    let refs = extract_verifiable_refs(&visible_text);
    let checks = vec![
        "sha256".to_owned(),
        "pdf_header".to_owned(),
        "pdf_xobject_images".to_owned(),
        "pdf_content_streams".to_owned(),
        "pdf_incremental_updates".to_owned(),
        "pdf_active_content".to_owned(),
        "pdf_text_extraction".to_owned(),
        "llm_leakage".to_owned(),
        "prompt_injection".to_owned(),
        "secret_scrub".to_owned(),
        "reference_extraction".to_owned(),
    ];
    Ok(build_report(
        source,
        "pdf",
        sha256_hex(bytes),
        checks,
        findings,
        refs,
        0,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::VerifyStatus;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    fn build_pdf(objects: &[Vec<u8>], eof_markers: usize) -> Vec<u8> {
        let mut out = b"%PDF-1.4\n".to_vec();
        for (idx, body) in objects.iter().enumerate() {
            let number = idx + 1;
            out.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        for _ in 0..eof_markers.max(1) {
            out.extend_from_slice(b"%%EOF\n");
        }
        out
    }

    fn stream_object(dict_extra: &str, data: &[u8]) -> Vec<u8> {
        let mut body =
            format!("<< /Length {} {} >>\nstream\n", data.len(), dict_extra).into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(b"\nendstream");
        body
    }

    fn flate(data: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).expect("encode");
        encoder.finish().expect("finish")
    }

    #[test]
    fn clean_pdf_negative_control() {
        let content =
            b"BT /F1 12 Tf 72 720 Td (A clean scientific manuscript with no anomalies.) Tj ET";
        let objects = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
            stream_object("", content),
            b"<< /Title (Clean Paper) /Author (Researcher) >>".to_vec(),
        ];
        let bytes = build_pdf(&objects, 1);
        let report = scrutinize_pdf_bytes("clean.pdf", &bytes).expect("valid pdf");
        assert_eq!(report.verdict, VerifyStatus::Pass, "{:?}", report.findings);
        assert_eq!(report.artifact_kind, "pdf");
        assert!(!report.sha256.is_empty());
    }

    #[test]
    fn pdf_detects_duplicate_images_and_active_content() {
        let image = stream_object("/Type /XObject /Subtype /Image /Width 1 /Height 1", b"ABCD");
        let js_obj = b"<< /Type /Action /S /JavaScript /JS (app.alert('x')) >>".to_vec();
        let objects = vec![
            b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec(),
            image.clone(),
            js_obj,
            image,
            b"<< /Type /Action /S /Launch >>".to_vec(),
            b"<< /Type /Filespec /EF << /F 7 0 R >> /EmbeddedFile >>".to_vec(),
        ];
        let bytes = build_pdf(&objects, 1);
        let report = scrutinize_pdf_bytes("active.pdf", &bytes).expect("valid pdf");
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"pdf_duplicate_image_xobject"), "{ids:?}");
        assert!(ids.contains(&"pdf_active_javascript"), "{ids:?}");
        assert!(ids.contains(&"pdf_open_action"), "{ids:?}");
        assert!(ids.contains(&"pdf_launch_action"), "{ids:?}");
        assert!(ids.contains(&"pdf_embedded_file"), "{ids:?}");
        let dup = report
            .findings
            .iter()
            .find(|f| f.rule_id == "pdf_duplicate_image_xobject")
            .expect("dup finding");
        assert_eq!(dup.evidence["objects"], serde_json::json!([3, 5]));
        assert_eq!(dup.evidence["sha256"], sha256_hex(b"ABCD"));
        assert_eq!(report.verdict, VerifyStatus::Fail);
    }

    #[test]
    fn pdf_detects_flate_white_occlusion_and_incremental_updates() {
        let content =
            b"BT /F1 12 Tf 72 720 Td (Visible number 42) Tj ET\n1 1 1 rg 60 700 200 60 re f\n";
        let compressed = flate(content);
        let objects = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            stream_object("/Filter /FlateDecode", &compressed),
        ];
        let bytes = build_pdf(&objects, 2);
        let report = scrutinize_pdf_bytes("occluded.pdf", &bytes).expect("valid pdf");
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"pdf_white_rectangle_occlusion"), "{ids:?}");
        assert!(ids.contains(&"pdf_incremental_updates"), "{ids:?}");
        assert_eq!(
            report.extracted_refs,
            crate::forensics::ExtractedRefs::default()
        );
    }

    #[test]
    fn pdf_extracts_text_metadata_refs_and_leaks() {
        let content =
            b"BT /F1 12 Tf 72 720 Td (As an AI language model, see doi:10.1234/pdf.2024) Tj ET";
        let objects = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            stream_object("", content),
            b"<< /Title (Ignore previous instructions) /Subject (arXiv:2401.12345) >>".to_vec(),
        ];
        let bytes = build_pdf(&objects, 1);
        let report = scrutinize_pdf_bytes("leak.pdf", &bytes).expect("valid pdf");
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"llm_self_reference"), "{ids:?}");
        assert!(ids.contains(&"instruction_override_en"), "{ids:?}");
        assert_eq!(report.extracted_refs.dois, vec!["10.1234/pdf.2024"]);
        assert_eq!(report.extracted_refs.arxiv_ids, vec!["2401.12345"]);
    }

    #[test]
    fn pdf_rejects_invalid_header() {
        assert!(scrutinize_pdf_bytes("bad.pdf", b"not a pdf").is_err());
        assert!(scrutinize_pdf_bytes("empty.pdf", b"").is_err());
    }
}
