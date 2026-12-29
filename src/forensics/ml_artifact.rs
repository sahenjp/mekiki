//! Zero-execution static forensics for Pickle, PyTorch, Safetensors, and GGUF artifacts.

use crate::forensics::code_llm::{extract_verifiable_refs, scan_secret_exposure};
use crate::forensics::{
    ArtifactScrutinyReport, ForensicFinding, ForensicSeverity, build_report, prompt_guard_findings,
    sha256_hex,
};
use crate::kernels;
use std::collections::BTreeMap;
use std::io::{Cursor, Read};

const MAX_MODEL_BYTES: usize = 16 * 1024 * 1024;
const MAX_PICKLE_OPS: usize = 200_000;
const MAX_PICKLE_STACK: usize = 4096;
const MAX_ZIP_ENTRIES: usize = 4096;
const MAX_ZIP_MEMBER_BYTES: usize = 8 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_SAFETENSORS_HEADER: usize = 16 * 1024 * 1024;
const MAX_SAFETENSORS_TENSORS: usize = 50_000;
const MAX_GGUF_KVS: usize = 16_384;
const MAX_GGUF_STRING: usize = 4 * 1024 * 1024;
const MAX_GGUF_ARRAY_LEN: usize = 65_536;
const MAX_GGUF_ARRAY_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelArtifactFormat {
    Gguf,
    Safetensors,
    PyTorchZip,
    Pickle,
}

/// Detects GGUF, PyTorch ZIP, Safetensors, or Pickle format from bytes and filename.
pub fn detect_model_format(source: &str, bytes: &[u8]) -> Option<ModelArtifactFormat> {
    let lower = source.to_ascii_lowercase();
    if bytes.starts_with(b"GGUF") && bytes.len() >= 24 {
        return Some(ModelArtifactFormat::Gguf);
    }
    if bytes.starts_with(b"PK\x03\x04")
        && (lower.ends_with(".pt")
            || lower.ends_with(".pth")
            || lower.ends_with(".ckpt")
            || lower.ends_with(".bin")
            || lower.ends_with(".pkl")
            || lower.ends_with(".pickle")
            || zip_contains_pickle(bytes))
    {
        return Some(ModelArtifactFormat::PyTorchZip);
    }
    if looks_like_safetensors(bytes, lower.ends_with(".safetensors")) {
        return Some(ModelArtifactFormat::Safetensors);
    }
    if looks_like_pickle(bytes)
        || lower.ends_with(".pkl")
        || lower.ends_with(".pickle")
        || lower.ends_with(".pt")
        || lower.ends_with(".pth")
        || lower.ends_with(".ckpt")
    {
        return Some(ModelArtifactFormat::Pickle);
    }
    None
}

fn looks_like_safetensors(bytes: &[u8], by_ext: bool) -> bool {
    if bytes.len() < 10 {
        return false;
    }
    let header_len_u64 = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    if !(2..=MAX_SAFETENSORS_HEADER as u64).contains(&header_len_u64) {
        return by_ext;
    }
    let Ok(header_len) = usize::try_from(header_len_u64) else {
        return by_ext;
    };
    let Some(end) = 8usize.checked_add(header_len) else {
        return by_ext;
    };
    if end > bytes.len() {
        return by_ext;
    }
    bytes[8] == b'{' && bytes[end - 1] == b'}'
}

fn append_metadata_bounded(dst: &mut String, chunk: &str) {
    const MAX_META: usize = 64 * 1024;
    let remaining = MAX_META.saturating_sub(dst.len());
    if remaining == 0 {
        return;
    }
    if chunk.len() <= remaining {
        dst.push_str(chunk);
    } else {
        let mut end = remaining;
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&chunk[..end]);
    }
}

fn looks_like_pickle(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x80 && (2..=5).contains(&bytes[1])
}

fn zip_contains_pickle(bytes: &[u8]) -> bool {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) else {
        return false;
    };
    let count = archive.len().min(64);
    for i in 0..count {
        if let Ok(entry) = archive.by_index_raw(i)
            && let Ok(name) = entry.name()
        {
            let name = name.to_ascii_lowercase();
            if name.ends_with(".pkl") || name.ends_with(".pickle") || name.ends_with("/data.pkl") {
                return true;
            }
        }
    }
    false
}

/// Audits a local ML model artifact offline without executing Python or native code.
pub fn scrutinize_model_bytes(
    source: &str,
    bytes: &[u8],
) -> Result<ArtifactScrutinyReport, String> {
    if bytes.is_empty() {
        return Err("Empty model artifact".to_owned());
    }
    if bytes.len() > MAX_MODEL_BYTES {
        return Err(format!(
            "Model artifact exceeds {} MiB limit",
            MAX_MODEL_BYTES / (1024 * 1024)
        ));
    }

    let mut findings = Vec::new();
    let mut checks = vec![
        "sha256".to_owned(),
        "crc32c".to_owned(),
        "model_format".to_owned(),
        "prompt_injection".to_owned(),
        "secret_scrub".to_owned(),
        "reference_extraction".to_owned(),
    ];
    let mut metadata_text = String::new();

    match detect_model_format(source, bytes) {
        Some(ModelArtifactFormat::Gguf) => {
            checks.push("gguf_header".to_owned());
            checks.push("gguf_chat_template_ssti".to_owned());
            inspect_gguf(bytes, &mut findings, &mut metadata_text);
        }
        Some(ModelArtifactFormat::Safetensors) => {
            checks.push("safetensors_header".to_owned());
            checks.push("safetensors_bounds".to_owned());
            inspect_safetensors(bytes, &mut findings, &mut metadata_text);
        }
        Some(ModelArtifactFormat::PyTorchZip) => {
            checks.push("pytorch_zip".to_owned());
            checks.push("pickle_opcodes".to_owned());
            inspect_pytorch_zip(bytes, &mut findings, &mut metadata_text);
        }
        Some(ModelArtifactFormat::Pickle) => {
            checks.push("pickle_opcodes".to_owned());
            inspect_pickle_stream("pickle", bytes, &mut findings);
        }
        None => {
            findings.push(ForensicFinding {
                rule_id: "model_malformed_artifact".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::Medium,
                location: "header".to_owned(),
                detail: "Unrecognized ML model format (expected Pickle, PyTorch ZIP, Safetensors, or GGUF)."
                    .to_owned(),
                evidence: serde_json::json!({
                    "bytes": bytes.len(),
                    "crc32c": format!("{:#010x}", kernels::crc32c(bytes)),
                }),
                remediation: "Confirm the model format and source before loading weights."
                    .to_owned(),
            });
        }
    }

    let refs = extract_verifiable_refs(&metadata_text);
    if !metadata_text.is_empty() {
        findings.extend(scan_secret_exposure(&metadata_text, "metadata"));
        findings.extend(prompt_guard_findings(&metadata_text, "metadata"));
    }

    checks.sort();
    checks.dedup();
    Ok(build_report(
        source,
        "model",
        sha256_hex(bytes),
        checks,
        findings,
        refs,
        0,
    ))
}

fn inspect_pytorch_zip(
    bytes: &[u8],
    findings: &mut Vec<ForensicFinding>,
    metadata_text: &mut String,
) {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) else {
        findings.push(ForensicFinding {
            rule_id: "model_malformed_artifact".to_owned(),
            category: "model".to_owned(),
            severity: ForensicSeverity::Medium,
            location: "zip".to_owned(),
            detail: "PyTorch ZIP archive could not be parsed cleanly.".to_owned(),
            evidence: serde_json::json!({}),
            remediation: "Do not load malformed checkpoint archives.".to_owned(),
        });
        return;
    };
    if archive.len() > MAX_ZIP_ENTRIES {
        findings.push(ForensicFinding {
            rule_id: "model_zip_entry_limit".to_owned(),
            category: "model".to_owned(),
            severity: ForensicSeverity::High,
            location: "zip".to_owned(),
            detail: format!(
                "Archive has {} entries, exceeding the {} entry inspection limit.",
                archive.len(),
                MAX_ZIP_ENTRIES
            ),
            evidence: serde_json::json!({ "entries": archive.len() }),
            remediation: "Inspect the archive for zip-bomb or archive-manipulation patterns."
                .to_owned(),
        });
    }

    let mut total_read = 0usize;
    let mut pickle_found = false;
    for i in 0..archive.len().min(MAX_ZIP_ENTRIES) {
        let Ok(mut entry) = archive.by_index(i) else {
            findings.push(ForensicFinding {
                rule_id: "model_malformed_artifact".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::Medium,
                location: format!("zip entry #{i}"),
                detail: "Zip entry could not be decompressed.".to_owned(),
                evidence: serde_json::json!({ "index": i }),
                remediation: "Do not load checkpoints with corrupted archive members.".to_owned(),
            });
            continue;
        };
        let raw_name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(_) => {
                findings.push(ForensicFinding {
                    rule_id: "model_malformed_artifact".to_owned(),
                    category: "model".to_owned(),
                    severity: ForensicSeverity::Medium,
                    location: format!("zip entry #{i}"),
                    detail: "Archive member name is not valid UTF-8.".to_owned(),
                    evidence: serde_json::json!({ "index": i }),
                    remediation: "Reject archives with invalid member filenames.".to_owned(),
                });
                continue;
            }
        };
        let clean_name = crate::clients::clean(&raw_name, 160).0;
        if raw_name.starts_with('/')
            || raw_name.starts_with('\\')
            || raw_name.split(['/', '\\']).any(|seg| seg == "..")
        {
            findings.push(ForensicFinding {
                rule_id: "model_zip_path_traversal".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::High,
                location: clean_name.clone(),
                detail: format!(
                    "Archive member `{clean_name}` contains a path traversal component."
                ),
                evidence: serde_json::json!({ "member": clean_name }),
                remediation: "Reject archives with absolute or parent-directory member paths."
                    .to_owned(),
            });
        }

        let lower = raw_name.to_ascii_lowercase();
        if lower.ends_with(".py")
            || lower.ends_with(".sh")
            || lower.ends_with(".so")
            || lower.ends_with(".dll")
            || lower.ends_with(".exe")
            || lower.ends_with(".dylib")
        {
            findings.push(ForensicFinding {
                rule_id: "model_embedded_code_or_binary".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::High,
                location: clean_name.clone(),
                detail: format!(
                    "Checkpoint archive contains executable or script member `{clean_name}`."
                ),
                evidence: serde_json::json!({ "member": clean_name }),
                remediation: "Prefer safetensors checkpoints without bundled scripts or binaries."
                    .to_owned(),
            });
        }

        let is_pickle = lower.ends_with(".pkl") || lower.ends_with(".pickle");
        let is_meta = lower.ends_with(".json") || lower.ends_with(".txt") || lower.ends_with(".md");
        if !is_pickle && !is_meta {
            continue;
        }
        let budget = MAX_ZIP_MEMBER_BYTES.min(MAX_ZIP_TOTAL_BYTES.saturating_sub(total_read));
        if budget == 0 {
            findings.push(ForensicFinding {
                rule_id: "model_zip_budget_exceeded".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::Medium,
                location: clean_name,
                detail: "Decompressed member budget exceeded before finishing archive scan."
                    .to_owned(),
                evidence: serde_json::json!({ "budget_bytes": MAX_ZIP_TOTAL_BYTES }),
                remediation: "Inspect large checkpoint archives with dedicated limits.".to_owned(),
            });
            break;
        }
        let mut buf = Vec::new();
        let Ok(read_n) = entry.by_ref().take(budget as u64 + 1).read_to_end(&mut buf) else {
            findings.push(ForensicFinding {
                rule_id: "model_malformed_artifact".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::Medium,
                location: clean_name,
                detail: "Failed while reading compressed archive member.".to_owned(),
                evidence: serde_json::json!({}),
                remediation: "Do not load corrupted archive members.".to_owned(),
            });
            continue;
        };
        // Always debit bytes actually decompressed so oversized members cannot bypass the shared cap.
        total_read = total_read.saturating_add(read_n);
        if read_n > budget {
            findings.push(ForensicFinding {
                rule_id: "model_zip_budget_exceeded".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::High,
                location: clean_name,
                detail: "Archive member exceeds safe decompression cap (possible zip bomb)."
                    .to_owned(),
                evidence: serde_json::json!({ "limit_bytes": budget }),
                remediation: "Reject oversized compressed pickle streams.".to_owned(),
            });
            if total_read >= MAX_ZIP_TOTAL_BYTES {
                break;
            }
            continue;
        }
        if is_pickle {
            pickle_found = true;
            inspect_pickle_stream(&clean_name, &buf, findings);
        } else {
            append_metadata_bounded(metadata_text, &String::from_utf8_lossy(&buf));
            append_metadata_bounded(metadata_text, "\n");
        }
    }

    if !pickle_found {
        findings.push(ForensicFinding {
            rule_id: "model_malformed_artifact".to_owned(),
            category: "model".to_owned(),
            severity: ForensicSeverity::Medium,
            location: "zip".to_owned(),
            detail: "ZIP archive contained no pickle payload to verify.".to_owned(),
            evidence: serde_json::json!({}),
            remediation: "Verify whether this archive is a valid PyTorch checkpoint.".to_owned(),
        });
    }
}

#[derive(Debug, Clone)]
enum PickleVal {
    Str(String),
    Other,
}

fn inspect_pickle_stream(location: &str, bytes: &[u8], findings: &mut Vec<ForensicFinding>) {
    if bytes.is_empty() {
        pickle_malformed(findings, location, "Empty pickle stream.");
        return;
    }

    let mut pos = 0usize;
    let mut ops = 0usize;
    let mut stack: Vec<PickleVal> = Vec::new();
    let mut memo: BTreeMap<u64, PickleVal> = BTreeMap::new();
    let mut saw_stop = false;

    while pos < bytes.len() {
        ops += 1;
        if ops > MAX_PICKLE_OPS {
            pickle_malformed(
                findings,
                location,
                "Pickle opcode limit exceeded before STOP.",
            );
            return;
        }
        let op = bytes[pos];
        pos += 1;

        match op {
            // PROTO (1-byte version)
            0x80 => {
                let Some(&ver) = bytes.get(pos) else {
                    pickle_malformed(findings, location, "Truncated PROTO opcode.");
                    return;
                };
                pos += 1;
                if ver > 5 {
                    pickle_malformed(findings, location, "Unsupported pickle protocol version.");
                    return;
                }
            }
            // FRAME (8-byte length)
            0x95 => {
                if pos.checked_add(8).is_none_or(|e| e > bytes.len()) {
                    pickle_malformed(findings, location, "Truncated FRAME opcode.");
                    return;
                }
                pos += 8;
            }
            // STOP
            b'.' => {
                saw_stop = true;
                break;
            }
            // GLOBAL: c<module>\n<name>\n
            b'c' => {
                let Some(module) = read_line_utf8(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated GLOBAL module line.");
                    return;
                };
                let Some(name) = read_line_utf8(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated GLOBAL name line.");
                    return;
                };
                record_pickle_global(location, &module, &name, "GLOBAL", findings);
                push_bounded(&mut stack, PickleVal::Other);
            }
            // INST: i<module>\n<name>\n
            b'i' => {
                let Some(module) = read_line_utf8(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated INST module line.");
                    return;
                };
                let Some(name) = read_line_utf8(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated INST name line.");
                    return;
                };
                record_pickle_global(location, &module, &name, "INST", findings);
                push_bounded(&mut stack, PickleVal::Other);
            }
            // STACK_GLOBAL: pops name, then module
            0x93 => {
                let name = match stack.pop() {
                    Some(PickleVal::Str(s)) => s,
                    _ => "<dynamic>".to_owned(),
                };
                let module = match stack.pop() {
                    Some(PickleVal::Str(s)) => s,
                    _ => "<dynamic>".to_owned(),
                };
                record_pickle_global(location, &module, &name, "STACK_GLOBAL", findings);
                push_bounded(&mut stack, PickleVal::Other);
            }
            // EXT1, EXT2, EXT4
            0x82..=0x84 => {
                let width = match op {
                    0x82 => 1,
                    0x83 => 2,
                    _ => 4,
                };
                if pos.checked_add(width).is_none_or(|e| e > bytes.len()) {
                    pickle_malformed(findings, location, "Truncated EXT opcode.");
                    return;
                }
                pos += width;
                findings.push(ForensicFinding {
                    rule_id: "pickle_extension_registry".to_owned(),
                    category: "model".to_owned(),
                    severity: ForensicSeverity::High,
                    location: location.to_owned(),
                    detail: "Pickle stream invokes copyreg extension registry (EXT opcode)."
                        .to_owned(),
                    evidence: serde_json::json!({ "opcode": format!("{op:#04x}") }),
                    remediation: "Convert checkpoints to safetensors instead of loading pickles."
                        .to_owned(),
                });
                push_bounded(&mut stack, PickleVal::Other);
            }
            // SHORT_BINUNICODE (0x8c) & SHORT_BINSTRING (b'U')
            0x8c | b'U' => {
                let Some(&n) = bytes.get(pos) else {
                    pickle_malformed(findings, location, "Truncated short string length.");
                    return;
                };
                pos += 1;
                let Some(s) = read_bytes_lossy(bytes, &mut pos, usize::from(n)) else {
                    pickle_malformed(findings, location, "Truncated short string payload.");
                    return;
                };
                push_bounded(&mut stack, PickleVal::Str(s));
            }
            // BINUNICODE (b'X') & BINSTRING (b'T')
            b'X' | b'T' => {
                let Some(n) = read_u32_le(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated 4-byte string length.");
                    return;
                };
                let Some(s) = read_bytes_lossy(bytes, &mut pos, n as usize) else {
                    pickle_malformed(findings, location, "Truncated 4-byte string payload.");
                    return;
                };
                push_bounded(&mut stack, PickleVal::Str(s));
            }
            // BINUNICODE8 (0x8d)
            0x8d => {
                let Some(n) = read_u64_le(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated 8-byte string length.");
                    return;
                };
                let Ok(len) = usize::try_from(n) else {
                    pickle_malformed(findings, location, "Oversized BINUNICODE8 length.");
                    return;
                };
                let Some(s) = read_bytes_lossy(bytes, &mut pos, len) else {
                    pickle_malformed(findings, location, "Truncated BINUNICODE8 payload.");
                    return;
                };
                push_bounded(&mut stack, PickleVal::Str(s));
            }
            // STRING (b'S'), UNICODE (b'V')
            b'S' | b'V' => {
                let Some(raw) = read_line_utf8(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated text string opcode.");
                    return;
                };
                let trimmed = raw.trim_matches('\'').trim_matches('"').to_owned();
                push_bounded(&mut stack, PickleVal::Str(trimmed));
            }
            // SHORT_BINBYTES (b'C'), BINBYTES (b'B'), BINBYTES8 (0x8e), BYTEARRAY8 (0x96)
            b'C' => {
                let Some(&n) = bytes.get(pos) else {
                    pickle_malformed(findings, location, "Truncated SHORT_BINBYTES.");
                    return;
                };
                pos += 1;
                if !skip_bytes(bytes, &mut pos, usize::from(n)) {
                    pickle_malformed(findings, location, "Truncated SHORT_BINBYTES payload.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            b'B' => {
                let Some(n) = read_u32_le(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated BINBYTES.");
                    return;
                };
                if !skip_bytes(bytes, &mut pos, n as usize) {
                    pickle_malformed(findings, location, "Truncated BINBYTES payload.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            0x8e | 0x96 => {
                let Some(n) = read_u64_le(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated 8-byte bytes opcode.");
                    return;
                };
                let Ok(len) = usize::try_from(n) else {
                    pickle_malformed(findings, location, "Oversized 8-byte bytes opcode.");
                    return;
                };
                if !skip_bytes(bytes, &mut pos, len) {
                    pickle_malformed(findings, location, "Truncated 8-byte bytes payload.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            // Memo ops: BINPUT (b'q'), LONG_BINPUT (b'r'), PUT (b'p'), MEMOIZE (0x94)
            b'q' => {
                let Some(&idx) = bytes.get(pos) else {
                    pickle_malformed(findings, location, "Truncated BINPUT.");
                    return;
                };
                pos += 1;
                if let Some(top) = stack.last()
                    && memo.len() < 8192
                {
                    memo.insert(u64::from(idx), top.clone());
                }
            }
            b'r' => {
                let Some(idx) = read_u32_le(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated LONG_BINPUT.");
                    return;
                };
                if let Some(top) = stack.last()
                    && memo.len() < 8192
                {
                    memo.insert(u64::from(idx), top.clone());
                }
            }
            b'p' => {
                let Some(line) = read_line_utf8(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated PUT.");
                    return;
                };
                if let Ok(idx) = line.parse::<u64>()
                    && let Some(top) = stack.last()
                    && memo.len() < 8192
                {
                    memo.insert(idx, top.clone());
                }
            }
            0x94 => {
                if let Some(top) = stack.last()
                    && memo.len() < 8192
                {
                    let idx = memo.len() as u64;
                    memo.insert(idx, top.clone());
                }
            }
            // BINGET (b'h'), LONG_BINGET (b'j'), GET (b'g')
            b'h' => {
                let Some(&idx) = bytes.get(pos) else {
                    pickle_malformed(findings, location, "Truncated BINGET.");
                    return;
                };
                pos += 1;
                let val = memo
                    .get(&u64::from(idx))
                    .cloned()
                    .unwrap_or(PickleVal::Other);
                push_bounded(&mut stack, val);
            }
            b'j' => {
                let Some(idx) = read_u32_le(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated LONG_BINGET.");
                    return;
                };
                let val = memo
                    .get(&u64::from(idx))
                    .cloned()
                    .unwrap_or(PickleVal::Other);
                push_bounded(&mut stack, val);
            }
            b'g' => {
                let Some(line) = read_line_utf8(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated GET.");
                    return;
                };
                let val = line
                    .parse::<u64>()
                    .ok()
                    .and_then(|idx| memo.get(&idx).cloned())
                    .unwrap_or(PickleVal::Other);
                push_bounded(&mut stack, val);
            }
            // Fixed-width scalar pushes
            b'K' => {
                if !skip_bytes(bytes, &mut pos, 1) {
                    pickle_malformed(findings, location, "Truncated BININT1.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            b'M' => {
                if !skip_bytes(bytes, &mut pos, 2) {
                    pickle_malformed(findings, location, "Truncated BININT2.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            b'J' => {
                if !skip_bytes(bytes, &mut pos, 4) {
                    pickle_malformed(findings, location, "Truncated BININT.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            b'G' => {
                if !skip_bytes(bytes, &mut pos, 8) {
                    pickle_malformed(findings, location, "Truncated BINFLOAT.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            0x8a => {
                let Some(&n) = bytes.get(pos) else {
                    pickle_malformed(findings, location, "Truncated LONG1.");
                    return;
                };
                pos += 1;
                if !skip_bytes(bytes, &mut pos, usize::from(n)) {
                    pickle_malformed(findings, location, "Truncated LONG1 payload.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            0x8b => {
                let Some(n) = read_u32_le(bytes, &mut pos) else {
                    pickle_malformed(findings, location, "Truncated LONG4.");
                    return;
                };
                if !skip_bytes(bytes, &mut pos, n as usize) {
                    pickle_malformed(findings, location, "Truncated LONG4 payload.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            // Text-line scalar opcodes: INT, FLOAT, LONG, PERSID
            b'I' | b'F' | b'L' | b'P' => {
                if read_line_utf8(bytes, &mut pos).is_none() {
                    pickle_malformed(findings, location, "Truncated line-delimited opcode.");
                    return;
                }
                push_bounded(&mut stack, PickleVal::Other);
            }
            // Zero-operand container / stack opcodes
            b'(' | b')' | b']' | b'}' | b'N' | 0x88 | 0x89 | 0x8f | b'l' | b'd' | b't' | b'Q'
            | 0x97 | 0x98 => {
                push_bounded(&mut stack, PickleVal::Other);
            }
            b'R' | b'b' | b'o' | 0x81 | 0x92 | b'a' | b'e' | b's' | b'u' | 0x90 | 0x91 | 0x85
            | 0x86 | 0x87 | b'0' | b'1' | b'2' => {
                let _ = stack.pop();
            }
            _ => {
                pickle_malformed(
                    findings,
                    location,
                    &format!("Unknown or unsupported pickle opcode {op:#04x}."),
                );
                return;
            }
        }
    }

    if !saw_stop {
        pickle_malformed(
            findings,
            location,
            "Pickle stream ended without a STOP opcode.",
        );
    } else if pos < bytes.len() {
        let trailing = bytes.len() - pos;
        if trailing >= 64 {
            findings.push(ForensicFinding {
                rule_id: "pickle_trailing_bytes".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::Medium,
                location: location.to_owned(),
                detail: format!("Pickle stream has {trailing} trailing byte(s) after STOP."),
                evidence: serde_json::json!({ "trailing_bytes": trailing }),
                remediation: "Inspect trailing bytes for stacked or polyglot pickle payloads."
                    .to_owned(),
            });
        }
    }
}

fn push_bounded(stack: &mut Vec<PickleVal>, val: PickleVal) {
    if stack.len() >= MAX_PICKLE_STACK {
        stack.remove(0);
    }
    stack.push(val);
}

fn record_pickle_global(
    location: &str,
    module: &str,
    name: &str,
    opcode: &str,
    findings: &mut Vec<ForensicFinding>,
) {
    let mod_clean = crate::clients::clean(module, 96).0;
    let name_clean = crate::clients::clean(name, 96).0;
    let qualified = format!("{mod_clean}.{name_clean}");

    // Fail closed when STACK_GLOBAL operands were dynamically built or evicted from the stack.
    let is_dynamic_global = mod_clean == "<dynamic>" || name_clean == "<dynamic>";
    let is_critical = is_dynamic_global
        || matches!(
            mod_clean.as_str(),
            "os" | "posix"
                | "nt"
                | "subprocess"
                | "commands"
                | "popen2"
                | "pty"
                | "runpy"
                | "ctypes"
                | "marshal"
                | "shutil"
                | "webbrowser"
                | "socket"
                | "urllib"
                | "urllib.request"
                | "http.client"
                | "requests"
                | "pip"
                | "importlib"
                | "bdb"
                | "pdb"
                | "code"
                | "timeit"
                | "cProfile"
                | "profile"
                | "torch.hub"
        )
        || matches!(
            qualified.as_str(),
            "builtins.eval"
                | "builtins.exec"
                | "builtins.__import__"
                | "builtins.compile"
                | "builtins.getattr"
                | "builtins.open"
                | "__builtin__.eval"
                | "__builtin__.exec"
                | "__builtin__.__import__"
                | "__builtin__.compile"
                | "__builtin__.getattr"
                | "__builtin__.open"
                | "operator.attrgetter"
                | "codecs.decode"
                | "sys.modules"
        );

    if is_critical {
        findings.push(ForensicFinding {
            rule_id: "pickle_code_execution_risk".to_owned(),
            category: "model".to_owned(),
            severity: ForensicSeverity::Critical,
            location: location.to_owned(),
            detail: format!(
                "Pickle {opcode} references arbitrary code execution callable `{qualified}`."
            ),
            evidence: serde_json::json!({
                "opcode": opcode,
                "module": mod_clean,
                "name": name_clean,
            }),
            remediation: "Do not unpickle this artifact; reject it or convert from trusted source to safetensors."
                .to_owned(),
        });
        return;
    }

    let is_safe_tensor_global = matches!(
        mod_clean.as_str(),
        "collections"
            | "torch"
            | "torch._utils"
            | "torch.storage"
            | "torch.nn.parameter"
            | "numpy"
            | "numpy.core.multiarray"
            | "numpy._core.multiarray"
            | "copyreg"
            | "copy_reg"
            | "_codecs"
    ) || matches!(
        qualified.as_str(),
        "builtins.slice"
            | "builtins.set"
            | "builtins.frozenset"
            | "builtins.bytearray"
            | "builtins.complex"
            | "builtins.range"
            | "builtins.object"
    );

    if !is_safe_tensor_global {
        findings.push(ForensicFinding {
            rule_id: "pickle_suspicious_global".to_owned(),
            category: "model".to_owned(),
            severity: ForensicSeverity::High,
            location: location.to_owned(),
            detail: format!(
                "Pickle {opcode} references non-standard callable `{qualified}` outside safe tensor reconstruction."
            ),
            evidence: serde_json::json!({
                "opcode": opcode,
                "module": mod_clean,
                "name": name_clean,
            }),
            remediation: "Audit why this pickle imports a non-standard global before loading."
                .to_owned(),
        });
    }
}

fn pickle_malformed(findings: &mut Vec<ForensicFinding>, location: &str, detail: &str) {
    findings.push(ForensicFinding {
        rule_id: "pickle_malformed_stream".to_owned(),
        category: "model".to_owned(),
        severity: ForensicSeverity::Medium,
        location: location.to_owned(),
        detail: detail.to_owned(),
        evidence: serde_json::json!({}),
        remediation: "Do not load truncated or malformed pickle streams.".to_owned(),
    });
}

fn inspect_safetensors(
    bytes: &[u8],
    findings: &mut Vec<ForensicFinding>,
    metadata_text: &mut String,
) {
    if bytes.len() < 10 {
        safetensors_malformed(findings, "Safetensors file is shorter than minimum header.");
        return;
    }
    let header_len_u64 = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    if header_len_u64 == 0 || header_len_u64 > MAX_SAFETENSORS_HEADER as u64 {
        safetensors_malformed(
            findings,
            "Safetensors header length is invalid or oversized.",
        );
        return;
    }
    let header_len = header_len_u64 as usize;
    let Some(data_start) = 8usize.checked_add(header_len) else {
        safetensors_malformed(findings, "Safetensors header offset overflow.");
        return;
    };
    let Some(header_slice) = bytes.get(8..data_start) else {
        safetensors_malformed(findings, "Safetensors header exceeds file length.");
        return;
    };
    let Ok(header_str) = std::str::from_utf8(header_slice) else {
        safetensors_malformed(findings, "Safetensors header is not valid UTF-8.");
        return;
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(header_str)
    else {
        safetensors_malformed(findings, "Safetensors header is not a valid JSON object.");
        return;
    };

    let payload_len = bytes.len() - data_start;
    let mut ranges: Vec<(usize, usize, String)> = Vec::new();
    for (key, val) in map {
        if key == "__metadata__" {
            if let Some(meta) = val.as_object() {
                for (mk, mv) in meta {
                    if let Some(s) = mv.as_str() {
                        append_metadata_bounded(metadata_text, mk);
                        append_metadata_bounded(metadata_text, "=");
                        append_metadata_bounded(metadata_text, s);
                        append_metadata_bounded(metadata_text, "\n");
                    }
                }
            }
            continue;
        }
        if ranges.len() >= MAX_SAFETENSORS_TENSORS {
            safetensors_malformed(
                findings,
                "Safetensors tensor count exceeded inspection cap.",
            );
            break;
        }
        let Some(offsets) = val.get("data_offsets").and_then(|v| v.as_array()) else {
            safetensors_malformed(findings, "Tensor entry is missing data_offsets.");
            continue;
        };
        if offsets.len() != 2 {
            safetensors_malformed(findings, "Tensor data_offsets must have exactly 2 entries.");
            continue;
        }
        let (Some(start), Some(end)) = (
            offsets[0].as_u64().and_then(|v| usize::try_from(v).ok()),
            offsets[1].as_u64().and_then(|v| usize::try_from(v).ok()),
        ) else {
            safetensors_malformed(findings, "Tensor data_offsets contains non-integer bounds.");
            continue;
        };
        if start > end || end > payload_len {
            let clean_key = crate::clients::clean(&key, 64).0;
            findings.push(ForensicFinding {
                rule_id: "safetensors_out_of_bounds".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::High,
                location: format!("tensor `{clean_key}`"),
                detail: format!(
                    "Tensor `{clean_key}` offset range [{start}, {end}] is invalid for payload length {payload_len}."
                ),
                evidence: serde_json::json!({ "start": start, "end": end, "payload_len": payload_len }),
                remediation: "Reject safetensors files with out-of-bounds tensor offsets."
                    .to_owned(),
            });
            continue;
        }
        ranges.push((start, end, crate::clients::clean(&key, 64).0));
    }

    ranges.sort_by_key(|r| (r.0, r.1));
    let mut max_end = 0usize;
    let mut prev: Option<(usize, usize, &str)> = None;
    for (start, end, name) in &ranges {
        max_end = max_end.max(*end);
        if let Some((_, pend, pname)) = prev
            && *start < pend
        {
            findings.push(ForensicFinding {
                rule_id: "safetensors_tensor_overlap".to_owned(),
                category: "model".to_owned(),
                severity: ForensicSeverity::High,
                location: format!("tensor `{name}`"),
                detail: format!(
                    "Tensor `{name}` [{start}, {end}] overlaps previous tensor `{pname}` ending at {pend}."
                ),
                evidence: serde_json::json!({ "tensor": name, "previous": pname, "overlap_at": start }),
                remediation: "Reject safetensors files with overlapping tensor byte ranges."
                    .to_owned(),
            });
            break;
        }
        prev = Some((*start, *end, name.as_str()));
    }

    if payload_len > max_end + 64 {
        let trailing = &bytes[data_start + max_end..];
        let entropy = kernels::shannon_entropy_bits(trailing);
        findings.push(ForensicFinding {
            rule_id: "safetensors_trailing_payload".to_owned(),
            category: "model".to_owned(),
            severity: if looks_like_pickle(trailing) || trailing.starts_with(b"PK\x03\x04") {
                ForensicSeverity::High
            } else {
                ForensicSeverity::Medium
            },
            location: format!("offset {:#x}", data_start + max_end),
            detail: format!(
                "Safetensors file contains {} unreferenced trailing byte(s) (entropy {:.2} bits/byte).",
                trailing.len(),
                entropy
            ),
            evidence: serde_json::json!({
                "trailing_bytes": trailing.len(),
                "entropy_bits": (entropy * 1000.0).round() / 1000.0,
            }),
            remediation: "Inspect unreferenced trailing data for hidden or polyglot payloads."
                .to_owned(),
        });
    }
}

fn safetensors_malformed(findings: &mut Vec<ForensicFinding>, detail: &str) {
    findings.push(ForensicFinding {
        rule_id: "model_malformed_artifact".to_owned(),
        category: "model".to_owned(),
        severity: ForensicSeverity::Medium,
        location: "safetensors header".to_owned(),
        detail: detail.to_owned(),
        evidence: serde_json::json!({}),
        remediation: "Do not load malformed safetensors files.".to_owned(),
    });
}

fn inspect_gguf(bytes: &[u8], findings: &mut Vec<ForensicFinding>, metadata_text: &mut String) {
    if bytes.len() < 24 || &bytes[0..4] != b"GGUF" {
        gguf_malformed(findings, "Invalid or truncated GGUF header.");
        return;
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if !matches!(version, 2 | 3) {
        gguf_malformed(findings, &format!("Unsupported GGUF version {version}."));
        return;
    }
    let _tensor_count = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let kv_count = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    if kv_count > MAX_GGUF_KVS as u64 {
        gguf_malformed(findings, "GGUF metadata KV count exceeds inspection limit.");
        return;
    }

    let mut pos = 24usize;
    for _ in 0..(kv_count as usize) {
        let Some(key) = read_gguf_string(bytes, &mut pos) else {
            gguf_malformed(findings, "Truncated GGUF metadata key.");
            return;
        };
        let Some(val_type) = read_u32_le(bytes, &mut pos) else {
            gguf_malformed(findings, "Truncated GGUF metadata value type.");
            return;
        };
        let Some(str_val) = read_gguf_value(bytes, &mut pos, val_type, 0) else {
            gguf_malformed(findings, "Malformed or truncated GGUF metadata value.");
            return;
        };
        if let Some(text) = str_val {
            if key.to_ascii_lowercase().contains("template") {
                audit_chat_template(&key, &text, findings);
            }
            let truncated = if text.len() > 4096 {
                let mut end = 4096;
                while end > 0 && !text.is_char_boundary(end) {
                    end -= 1;
                }
                &text[..end]
            } else {
                &text
            };
            append_metadata_bounded(metadata_text, &key);
            append_metadata_bounded(metadata_text, "=");
            append_metadata_bounded(metadata_text, truncated);
            append_metadata_bounded(metadata_text, "\n");
        }
    }
}

fn audit_chat_template(key: &str, template: &str, findings: &mut Vec<ForensicFinding>) {
    let lower = template.to_ascii_lowercase();
    let ssti_gadgets = [
        "__class__",
        "__mro__",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__import__",
        "cycler.__init__",
        "joiner.__init__",
        "lipsum.__globals__",
        "namespace.__init__",
        "os.popen",
        "subprocess",
    ];
    let matched: Vec<&str> = ssti_gadgets
        .iter()
        .copied()
        .filter(|g| lower.contains(g))
        .collect();
    if !matched.is_empty() {
        let clean_key = crate::clients::clean(key, 64).0;
        findings.push(ForensicFinding {
            rule_id: "gguf_chat_template_injection".to_owned(),
            category: "model".to_owned(),
            severity: ForensicSeverity::Critical,
            location: format!("gguf kv `{clean_key}`"),
            detail: format!(
                "GGUF template `{clean_key}` contains Jinja2 sandbox-escape/SSTI gadgets: {}.",
                matched.join(", ")
            ),
            evidence: serde_json::json!({
                "key": clean_key,
                "gadgets": matched,
                "excerpt": crate::clients::clean(template, 160).0,
            }),
            remediation:
                "Do not render untrusted GGUF chat templates in an unsandboxed Jinja2 engine."
                    .to_owned(),
        });
    }
}

fn gguf_malformed(findings: &mut Vec<ForensicFinding>, detail: &str) {
    findings.push(ForensicFinding {
        rule_id: "model_malformed_artifact".to_owned(),
        category: "model".to_owned(),
        severity: ForensicSeverity::Medium,
        location: "gguf header".to_owned(),
        detail: detail.to_owned(),
        evidence: serde_json::json!({}),
        remediation: "Do not load malformed GGUF files.".to_owned(),
    });
}

fn read_gguf_string(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_u64_le(bytes, pos)?;
    if len > MAX_GGUF_STRING as u64 {
        return None;
    }
    read_bytes_lossy(bytes, pos, len as usize)
}

fn read_gguf_value(
    bytes: &[u8],
    pos: &mut usize,
    val_type: u32,
    depth: usize,
) -> Option<Option<String>> {
    match val_type {
        // UINT8, INT8, BOOL
        0 | 1 | 7 => skip_bytes(bytes, pos, 1).then_some(None),
        // UINT16, INT16
        2 | 3 => skip_bytes(bytes, pos, 2).then_some(None),
        // UINT32, INT32, FLOAT32
        4..=6 => skip_bytes(bytes, pos, 4).then_some(None),
        // UINT64, INT64, FLOAT64
        10..=12 => skip_bytes(bytes, pos, 8).then_some(None),
        // STRING
        8 => read_gguf_string(bytes, pos).map(Some),
        // ARRAY
        9 => {
            if depth >= MAX_GGUF_ARRAY_DEPTH {
                return None;
            }
            let elem_type = read_u32_le(bytes, pos)?;
            let count = read_u64_le(bytes, pos)?;
            if count > MAX_GGUF_ARRAY_LEN as u64 {
                return None;
            }
            for _ in 0..(count as usize) {
                let _ = read_gguf_value(bytes, pos, elem_type, depth + 1)?;
            }
            Some(None)
        }
        _ => None,
    }
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u32::from_le_bytes(slice))
}

fn read_u64_le(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let slice: [u8; 8] = bytes.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u64::from_le_bytes(slice))
}

fn skip_bytes(bytes: &[u8], pos: &mut usize, n: usize) -> bool {
    let Some(end) = pos.checked_add(n) else {
        return false;
    };
    if end > bytes.len() {
        return false;
    }
    *pos = end;
    true
}

fn read_bytes_lossy(bytes: &[u8], pos: &mut usize, n: usize) -> Option<String> {
    let end = pos.checked_add(n)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn read_line_utf8(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let tail = bytes.get(*pos..)?;
    let nl = tail.iter().position(|&b| b == b'\n')?;
    let line = String::from_utf8_lossy(&tail[..nl])
        .trim_end_matches('\r')
        .to_owned();
    *pos += nl + 1;
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_pickle_stack_global_rce() {
        // Protocol 4: SHORT_BINUNICODE "os", SHORT_BINUNICODE "system", STACK_GLOBAL, SHORT_BINUNICODE "id", TUPLE1, REDUCE, STOP
        let mut pkl = vec![0x80, 0x04];
        pkl.extend_from_slice(&[0x8c, 2, b'o', b's']);
        pkl.extend_from_slice(&[0x8c, 6, b's', b'y', b's', b't', b'e', b'm']);
        pkl.push(0x93);
        pkl.extend_from_slice(&[0x8c, 2, b'i', b'd']);
        pkl.push(0x85);
        pkl.push(b'R');
        pkl.push(b'.');

        let report = scrutinize_model_bytes("weights.pkl", &pkl).expect("report");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "pickle_code_execution_risk"
                    && f.severity == ForensicSeverity::Critical)
        );
        assert_eq!(report.verdict, crate::verify::VerifyStatus::Fail);
    }

    #[test]
    fn detects_gguf_chat_template_ssti() {
        let mut gguf = Vec::new();
        gguf.extend_from_slice(b"GGUF");
        gguf.extend_from_slice(&3u32.to_le_bytes()); // version 3
        gguf.extend_from_slice(&0u64.to_le_bytes()); // 0 tensors
        gguf.extend_from_slice(&1u64.to_le_bytes()); // 1 kv
        let key = b"tokenizer.chat_template";
        gguf.extend_from_slice(&(key.len() as u64).to_le_bytes());
        gguf.extend_from_slice(key);
        gguf.extend_from_slice(&8u32.to_le_bytes()); // STRING
        let val = b"{{ ''.__class__.__mro__[1].__subclasses__() }}";
        gguf.extend_from_slice(&(val.len() as u64).to_le_bytes());
        gguf.extend_from_slice(val);

        let report = scrutinize_model_bytes("evil.gguf", &gguf).expect("report");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "gguf_chat_template_injection"
                    && f.severity == ForensicSeverity::Critical)
        );
        assert_eq!(report.verdict, crate::verify::VerifyStatus::Fail);
    }

    #[test]
    fn detects_safetensors_overlap_and_trailing_payload() {
        let header = br#"{"a":{"dtype":"F32","shape":[4],"data_offsets":[0,16]},"b":{"dtype":"F32","shape":[4],"data_offsets":[8,24]}}"#;
        let mut buf = Vec::new();
        buf.extend_from_slice(&(header.len() as u64).to_le_bytes());
        buf.extend_from_slice(header);
        buf.extend_from_slice(&[0u8; 24]);
        buf.extend_from_slice(&[0x80, 0x04]); // trailing pickle magic
        buf.extend_from_slice(&[0x41u8; 100]);

        let report = scrutinize_model_bytes("model.safetensors", &buf).expect("report");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "safetensors_tensor_overlap")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "safetensors_trailing_payload")
        );
    }
}
