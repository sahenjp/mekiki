//! Zero-execution static forensics for ELF, PE, Mach-O, and WebAssembly binaries.

use crate::forensics::code_llm::{extract_verifiable_refs, scan_secret_exposure};
use crate::forensics::{
    ArtifactScrutinyReport, ForensicFinding, ForensicSeverity, build_report, prompt_guard_findings,
    sha256_hex,
};
use crate::kernels;

const MAX_BINARY_BYTES: usize = 16 * 1024 * 1024;
const MAX_SECTIONS: usize = 4096;
const MAX_PROGRAM_HEADERS: usize = 256;
const MAX_LOAD_COMMANDS: usize = 512;
const MAX_WASM_IMPORTS: usize = 4096;
const MAX_EXTRACTED_STRING_BYTES: usize = 64 * 1024;
const MAX_XOR_SCAN_BYTES: usize = 512 * 1024;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
const VERY_HIGH_ENTROPY_THRESHOLD: f64 = 7.6;
const MIN_ENTROPY_SECTION_BYTES: usize = 2048;
const MIN_OVERLAY_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf,
    Pe,
    MachO,
    MachOFat,
    Wasm,
}

impl BinaryFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Pe => "pe",
            Self::MachO => "mach-o",
            Self::MachOFat => "mach-o-universal",
            Self::Wasm => "wasm",
        }
    }
}

/// Detects ELF, PE, Mach-O, or WebAssembly format from header magic bytes.
pub fn detect_binary_format(bytes: &[u8]) -> Option<BinaryFormat> {
    if bytes.len() < 4 {
        return None;
    }
    if bytes.starts_with(b"\x7fELF") {
        return Some(BinaryFormat::Elf);
    }
    if bytes.starts_with(b"\0asm") && bytes.len() >= 8 && bytes[4..8] == [1, 0, 0, 0] {
        return Some(BinaryFormat::Wasm);
    }
    if bytes.starts_with(b"MZ") && bytes.len() >= 0x40 {
        let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().ok()?) as usize;
        if pe_off
            .checked_add(4)
            .is_some_and(|end| end <= bytes.len() && &bytes[pe_off..end] == b"PE\0\0")
        {
            return Some(BinaryFormat::Pe);
        }
    }
    let magic = u32::from_be_bytes(bytes[0..4].try_into().ok()?);
    match magic {
        0xfeed_face | 0xcefa_edfe | 0xfeed_facf | 0xcffa_edfe => Some(BinaryFormat::MachO),
        // Distinguish Mach-O Fat (nfat_arch <= 16) from Java class files (minor/major >= 45).
        0xcafe_babe if bytes.len() >= 8 => {
            let nfat = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
            ((1..=16).contains(&nfat)).then_some(BinaryFormat::MachOFat)
        }
        0xbeba_feca if bytes.len() >= 8 => {
            let nfat = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
            ((1..=16).contains(&nfat)).then_some(BinaryFormat::MachOFat)
        }
        _ => None,
    }
}

/// Audits a native executable, shared library, or WebAssembly module offline.
pub fn scrutinize_binary_bytes(
    source: &str,
    bytes: &[u8],
) -> Result<ArtifactScrutinyReport, String> {
    if bytes.is_empty() {
        return Err("Empty binary artifact".to_owned());
    }
    if bytes.len() > MAX_BINARY_BYTES {
        return Err(format!(
            "Binary exceeds {} MiB limit",
            MAX_BINARY_BYTES / (1024 * 1024)
        ));
    }

    let mut findings = Vec::new();
    let mut checks = vec![
        "sha256".to_owned(),
        "crc32c".to_owned(),
        "binary_format".to_owned(),
        "binary_hardening".to_owned(),
        "section_entropy".to_owned(),
        "overlay_polyglot".to_owned(),
        "xor_ioc_probe".to_owned(),
        "strings_ioc".to_owned(),
        "secret_scrub".to_owned(),
        "prompt_injection".to_owned(),
        "reference_extraction".to_owned(),
    ];

    let whole_entropy = kernels::shannon_entropy_bits(bytes);
    let printable = kernels::count_ascii_printable(bytes);
    let printable_ratio = printable as f64 / bytes.len() as f64;
    let crc32c = kernels::crc32c(bytes);

    let format = detect_binary_format(bytes);
    let mut max_extent = 0usize;
    let mut format_label = "unknown";

    match format {
        Some(BinaryFormat::Elf) => {
            format_label = BinaryFormat::Elf.label();
            checks.push("elf_parse".to_owned());
            max_extent = inspect_elf(bytes, &mut findings);
        }
        Some(BinaryFormat::Pe) => {
            format_label = BinaryFormat::Pe.label();
            checks.push("pe_parse".to_owned());
            max_extent = inspect_pe(bytes, &mut findings);
        }
        Some(BinaryFormat::MachO) => {
            format_label = BinaryFormat::MachO.label();
            checks.push("macho_parse".to_owned());
            max_extent = inspect_macho(bytes, 0, &mut findings);
        }
        Some(BinaryFormat::MachOFat) => {
            format_label = BinaryFormat::MachOFat.label();
            checks.push("macho_fat_parse".to_owned());
            max_extent = inspect_macho_fat(bytes, &mut findings);
        }
        Some(BinaryFormat::Wasm) => {
            format_label = BinaryFormat::Wasm.label();
            checks.push("wasm_parse".to_owned());
            max_extent = inspect_wasm(bytes, &mut findings);
        }
        None => {
            findings.push(ForensicFinding {
                rule_id: "binary_malformed_header".to_owned(),
                category: "binary".to_owned(),
                severity: ForensicSeverity::Medium,
                location: "header".to_owned(),
                detail: "Unrecognized binary format (expected ELF, PE, Mach-O, or WebAssembly)."
                    .to_owned(),
                evidence: serde_json::json!({
                    "bytes": bytes.len(),
                    "crc32c": format!("{crc32c:#010x}"),
                    "entropy_bits": (whole_entropy * 1000.0).round() / 1000.0,
                }),
                remediation: "Confirm the file format before executing or shipping it.".to_owned(),
            });
        }
    }

    if max_extent > 0 && bytes.len() > max_extent + MIN_OVERLAY_BYTES {
        let overlay = &bytes[max_extent..];
        let overlay_entropy = kernels::shannon_entropy_bits(overlay);
        let polyglot = detect_polyglot_marker(overlay);
        let severity = if polyglot.is_some() || overlay_entropy >= VERY_HIGH_ENTROPY_THRESHOLD {
            ForensicSeverity::High
        } else {
            ForensicSeverity::Medium
        };
        findings.push(ForensicFinding {
            rule_id: "binary_trailing_overlay".to_owned(),
            category: "binary".to_owned(),
            severity,
            location: format!("offset {max_extent:#x}"),
            detail: format!(
                "Binary has {} trailing overlay byte(s) past declared sections/segments (entropy {:.2} bits/byte{}).",
                overlay.len(),
                overlay_entropy,
                polyglot
                    .map(|p| format!(", polyglot marker `{p}`"))
                    .unwrap_or_default()
            ),
            evidence: serde_json::json!({
                "format": format_label,
                "declared_end": max_extent,
                "overlay_bytes": overlay.len(),
                "overlay_entropy": (overlay_entropy * 1000.0).round() / 1000.0,
                "polyglot_marker": polyglot,
            }),
            remediation: "Inspect trailing overlay data for appended archives, scripts, or hidden payloads."
                .to_owned(),
        });
    }

    if bytes.len() >= MIN_ENTROPY_SECTION_BYTES
        && whole_entropy >= VERY_HIGH_ENTROPY_THRESHOLD
        && !findings
            .iter()
            .any(|f| f.rule_id == "binary_packed_high_entropy")
    {
        findings.push(ForensicFinding {
            rule_id: "binary_packed_high_entropy".to_owned(),
            category: "binary".to_owned(),
            severity: ForensicSeverity::Medium,
            location: "file".to_owned(),
            detail: format!(
                "Whole-file Shannon entropy is {:.2} bits/byte (printable ratio {:.1}%), consistent with packing or encryption.",
                whole_entropy,
                printable_ratio * 100.0
            ),
            evidence: serde_json::json!({
                "format": format_label,
                "entropy_bits": (whole_entropy * 1000.0).round() / 1000.0,
                "printable_ratio": (printable_ratio * 1000.0).round() / 1000.0,
                "crc32c": format!("{crc32c:#010x}"),
            }),
            remediation: "Verify whether the binary was intentionally compressed or packed.".to_owned(),
        });
    }

    scan_xor_obfuscated_iocs(bytes, &mut findings);

    let extracted = extract_ascii_strings(bytes, 6, MAX_EXTRACTED_STRING_BYTES);
    let refs = extract_verifiable_refs(&extracted);
    findings.extend(scan_secret_exposure(&extracted, "strings"));
    scan_suspicious_strings(&extracted, &mut findings);
    findings.extend(prompt_guard_findings(&extracted, "strings"));

    checks.sort();
    checks.dedup();
    Ok(build_report(
        source,
        "binary",
        sha256_hex(bytes),
        checks,
        findings,
        refs,
        0,
    ))
}

fn read_u16(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(slice)
    } else {
        u16::from_be_bytes(slice)
    })
}

fn read_u32(bytes: &[u8], off: usize, le: bool) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(slice)
    } else {
        u32::from_be_bytes(slice)
    })
}

fn read_u64(bytes: &[u8], off: usize, le: bool) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(slice)
    } else {
        u64::from_be_bytes(slice)
    })
}

fn check_section_name_and_entropy(
    format: &str,
    name: &str,
    data: &[u8],
    findings: &mut Vec<ForensicFinding>,
) {
    let clean_name = crate::clients::clean(name, 64).0;
    let upper = clean_name.to_ascii_uppercase();
    let is_packer_name = matches!(
        upper.as_str(),
        "UPX0"
            | "UPX1"
            | "UPX2"
            | ".ASPACK"
            | ".THEMIDA"
            | ".VMP0"
            | ".VMP1"
            | ".MPRESS1"
            | ".MPRESS2"
            | ".PETITE"
    );
    if is_packer_name {
        findings.push(ForensicFinding {
            rule_id: "binary_packer_section".to_owned(),
            category: "binary".to_owned(),
            severity: ForensicSeverity::High,
            location: format!("{format} section `{clean_name}`"),
            detail: format!("Known packer section name `{clean_name}` detected."),
            evidence: serde_json::json!({
                "format": format,
                "section": clean_name,
                "size": data.len(),
            }),
            remediation: "Unpack and inspect the underlying binary in an isolated sandbox."
                .to_owned(),
        });
    }
    if data.len() >= MIN_ENTROPY_SECTION_BYTES {
        let entropy = kernels::shannon_entropy_bits(data);
        if entropy >= HIGH_ENTROPY_THRESHOLD {
            let severity = if entropy >= VERY_HIGH_ENTROPY_THRESHOLD || is_packer_name {
                ForensicSeverity::High
            } else {
                ForensicSeverity::Medium
            };
            findings.push(ForensicFinding {
                rule_id: "binary_packed_high_entropy".to_owned(),
                category: "binary".to_owned(),
                severity,
                location: format!("{format} section `{clean_name}`"),
                detail: format!(
                    "Section `{clean_name}` ({} bytes) has high Shannon entropy ({:.2} bits/byte).",
                    data.len(),
                    entropy
                ),
                evidence: serde_json::json!({
                    "format": format,
                    "section": clean_name,
                    "size": data.len(),
                    "entropy_bits": (entropy * 1000.0).round() / 1000.0,
                    "crc32c": format!("{:#010x}", kernels::crc32c(data)),
                }),
                remediation:
                    "Verify whether this section contains compressed resources or packed code."
                        .to_owned(),
            });
        }
    }
}

fn inspect_elf(bytes: &[u8], findings: &mut Vec<ForensicFinding>) -> usize {
    if bytes.len() < 52 {
        malformed(findings, "elf", "Truncated ELF header.");
        return 0;
    }
    let class = bytes[4];
    let data = bytes[5];
    let (is_64, le) = match (class, data) {
        (1, 1) => (false, true),
        (1, 2) => (false, false),
        (2, 1) => (true, true),
        (2, 2) => (true, false),
        _ => {
            malformed(findings, "elf", "Unsupported ELF class or endianness.");
            return 0;
        }
    };
    let min_hdr = if is_64 { 64 } else { 52 };
    if bytes.len() < min_hdr {
        malformed(findings, "elf", "Truncated ELF header.");
        return 0;
    }

    let e_type = read_u16(bytes, 16, le).unwrap_or(0);
    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if is_64 {
        (
            read_u64(bytes, 32, le).unwrap_or(0) as usize,
            read_u64(bytes, 40, le).unwrap_or(0) as usize,
            read_u16(bytes, 54, le).unwrap_or(0) as usize,
            read_u16(bytes, 56, le).unwrap_or(0) as usize,
            read_u16(bytes, 58, le).unwrap_or(0) as usize,
            read_u16(bytes, 60, le).unwrap_or(0) as usize,
            read_u16(bytes, 62, le).unwrap_or(0) as usize,
        )
    } else {
        (
            read_u32(bytes, 28, le).unwrap_or(0) as usize,
            read_u32(bytes, 32, le).unwrap_or(0) as usize,
            read_u16(bytes, 42, le).unwrap_or(0) as usize,
            read_u16(bytes, 44, le).unwrap_or(0) as usize,
            read_u16(bytes, 46, le).unwrap_or(0) as usize,
            read_u16(bytes, 48, le).unwrap_or(0) as usize,
            read_u16(bytes, 50, le).unwrap_or(0) as usize,
        )
    };

    let mut max_extent = min_hdr;
    if e_type == 2 {
        findings.push(ForensicFinding {
            rule_id: "binary_missing_pie".to_owned(),
            category: "binary".to_owned(),
            severity: ForensicSeverity::Low,
            location: "elf header".to_owned(),
            detail: "ELF executable is non-PIE (ET_EXEC), disabling code ASLR.".to_owned(),
            evidence: serde_json::json!({ "e_type": e_type }),
            remediation: "Rebuild with -fPIE -pie when distributing native executables.".to_owned(),
        });
    }

    let mut has_relro = false;
    let mut has_dynamic = false;
    let ph_cap = e_phnum.min(MAX_PROGRAM_HEADERS);
    if e_phnum > 0 && e_phentsize >= if is_64 { 56 } else { 32 } {
        if let Some(table_end) = e_phoff.checked_add(e_phnum.saturating_mul(e_phentsize)) {
            if table_end <= bytes.len() {
                max_extent = max_extent.max(table_end);
            } else {
                malformed(
                    findings,
                    "elf",
                    "ELF program header table exceeds file size.",
                );
            }
        }
        for i in 0..ph_cap {
            let Some(off) = e_phoff.checked_add(i.saturating_mul(e_phentsize)) else {
                break;
            };
            let Some(p_type) = read_u32(bytes, off, le) else {
                break;
            };
            let (p_flags, p_offset, p_filesz) = if is_64 {
                (
                    read_u32(bytes, off + 4, le).unwrap_or(0),
                    read_u64(bytes, off + 8, le).unwrap_or(0) as usize,
                    read_u64(bytes, off + 32, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    read_u32(bytes, off + 24, le).unwrap_or(0),
                    read_u32(bytes, off + 4, le).unwrap_or(0) as usize,
                    read_u32(bytes, off + 16, le).unwrap_or(0) as usize,
                )
            };
            if let Some(end) = p_offset.checked_add(p_filesz)
                && end <= bytes.len()
            {
                max_extent = max_extent.max(end);
            }
            const PT_LOAD: u32 = 1;
            const PT_DYNAMIC: u32 = 2;
            const PT_GNU_STACK: u32 = 0x6474_e551;
            const PT_GNU_RELRO: u32 = 0x6474_e552;
            const PF_X: u32 = 1;
            const PF_W: u32 = 2;
            if p_type == PT_DYNAMIC {
                has_dynamic = true;
            }
            if p_type == PT_GNU_RELRO {
                has_relro = true;
            }
            if p_type == PT_GNU_STACK && (p_flags & PF_X) != 0 {
                findings.push(ForensicFinding {
                    rule_id: "binary_executable_stack".to_owned(),
                    category: "binary".to_owned(),
                    severity: ForensicSeverity::High,
                    location: format!("elf phdr[{i}]"),
                    detail: "ELF PT_GNU_STACK marks the stack executable (NX disabled).".to_owned(),
                    evidence: serde_json::json!({ "p_flags": p_flags }),
                    remediation:
                        "Link with -Wl,-z,noexecstack unless JIT stack execution is required."
                            .to_owned(),
                });
            }
            if p_type == PT_LOAD && (p_flags & (PF_W | PF_X)) == (PF_W | PF_X) {
                findings.push(ForensicFinding {
                    rule_id: "binary_rwx_segment".to_owned(),
                    category: "binary".to_owned(),
                    severity: ForensicSeverity::High,
                    location: format!("elf phdr[{i}]"),
                    detail: "ELF PT_LOAD segment is simultaneously writable and executable (RWX)."
                        .to_owned(),
                    evidence: serde_json::json!({ "p_flags": p_flags, "offset": p_offset, "size": p_filesz }),
                    remediation: "Separate writable data from executable code segments.".to_owned(),
                });
            }
        }
    }

    if has_dynamic && !has_relro {
        findings.push(ForensicFinding {
            rule_id: "binary_missing_relro".to_owned(),
            category: "binary".to_owned(),
            severity: ForensicSeverity::Low,
            location: "elf phdr".to_owned(),
            detail: "Dynamically linked ELF binary has no PT_GNU_RELRO segment.".to_owned(),
            evidence: serde_json::json!({ "has_dynamic": true }),
            remediation: "Link with -Wl,-z,relro,-z,now to protect GOT entries.".to_owned(),
        });
    }

    let sh_min = if is_64 { 64 } else { 40 };
    if e_shnum > 0 && e_shentsize >= sh_min {
        if let Some(table_end) = e_shoff.checked_add(e_shnum.saturating_mul(e_shentsize)) {
            if table_end <= bytes.len() {
                max_extent = max_extent.max(table_end);
            } else {
                malformed(
                    findings,
                    "elf",
                    "ELF section header table exceeds file size.",
                );
            }
        }
        let shstr_slice = if e_shstrndx < e_shnum {
            e_shoff
                .checked_add(e_shstrndx.saturating_mul(e_shentsize))
                .and_then(|off| {
                    let (so, ss) = if is_64 {
                        (
                            read_u64(bytes, off + 24, le)? as usize,
                            read_u64(bytes, off + 32, le)? as usize,
                        )
                    } else {
                        (
                            read_u32(bytes, off + 16, le)? as usize,
                            read_u32(bytes, off + 20, le)? as usize,
                        )
                    };
                    so.checked_add(ss).and_then(|end| bytes.get(so..end))
                })
        } else {
            None
        };

        for i in 0..e_shnum.min(MAX_SECTIONS) {
            let Some(off) = e_shoff.checked_add(i.saturating_mul(e_shentsize)) else {
                break;
            };
            let Some(sh_name) = read_u32(bytes, off, le) else {
                break;
            };
            let sh_type = read_u32(bytes, off + 4, le).unwrap_or(0);
            let (sh_flags, sh_offset, sh_size) = if is_64 {
                (
                    read_u64(bytes, off + 8, le).unwrap_or(0),
                    read_u64(bytes, off + 24, le).unwrap_or(0) as usize,
                    read_u64(bytes, off + 32, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    u64::from(read_u32(bytes, off + 8, le).unwrap_or(0)),
                    read_u32(bytes, off + 16, le).unwrap_or(0) as usize,
                    read_u32(bytes, off + 20, le).unwrap_or(0) as usize,
                )
            };
            let name = shstr_slice
                .and_then(|tbl| read_cstr(tbl, sh_name as usize))
                .unwrap_or_else(|| format!("sh[{i}]"));
            // SHT_NOBITS (8) occupies no bytes in the file.
            if sh_type != 8
                && let Some(end) = sh_offset.checked_add(sh_size)
                && let Some(sec) = bytes.get(sh_offset..end)
            {
                max_extent = max_extent.max(end);
                check_section_name_and_entropy("elf", &name, sec, findings);
            }
            const SHF_WRITE: u64 = 0x1;
            const SHF_EXECINSTR: u64 = 0x4;
            if (sh_flags & (SHF_WRITE | SHF_EXECINSTR)) == (SHF_WRITE | SHF_EXECINSTR) {
                findings.push(ForensicFinding {
                    rule_id: "binary_rwx_section".to_owned(),
                    category: "binary".to_owned(),
                    severity: ForensicSeverity::High,
                    location: format!("elf section `{}`", crate::clients::clean(&name, 64).0),
                    detail: format!(
                        "ELF section `{}` is both writable and executable (W+X).",
                        crate::clients::clean(&name, 64).0
                    ),
                    evidence: serde_json::json!({ "sh_flags": sh_flags }),
                    remediation: "Avoid writable executable sections in compiled binaries."
                        .to_owned(),
                });
            }
        }
    }
    max_extent
}

fn inspect_pe(bytes: &[u8], findings: &mut Vec<ForensicFinding>) -> usize {
    let Some(pe_off) = read_u32(bytes, 0x3c, true).map(|v| v as usize) else {
        malformed(findings, "pe", "Missing PE e_lfanew offset.");
        return 0;
    };
    let coff_off = pe_off.saturating_add(4);
    if bytes.len() < coff_off.saturating_add(20) {
        malformed(findings, "pe", "Truncated PE COFF header.");
        return 0;
    }
    let num_sections = read_u16(bytes, coff_off + 2, true).unwrap_or(0) as usize;
    let opt_size = read_u16(bytes, coff_off + 16, true).unwrap_or(0) as usize;
    let opt_off = coff_off + 20;
    let Some(sec_table_off) = opt_off.checked_add(opt_size) else {
        malformed(findings, "pe", "Overflowing PE optional header size.");
        return 0;
    };
    let mut max_extent = sec_table_off;

    if opt_size >= 72 && opt_off + 72 <= bytes.len() {
        let opt_magic = read_u16(bytes, opt_off, true).unwrap_or(0);
        if matches!(opt_magic, 0x10b | 0x20b) {
            let dll_chars = read_u16(bytes, opt_off + 70, true).unwrap_or(0);
            const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
            const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
            if (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) == 0 {
                findings.push(ForensicFinding {
                    rule_id: "binary_missing_aslr".to_owned(),
                    category: "binary".to_owned(),
                    severity: ForensicSeverity::Low,
                    location: "pe optional_header".to_owned(),
                    detail: "PE binary does not set DYNAMIC_BASE (ASLR disabled).".to_owned(),
                    evidence: serde_json::json!({ "dll_characteristics": format!("{dll_chars:#06x}") }),
                    remediation: "Link with /DYNAMICBASE to enable ASLR.".to_owned(),
                });
            }
            if (dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) == 0 {
                findings.push(ForensicFinding {
                    rule_id: "binary_missing_nx".to_owned(),
                    category: "binary".to_owned(),
                    severity: ForensicSeverity::Medium,
                    location: "pe optional_header".to_owned(),
                    detail: "PE binary does not set NX_COMPAT (DEP disabled).".to_owned(),
                    evidence: serde_json::json!({ "dll_characteristics": format!("{dll_chars:#06x}") }),
                    remediation: "Link with /NXCOMPAT to enable DEP.".to_owned(),
                });
            }
        }
    }

    if let Some(table_end) = sec_table_off.checked_add(num_sections.saturating_mul(40)) {
        if table_end <= bytes.len() {
            max_extent = max_extent.max(table_end);
        } else {
            malformed(findings, "pe", "PE section table exceeds file size.");
        }
    }

    for i in 0..num_sections.min(256) {
        let Some(off) = sec_table_off.checked_add(i.saturating_mul(40)) else {
            break;
        };
        let Some(end_hdr) = off.checked_add(40) else {
            break;
        };
        let Some(hdr) = bytes.get(off..end_hdr) else {
            break;
        };
        let raw_name = hdr[0..8]
            .iter()
            .take_while(|&&b| b != 0)
            .copied()
            .collect::<Vec<_>>();
        let name = String::from_utf8_lossy(&raw_name).into_owned();
        let raw_size = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
        let raw_ptr = u32::from_le_bytes(hdr[20..24].try_into().unwrap()) as usize;
        let chars = u32::from_le_bytes(hdr[36..40].try_into().unwrap());

        if let Some(end) = raw_ptr.checked_add(raw_size)
            && let Some(sec) = bytes.get(raw_ptr..end)
        {
            max_extent = max_extent.max(end);
            check_section_name_and_entropy("pe", &name, sec, findings);
        }
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
        if (chars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE))
            == (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)
        {
            let clean_name = crate::clients::clean(&name, 64).0;
            findings.push(ForensicFinding {
                rule_id: "binary_rwx_section".to_owned(),
                category: "binary".to_owned(),
                severity: ForensicSeverity::High,
                location: format!("pe section `{clean_name}`"),
                detail: format!("PE section `{clean_name}` is both writable and executable (RWX)."),
                evidence: serde_json::json!({ "characteristics": format!("{chars:#010x}") }),
                remediation: "Avoid RWX sections in PE binaries unless explicitly justified."
                    .to_owned(),
            });
        }
    }
    max_extent
}

fn inspect_macho_fat(bytes: &[u8], findings: &mut Vec<ForensicFinding>) -> usize {
    let Some(magic) = read_u32(bytes, 0, false) else {
        malformed(findings, "mach-o", "Truncated Mach-O Fat header.");
        return 0;
    };
    let le = magic == 0xbeba_feca;
    let nfat = read_u32(bytes, 4, le).unwrap_or(0) as usize;
    if nfat == 0 || nfat > 16 {
        malformed(findings, "mach-o", "Invalid Mach-O universal slice count.");
        return 0;
    }
    let mut max_extent = 8 + nfat * 20;
    for i in 0..nfat {
        let off = 8 + i * 20;
        let Some(slice_off) = read_u32(bytes, off + 8, le).map(|v| v as usize) else {
            malformed(findings, "mach-o", "Truncated Mach-O Fat arch entry.");
            break;
        };
        let Some(slice_size) = read_u32(bytes, off + 12, le).map(|v| v as usize) else {
            break;
        };
        if let Some(end) = slice_off.checked_add(slice_size)
            && end <= bytes.len()
        {
            max_extent = max_extent.max(end);
            let _ = inspect_macho(&bytes[slice_off..end], slice_off, findings);
        } else {
            malformed(
                findings,
                "mach-o",
                "Mach-O universal slice exceeds file size.",
            );
        }
    }
    max_extent
}

fn inspect_macho(bytes: &[u8], base_off: usize, findings: &mut Vec<ForensicFinding>) -> usize {
    let Some(magic) = read_u32(bytes, 0, false) else {
        malformed(findings, "mach-o", "Truncated Mach-O header.");
        return base_off;
    };
    let (is_64, le) = match magic {
        0xfeed_face => (false, false),
        0xcefa_edfe => (false, true),
        0xfeed_facf => (true, false),
        0xcffa_edfe => (true, true),
        _ => {
            malformed(findings, "mach-o", "Unrecognized Mach-O magic.");
            return base_off;
        }
    };
    let hdr_size = if is_64 { 32 } else { 28 };
    if bytes.len() < hdr_size {
        malformed(findings, "mach-o", "Truncated Mach-O header.");
        return base_off;
    }
    let ncmds = read_u32(bytes, 16, le).unwrap_or(0) as usize;
    let flags = read_u32(bytes, 24, le).unwrap_or(0);
    const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;
    if (flags & MH_ALLOW_STACK_EXECUTION) != 0 {
        findings.push(ForensicFinding {
            rule_id: "binary_executable_stack".to_owned(),
            category: "binary".to_owned(),
            severity: ForensicSeverity::High,
            location: "mach-o header".to_owned(),
            detail: "Mach-O header sets MH_ALLOW_STACK_EXECUTION.".to_owned(),
            evidence: serde_json::json!({ "flags": format!("{flags:#010x}") }),
            remediation: "Do not enable executable stack flags in Mach-O binaries.".to_owned(),
        });
    }

    let mut cursor = hdr_size;
    let mut max_extent = hdr_size;
    for _ in 0..ncmds.min(MAX_LOAD_COMMANDS) {
        let Some(cmd) = read_u32(bytes, cursor, le) else {
            malformed(findings, "mach-o", "Truncated Mach-O load command.");
            break;
        };
        let Some(cmdsize) = read_u32(bytes, cursor + 4, le).map(|v| v as usize) else {
            break;
        };
        if cmdsize < 8 || cursor.checked_add(cmdsize).is_none_or(|e| e > bytes.len()) {
            malformed(findings, "mach-o", "Invalid Mach-O load command size.");
            break;
        }
        const LC_SEGMENT: u32 = 0x1;
        const LC_SEGMENT_64: u32 = 0x19;
        const VM_PROT_WRITE: u32 = 0x2;
        const VM_PROT_EXECUTE: u32 = 0x4;
        if (cmd == LC_SEGMENT && cmdsize >= 56) || (cmd == LC_SEGMENT_64 && cmdsize >= 72) {
            let raw_name = bytes[cursor + 8..cursor + 24]
                .iter()
                .take_while(|&&b| b != 0)
                .copied()
                .collect::<Vec<_>>();
            let segname = crate::clients::clean(&String::from_utf8_lossy(&raw_name), 32).0;
            let (fileoff, filesize, initprot) = if cmd == LC_SEGMENT_64 {
                (
                    read_u64(bytes, cursor + 40, le).unwrap_or(0) as usize,
                    read_u64(bytes, cursor + 48, le).unwrap_or(0) as usize,
                    read_u32(bytes, cursor + 60, le).unwrap_or(0),
                )
            } else {
                (
                    read_u32(bytes, cursor + 32, le).unwrap_or(0) as usize,
                    read_u32(bytes, cursor + 36, le).unwrap_or(0) as usize,
                    read_u32(bytes, cursor + 44, le).unwrap_or(0),
                )
            };
            if let Some(end) = fileoff.checked_add(filesize)
                && let Some(seg) = bytes.get(fileoff..end)
            {
                max_extent = max_extent.max(end);
                check_section_name_and_entropy("mach-o", &segname, seg, findings);
            }
            if (initprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE) {
                findings.push(ForensicFinding {
                    rule_id: "binary_rwx_segment".to_owned(),
                    category: "binary".to_owned(),
                    severity: ForensicSeverity::High,
                    location: format!("mach-o segment `{segname}`"),
                    detail: format!(
                        "Mach-O segment `{segname}` requests writable and executable protection (RWX)."
                    ),
                    evidence: serde_json::json!({ "initprot": initprot }),
                    remediation: "Keep Mach-O code segments non-writable.".to_owned(),
                });
            }
        }
        cursor += cmdsize;
        max_extent = max_extent.max(cursor);
    }
    base_off.saturating_add(max_extent)
}

fn read_leb_u32(bytes: &[u8], cursor: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *bytes.get(*cursor)?;
        *cursor += 1;
        result |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn inspect_wasm(bytes: &[u8], findings: &mut Vec<ForensicFinding>) -> usize {
    let mut cursor = 8usize;
    let mut sections = 0usize;
    while cursor < bytes.len() {
        sections += 1;
        if sections > MAX_SECTIONS {
            malformed(
                findings,
                "wasm",
                "WebAssembly module exceeds section limit.",
            );
            break;
        }
        let sec_id = bytes[cursor];
        cursor += 1;
        let Some(sec_len) = read_leb_u32(bytes, &mut cursor).map(|v| v as usize) else {
            malformed(findings, "wasm", "Truncated WebAssembly section length.");
            break;
        };
        let Some(sec_end) = cursor.checked_add(sec_len) else {
            malformed(findings, "wasm", "Overflowing WebAssembly section length.");
            break;
        };
        let Some(payload) = bytes.get(cursor..sec_end) else {
            malformed(findings, "wasm", "WebAssembly section exceeds file size.");
            break;
        };
        match sec_id {
            // Custom section
            0 => {
                let mut sc = 0usize;
                if let Some(name_len) = read_leb_u32(payload, &mut sc).map(|v| v as usize)
                    && let Some(name_bytes) = payload.get(sc..sc.saturating_add(name_len))
                {
                    let name = crate::clients::clean(&String::from_utf8_lossy(name_bytes), 64).0;
                    let body = &payload[sc + name_len..];
                    check_section_name_and_entropy("wasm", &name, body, findings);
                }
            }
            // Import section
            2 => {
                let mut sc = 0usize;
                if let Some(count) = read_leb_u32(payload, &mut sc).map(|v| v as usize) {
                    let mut risky = Vec::new();
                    for _ in 0..count.min(MAX_WASM_IMPORTS) {
                        let Some(mlen) = read_leb_u32(payload, &mut sc).map(|v| v as usize) else {
                            break;
                        };
                        let Some(mod_bytes) = payload.get(sc..sc.saturating_add(mlen)) else {
                            break;
                        };
                        sc += mlen;
                        let Some(flen) = read_leb_u32(payload, &mut sc).map(|v| v as usize) else {
                            break;
                        };
                        let Some(field_bytes) = payload.get(sc..sc.saturating_add(flen)) else {
                            break;
                        };
                        sc += flen;
                        let kind = *payload.get(sc).unwrap_or(&255);
                        sc += 1;
                        // Skip import descriptor cleanly.
                        match kind {
                            0 => {
                                let _ = read_leb_u32(payload, &mut sc);
                            }
                            1 => {
                                sc = sc.saturating_add(1);
                                let flags = *payload.get(sc).unwrap_or(&0);
                                sc = sc.saturating_add(1);
                                let _ = read_leb_u32(payload, &mut sc);
                                if (flags & 1) != 0 {
                                    let _ = read_leb_u32(payload, &mut sc);
                                }
                            }
                            2 => {
                                let flags = *payload.get(sc).unwrap_or(&0);
                                sc = sc.saturating_add(1);
                                let _ = read_leb_u32(payload, &mut sc);
                                if (flags & 1) != 0 {
                                    let _ = read_leb_u32(payload, &mut sc);
                                }
                            }
                            3 => sc = sc.saturating_add(2),
                            _ => break,
                        }
                        let m = String::from_utf8_lossy(mod_bytes);
                        let f = String::from_utf8_lossy(field_bytes);
                        let ml = m.to_ascii_lowercase();
                        let fl = f.to_ascii_lowercase();
                        if matches!(
                            fl.as_str(),
                            "sock_accept"
                                | "sock_recv"
                                | "sock_send"
                                | "path_open"
                                | "path_unlink_file"
                                | "environ_get"
                                | "eval"
                                | "exec"
                                | "spawn"
                                | "fetch"
                        ) || ml.contains("child_process")
                        {
                            risky.push(format!(
                                "{}.{}",
                                crate::clients::clean(&m, 48).0,
                                crate::clients::clean(&f, 48).0
                            ));
                        }
                    }
                    if !risky.is_empty() {
                        findings.push(ForensicFinding {
                            rule_id: "wasm_sensitive_host_imports".to_owned(),
                            category: "binary".to_owned(),
                            severity: ForensicSeverity::Medium,
                            location: "wasm import section".to_owned(),
                            detail: format!(
                                "WebAssembly module imports sensitive host/WASI capabilities: {}.",
                                risky.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
                            ),
                            evidence: serde_json::json!({ "imports": risky }),
                            remediation:
                                "Restrict WASI/host capabilities to the minimum required surface."
                                    .to_owned(),
                        });
                    }
                }
            }
            // Code (10) or Data (11)
            10 | 11 => {
                let sec_name = if sec_id == 10 { "code" } else { "data" };
                check_section_name_and_entropy("wasm", sec_name, payload, findings);
            }
            _ => {}
        }
        cursor = sec_end;
    }
    cursor
}

fn malformed(findings: &mut Vec<ForensicFinding>, format: &str, detail: &str) {
    findings.push(ForensicFinding {
        rule_id: "binary_malformed_header".to_owned(),
        category: "binary".to_owned(),
        severity: ForensicSeverity::Medium,
        location: format!("{format} header"),
        detail: detail.to_owned(),
        evidence: serde_json::json!({ "format": format }),
        remediation: "Verify the binary is complete and untampered before execution.".to_owned(),
    });
}

fn read_cstr(table: &[u8], off: usize) -> Option<String> {
    let tail = table.get(off..)?;
    let end = tail
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(tail.len().min(64));
    Some(String::from_utf8_lossy(&tail[..end.min(64)]).into_owned())
}

fn detect_polyglot_marker(overlay: &[u8]) -> Option<&'static str> {
    let scan = &overlay[..overlay.len().min(4096)];
    for (needle, label) in [
        (&b"PK\x03\x04"[..], "zip"),
        (&b"\x7fELF"[..], "elf"),
        (&b"%PDF-"[..], "pdf"),
        (&b"#!/bin/"[..], "shell-script"),
        (&b"#!/usr/bin/env "[..], "script"),
    ] {
        if kernels::find_bytes(scan, needle).is_some() {
            return Some(label);
        }
    }
    None
}

fn scan_xor_obfuscated_iocs(bytes: &[u8], findings: &mut Vec<ForensicFinding>) {
    let window = &bytes[..bytes.len().min(MAX_XOR_SCAN_BYTES)];
    let markers: &[&[u8]] = &[
        b"https://",
        b"http://",
        b"/bin/sh",
        b"powershell",
        b"BEGIN PRIVATE KEY",
    ];
    let mut hits = Vec::new();
    for key in 1u8..=255 {
        for &marker in markers {
            if let Some(pos) = kernels::xor_find_bytes(window, marker, key) {
                // Require surrounding decoded bytes to be printable ASCII to suppress noise.
                let end = (pos + marker.len() + 6).min(window.len());
                let decoded: Vec<u8> = window[pos..end].iter().map(|&b| b ^ key).collect();
                let printable = kernels::count_ascii_printable(&decoded);
                if printable >= marker.len() + 3 {
                    let snippet = crate::clients::clean(&String::from_utf8_lossy(&decoded), 64).0;
                    hits.push((
                        key,
                        pos,
                        String::from_utf8_lossy(marker).into_owned(),
                        snippet,
                    ));
                    break;
                }
            }
        }
        if hits.len() >= 5 {
            break;
        }
    }
    for (key, pos, marker, snippet) in hits {
        findings.push(ForensicFinding {
            rule_id: "binary_xor_obfuscated_ioc".to_owned(),
            category: "binary".to_owned(),
            severity: ForensicSeverity::High,
            location: format!("offset {pos:#x}"),
            detail: format!(
                "Single-byte XOR key {key:#04x} reveals obfuscated indicator `{marker}` (`{snippet}`)."
            ),
            evidence: serde_json::json!({
                "xor_key": format!("{key:#04x}"),
                "offset": pos,
                "marker": marker,
                "excerpt": snippet,
            }),
            remediation: "Inspect the obfuscated payload in an isolated analysis environment."
                .to_owned(),
        });
    }
}

fn extract_ascii_strings(bytes: &[u8], min_len: usize, max_total: usize) -> String {
    let mut out = String::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        let is_str = (0x20..=0x7e).contains(&b);
        match (start, is_str) {
            (None, true) => start = Some(i),
            (Some(s), false) => {
                if i - s >= min_len {
                    let chunk = &bytes[s..i.min(s + 256)];
                    if out.len() + chunk.len() + 1 > max_total {
                        break;
                    }
                    out.push_str(&String::from_utf8_lossy(chunk));
                    out.push('\n');
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= min_len
        && out.len() + (bytes.len() - s).min(256) < max_total
    {
        out.push_str(&String::from_utf8_lossy(
            &bytes[s..bytes.len().min(s + 256)],
        ));
    }
    out
}

fn scan_suspicious_strings(extracted: &str, findings: &mut Vec<ForensicFinding>) {
    let indicators: &[(&str, &str, ForensicSeverity)] = &[
        (
            "VirtualAllocEx",
            "Windows remote process memory allocation API",
            ForensicSeverity::High,
        ),
        (
            "WriteProcessMemory",
            "Windows remote process memory injection API",
            ForensicSeverity::High,
        ),
        (
            "CreateRemoteThread",
            "Windows remote thread injection API",
            ForensicSeverity::High,
        ),
        (
            "NtUnmapViewOfSection",
            "Windows process hollowing API",
            ForensicSeverity::High,
        ),
        (
            "/etc/ld.so.preload",
            "Linux global dynamic linker preload path",
            ForensicSeverity::High,
        ),
        (
            "powershell -enc",
            "Encoded PowerShell execution string",
            ForensicSeverity::High,
        ),
    ];
    let lower = extracted.to_ascii_lowercase();
    for &(needle, desc, severity) in indicators {
        if lower.contains(&needle.to_ascii_lowercase()) {
            findings.push(ForensicFinding {
                rule_id: "binary_suspicious_api_or_cmd".to_owned(),
                category: "binary".to_owned(),
                severity,
                location: "strings".to_owned(),
                detail: format!("Embedded suspicious indicator `{needle}` ({desc})."),
                evidence: serde_json::json!({ "indicator": needle }),
                remediation: "Review whether this capability is legitimate for the binary."
                    .to_owned(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_elf64(e_type: u16, stack_flags: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 56];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[6] = 1; // version
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        // PT_GNU_STACK
        buf[64..68].copy_from_slice(&0x6474_e551u32.to_le_bytes());
        buf[68..72].copy_from_slice(&stack_flags.to_le_bytes());
        buf
    }

    #[test]
    fn detects_elf_exec_stack_and_xor_ioc_and_overlay() {
        let mut elf = minimal_elf64(2, 7); // ET_EXEC + RWX stack
        let mut overlay = vec![0u8; 1200];
        let hidden: Vec<u8> = b"https://evil.example/payload.sh"
            .iter()
            .map(|&b| b ^ 0x42)
            .collect();
        overlay[16..16 + hidden.len()].copy_from_slice(&hidden);
        overlay[200..204].copy_from_slice(b"PK\x03\x04");
        elf.extend_from_slice(&overlay);

        let report = scrutinize_binary_bytes("sample.elf", &elf).expect("report");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary_executable_stack")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary_missing_pie")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary_trailing_overlay")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary_xor_obfuscated_ioc")
        );
    }

    #[test]
    fn detects_wasm_sensitive_imports() {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Import section (id=2): 1 import of wasi_snapshot_preview1.path_open (func type 0)
        let mut sec = vec![1u8];
        let module = b"wasi_snapshot_preview1";
        sec.push(module.len() as u8);
        sec.extend_from_slice(module);
        let field = b"path_open";
        sec.push(field.len() as u8);
        sec.extend_from_slice(field);
        sec.push(0); // func import
        sec.push(0); // type index 0
        wasm.push(2);
        wasm.push(sec.len() as u8);
        wasm.extend_from_slice(&sec);

        let report = scrutinize_binary_bytes("mod.wasm", &wasm).expect("report");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "wasm_sensitive_host_imports")
        );
    }

    #[test]
    fn fails_closed_on_malformed_binary() {
        let report = scrutinize_binary_bytes("bad.bin", b"not-a-valid-binary").expect("report");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary_malformed_header")
        );
        assert_ne!(report.verdict, crate::verify::VerifyStatus::Pass);
    }
}
