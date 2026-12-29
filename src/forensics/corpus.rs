//! Scrutinizes a directory of papers, figures, and data files together.

use crate::forensics::figures::{self, Figure};
use crate::forensics::{
    ArtifactScrutinyReport, ExtractedRefs, ForensicFinding, ForensicSeverity, ScrutinyProfile,
    apply_profile, build_report, sha256_hex,
};
use crate::verify::VerifyStatus;
use serde::Serialize;
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 2000;
const MAX_DEPTH: usize = 6;

#[derive(Debug, Clone, Serialize)]
pub struct SkippedFile {
    pub file: String,
    pub reason: String,
}

/// Result of examining every supported file below one directory.
#[derive(Debug, Clone, Serialize)]
pub struct CorpusReport {
    pub directory: String,
    pub verdict: VerifyStatus,
    pub recommended_action: String,
    pub files_examined: usize,
    pub files_skipped: Vec<SkippedFile>,
    pub figures_compared: usize,
    pub files: Vec<ArtifactScrutinyReport>,
    /// Findings that involve more than one file.
    pub cross_file: ArtifactScrutinyReport,
    pub summary: String,
}

impl CorpusReport {
    /// Merges all findings into one report for SARIF and exit-code decisions.
    pub fn merged(&self) -> ArtifactScrutinyReport {
        let mut findings = self.cross_file.findings.clone();
        let mut checks = self.cross_file.checks_run.clone();
        let mut suppressed = self.cross_file.suppressed_findings.clone();
        for file in &self.files {
            checks.extend(file.checks_run.iter().cloned());
            for (rule, count) in &file.suppressed_findings {
                *suppressed.entry(rule.clone()).or_default() += count;
            }
            findings.extend(file.findings.iter().cloned().map(|mut finding| {
                if !finding.evidence.is_object() {
                    finding.evidence = serde_json::json!({"value":finding.evidence});
                }
                finding.evidence["source_file"] = file.source.clone().into();
                finding.evidence["source_digest"] = file.sha256.clone().into();
                finding.location = format!("{}: {}", file.source, finding.location);
                finding
            }));
        }
        let mut merged = build_report(
            &self.directory,
            "corpus",
            self.cross_file.sha256.clone(),
            checks,
            findings,
            ExtractedRefs::default(),
            self.files.iter().map(|f| f.stats_checked).sum(),
        );
        merged.verdict = self.verdict;
        merged.recommended_action = self.recommended_action.clone();
        merged.profile = self.cross_file.profile;
        merged.suppressed_findings = suppressed;
        let total = |field: fn(&ArtifactScrutinyReport) -> Option<usize>| {
            self.files.iter().filter_map(field).reduce(|a, b| a + b)
        };
        merged.formulas_checked = total(|f| f.formulas_checked);
        merged.reagents_checked = total(|f| f.reagents_checked);
        merged.refresh_summary();
        merged
    }
}

fn kind_of(name: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    Some(match name.rsplit('.').next()? {
        "pdf" => "pdf",
        "xlsx" => "xlsx",
        "csv" | "tsv" => "csv",
        "xml" | "nxml" => "jats",
        "png" | "jpg" | "jpeg" | "tif" | "tiff" | "gif" | "bmp" | "webp" => "image",
        "wasm" | "elf" | "so" | "dll" | "exe" | "dylib" => "binary",
        "pkl" | "pickle" | "pt" | "pth" | "ckpt" | "safetensors" | "gguf" => "model",
        "py" | "r" | "jl" => "code",
        "txt" | "md" => "text",
        _ => return None,
    })
}

fn collect(dir: &Path, depth: usize, files: &mut Vec<PathBuf>, skipped: &mut Vec<SkippedFile>) {
    let label = |path: &Path| path.display().to_string();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            skipped.push(SkippedFile {
                file: label(dir),
                reason: format!("unreadable directory: {e}"),
            });
            return;
        }
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let reason = if kind.is_symlink() {
            "symlink"
        } else if kind.is_dir() {
            if depth < MAX_DEPTH {
                collect(&path, depth + 1, files, skipped);
                continue;
            }
            "directory nesting limit"
        } else if kind_of(&name).is_none() {
            "unsupported file type"
        } else if files.len() >= MAX_FILES {
            "file count limit"
        } else {
            files.push(path);
            continue;
        };
        skipped.push(SkippedFile {
            file: label(&path),
            reason: reason.to_owned(),
        });
    }
}

struct Examined {
    report: ArtifactScrutinyReport,
    figures: Vec<Figure>,
}

fn examine(path: &Path, label: &str, bytes: &[u8]) -> Result<Examined, String> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| label.to_owned());
    let kind = kind_of(&file_name).unwrap_or("text");
    let text = || std::str::from_utf8(bytes).map_err(|_| "expected UTF-8 text".to_owned());
    let mut figures = Vec::new();
    let report = match kind {
        "pdf" => {
            let (report, found) = super::pdf::examine_pdf(label, bytes)?;
            figures = found;
            report
        }
        "image" => {
            let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
                .with_guessed_format()
                .map_err(|_| "unreadable image")?;
            let mut limits = image::Limits::default();
            limits.max_image_width = Some(20_000);
            limits.max_image_height = Some(20_000);
            limits.max_alloc = Some(256 * 1024 * 1024);
            reader.limits(limits);
            let image = reader
                .decode()
                .map_err(|_| "unreadable or oversized image")?;
            if image.width().min(image.height()) < 48 {
                return Err("small image".into());
            }
            figures.push(Figure::from_image(label, image).ok_or("image processing failed")?);
            super::image_report(label, bytes, Vec::new(), false)
        }
        "xlsx" => super::scrutinize_xlsx_bytes(label, bytes)?,
        "binary" => super::scrutinize_binary_bytes(label, bytes)?,
        "model" => super::scrutinize_model_bytes(label, bytes)?,
        "jats" => {
            let xml = text()?;
            if !super::jats::is_article(xml) {
                return Err("not a JATS article XML".to_owned());
            }
            super::scrutinize_jats(label, xml)
        }
        "csv" => super::scrutinize_csv(label, text()?),
        "code" => super::scrutinize_code(label, &file_name, text()?),
        _ => super::scrutinize_text(label, text()?),
    };
    Ok(Examined { report, figures })
}

/// Examines every supported file and compares figures across all of them.
pub fn scrutinize_corpus(
    dir: &Path,
    profile: ScrutinyProfile,
    read: impl Fn(&Path) -> Result<Vec<u8>, String> + Sync,
) -> Result<CorpusReport, String> {
    let mut paths = Vec::new();
    let mut skipped = Vec::new();
    collect(dir, 0, &mut paths, &mut skipped);
    let relative = |path: &Path| {
        let path = path.strip_prefix(dir).unwrap_or(path);
        let name = path.to_string_lossy().replace('\\', "/");
        crate::clients::clean(&name, 255).0
    };
    let is_supported_path = |path: &Path| {
        path.file_name()
            .and_then(|n| kind_of(&n.to_string_lossy()))
            .is_some()
    };
    let mut skipped_supported: Vec<bool> = skipped
        .iter()
        .map(|s| is_supported_path(Path::new(&s.file)))
        .collect();
    for file in &mut skipped {
        file.file = relative(Path::new(&file.file));
    }
    let results = figures::parallel(paths.len(), |i| {
        let label = relative(&paths[i]);
        let examined = read(&paths[i]).and_then(|bytes| examine(&paths[i], &label, &bytes));
        (label, is_supported_path(&paths[i]), examined)
    });
    let mut reports = Vec::new();
    let mut all_figures = Vec::new();
    let mut owners = Vec::new();
    for (label, supported, result) in results {
        match result {
            Ok(examined) => {
                owners.extend(std::iter::repeat_n(reports.len(), examined.figures.len()));
                all_figures.extend(examined.figures);
                reports.push(examined.report);
            }
            Err(reason) => {
                skipped_supported.push(supported);
                skipped.push(SkippedFile {
                    file: label,
                    reason: crate::clients::clean(&reason, 256).0,
                });
            }
        }
    }
    if reports.is_empty()
        && skipped
            .iter()
            .zip(&skipped_supported)
            .all(|(s, &supported)| {
                !supported || matches!(s.reason.as_str(), "small image" | "not a JATS article XML")
            })
    {
        return Err("No supported files could be examined in this directory".to_owned());
    }
    let comparison = figures::compare(&all_figures);
    let mut cross = Vec::new();
    let mut within: Vec<Vec<ForensicFinding>> = vec![Vec::new(); reports.len()];
    for (i, j, finding) in comparison.findings {
        if owners[i] == owners[j] {
            within[owners[i]].push(finding);
        } else {
            cross.push(finding);
        }
    }
    if comparison.limited {
        cross.push(figures::limit_finding());
    }
    let files: Vec<ArtifactScrutinyReport> = reports
        .into_iter()
        .zip(within)
        .map(|(report, extra)| apply_profile(super::with_findings(report, extra), profile))
        .collect();
    let directory = dir.file_name().map_or_else(
        || ".".to_owned(),
        |n| crate::clients::clean(&n.to_string_lossy(), 255).0,
    );
    let digests: String = files
        .iter()
        .map(|f| format!("{}  {}\n", f.sha256, f.source))
        .collect();
    let cross_file = apply_profile(
        build_report(
            &directory,
            "corpus",
            sha256_hex(digests.as_bytes()),
            vec!["figure_reuse".to_owned()],
            cross,
            ExtractedRefs::default(),
            0,
        ),
        profile,
    );
    let mut verdict = files.iter().chain([&cross_file]).map(|r| r.verdict).fold(
        VerifyStatus::Pass,
        |a, b| match (a, b) {
            (VerifyStatus::Fail, _) | (_, VerifyStatus::Fail) => VerifyStatus::Fail,
            (VerifyStatus::Warn, _) | (_, VerifyStatus::Warn) => VerifyStatus::Warn,
            _ => VerifyStatus::Pass,
        },
    );
    // An unreadable supported file means the directory was not fully examined.
    if verdict == VerifyStatus::Pass
        && skipped
            .iter()
            .zip(&skipped_supported)
            .any(|(s, &supported)| {
                s.reason.starts_with("unreadable directory")
                    || s.reason.ends_with("limit")
                    || supported
                        && !matches!(s.reason.as_str(), "small image" | "not a JATS article XML")
            })
    {
        verdict = VerifyStatus::Warn;
    }
    let recommended_action = match verdict {
        VerifyStatus::Pass => "accept",
        VerifyStatus::Warn => "review_findings",
        VerifyStatus::Fail => "reject",
    };
    let count = |s: ForensicSeverity| {
        files
            .iter()
            .chain([&cross_file])
            .flat_map(|r| &r.findings)
            .filter(|f| f.severity == s)
            .count()
    };
    let summary = format!(
        "Examined {} file(s) and compared {} figure(s) in `{directory}`: {} critical, {} high, {} medium, {} low; {} cross-file finding(s); {} file(s) skipped; verdict={verdict:?}.",
        files.len(),
        comparison.compared,
        count(ForensicSeverity::Critical),
        count(ForensicSeverity::High),
        count(ForensicSeverity::Medium),
        count(ForensicSeverity::Low),
        cross_file.findings.len(),
        skipped.len(),
    );
    Ok(CorpusReport {
        directory,
        verdict,
        recommended_action: recommended_action.to_owned(),
        files_examined: files.len(),
        files_skipped: skipped,
        figures_compared: comparison.compared,
        files,
        cross_file,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forensics::render_forensic_sarif;

    #[test]
    fn distinguishes_small_images_and_keeps_original_fingerprints() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        let run = || {
            scrutinize_corpus(path, ScrutinyProfile::General, |p| {
                std::fs::read(p).map_err(|e| e.to_string())
            })
            .unwrap()
            .merged()
        };
        std::fs::write(
            path.join("a.xml"),
            "<?xml version='1.0'?><j:article><j:p>text</j:p></j:article>",
        )
        .unwrap();
        image::RgbImage::new(5, 5)
            .save(path.join("tiny.png"))
            .unwrap();
        assert_eq!(run().verdict, VerifyStatus::Pass);
        std::fs::write(path.join("bad.png"), b"broken").unwrap();
        let warning = run();
        assert_eq!(warning.verdict, VerifyStatus::Warn);
        assert!(warning.summary.contains("verdict=WARN"));
        std::fs::write(path.join("a.txt"), "z=2.00, p=.90").unwrap();
        let first = run();
        let sarif = render_forensic_sarif(&first);
        let result = &sarif["runs"][0]["results"][0];
        let loc = &result["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "a.txt");
        assert_eq!(loc["region"]["startLine"], 1);
        std::fs::write(path.join("b.txt"), "extra").unwrap();
        let other = run();
        assert_ne!(first.sha256, other.sha256);
        assert_eq!(
            result,
            &render_forensic_sarif(&other)["runs"][0]["results"][0]
        );
    }

    #[test]
    fn dispatches_by_real_extension_past_255_char_display_limit() {
        let temp = tempfile::tempdir().unwrap();
        let deep = temp
            .path()
            .join("a".repeat(90))
            .join("b".repeat(90))
            .join("c".repeat(90));
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(
            deep.join("dup.csv"),
            "x,y\n1.0,1.0\n2.5,2.5\n4.2,4.2\n7.7,7.7\n9.1,9.1\n",
        )
        .unwrap();
        std::fs::write(
            deep.join("article.xml"),
            "<article><body><p>OK</p></sec></article>",
        )
        .unwrap();
        std::fs::write(
            deep.join("gen.R"),
            "x <- rnorm(10)\nwrite.csv(x, 'out.csv')\n",
        )
        .unwrap();

        let report = scrutinize_corpus(temp.path(), ScrutinyProfile::General, |p| {
            std::fs::read(p).map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(report.files_examined, 3);
        assert!(
            report.files_skipped.is_empty(),
            "{:?}",
            report.files_skipped
        );
        let kinds: Vec<_> = report
            .files
            .iter()
            .map(|f| f.artifact_kind.as_str())
            .collect();
        assert!(kinds.contains(&"csv"), "{kinds:?}");
        assert!(kinds.contains(&"jats"), "{kinds:?}");
        assert!(kinds.contains(&"code"), "{kinds:?}");
        let merged = report.merged();
        assert!(
            merged
                .findings
                .iter()
                .any(|f| f.rule_id == "column_exact_duplicate")
        );
        assert!(
            merged
                .findings
                .iter()
                .any(|f| f.rule_id == "jats_incomplete")
        );
        assert!(
            merged
                .findings
                .iter()
                .any(|f| f.rule_id == "code_rng_synthesis_no_input")
        );
    }
}
