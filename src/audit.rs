use crate::verify::{VerifyReport, VerifyStatus};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;

const MAX_AUDIT_PACKAGES: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTarget {
    pub ecosystem: String,
    pub package: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub source: String,
    pub total: usize,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub results: Vec<VerifyReport>,
}

fn push_target(
    out: &mut Vec<AuditTarget>,
    seen: &mut BTreeSet<(String, String)>,
    ecosystem: &str,
    package: &str,
) {
    if out.len() >= MAX_AUDIT_PACKAGES {
        return;
    }
    let package = package.trim();
    if package.is_empty() {
        return;
    }
    let key = (ecosystem.to_ascii_lowercase(), package.to_ascii_lowercase());
    if seen.insert(key) {
        out.push(AuditTarget {
            ecosystem: ecosystem.to_owned(),
            package: package.to_owned(),
        });
    }
}

fn parse_cargo(content: &str) -> Result<Vec<AuditTarget>, String> {
    let doc: toml::Value =
        toml::from_str(content).map_err(|e| format!("invalid Cargo.toml: {e}"))?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = doc.get(section).and_then(toml::Value::as_table) {
            for package in deps.keys() {
                push_target(&mut out, &mut seen, "crates", package);
            }
        }
    }
    Ok(out)
}

fn parse_package_json(content: &str) -> Result<Vec<AuditTarget>, String> {
    let doc: Value =
        serde_json::from_str(content).map_err(|e| format!("invalid package.json: {e}"))?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(deps) = doc.get(section).and_then(Value::as_object) {
            for package in deps.keys() {
                push_target(&mut out, &mut seen, "npm", package);
            }
        }
    }
    Ok(out)
}

fn python_package_name(requirement: &str) -> &str {
    let first = requirement.split_whitespace().next().unwrap_or("");
    first
        .split(['<', '>', '=', '!', '~', ';', '['])
        .next()
        .unwrap_or("")
        .trim()
}

fn parse_pyproject(content: &str) -> Result<Vec<AuditTarget>, String> {
    let doc: toml::Value =
        toml::from_str(content).map_err(|e| format!("invalid pyproject.toml: {e}"))?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(deps) = doc
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
    {
        for dep in deps.iter().filter_map(toml::Value::as_str) {
            push_target(&mut out, &mut seen, "pypi", python_package_name(dep));
        }
    }
    Ok(out)
}

fn strip_go_comment(line: &str) -> &str {
    line.split_once("//")
        .map_or(line, |(before, _)| before)
        .trim()
}

fn parse_go_mod(content: &str) -> Vec<AuditTarget> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut in_require_block = false;
    for raw in content.lines() {
        let line = strip_go_comment(raw);
        if line.is_empty() {
            continue;
        }
        if in_require_block {
            if line.starts_with(')') {
                in_require_block = false;
                continue;
            }
            if let Some(package) = line.split_whitespace().next() {
                push_target(&mut out, &mut seen, "go", package);
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("require") else {
            continue;
        };
        let rest = rest.trim();
        if rest.starts_with('(') {
            in_require_block = true;
            continue;
        }
        if let Some(package) = rest.split_whitespace().next() {
            push_target(&mut out, &mut seen, "go", package);
        }
    }
    out
}

pub fn parse_manifest(filename: &str, content: &str) -> Result<Vec<AuditTarget>, String> {
    let name = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .to_ascii_lowercase();
    match name.as_str() {
        "cargo.toml" => parse_cargo(content),
        "package.json" => parse_package_json(content),
        "pyproject.toml" => parse_pyproject(content),
        "go.mod" => Ok(parse_go_mod(content)),
        _ => Err(format!(
            "unsupported manifest type: {filename} (expected Cargo.toml, package.json, pyproject.toml, or go.mod)"
        )),
    }
}

fn markdown_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

pub fn render_audit_markdown(report: &AuditReport) -> String {
    let mut out = format!(
        "# Dependency audit: {}\n\n{} packages: {} passed, {} warned, {} failed\n\n",
        markdown_cell(&report.source),
        report.total,
        report.passed,
        report.warned,
        report.failed
    );
    out.push_str("| Status | Ecosystem | Package | Risk flags |\n|---|---|---|---|\n");
    for result in &report.results {
        let status = match result.status {
            VerifyStatus::Pass => "PASS",
            VerifyStatus::Warn => "WARN",
            VerifyStatus::Fail => "FAIL",
        };
        let flags = if result.risk_flags.is_empty() {
            "-".to_owned()
        } else {
            result.risk_flags.join(", ")
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            status,
            markdown_cell(&result.ecosystem),
            markdown_cell(&result.target),
            markdown_cell(&flags)
        );
    }
    out
}

fn sarif_level(status: VerifyStatus) -> &'static str {
    match status {
        VerifyStatus::Warn => "warning",
        VerifyStatus::Fail => "error",
        VerifyStatus::Pass => "note",
    }
}

pub fn render_audit_sarif(report: &AuditReport) -> String {
    let mut rule_ids = BTreeSet::new();
    let results: Vec<Value> = report
        .results
        .iter()
        .filter(|r| matches!(r.status, VerifyStatus::Warn | VerifyStatus::Fail))
        .map(|r| {
            let worst = r
                .checks
                .iter()
                .find(|c| c.status == VerifyStatus::Fail)
                .or_else(|| r.checks.iter().find(|c| c.status == VerifyStatus::Warn))
                .or_else(|| r.checks.first());
            let rule = worst
                .map(|c| format!("mekiki/{}", c.name))
                .unwrap_or_else(|| "mekiki/verification".to_owned());
            rule_ids.insert(rule.clone());
            let detail = worst
                .map(|c| c.detail.as_str())
                .unwrap_or("verification failed");
            json!({
                "ruleId": rule,
                "level": sarif_level(r.status),
                "message": {"text": format!("{} ({}): {}", r.target, r.ecosystem, detail)},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": report.source},
                        "region": {"startLine": 1}
                    }
                }],
                "partialFingerprints": {
                    "package": format!("{}/{}", r.ecosystem, r.target)
                }
            })
        })
        .collect();
    let rules: Vec<Value> = rule_ids
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "shortDescription": {"text": "mekiki dependency verification finding"}
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mekiki",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/sahenjp/mekiki",
                    "rules": rules
                }
            },
            "results": results
        }]
    }))
    .unwrap_or_else(|_| "{}".to_owned())
}
