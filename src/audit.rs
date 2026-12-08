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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub source: String,
    pub total: usize,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub results: Vec<VerifyReport>,
    #[serde(default)]
    pub truncated_count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedManifest {
    pub targets: Vec<AuditTarget>,
    pub truncated_count: usize,
}

struct TargetCollector {
    out: Vec<AuditTarget>,
    seen: BTreeSet<(String, String, Option<String>)>,
    truncated_count: usize,
    max_packages: usize,
}

impl TargetCollector {
    fn new(max_packages: usize) -> Self {
        Self {
            out: Vec::new(),
            seen: BTreeSet::new(),
            truncated_count: 0,
            max_packages,
        }
    }

    fn push(&mut self, ecosystem: &str, package: &str, version: Option<&str>) {
        let package = package.trim();
        if package.is_empty() {
            return;
        }
        let version = version
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        let key = (
            ecosystem.to_ascii_lowercase(),
            package.to_ascii_lowercase(),
            version.as_ref().map(|v| v.to_ascii_lowercase()),
        );
        if !self.seen.insert(key) {
            return;
        }
        if self.out.len() >= self.max_packages {
            self.truncated_count += 1;
            return;
        }
        self.out.push(AuditTarget {
            ecosystem: ecosystem.to_owned(),
            package: package.to_owned(),
            version,
        });
    }

    fn finish(self) -> ParsedManifest {
        ParsedManifest {
            targets: self.out,
            truncated_count: self.truncated_count,
        }
    }
}

fn exact_semver(spec: &str) -> Option<String> {
    let mut version = spec.trim();
    if let Some(stripped) = version.strip_prefix('v') {
        version = stripped;
    }
    if version.is_empty()
        || version.chars().any(char::is_whitespace)
        || version.contains(['^', '~', '<', '>', '=', '*', 'x', 'X', '|', ','])
        || !version.chars().next().is_some_and(|c| c.is_ascii_digit())
        || version.matches('.').count() < 2
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        return None;
    }
    Some(version.to_owned())
}

fn exact_cargo_version(spec: &str) -> Option<String> {
    let version = spec.trim().strip_prefix('=')?.trim();
    exact_semver(version).or_else(|| {
        (!version.is_empty()
            && version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+')))
        .then(|| version.to_owned())
    })
}

fn collect_cargo_dependency_table(
    deps: &toml::map::Map<String, toml::Value>,
    collector: &mut TargetCollector,
) {
    for (alias, spec) in deps {
        let (package, version) = match spec {
            toml::Value::String(requirement) => (alias.as_str(), exact_cargo_version(requirement)),
            toml::Value::Table(meta) => {
                let package = meta
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(alias.as_str());
                let version = meta
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .and_then(exact_cargo_version);
                (package, version)
            }
            _ => (alias.as_str(), None),
        };
        collector.push("crates", package, version.as_deref());
    }
}

fn collect_cargo_dependency_sections(
    table: &toml::map::Map<String, toml::Value>,
    collector: &mut TargetCollector,
) {
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = table.get(section).and_then(toml::Value::as_table) {
            collect_cargo_dependency_table(deps, collector);
        }
    }
}

fn parse_cargo(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: toml::Value =
        toml::from_str(content).map_err(|e| format!("invalid Cargo.toml: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    if let Some(root) = doc.as_table() {
        collect_cargo_dependency_sections(root, &mut collector);
    }
    if let Some(workspace_deps) = doc
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        collect_cargo_dependency_table(workspace_deps, &mut collector);
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            if let Some(table) = target.as_table() {
                collect_cargo_dependency_sections(table, &mut collector);
            }
        }
    }
    Ok(collector.finish())
}

fn parse_cargo_lock(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: toml::Value =
        toml::from_str(content).map_err(|e| format!("invalid Cargo.lock: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    if let Some(packages) = doc.get("package").and_then(toml::Value::as_array) {
        for entry in packages {
            if entry.get("source").and_then(toml::Value::as_str).is_some()
                && let Some(package) = entry.get("name").and_then(toml::Value::as_str)
            {
                let version = entry.get("version").and_then(toml::Value::as_str);
                collector.push("crates", package, version);
            }
        }
    }
    Ok(collector.finish())
}

fn parse_package_json(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: Value =
        serde_json::from_str(content).map_err(|e| format!("invalid package.json: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if let Some(deps) = doc.get(section).and_then(Value::as_object) {
            for (package, spec) in deps {
                let version = spec.as_str().and_then(exact_semver);
                collector.push("npm", package, version.as_deref());
            }
        }
    }
    Ok(collector.finish())
}

fn collect_package_lock_v1_dependencies(
    deps: &serde_json::Map<String, Value>,
    collector: &mut TargetCollector,
) {
    for (package, meta) in deps {
        let version = meta.get("version").and_then(Value::as_str);
        collector.push("npm", package, version);
        if let Some(nested) = meta.get("dependencies").and_then(Value::as_object) {
            collect_package_lock_v1_dependencies(nested, collector);
        }
    }
}

fn package_lock_v3_name(key: &str) -> Option<&str> {
    if key.is_empty() || !key.contains("node_modules/") {
        return None;
    }
    let name = key.rsplit("node_modules/").next()?.trim();
    (!name.is_empty()).then_some(name)
}

fn parse_package_lock(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: Value =
        serde_json::from_str(content).map_err(|e| format!("invalid package-lock.json: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    if let Some(packages) = doc.get("packages").and_then(Value::as_object) {
        for (key, meta) in packages {
            if let Some(package) = package_lock_v3_name(key) {
                let version = meta.get("version").and_then(Value::as_str);
                collector.push("npm", package, version);
            }
        }
    } else if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        collect_package_lock_v1_dependencies(deps, &mut collector);
    }
    Ok(collector.finish())
}

fn python_package_name(requirement: &str) -> &str {
    let first = requirement.split_whitespace().next().unwrap_or("");
    first
        .split(['<', '>', '=', '!', '~', ';', '[', '@'])
        .next()
        .unwrap_or("")
        .trim()
}

fn python_exact_pin(requirement: &str) -> Option<String> {
    let mut name_end = 0;
    for (idx, c) in requirement.char_indices() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            name_end = idx + c.len_utf8();
        } else {
            break;
        }
    }
    let mut rest = &requirement[name_end..];
    if rest.trim_start().starts_with('[') {
        let trimmed = rest.trim_start();
        if let Some(end) = trimmed.find(']') {
            rest = &trimmed[end + 1..];
        }
    }
    let rest = rest.trim_start();
    let op_len = if rest.starts_with("===") {
        3
    } else if rest.starts_with("==") {
        2
    } else {
        return None;
    };
    let version = rest[op_len..]
        .trim_start()
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .next()
        .unwrap_or("")
        .trim();
    if version.is_empty() || version.contains('*') {
        None
    } else {
        Some(version.to_owned())
    }
}

fn python_requirement_parts(requirement: &str) -> (String, Option<String>) {
    (
        python_package_name(requirement).to_owned(),
        python_exact_pin(requirement),
    )
}

fn parse_pyproject(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: toml::Value =
        toml::from_str(content).map_err(|e| format!("invalid pyproject.toml: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    if let Some(deps) = doc
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
    {
        for dep in deps.iter().filter_map(toml::Value::as_str) {
            let (package, version) = python_requirement_parts(dep);
            collector.push("pypi", &package, version.as_deref());
        }
    }
    if let Some(deps) = doc
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for (package, spec) in deps {
            if package.eq_ignore_ascii_case("python") {
                continue;
            }
            let version = match spec {
                toml::Value::String(s) => exact_semver(s),
                toml::Value::Table(t) => t
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .and_then(exact_semver),
                _ => None,
            };
            collector.push("pypi", package, version.as_deref());
        }
    }
    Ok(collector.finish())
}

fn requirements_line_parts(line: &str) -> Option<(String, Option<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
        return None;
    }
    let line = line.split(" #").next().unwrap_or(line).trim();
    if line.is_empty()
        || line.contains("://")
        || line.starts_with("file:")
        || line.starts_with("./")
        || line.starts_with("../")
        || line.starts_with('/')
        || line.contains(" @ ")
    {
        return None;
    }
    let (name, version) = python_requirement_parts(line);
    (!name.is_empty()).then_some((name, version))
}

fn parse_requirements(content: &str, max_packages: usize) -> ParsedManifest {
    let mut collector = TargetCollector::new(max_packages);
    for line in content.lines() {
        if let Some((package, version)) = requirements_line_parts(line) {
            collector.push("pypi", &package, version.as_deref());
        }
    }
    collector.finish()
}

fn strip_go_comment(line: &str) -> &str {
    line.split_once("//")
        .map_or(line, |(before, _)| before)
        .trim()
}

fn parse_go_mod(content: &str, max_packages: usize) -> ParsedManifest {
    let mut collector = TargetCollector::new(max_packages);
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
            let mut parts = line.split_whitespace();
            if let Some(package) = parts.next() {
                collector.push("go", package.trim_matches('"'), parts.next());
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
        let mut parts = rest.split_whitespace();
        if let Some(package) = parts.next() {
            collector.push("go", package.trim_matches('"'), parts.next());
        }
    }
    collector.finish()
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn pnpm_name_version(key: &str) -> Option<(String, String)> {
    let key = unquote(key.trim().trim_end_matches(':'));
    let key = key.split('(').next().unwrap_or(key).trim();
    let key = key.strip_prefix('/').unwrap_or(key);
    if let Some((name, version)) = key.rsplit_once('@')
        && !name.is_empty()
        && !version.is_empty()
    {
        return Some((name.to_owned(), version.to_owned()));
    }
    if let Some((name, version)) = key.rsplit_once('/')
        && !name.is_empty()
        && version.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return Some((name.to_owned(), version.to_owned()));
    }
    None
}

fn leading_spaces(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ').count()
}

fn parse_pnpm_lock(content: &str, max_packages: usize) -> ParsedManifest {
    let mut collector = TargetCollector::new(max_packages);
    let mut in_packages = false;
    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed == "packages:" {
            in_packages = true;
            continue;
        }
        if !raw.starts_with(char::is_whitespace) && trimmed.ends_with(':') && trimmed != "packages:"
        {
            in_packages = false;
        }
        if in_packages
            && leading_spaces(raw) == 2
            && trimmed.ends_with(':')
            && let Some((name, version)) = pnpm_name_version(trimmed)
        {
            collector.push("npm", &name, Some(&version));
        }
    }
    collector.finish()
}

fn yarn_descriptor_name(descriptor: &str) -> Option<String> {
    let descriptor = unquote(descriptor.trim().trim_end_matches(':'));
    if descriptor.is_empty() {
        return None;
    }
    if let Some((name, _)) = descriptor.rsplit_once('@')
        && !name.is_empty()
    {
        return Some(name.to_owned());
    }
    Some(descriptor.to_owned())
}

fn parse_yarn_lock(content: &str, max_packages: usize) -> ParsedManifest {
    let mut collector = TargetCollector::new(max_packages);
    let mut names: Vec<String> = Vec::new();
    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw.starts_with(char::is_whitespace) && trimmed.ends_with(':') {
            names = trimmed
                .split(',')
                .filter_map(yarn_descriptor_name)
                .collect();
            continue;
        }
        if !names.is_empty() && trimmed.starts_with("version") {
            let raw_version = trimmed
                .strip_prefix("version")
                .unwrap_or_default()
                .trim_start_matches([' ', ':'])
                .trim();
            let version = unquote(raw_version);
            if !version.is_empty() {
                for name in names.drain(..) {
                    collector.push("npm", &name, Some(version));
                }
            }
        }
    }
    collector.finish()
}

fn parse_uv_lock(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: toml::Value = toml::from_str(content).map_err(|e| format!("invalid uv.lock: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    if let Some(packages) = doc.get("package").and_then(toml::Value::as_array) {
        for entry in packages {
            let source = entry.get("source").and_then(toml::Value::as_table);
            let registry_source = source.is_none_or(|s| s.contains_key("registry"));
            if registry_source
                && let Some(package) = entry.get("name").and_then(toml::Value::as_str)
            {
                let version = entry.get("version").and_then(toml::Value::as_str);
                collector.push("pypi", package, version);
            }
        }
    }
    Ok(collector.finish())
}

fn parse_poetry_lock(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: toml::Value =
        toml::from_str(content).map_err(|e| format!("invalid poetry.lock: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    if let Some(packages) = doc.get("package").and_then(toml::Value::as_array) {
        for entry in packages {
            if let Some(package) = entry.get("name").and_then(toml::Value::as_str) {
                let version = entry.get("version").and_then(toml::Value::as_str);
                collector.push("pypi", package, version);
            }
        }
    }
    Ok(collector.finish())
}

fn parse_composer_json(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: Value =
        serde_json::from_str(content).map_err(|e| format!("invalid composer.json: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    for section in ["require", "require-dev"] {
        if let Some(deps) = doc.get(section).and_then(Value::as_object) {
            for (package, spec) in deps {
                let lower = package.to_ascii_lowercase();
                if lower == "php" || lower.starts_with("ext-") || lower.starts_with("lib-") {
                    continue;
                }
                let version = spec.as_str().and_then(exact_semver);
                collector.push("packagist", package, version.as_deref());
            }
        }
    }
    Ok(collector.finish())
}

fn parse_composer_lock(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: Value =
        serde_json::from_str(content).map_err(|e| format!("invalid composer.lock: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    for section in ["packages", "packages-dev"] {
        if let Some(packages) = doc.get(section).and_then(Value::as_array) {
            for entry in packages {
                if let Some(package) = entry.get("name").and_then(Value::as_str) {
                    let version = entry.get("version").and_then(Value::as_str);
                    collector.push("packagist", package, version);
                }
            }
        }
    }
    Ok(collector.finish())
}

fn gemfile_spec_parts(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    let (name, rest) = trimmed.split_once(' ')?;
    let version = rest.trim().strip_prefix('(')?.strip_suffix(')')?;
    Some((name, version))
}

fn parse_gemfile_lock(content: &str, max_packages: usize) -> ParsedManifest {
    let mut collector = TargetCollector::new(max_packages);
    let mut in_gem = false;
    let mut in_specs = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "GEM" {
            in_gem = true;
            in_specs = false;
            continue;
        }
        if in_gem && trimmed == "specs:" {
            in_specs = true;
            continue;
        }
        if in_specs {
            if !trimmed.is_empty() && !line.starts_with(char::is_whitespace) {
                break;
            }
            if line.starts_with("    ")
                && !line.starts_with("     ")
                && let Some((name, version)) = gemfile_spec_parts(line)
            {
                collector.push("rubygems", name, Some(version));
            }
        }
    }
    collector.finish()
}

pub fn parse_manifest(filename: &str, content: &str) -> Result<Vec<AuditTarget>, String> {
    Ok(parse_manifest_counted(filename, content, MAX_AUDIT_PACKAGES)?.targets)
}

pub fn parse_manifest_with_limit(
    filename: &str,
    content: &str,
    max_packages: usize,
) -> Result<Vec<AuditTarget>, String> {
    Ok(parse_manifest_counted(filename, content, max_packages)?.targets)
}

pub fn parse_manifest_counted(
    filename: &str,
    content: &str,
    max_packages: usize,
) -> Result<ParsedManifest, String> {
    let name = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .to_ascii_lowercase();
    match name.as_str() {
        "cargo.toml" => parse_cargo(content, max_packages),
        "cargo.lock" => parse_cargo_lock(content, max_packages),
        "package.json" => parse_package_json(content, max_packages),
        "package-lock.json" => parse_package_lock(content, max_packages),
        "pnpm-lock.yaml" => Ok(parse_pnpm_lock(content, max_packages)),
        "yarn.lock" => Ok(parse_yarn_lock(content, max_packages)),
        "pyproject.toml" => parse_pyproject(content, max_packages),
        "requirements.txt" => Ok(parse_requirements(content, max_packages)),
        "uv.lock" => parse_uv_lock(content, max_packages),
        "poetry.lock" => parse_poetry_lock(content, max_packages),
        "composer.json" => parse_composer_json(content, max_packages),
        "composer.lock" => parse_composer_lock(content, max_packages),
        "gemfile.lock" => Ok(parse_gemfile_lock(content, max_packages)),
        "go.mod" => Ok(parse_go_mod(content, max_packages)),
        _ => Err(format!(
            "unsupported manifest type: {filename} (expected Cargo.toml, Cargo.lock, package.json, package-lock.json, pnpm-lock.yaml, yarn.lock, pyproject.toml, requirements.txt, uv.lock, poetry.lock, composer.json, composer.lock, Gemfile.lock, or go.mod)"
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
    if report.truncated_count > 0 {
        let _ = writeln!(
            out,
            "Note: {} additional dependencies omitted due to limit\n",
            report.truncated_count
        );
    }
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
