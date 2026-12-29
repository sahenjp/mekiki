use crate::verify::{VerifyCheck, VerifyReport, VerifyStatus};
use regex::Regex;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::marker::PhantomData;

const MAX_AUDIT_PACKAGES: usize = 50;

/// Marker ecosystem for dependencies that no public registry can vouch for. It
/// travels as a target so every consumer of the parsed list sees the gap.
pub(crate) const UNVERIFIED_SOURCE_ECOSYSTEM: &str = "unverified-source";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTarget {
    pub ecosystem: String,
    pub package: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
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
    /// `kind:name` of each dependency outside the public registries.
    pub unverified_sources: Vec<String>,
}

/// Builds the warning shown for an `unverified-source` marker.
pub(crate) fn unverified_report(label: &str) -> VerifyReport {
    let detail =
        format!("`{label}` does not resolve through a public registry and was not verified");
    VerifyReport {
        target: label.to_owned(),
        ecosystem: UNVERIFIED_SOURCE_ECOSYSTEM.to_owned(),
        resolved_repo: None,
        status: VerifyStatus::Warn,
        checks: vec![VerifyCheck {
            name: "unverified_source".to_owned(),
            status: VerifyStatus::Warn,
            detail: detail.clone(),
        }],
        risk_flags: vec!["unverified_source".to_owned()],
        summary: format!("WARN: {detail}"),
    }
}

impl AuditReport {
    /// Returns the warned and failed counts that reports and exit gates use.
    pub fn effective_counts(&self) -> (usize, usize) {
        let moved = self
            .results
            .iter()
            .filter(|result| {
                result.ecosystem == UNVERIFIED_SOURCE_ECOSYSTEM
                    && result.status == VerifyStatus::Fail
            })
            .count();
        (self.warned + moved, self.failed.saturating_sub(moved))
    }

    /// Results with unverified-source markers shown as warnings.
    fn presented(&self) -> Vec<Cow<'_, VerifyReport>> {
        self.results
            .iter()
            .map(|result| {
                if result.ecosystem != UNVERIFIED_SOURCE_ECOSYSTEM {
                    return Cow::Borrowed(result);
                }
                Cow::Owned(unverified_report(&result.target))
            })
            .collect()
    }
}

impl Serialize for AuditReport {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let (warned, failed) = self.effective_counts();
        let results = self.presented();
        let results: Vec<&VerifyReport> = results.iter().map(AsRef::as_ref).collect();
        let mut state = serializer.serialize_struct("AuditReport", 7)?;
        state.serialize_field("source", &self.source)?;
        state.serialize_field("total", &self.total)?;
        state.serialize_field("passed", &self.passed)?;
        state.serialize_field("warned", &warned)?;
        state.serialize_field("failed", &failed)?;
        state.serialize_field("results", &results)?;
        state.serialize_field("truncated_count", &self.truncated_count)?;
        state.end()
    }
}

/// JSON object entries in file order, which `Value` would sort by key.
/// Any other JSON type reads as empty; a repeated key keeps its first position.
struct Entries<V>(Vec<(String, V)>);

impl<V> Default for Entries<V> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<V> Entries<V> {
    fn iter(&self, by_name: bool) -> impl Iterator<Item = &(String, V)> {
        let mut entries: Vec<_> = self.0.iter().collect();
        if by_name {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        entries.into_iter()
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for Entries<V> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(EntriesVisitor(PhantomData))
    }
}

struct EntriesVisitor<V>(PhantomData<V>);

impl<'de, V: Deserialize<'de>> Visitor<'de> for EntriesVisitor<V> {
    type Value = Entries<V>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries: Vec<(String, V)> = Vec::new();
        let mut positions = HashMap::new();
        while let Some((key, value)) = map.next_entry::<String, V>()? {
            if let Some(&at) = positions.get(&key) {
                entries[at] = (key, value);
            } else {
                positions.insert(key.clone(), entries.len());
                entries.push((key, value));
            }
        }
        Ok(Entries(entries))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Entries::default())
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(Entries::default())
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(Entries::default())
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(Entries::default())
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Entries::default())
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(Entries::default())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Entries::default())
    }
}

struct TargetCollector {
    out: Vec<AuditTarget>,
    seen: BTreeSet<(String, String, Option<String>)>,
    truncated_count: usize,
    max_packages: usize,
    unverified: BTreeSet<String>,
}

impl TargetCollector {
    fn new(max_packages: usize) -> Self {
        Self {
            out: Vec::new(),
            seen: BTreeSet::new(),
            truncated_count: 0,
            max_packages,
            unverified: BTreeSet::new(),
        }
    }

    /// Records a dependency that bypasses the public registry.
    fn unverified(&mut self, kind: &str, name: &str) {
        // The label is validated like a package name, so keep it plain.
        let name: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '/'))
            .take(64)
            .collect();
        self.unverified.insert(format!("{kind}:{name}"));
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
            unverified_sources: self.unverified.into_iter().collect(),
        }
    }
}

fn exact_semver(spec: &str) -> Option<String> {
    let mut version = spec.trim();
    if let Some(stripped) = version.strip_prefix('v') {
        version = stripped;
    }
    let core = version.split(['-', '+']).next().unwrap_or_default();
    if version.is_empty()
        || core.contains(['x', 'X'])
        || !version.chars().next().is_some_and(|c| c.is_ascii_digit())
        || core.matches('.').count() < 2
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
                if meta.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                    continue;
                }
                let package = meta
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(alias.as_str());
                if let Some(kind) = ["git", "path"].into_iter().find(|k| meta.contains_key(*k)) {
                    collector.unverified(kind, package);
                    continue;
                }
                if meta.contains_key("registry") {
                    collector.unverified("custom-registry", package);
                }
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
            // Entries without a source are the workspace's own crates.
            let (Some(source), Some(package)) = (
                entry.get("source").and_then(toml::Value::as_str),
                entry.get("name").and_then(toml::Value::as_str),
            ) else {
                continue;
            };
            if !(source.starts_with("registry+") || source.starts_with("sparse+")) {
                collector.unverified("git", package);
                continue;
            }
            if !matches!(
                source,
                "registry+https://github.com/rust-lang/crates.io-index"
                    | "sparse+https://index.crates.io/"
            ) {
                collector.unverified("custom-registry", package);
            }
            let version = entry.get("version").and_then(toml::Value::as_str);
            collector.push("crates", package, version);
        }
    }
    Ok(collector.finish())
}

fn parse_package_json(
    content: &str,
    max_packages: usize,
    by_name: bool,
) -> Result<ParsedManifest, String> {
    let doc: Entries<Entries<Value>> =
        serde_json::from_str(content).map_err(|e| format!("invalid package.json: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if let Some(deps) = doc.get(section) {
            for (package, spec) in deps.iter(by_name) {
                let Some(spec) = spec.as_str().map(str::trim) else {
                    continue;
                };
                let (package, spec) = if let Some(alias) = spec.strip_prefix("npm:") {
                    alias
                        .rsplit_once('@')
                        .filter(|(name, _)| !name.is_empty())
                        .unwrap_or((alias, ""))
                } else {
                    if spec.contains([':', '/', '\\']) {
                        if !spec.starts_with("workspace:") && !spec.starts_with("catalog:") {
                            collector.unverified("source", package);
                        }
                        continue;
                    }
                    (package.as_str(), spec)
                };
                collector.push("npm", package, exact_semver(spec).as_deref());
            }
        }
    }
    Ok(collector.finish())
}

fn is_public_npm_url(url: &str) -> bool {
    url.split_once("://").is_some_and(|(_, rest)| {
        rest.starts_with("registry.npmjs.org/") || rest.starts_with("registry.yarnpkg.com/")
    })
}

/// Splits `npm:real@range` into the aliased package and its range.
fn npm_alias(spec: &str) -> Option<(&str, &str)> {
    let target = spec.strip_prefix("npm:")?;
    match target.rfind('@') {
        Some(at) if at > 0 => Some((&target[..at], &target[at + 1..])),
        _ if target.starts_with('@') && target.contains('/') => Some((target, "")),
        _ => None,
    }
}

/// Records one locked npm entry, flagging sources outside the public registry.
fn collect_locked_npm(
    collector: &mut TargetCollector,
    package: &str,
    version: Option<&str>,
    resolved: Option<&str>,
) {
    let (package, version) = match version.and_then(npm_alias) {
        Some((real, version)) => (real, Some(version)),
        None => (package, version),
    };
    let direct_source = |s: &str| {
        ["git", "file:", "ssh:", "link:", "github:"]
            .iter()
            .any(|prefix| s.starts_with(prefix))
    };
    if version.is_some_and(|v| direct_source(v) || v.contains("://"))
        || resolved.is_some_and(direct_source)
    {
        collector.unverified("source", package);
        return;
    }
    if resolved.is_some_and(|url| !is_public_npm_url(url)) {
        collector.unverified("custom-registry", package);
    }
    collector.push("npm", package, version);
}

fn collect_package_lock_v1_dependencies(
    deps: &serde_json::Map<String, Value>,
    collector: &mut TargetCollector,
) {
    for (package, meta) in deps {
        let version = meta.get("version").and_then(Value::as_str);
        let resolved = meta.get("resolved").and_then(Value::as_str);
        collect_locked_npm(collector, package, version, resolved);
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
        let workspaces = packages
            .get("")
            .is_some_and(|root| root.get("workspaces").is_some());
        for (key, meta) in packages {
            let Some(installed) = package_lock_v3_name(key) else {
                continue;
            };
            // Aliased entries carry the real package name.
            let package = meta
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(installed);
            if meta.get("link").and_then(Value::as_bool) == Some(true) {
                if !workspaces {
                    collector.unverified("path", package);
                }
                continue;
            }
            let version = meta.get("version").and_then(Value::as_str);
            let resolved = meta.get("resolved").and_then(Value::as_str);
            collect_locked_npm(&mut collector, package, version, resolved);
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
    let project = doc.get("project");
    let main = project.and_then(|p| p.get("dependencies"));
    let optional = project.and_then(|p| p.get("optional-dependencies"));
    let groups = [optional, doc.get("dependency-groups")]
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
        .flat_map(|t| t.values());
    for deps in main
        .into_iter()
        .chain(groups)
        .filter_map(toml::Value::as_array)
    {
        for dep in deps.iter().filter_map(toml::Value::as_str) {
            if let Some((package, version)) = requirements_line_parts(dep) {
                collector.push("pypi", &package, version.as_deref());
            } else if dep.contains('@') {
                collector.unverified("url", python_package_name(dep));
            }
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
            if ["path", "git", "url", "file"]
                .iter()
                .any(|key| spec.get(key).is_some())
                || spec.as_str().is_some_and(|s| s.contains([':', '/']))
            {
                collector.unverified("source", package);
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

/// Removes a `#` comment that starts a line or follows any whitespace.
fn strip_requirement_comment(line: &str) -> &str {
    let comment = line
        .char_indices()
        .find(|&(i, c)| c == '#' && (i == 0 || line[..i].ends_with(char::is_whitespace)));
    comment.map_or(line, |(i, _)| &line[..i]).trim()
}

fn requirements_line_parts(line: &str) -> Option<(String, Option<String>)> {
    let line = strip_requirement_comment(line);
    if line.is_empty() || line.starts_with('-') || requirement_source(line).is_some() {
        return None;
    }
    let (name, version) = python_requirement_parts(line);
    (!name.is_empty()).then_some((name, version))
}

/// Kind of direct source a requirement installs from, if not the registry.
fn requirement_source(requirement: &str) -> Option<&'static str> {
    // Environment markers may contain slashes and quotes.
    let spec = requirement.split(';').next().unwrap_or_default();
    let spec = spec.split(" --").next().unwrap_or_default().trim();
    let lower = spec.to_ascii_lowercase();
    if lower.contains("://") || lower.contains('@') || lower.starts_with("git+") {
        Some("url")
    } else if lower.starts_with("file:") || lower.starts_with('.') || spec.contains(['/', '\\']) {
        Some("path")
    } else if [".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        Some("archive")
    } else {
        None
    }
}

/// Splits `--flag=value`, `--flag value`, `-f value`, and attached `-fvalue`.
fn requirement_option(line: &str) -> (&str, &str, bool) {
    let end = line
        .find(|c: char| c == '=' || c.is_whitespace())
        .unwrap_or(line.len());
    if !line.starts_with("--") && line.len() > 2 && end != 2 && line.is_char_boundary(2) {
        return (&line[..2], line[2..].trim(), true);
    }
    let value = line[end..].trim_start_matches('=').trim();
    (&line[..end], value, false)
}

fn collect_requirement_option(line: &str, collector: &mut TargetCollector) {
    let (flag, value, attached) = requirement_option(line);
    // pip accepts unambiguous abbreviations of long options.
    let abbreviates = |long: &str, minimum: usize| flag.len() >= minimum && long.starts_with(flag);
    let file = value.rsplit(['/', '\\']).next().unwrap_or(value);
    if matches!(flag, "-i" | "-f")
        || abbreviates("--index-url", 5)
        || abbreviates("--extra-index-url", 5)
        || abbreviates("--find-links", 4)
        || abbreviates("--pypi-url", 5)
    {
        collector.unverified("custom-index", "requirements");
    } else if abbreviates("--trusted-host", 4) {
        collector.unverified("trusted-host", value);
    } else if flag == "-r" || abbreviates("--requirement", 5) {
        // The hook follows the spaced forms itself; audit reads one file.
        let kind = if attached {
            "attached-include"
        } else {
            "followed-include"
        };
        collector.unverified(kind, file);
    } else if flag == "-e" || abbreviates("--editable", 4) {
        let name = value.split_once("#egg=").map_or(file, |(_, egg)| egg);
        collector.unverified(requirement_source(value).unwrap_or("path"), name);
    }
}

fn parse_requirements(content: &str, max_packages: usize) -> ParsedManifest {
    let mut collector = TargetCollector::new(max_packages);
    let mut logical = String::new();
    for raw in content.lines().chain([""]) {
        // Comment lines never continue onto the next line.
        if let Some(part) = raw.strip_suffix('\\')
            && !raw.trim_start().starts_with('#')
        {
            logical.push_str(part);
            continue;
        }
        logical.push_str(raw);
        let line = std::mem::take(&mut logical);
        let line = strip_requirement_comment(&line);
        if line.starts_with('-') {
            collect_requirement_option(line, &mut collector);
        } else if let Some(kind) = requirement_source(line) {
            let spec = line.split(" --").next().unwrap_or(line).trim();
            let name = match spec.split_once('@') {
                Some((name, _)) if !name.trim().is_empty() && !name.contains("://") => name.trim(),
                _ => spec.rsplit(['/', '\\']).next().unwrap_or(spec),
            };
            collector.unverified(kind, name);
        } else if let Some((package, version)) = requirements_line_parts(line) {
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

fn pnpm_key(key: &str) -> &str {
    let key = unquote(key.trim().trim_end_matches(':'));
    let key = key.split('(').next().unwrap_or(key).trim();
    key.strip_prefix('/').unwrap_or(key)
}

fn pnpm_name_version(key: &str) -> Option<(String, String)> {
    let key = pnpm_key(key);
    // Lockfile v5: `name/1.2.3_peer@4.0.0`.
    let name_parts = if key.starts_with('@') { 2 } else { 1 };
    if let Some((at, _)) = key.match_indices('/').nth(name_parts - 1) {
        let (name, rest) = (&key[..at], &key[at + 1..]);
        let version = rest.split('_').next().unwrap_or(rest);
        if version.starts_with(|c: char| c.is_ascii_digit())
            && !name.get(1..).unwrap_or_default().contains('@')
        {
            return Some((name.to_owned(), version.to_owned()));
        }
    }
    // Later versions: `name@version`; a URL version keeps its own `@`.
    let at = key.get(1..)?.find('@')? + 1;
    let (name, version) = (&key[..at], &key[at + 1..]);
    (!version.is_empty()).then(|| (name.to_owned(), version.to_owned()))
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
        if in_packages && leading_spaces(raw) == 2 && trimmed.ends_with(':') {
            match pnpm_name_version(trimmed) {
                Some((name, version)) if version.contains(':') => {
                    collector.unverified("source", &name);
                }
                Some((name, version)) => collector.push("npm", &name, Some(&version)),
                // v5 keys git dependencies by host path.
                None if pnpm_key(trimmed).contains('/') => {
                    collector.unverified("source", pnpm_key(trimmed));
                }
                None => {}
            }
        }
    }
    collector.finish()
}

/// Package name and range of one `name@range` descriptor.
fn yarn_descriptor(descriptor: &str) -> Option<(&str, &str)> {
    let descriptor = unquote(descriptor.trim().trim_end_matches(':'));
    let descriptor = descriptor.trim_matches('"');
    // Pieces of a comma range such as `<2` carry no name.
    let at = descriptor.get(1..)?.find('@')? + 1;
    Some((&descriptor[..at], &descriptor[at + 1..]))
}

#[derive(Default)]
struct YarnEntry {
    descriptors: Vec<(String, String)>,
    version: Option<String>,
    resolved: Option<String>,
}

impl YarnEntry {
    fn flush(self, collector: &mut TargetCollector) {
        for (name, range) in self.descriptors {
            // Workspace entries are the project's own packages.
            if range.starts_with("workspace:") {
                continue;
            }
            let (name, range) = match npm_alias(&range) {
                Some((real, range)) => (real, range),
                None => (name.as_str(), range.as_str()),
            };
            let direct = [
                "git", "file:", "link:", "portal:", "http", "ssh:", "github:",
            ]
            .iter()
            .any(|prefix| range.starts_with(prefix))
                || range.contains("://");
            if direct {
                collector.unverified("source", name);
                continue;
            }
            if range.starts_with("patch:") {
                collector.unverified("patch", name);
            }
            if self
                .resolved
                .as_deref()
                .is_some_and(|url| !is_public_npm_url(url))
            {
                collector.unverified("custom-registry", name);
            }
            if let Some(version) = &self.version {
                collector.push("npm", name, Some(version));
            }
        }
    }
}

fn parse_yarn_lock(content: &str, max_packages: usize) -> ParsedManifest {
    let mut collector = TargetCollector::new(max_packages);
    let mut entry = YarnEntry::default();
    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw.starts_with(char::is_whitespace) && trimmed.ends_with(':') {
            std::mem::take(&mut entry).flush(&mut collector);
            entry.descriptors = trimmed
                .split(',')
                .filter_map(yarn_descriptor)
                .map(|(name, range)| (name.to_owned(), range.trim_matches('"').to_owned()))
                .collect();
            continue;
        }
        let field = |key: &str| {
            trimmed
                .strip_prefix(key)
                .filter(|rest| rest.starts_with([' ', ':']))
                .map(|rest| unquote(rest.trim_start_matches([' ', ':'])).to_owned())
                .filter(|value| !value.is_empty())
        };
        if let Some(version) = field("version") {
            entry.version = Some(version);
        } else if let Some(resolved) = field("resolved") {
            entry.resolved = Some(resolved);
        }
    }
    entry.flush(&mut collector);
    collector.finish()
}

fn parse_uv_lock(content: &str, max_packages: usize) -> Result<ParsedManifest, String> {
    let doc: toml::Value = toml::from_str(content).map_err(|e| format!("invalid uv.lock: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    if let Some(packages) = doc.get("package").and_then(toml::Value::as_array) {
        for entry in packages {
            let Some(package) = entry.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let source = entry.get("source").and_then(toml::Value::as_table);
            if let Some(source) = source {
                match source.get("registry").and_then(toml::Value::as_str) {
                    Some(url) if !url.starts_with("https://pypi.org/") => {
                        collector.unverified("custom-registry", package);
                    }
                    Some(_) => {}
                    None => {
                        // The project itself is listed with its own directory.
                        let own = ["editable", "virtual"]
                            .iter()
                            .any(|k| source.get(*k).and_then(toml::Value::as_str) == Some("."));
                        if !own {
                            collector.unverified("source", package);
                        }
                        continue;
                    }
                }
            }
            let version = entry.get("version").and_then(toml::Value::as_str);
            collector.push("pypi", package, version);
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
            let Some(package) = entry.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let source = entry.get("source").and_then(|s| s.get("type"));
            match source.and_then(toml::Value::as_str) {
                Some("git" | "url" | "file" | "directory") => {
                    collector.unverified("source", package);
                    continue;
                }
                Some(_) => collector.unverified("custom-registry", package),
                None => {}
            }
            let version = entry.get("version").and_then(toml::Value::as_str);
            collector.push("pypi", package, version);
        }
    }
    Ok(collector.finish())
}

fn composer_platform(package: &str) -> bool {
    let lower = package.to_ascii_lowercase();
    !lower.contains('/')
        && (matches!(
            lower.as_str(),
            "php" | "composer-plugin-api" | "composer-runtime-api" | "composer"
        ) || lower.starts_with("php-")
            || lower.starts_with("ext-")
            || lower.starts_with("lib-"))
}

fn parse_composer_json(
    content: &str,
    max_packages: usize,
    by_name: bool,
) -> Result<ParsedManifest, String> {
    let doc: Entries<Entries<Value>> =
        serde_json::from_str(content).map_err(|e| format!("invalid composer.json: {e}"))?;
    let mut collector = TargetCollector::new(max_packages);
    for section in ["require", "require-dev"] {
        if let Some(deps) = doc.get(section) {
            for (package, spec) in deps.iter(by_name) {
                if composer_platform(package) {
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
                if let Some(package) = entry.get("name").and_then(Value::as_str)
                    && !composer_platform(package)
                {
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
    let version = version
        .split_once('-')
        .filter(|(_, suffix)| {
            [
                "x86",
                "x64",
                "arm",
                "aarch",
                "universal",
                "java",
                "mingw",
                "mswin",
                "powerpc",
                "ppc",
                "riscv",
                "s390",
                "sparc",
                "wasm",
                "linux",
                "darwin",
                "ruby",
            ]
            .iter()
            .any(|prefix| suffix.starts_with(prefix))
        })
        .map_or(version, |(base, _)| base);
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

fn literal_version(spec: &str) -> Option<&str> {
    let spec = spec.trim();
    (!spec.is_empty()
        && spec
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        && !matches!(spec, "LATEST" | "RELEASE" | "any"))
    .then_some(spec)
}

fn parse_cabal(content: &str, freeze: bool, limit: usize) -> ParsedManifest {
    let mut out = TargetCollector::new(limit);
    let field = if freeze {
        "constraints"
    } else {
        "build-depends"
    };
    let mut indent = None;
    for raw in content.lines() {
        let line = raw.split("--").next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let deps = if let Some((key, rest)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case(field)
        {
            indent = Some(leading_spaces(raw));
            rest
        } else if indent.is_some_and(|n| leading_spaces(raw) > n || line.starts_with(',')) {
            line
        } else {
            indent = None;
            continue;
        };
        for dep in deps.split(',') {
            let dep = dep.trim();
            let dep = dep.strip_prefix("any.").unwrap_or(dep);
            let end = dep
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .unwrap_or(dep.len());
            let (package, spec) = dep.split_at(end);
            let spec = spec.trim();
            let version = spec.strip_prefix("==").and_then(literal_version);
            if package.is_empty() || (freeze && version.is_none()) || spec.starts_with('.') {
                continue;
            }
            out.push("hackage", package, version);
        }
    }
    out.finish()
}

fn parse_pom(content: &str, limit: usize) -> ParsedManifest {
    let mut out = TargetCollector::new(limit);
    let comments = Regex::new(r"(?s)<!--.*?-->").unwrap();
    let xml = comments.replace_all(content, "");
    let dependencies = Regex::new(r"(?s)<dependency\s*>(.*?)</dependency\s*>").unwrap();
    let fields =
        Regex::new(r"<(groupId|artifactId|version)\s*>([^<]*)</(?:groupId|artifactId|version)\s*>")
            .unwrap();
    for dep in dependencies.captures_iter(&xml) {
        let body = dep
            .get(1)
            .unwrap()
            .as_str()
            .split("<exclusions")
            .next()
            .unwrap_or_default();
        let (mut group, mut artifact, mut version) = (None, None, None);
        for field in fields.captures_iter(body) {
            let value = literal_version(field.get(2).unwrap().as_str());
            match &field[1] {
                "groupId" => group = value,
                "artifactId" => artifact = value,
                "version" => version = value,
                _ => {}
            }
        }
        if let (Some(g), Some(a)) = (group, artifact) {
            out.push("maven", &format!("{g}:{a}"), version);
        }
    }
    out.finish()
}

fn parse_mix(content: &str, lock: bool, limit: usize) -> ParsedManifest {
    let mut out = TargetCollector::new(limit);
    let comments = Regex::new(r"(?m)#.*$").unwrap();
    let content = comments.replace_all(content, "");
    if lock {
        let entries = Regex::new(r#"\{\s*:hex\s*,\s*:?"?([\w-]+)"?\s*,\s*"([^"]+)""#).unwrap();
        for entry in entries.captures_iter(&content) {
            out.push("hex", &entry[1], Some(&entry[2]));
        }
    } else {
        let entries = Regex::new(r#"\{\s*:([\w-]+)\s*,\s*"([^"]+)"([^{}]*)\}"#).unwrap();
        let external =
            Regex::new(r"\b(?:git|github|path|in_umbrella|gitlab|bitbucket)\s*:").unwrap();
        let alias = Regex::new(r"\bhex\s*:\s*:([\w-]+)").unwrap();
        for entry in entries.captures_iter(&content) {
            if external.is_match(&entry[3]) {
                continue;
            }
            let alias = alias.captures(&entry[3]);
            let package = alias.as_ref().map_or(&entry[1], |a| &a[1]);
            let spec = entry[2].trim_start_matches("==").trim();
            out.push("hex", package, exact_semver(spec).as_deref());
        }
    }
    out.finish()
}

fn parse_pubspec(content: &str, lock: bool, limit: usize) -> ParsedManifest {
    let mut out = TargetCollector::new(limit);
    let mut section = false;
    let mut indent = None;
    let mut current = None;
    let mut version = None;
    let mut external = false;
    for raw in content.lines().chain(["end:"]) {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let depth = leading_spaces(raw);
        if depth == 0 || Some(depth) == indent {
            if let Some(package) = current.take()
                && !external
            {
                out.push("pub", package, version.as_deref());
            }
            version = None;
            external = false;
        }
        if depth == 0 {
            section = if lock {
                line == "packages:"
            } else {
                matches!(line, "dependencies:" | "dev_dependencies:")
            };
            indent = None;
            continue;
        }
        if !section {
            continue;
        }
        let Some((key, spec)) = line.split_once(':') else {
            continue;
        };
        let key = unquote(key);
        let spec = unquote(spec);
        if depth == *indent.get_or_insert(depth) {
            current = Some(key);
            version = exact_semver(spec);
            external = ["sdk:", "path:", "git:"].iter().any(|p| spec.contains(p));
        } else {
            match key {
                "version" => version = exact_semver(spec),
                "sdk" | "path" | "git" => external = true,
                "source" if lock => external = spec != "hosted",
                _ => {}
            }
        }
    }
    out.finish()
}

fn parse_vcpkg(content: &str, limit: usize) -> Result<ParsedManifest, String> {
    let doc: Value =
        serde_json::from_str(content).map_err(|e| format!("invalid vcpkg.json: {e}"))?;
    let mut out = TargetCollector::new(limit);
    let pins: std::collections::BTreeMap<_, _> = doc
        .get("overrides")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let name = row.get("name")?.as_str()?;
            let version = [
                "version",
                "version-semver",
                "version-string",
                "version-date",
            ]
            .iter()
            .find_map(|key| row.get(key)?.as_str())?;
            Some((name, version))
        })
        .collect();
    let features = doc
        .get("features")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values());
    for section in std::iter::once(&doc).chain(features) {
        for dep in section
            .get("dependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = dep.as_str().or_else(|| dep.get("name")?.as_str()) {
                out.push("vcpkg", name, pins.get(name).copied());
            }
        }
    }
    Ok(out.finish())
}

fn parse_conan(content: &str, limit: usize) -> ParsedManifest {
    let mut out = TargetCollector::new(limit);
    let mut requires = false;
    for raw in content.lines() {
        let line = raw.split(['#', ';']).next().unwrap_or_default().trim();
        if line.starts_with('[') {
            requires = matches!(
                line,
                "[requires]" | "[tool_requires]" | "[build_requires]" | "[test_requires]"
            );
        } else if requires && let Some((name, version)) = line.split_once('/') {
            let version = version.split('@').next().and_then(literal_version);
            out.push("conan", name, version);
        }
    }
    out.finish()
}

fn parse_zig(content: &str, limit: usize) -> ParsedManifest {
    let mut out = TargetCollector::new(limit);
    let url = Regex::new(r#"\.url\s*=\s*"([^"]+)""#).unwrap();
    let comments = Regex::new(r"(?m)^\s*//.*$").unwrap();
    let content = comments.replace_all(content, "");
    for entry in url.captures_iter(&content) {
        let raw = &entry[1];
        let slug = if let Some(rest) = raw.strip_prefix("https://codeload.github.com/") {
            crate::clients::github_repo_slug(&format!("https://github.com/{rest}"))
        } else {
            crate::clients::github_repo_slug(raw)
        };
        if let Some(slug) = slug {
            out.push("github", &slug, None);
        }
    }
    out.finish()
}

fn parse_opam(content: &str, limit: usize) -> ParsedManifest {
    let mut out = TargetCollector::new(limit);
    let comments = Regex::new(r"(?m)#.*$").unwrap();
    let text = comments.replace_all(content, "");
    let depends = Regex::new(r"(?s)\bdepends\s*:\s*\[([^\]]*)\]").unwrap();
    let packages = Regex::new(r#""([a-zA-Z0-9_+.-]+)"\s*(?:\{([^}]*)\})?"#).unwrap();
    let pin = Regex::new(r#"^\s*=\s*"([^"]+)"\s*$"#).unwrap();
    for block in depends.captures_iter(&text) {
        for entry in packages.captures_iter(&block[1]) {
            let version = entry.get(2).and_then(|v| pin.captures(v.as_str()));
            out.push("opam", &entry[1], version.as_ref().map(|v| &v[1]));
        }
    }
    out.finish()
}

pub fn supported_manifest_types() -> &'static [&'static str] {
    &[
        "Cargo.toml",
        "Cargo.lock",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "pyproject.toml",
        "requirements.txt",
        "uv.lock",
        "poetry.lock",
        "composer.json",
        "composer.lock",
        "Gemfile.lock",
        "go.mod",
        "cabal.project.freeze",
        "*.cabal",
        "pom.xml",
        "mix.exs",
        "mix.lock",
        "pubspec.yaml",
        "pubspec.lock",
        "vcpkg.json",
        "conanfile.txt",
        "build.zig.zon",
        "*.opam",
    ]
}

/// Lists JSON manifest dependencies by name; the audit paths keep file order.
pub fn parse_manifest(filename: &str, content: &str) -> Result<Vec<AuditTarget>, String> {
    Ok(parse_sources(filename, content, MAX_AUDIT_PACKAGES, true)?.targets)
}

pub fn parse_manifest_with_limit(
    filename: &str,
    content: &str,
    max_packages: usize,
) -> Result<Vec<AuditTarget>, String> {
    Ok(parse_sources(filename, content, max_packages, false)?.targets)
}

/// Parses a manifest for auditing, appending `unverified-source` markers to the
/// targets so that skipped dependencies cannot read as a clean pass.
pub fn parse_manifest_counted(
    filename: &str,
    content: &str,
    max_packages: usize,
) -> Result<ParsedManifest, String> {
    let mut parsed = parse_sources(filename, content, max_packages, false)?;
    for label in &parsed.unverified_sources {
        if parsed.targets.len() >= max_packages {
            parsed.truncated_count += 1;
            continue;
        }
        parsed.targets.push(AuditTarget {
            ecosystem: UNVERIFIED_SOURCE_ECOSYSTEM.to_owned(),
            package: label.clone(),
            version: None,
        });
    }
    Ok(parsed)
}

fn parse_sources(
    filename: &str,
    content: &str,
    max_packages: usize,
    by_name: bool,
) -> Result<ParsedManifest, String> {
    let name = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .to_ascii_lowercase();
    match name.as_str() {
        "cargo.toml" => parse_cargo(content, max_packages),
        "cargo.lock" => parse_cargo_lock(content, max_packages),
        "package.json" => parse_package_json(content, max_packages, by_name),
        "package-lock.json" => parse_package_lock(content, max_packages),
        "pnpm-lock.yaml" => Ok(parse_pnpm_lock(content, max_packages)),
        "yarn.lock" => Ok(parse_yarn_lock(content, max_packages)),
        "pyproject.toml" => parse_pyproject(content, max_packages),
        "requirements.txt" => Ok(parse_requirements(content, max_packages)),
        "uv.lock" => parse_uv_lock(content, max_packages),
        "poetry.lock" => parse_poetry_lock(content, max_packages),
        "composer.json" => parse_composer_json(content, max_packages, by_name),
        "composer.lock" => parse_composer_lock(content, max_packages),
        "gemfile.lock" => Ok(parse_gemfile_lock(content, max_packages)),
        "go.mod" => Ok(parse_go_mod(content, max_packages)),
        "cabal.project.freeze" => Ok(parse_cabal(content, true, max_packages)),
        _ if name.ends_with(".cabal") => Ok(parse_cabal(content, false, max_packages)),
        "pom.xml" => Ok(parse_pom(content, max_packages)),
        "mix.exs" | "mix.lock" => Ok(parse_mix(content, name == "mix.lock", max_packages)),
        "pubspec.yaml" | "pubspec.lock" => {
            Ok(parse_pubspec(content, name == "pubspec.lock", max_packages))
        }
        "vcpkg.json" => parse_vcpkg(content, max_packages),
        "conanfile.txt" => Ok(parse_conan(content, max_packages)),
        "build.zig.zon" => Ok(parse_zig(content, max_packages)),
        _ if name.ends_with(".opam") => Ok(parse_opam(content, max_packages)),
        _ => Err(format!(
            "unsupported manifest type: {filename} (expected {})",
            supported_manifest_types().join(", ")
        )),
    }
}

fn markdown_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

pub fn render_audit_markdown(report: &AuditReport) -> String {
    let (warned, failed) = report.effective_counts();
    let results = report.presented();
    let mut out = format!(
        "# Dependency audit: {}\n\n{} packages: {} passed, {} warned, {} failed\n\n",
        markdown_cell(&report.source),
        report.total,
        report.passed,
        warned,
        failed
    );
    if report.truncated_count > 0 {
        let _ = writeln!(
            out,
            "Note: {} additional dependencies omitted due to limit\n",
            report.truncated_count
        );
    }
    out.push_str("| Status | Ecosystem | Package | Risk flags |\n|---|---|---|---|\n");
    for result in &results {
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
    let uri = crate::skill_scan::artifact_uri(&report.source);
    let mut rule_ids = BTreeSet::new();
    let presented = report.presented();
    let results: Vec<Value> = presented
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
                        "artifactLocation": {"uri": uri},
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
    let mut notifications = Vec::new();
    if report.truncated_count > 0 {
        notifications.push(json!({
            "level": "warning",
            "message": {"text": format!(
                "{} additional dependencies omitted due to limit",
                report.truncated_count
            )}
        }));
    }
    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "invocations": [{
                "executionSuccessful": true,
                "toolExecutionNotifications": notifications
            }],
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
