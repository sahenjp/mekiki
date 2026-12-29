use crate::engine::{CompareItem, CompareResult};
use crate::scoring::effective_license;
use std::fmt::Write as _;
use std::path::Path;

const CSS: &str = r#"
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: #f4f5f7; color: #1f2328; line-height: 1.5; }
.wrap { max-width: 960px; margin: 0 auto; padding: 24px 16px 64px; }
h1 { font-size: 1.55rem; margin: 0 0 4px; }
h2 { font-size: 1.1rem; margin: 0; }
h3 { font-size: .8rem; text-transform: uppercase; letter-spacing: .05em; color: #57606a; margin: 18px 0 8px; }
.sub { color: #57606a; font-size: .9rem; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 999px; background: #eaeef2; color: #1f2328; font-size: .78rem; margin: 2px 4px 2px 0; }
.card { background: #fff; border: 1px solid #d8dee4; border-radius: 12px; padding: 20px; margin-top: 20px; }
.card-head { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.rank { color: #57606a; font-weight: 700; }
a { color: #0969da; text-decoration: none; }
a:hover { text-decoration: underline; }
.score-line { display: flex; align-items: center; gap: 14px; margin: 14px 0 10px; }
.score-num { font-size: 1.7rem; font-weight: 700; min-width: 3.2rem; }
.bar { height: 8px; background: #eaeef2; border-radius: 999px; overflow: hidden; flex: 1; }
.bar.total { max-width: 320px; }
.bar .fill { height: 100%; background: #1f883d; border-radius: 999px; }
.bar.sub .fill { background: #8250df; }
.breakdown { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px 18px; margin: 6px 0 4px; }
.subscore { display: flex; align-items: center; gap: 8px; font-size: .82rem; }
.slabel { color: #57606a; min-width: 5.4rem; }
.sval { font-weight: 600; min-width: 2.2rem; text-align: right; }
.chips { margin-top: 10px; }
.chip { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: .76rem; background: #fff8c5; color: #7d4e00; border: 1px solid #eac54f; margin: 2px 6px 2px 0; }
.chip.bad { background: #ffebe9; color: #a40e26; border-color: #ff8182; }
.meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 8px 16px; margin: 12px 0 0; font-size: .85rem; }
.meta dt { color: #57606a; }
.meta dd { margin: 0; font-weight: 600; word-break: break-word; }
.desc { margin: 12px 0 0; font-size: .9rem; color: #424a53; }
.subsection { margin-top: 6px; }
table.scorecard { border-collapse: collapse; font-size: .82rem; margin-top: 4px; }
table.scorecard th, table.scorecard td { padding: 3px 12px 3px 0; text-align: left; border-bottom: 1px solid #d8dee4; }
table.scorecard th { color: #57606a; font-weight: 600; }
details.readme pre { background: #f6f8fa; border: 1px solid #d8dee4; border-radius: 8px; padding: 12px; overflow: auto; font-size: .8rem; white-space: pre-wrap; word-break: break-word; max-height: 320px; }
details summary { cursor: pointer; color: #0969da; font-size: .9rem; }
.metrics { display: flex; gap: 28px; flex-wrap: wrap; margin: 14px 0 4px; }
.metric .num { font-size: 1.5rem; font-weight: 700; }
.metric .lbl { font-size: .75rem; color: #57606a; text-transform: uppercase; letter-spacing: .05em; }
.warn { background: #fff8c5; border: 1px solid #eac54f; border-radius: 8px; padding: 10px 14px; font-size: .85rem; margin-top: 12px; }
@media (prefers-color-scheme: dark) {
  body { background: #0d1117; color: #e6edf3; }
  .card { background: #161b22; border-color: #30363d; }
  a { color: #4493f8; }
  .sub, .meta dt, .metric .lbl, h3, .slabel, .chip { color: #8b949e; }
  .badge { background: #21262d; color: #e6edf3; }
  .bar { background: #21262d; }
  .chip { background: #2d2306; border-color: #6e5000; }
  .chip.bad { background: #3d1419; border-color: #a40e26; color: #ffb3ba; }
  .desc { color: #b1bac4; }
  table.scorecard th, table.scorecard td { border-color: #30363d; }
  details.readme pre { background: #0d1117; border-color: #30363d; }
  .warn { background: #2d2306; border-color: #6e5000; color: #e6edf3; }
}
"#;

pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn safe_href(url: &str) -> String {
    let u = url.trim();
    let is_http = u
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || u.get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    if is_http {
        escape_html(u)
    } else {
        "#".to_owned()
    }
}

fn esc_opt(value: &Option<String>) -> String {
    value
        .as_deref()
        .map(escape_html)
        .unwrap_or_else(|| "-".to_owned())
}

fn bar(pct: f64, class: &str) -> String {
    let pct = pct.clamp(0.0, 100.0);
    format!("<div class=\"bar {class}\"><div class=\"fill\" style=\"width:{pct:.1}%\"></div></div>")
}

fn sub_score(label: &str, value: f64) -> String {
    format!(
        "<div class=\"subscore\"><span class=\"slabel\">{label}</span>{}<span class=\"sval\">{value:.1}</span></div>",
        bar(value / 5.0 * 100.0, "sub")
    )
}

fn meta_row(label: &str, value: String) -> String {
    format!("<div><dt>{label}</dt><dd>{value}</dd></div>")
}

fn render_item(idx: usize, item: &CompareItem) -> String {
    let s = &item.scored.summary;
    let d = &item.detail;
    let license =
        effective_license(&d.summary, item.registry.as_ref()).or(d.summary.license_name.as_deref());
    let mut h = String::with_capacity(4096);

    h.push_str("<article class=\"card\"><header class=\"card-head\">");
    let _ = write!(
        h,
        "<span class=\"rank\">#{}</span><h2><a href=\"{}\">{}</a></h2>",
        idx + 1,
        safe_href(&s.url),
        escape_html(&s.slug)
    );
    if let Some(lang) = &s.language {
        let _ = write!(h, "<span class=\"badge\">{}</span>", escape_html(lang));
    }
    if let Some(lic) = license {
        let _ = write!(h, "<span class=\"badge\">{}</span>", escape_html(lic));
    }
    if let Some(eco) = &item.ecosystem {
        let _ = write!(h, "<span class=\"badge\">{}</span>", escape_html(eco));
    }
    if item
        .registry
        .as_ref()
        .and_then(|reg| reg.deprecated_or_yanked.as_ref())
        .is_some()
    {
        h.push_str("<span class=\"chip bad\">Deprecated / Yanked</span>");
    }
    h.push_str("</header>");

    let total = item.scored.total_score.clamp(0.0, 100.0);
    let _ = write!(
        h,
        "<div class=\"score-line\"><span class=\"score-num\">{total:.1}</span>{}</div>",
        bar(total, "total")
    );

    let b = &item.scored.breakdown;
    h.push_str("<div class=\"breakdown\">");
    for (label, v) in [
        ("Maintenance", b.maintenance),
        ("Adoption", b.adoption),
        ("Community", b.community),
        ("Readiness", b.readiness),
        ("Fit", b.fit),
    ] {
        h.push_str(&sub_score(label, v));
    }
    h.push_str("</div>");

    if !item.scored.risk_flags.is_empty() {
        h.push_str("<div class=\"chips\">");
        for flag in &item.scored.risk_flags {
            let bad = matches!(
                flag.as_str(),
                "archived" | "high_vuln_count" | "prompt_injection_suspected" | "slopsquat_suspect"
            );
            let class = if bad { "chip bad" } else { "chip" };
            let _ = write!(h, "<span class=\"{class}\">{}</span>", escape_html(flag));
        }
        h.push_str("</div>");
    }

    if let Some(desc) = &s.description {
        let truncated: String = desc.chars().take(400).collect();
        let _ = write!(h, "<p class=\"desc\">{}</p>", escape_html(&truncated));
    }

    h.push_str("<dl class=\"meta\">");
    h.push_str(&meta_row("Stars", s.stars.to_string()));
    h.push_str(&meta_row("Forks", s.forks.to_string()));
    h.push_str(&meta_row("Open issues", s.open_issues.to_string()));
    let count = |v: Option<u64>| v.map_or_else(|| "unknown".to_owned(), |n| n.to_string());
    h.push_str(&meta_row("Closed issues", count(s.closed_issues)));
    h.push_str(&meta_row("Merged PRs", count(s.merged_prs)));
    h.push_str(&meta_row("Latest release", esc_opt(&s.latest_release)));
    h.push_str(&meta_row("License", escape_html(license.unwrap_or("-"))));
    h.push_str(&meta_row("Pushed", esc_opt(&s.pushed_at)));
    if !d.manifests.is_empty() {
        let manifests = d
            .manifests
            .iter()
            .map(|m| escape_html(m))
            .collect::<Vec<_>>()
            .join(", ");
        h.push_str(&meta_row("Manifests", manifests));
    }
    h.push_str("</dl>");

    if let Some(reg) = &item.registry {
        h.push_str("<section class=\"subsection\"><h3>Registry</h3><dl class=\"meta\">");
        h.push_str(&meta_row("Ecosystem", escape_html(&reg.ecosystem)));
        h.push_str(&meta_row("Package", escape_html(&reg.package)));
        h.push_str(&meta_row(
            "Exists",
            if reg.exists {
                "yes".into()
            } else {
                "no".into()
            },
        ));
        h.push_str(&meta_row("Version", esc_opt(&reg.latest_version)));
        if let Some(message) = &reg.deprecated_or_yanked {
            h.push_str(&meta_row("Deprecated / Yanked", escape_html(message)));
        }
        h.push_str(&meta_row(
            "Downloads",
            reg.downloads_total
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into()),
        ));
        h.push_str(&meta_row(
            "Recent downloads",
            reg.downloads_recent
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into()),
        ));
        h.push_str(&meta_row("Registry license", esc_opt(&reg.license)));
        if let Some(repo_url) = &reg.repo_url {
            let _ = write!(
                h,
                "<div><dt>Repo link</dt><dd><a href=\"{}\">{}</a></dd></div>",
                safe_href(repo_url),
                escape_html(repo_url)
            );
        }
        if !reg.install_hooks.is_empty() {
            let hooks = reg
                .install_hooks
                .iter()
                .map(|x| escape_html(x))
                .collect::<Vec<_>>()
                .join(", ");
            h.push_str(&meta_row("Install hooks", hooks));
        }
        h.push_str("</dl></section>");
    }

    if let Some(dep) = &item.deps {
        h.push_str("<section class=\"subsection\"><h3>deps.dev</h3><dl class=\"meta\">");
        h.push_str(&meta_row("Ecosystem", escape_html(&dep.ecosystem)));
        h.push_str(&meta_row(
            "Transitive deps",
            dep.transitive_deps
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into()),
        ));
        h.push_str(&meta_row(
            "OpenSSF Scorecard",
            dep.osc_score
                .map(|s| format!("{s:.1}"))
                .unwrap_or_else(|| "-".into()),
        ));
        let vuln_text = if dep.advisories_checked || dep.vuln_count > 0 {
            dep.vuln_count.to_string()
        } else {
            "-".into()
        };
        h.push_str(&meta_row("Vulnerabilities", vuln_text));
        if !dep.advisory_ids.is_empty() {
            let shown: Vec<String> = dep
                .advisory_ids
                .iter()
                .take(5)
                .map(|a| escape_html(a))
                .collect();
            let mut val = shown.join(", ");
            if dep.advisory_ids.len() > 5 {
                val.push_str(&format!(" (+{} more)", dep.advisory_ids.len() - 5));
            }
            h.push_str(&meta_row("Advisories", val));
        }
        h.push_str("</dl>");
        if !dep.osc_checks.is_empty() {
            h.push_str("<table class=\"scorecard\"><tr><th>Check</th><th>Score</th></tr>");
            for (name, score) in dep.osc_checks.iter().take(12) {
                let _ = write!(
                    h,
                    "<tr><td>{}</td><td>{score:.1}</td></tr>",
                    escape_html(name)
                );
            }
            h.push_str("</table>");
        }
        h.push_str("</section>");
    }

    if let Some(readme) = &d.readme {
        let excerpt: String = readme.chars().take(2000).collect();
        let _ = write!(
            h,
            "<details class=\"readme\"><summary>README</summary><pre>{}</pre></details>",
            escape_html(&excerpt)
        );
    }

    h.push_str("</article>");
    h
}

pub fn render_compare_html(result: &CompareResult) -> String {
    let mut h = String::with_capacity(8192);
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>OSS Compare Report</title>\n<style>");
    h.push_str(CSS);
    h.push_str("</style>\n</head>\n<body>\n<div class=\"wrap\">\n");
    let _ = write!(
        h,
        "<h1>OSS comparison</h1><p class=\"sub\">profile: {} &middot; privacy: {:?}</p>",
        escape_html(&result.profile),
        result.privacy
    );

    let n = result.items.len();
    let avg = if n > 0 {
        result
            .items
            .iter()
            .map(|i| i.scored.total_score)
            .sum::<f64>()
            / n as f64
    } else {
        0.0
    };
    let flagged = result
        .items
        .iter()
        .filter(|i| !i.scored.risk_flags.is_empty())
        .count();
    let _ = write!(
        h,
        "<div class=\"metrics\"><div class=\"metric\"><div class=\"num\">{n}</div><div class=\"lbl\">Repositories</div></div><div class=\"metric\"><div class=\"num\">{avg:.1}</div><div class=\"lbl\">Avg score</div></div><div class=\"metric\"><div class=\"num\">{flagged}</div><div class=\"lbl\">With risk flags</div></div></div>"
    );

    if result.items.is_empty() {
        h.push_str("<p class=\"sub\">No repositories to compare.</p>");
    }
    for (i, item) in result.items.iter().enumerate() {
        h.push_str(&render_item(i, item));
    }

    if !result.warnings.is_empty() {
        h.push_str("<section><h3>Warnings</h3>");
        for w in &result.warnings {
            let _ = write!(h, "<div class=\"warn\">{}</div>", escape_html(w));
        }
        h.push_str("</section>");
    }

    h.push_str("</div>\n</body>\n</html>\n");
    h
}

pub fn write_compare_html(result: &CompareResult, path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, render_compare_html(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::{RepoDetails, RepoSummary, registries::RegistryInfo};
    use crate::config::PrivacyProfile;
    use crate::engine::compare_markdown;
    use crate::scoring::{ScoreBreakdown, ScoredCandidate};

    #[test]
    fn html_and_markdown_use_the_same_license() {
        for (spdx, expected) in [
            (None, "MIT"),
            (Some("NOASSERTION"), "MIT"),
            (Some("BSD-3-Clause"), "BSD-3-Clause"),
        ] {
            let summary = RepoSummary {
                license_spdx: spdx.map(str::to_owned),
                license_name: Some("GitHub license name".into()),
                ..RepoSummary::default()
            };
            let item = CompareItem {
                detail: RepoDetails {
                    summary: summary.clone(),
                    ..RepoDetails::default()
                },
                ecosystem: None,
                package: "example".into(),
                deps: None,
                registry: Some(RegistryInfo {
                    license: Some("MIT".into()),
                    ..RegistryInfo::default()
                }),
                scored: ScoredCandidate {
                    summary,
                    total_score: 0.0,
                    breakdown: ScoreBreakdown::default(),
                    risk_flags: Vec::new(),
                },
            };
            let html = render_item(0, &item);
            assert!(html.contains(&format!("<span class=\"badge\">{expected}</span>")));
            assert!(html.contains(&format!("<dt>License</dt><dd>{expected}</dd>")));
            let markdown = compare_markdown("production_safe", PrivacyProfile::Offline, &[item]);
            assert!(markdown.contains(&format!("| {expected} |")));
        }
    }
}
