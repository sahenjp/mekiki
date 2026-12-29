use crate::clients::{RepoDetails, RepoSummary, depsdev::DepsDevSignal, registries::RegistryInfo};
use crate::config::Policy;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

const MATURE_STABLE_MAX_OPEN_ISSUES: u64 = 500;
const HIGH_VULN_THRESHOLD: usize = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub maintenance: f64,
    pub adoption: f64,
    pub community: f64,
    pub readiness: f64,
    pub fit: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoredCandidate {
    pub summary: RepoSummary,
    pub total_score: f64,
    pub breakdown: ScoreBreakdown,
    pub risk_flags: Vec<String>,
}

const SECONDS_PER_DAY: i64 = 86_400;
const NANOS_PER_SECOND: i128 = 1_000_000_000;

fn leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = (month as i64 + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_ndigits(value: &str, start: usize, len: usize) -> Option<u32> {
    let part = value.get(start..start + len)?;
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

fn parse_date_parts(value: &str) -> Option<(i64, u32, u32)> {
    if value.len() < 10 || value.as_bytes()[4] != b'-' || value.as_bytes()[7] != b'-' {
        return None;
    }
    let year = i64::from(parse_ndigits(value, 0, 4)?);
    let month = parse_ndigits(value, 5, 2)?;
    let day = parse_ndigits(value, 8, 2)?;
    if month == 0 || month > 12 || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

fn parse_rfc3339(value: &str) -> Option<i128> {
    let (year, month, day) = parse_date_parts(value)?;
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || !matches!(bytes[10], b't' | b'T' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let hour = parse_ndigits(value, 11, 2)?;
    let minute = parse_ndigits(value, 14, 2)?;
    let second = parse_ndigits(value, 17, 2)?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let (second, extra_nanos) = if second == 60 {
        (59, 1_000_000_000)
    } else {
        (second, 0)
    };

    let mut pos = 19;
    let mut nanos = extra_nanos;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let fraction_start = pos;
        let mut fraction_nanos = 0_u32;
        let mut fraction_digits = 0_u32;
        while let Some(byte) = bytes.get(pos).copied() {
            if !byte.is_ascii_digit() {
                break;
            }
            if fraction_digits < 9 {
                fraction_nanos = fraction_nanos * 10 + u32::from(byte - b'0');
                fraction_digits += 1;
            }
            pos += 1;
        }
        if pos == fraction_start {
            return None;
        }
        nanos += fraction_nanos * 10_u32.pow(9 - fraction_digits);
    }

    let offset_seconds = match bytes.get(pos).copied() {
        Some(b'Z' | b'z') if pos + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) if pos + 6 == bytes.len() => {
            if bytes[pos + 3] != b':' {
                return None;
            }
            let offset_hour = parse_ndigits(value, pos + 1, 2)?;
            let offset_minute = parse_ndigits(value, pos + 4, 2)?;
            if offset_hour > 23 || offset_minute > 59 {
                return None;
            }
            let magnitude = i64::from(offset_hour) * 3_600 + i64::from(offset_minute) * 60;
            if sign == b'+' { magnitude } else { -magnitude }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let local_seconds = days * SECONDS_PER_DAY
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second);
    let utc_seconds = local_seconds - offset_seconds;
    Some(i128::from(utc_seconds) * NANOS_PER_SECOND + i128::from(nanos))
}

pub(crate) fn parse_timestamp(value: &str) -> Option<i128> {
    let value = value.trim();
    if value.len() == 10 {
        let (year, month, day) = parse_date_parts(value)?;
        return Some(
            i128::from(days_from_civil(year, month, day) * SECONDS_PER_DAY) * NANOS_PER_SECOND,
        );
    }
    parse_rfc3339(value)
}

pub(crate) fn days_old(timestamp: Option<&str>) -> Option<i64> {
    let timestamp = parse_timestamp(timestamp?)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let now_nanos = i128::from(now.as_secs()) * NANOS_PER_SECOND + i128::from(now.subsec_nanos());
    let nanos_per_day = i128::from(SECONDS_PER_DAY) * NANOS_PER_SECOND;
    Some(((now_nanos - timestamp).max(0) / nanos_per_day) as i64)
}

fn tier_score(value: u64, tiers: &[(u64, f64)]) -> f64 {
    tiers
        .iter()
        .find(|(min, _)| value >= *min)
        .map(|(_, s)| *s)
        .unwrap_or(1.0)
}

fn activity_days(summary: &RepoSummary) -> Option<i64> {
    days_old(summary.pushed_at.as_deref())
        .or_else(|| days_old(summary.updated_at.as_deref()))
        .or_else(|| days_old(summary.created_at.as_deref()))
}

fn contains_term(haystack: &str, term: &str) -> bool {
    haystack.match_indices(term).any(|(i, _)| {
        let before = i == 0 || !haystack.as_bytes()[i - 1].is_ascii_alphanumeric();
        let end = i + term.len();
        let after = end >= haystack.len() || !haystack.as_bytes()[end].is_ascii_alphanumeric();
        before && after
    })
}

/// Language named by a short or colloquial alias.
fn language_alias(term: &str) -> Option<&'static str> {
    Some(match term.to_ascii_lowercase().as_str() {
        "golang" => "Go",
        "py" => "Python",
        "ts" => "TypeScript",
        "js" => "JavaScript",
        "rs" => "Rust",
        _ => return None,
    })
}

fn query_language(query: &str) -> Option<&'static str> {
    crate::clients::github::infer_language_hint(query).or_else(|| {
        query
            .split(|c: char| !c.is_alphanumeric())
            .find_map(language_alias)
    })
}

/// `compare` scores each repository against its own slug, not a search query.
fn is_own_slug(query: &str, summary: &RepoSummary) -> bool {
    query.trim().eq_ignore_ascii_case(&summary.slug)
}

fn core_query_terms(query: &str, summary_language: Option<&str>) -> Vec<String> {
    let terms: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2)
        .map(|t| t.to_lowercase())
        .collect();
    let inferred_language = query_language(query);
    let filtered: Vec<String> = terms
        .iter()
        .filter(|t| {
            let name = language_alias(t).unwrap_or(t);
            !crate::clients::github::is_search_filler(t)
                && !summary_language
                    .is_some_and(|lang| crate::clients::github::language_token_eq(name, lang))
                && !inferred_language
                    .is_some_and(|lang| crate::clients::github::language_token_eq(name, lang))
        })
        .cloned()
        .collect();
    if filtered.is_empty() { terms } else { filtered }
}

fn fit_score(summary: &RepoSummary, query: &str) -> f64 {
    let terms = core_query_terms(query, summary.language.as_deref());
    if terms.is_empty() {
        return 2.5;
    }
    let mut primary = format!(
        "{} {}",
        summary.name.to_lowercase(),
        summary.slug.to_lowercase()
    );
    for t in &summary.topics {
        primary.push(' ');
        primary.push_str(&t.to_lowercase());
    }
    let description = summary.description.as_deref().map(str::to_lowercase);
    let credit = terms
        .iter()
        .map(|t| {
            if contains_term(&primary, t) {
                1.0
            } else if description.as_deref().is_some_and(|d| contains_term(d, t)) {
                0.55
            } else {
                0.0
            }
        })
        .sum::<f64>();
    let fit = 5.0 * credit / terms.len() as f64;
    let language_bonus = query_language(query).is_some_and(|hint| {
        summary
            .language
            .as_deref()
            .is_some_and(|lang| crate::clients::github::language_token_eq(lang, hint))
    });
    (fit + if language_bonus { 0.5 } else { 0.0 }).min(5.0)
}

fn maintenance_score(summary: &RepoSummary) -> f64 {
    if summary.archived {
        return 0.0;
    }
    let push = match activity_days(summary) {
        Some(d) if d <= 30 => 5.0,
        Some(d) if d <= 90 => 4.0,
        Some(d) if d <= 180 => 3.5,
        Some(d) if d <= 365 => 2.5,
        Some(_) => 1.5,
        None => 2.0,
    };
    let release = match days_old(summary.latest_release_published_at.as_deref()) {
        Some(d) if d <= 180 => 5.0,
        Some(d) if d <= 365 => 4.0,
        Some(_) => 2.5,
        None => match days_old(summary.created_at.as_deref()) {
            Some(d) if d <= 365 => 3.5,
            _ => 1.5,
        },
    };
    let triage = summary
        .closed_issues
        .zip(summary.merged_prs)
        .map_or(3.0, |(issues, prs)| {
            let closed = issues as f64 + prs as f64;
            let total = closed + summary.open_issues as f64;
            if total == 0.0 {
                3.0
            } else {
                (closed / total * 5.0).clamp(0.5, 5.0)
            }
        });
    (0.5 * push + 0.3 * release + 0.2 * triage).clamp(0.0, 5.0)
}

fn adoption_score(summary: &RepoSummary, registry: Option<&RegistryInfo>) -> f64 {
    let stars = tier_score(
        summary.stars,
        &[
            (100_000, 5.0),
            (20_000, 4.5),
            (5_000, 4.0),
            (1_000, 3.5),
            (100, 3.0),
            (10, 2.0),
        ],
    );
    let forks = tier_score(
        summary.forks,
        &[
            (10_000, 5.0),
            (2_000, 4.5),
            (500, 4.0),
            (100, 3.5),
            (10, 3.0),
            (1, 2.0),
        ],
    );
    let mut score = 0.7 * stars + 0.3 * forks;
    if let Some(total) = registry.and_then(|r| r.downloads_total) {
        score += if total >= 10_000_000 {
            0.5
        } else if total >= 1_000_000 {
            0.3
        } else if total >= 100_000 {
            0.15
        } else {
            0.0
        };
    }
    score.clamp(0.0, 5.0)
}

fn community_score(summary: &RepoSummary, detail: Option<&RepoDetails>) -> f64 {
    let mut score = summary
        .closed_issues
        .zip(summary.merged_prs)
        .map_or(3.0, |(issues, prs)| {
            tier_score(
                summary
                    .open_issues
                    .saturating_add(issues)
                    .saturating_add(prs),
                &[
                    (10_000, 5.0),
                    (1_000, 4.5),
                    (200, 4.0),
                    (50, 3.5),
                    (10, 3.0),
                    (1, 2.0),
                ],
            )
        });
    if summary.topics.len() >= 3 {
        score += 0.25;
    }
    if detail.is_some_and(|d| d.readme.as_ref().is_some_and(|r| !r.is_empty())) {
        score += 0.25;
    }
    score.clamp(0.0, 5.0)
}

fn license_known(spdx: Option<&str>) -> bool {
    spdx.is_some_and(|s| {
        let s = s.trim();
        !s.is_empty() && !s.eq_ignore_ascii_case("NOASSERTION") && !s.eq_ignore_ascii_case("NONE")
    })
}

pub(crate) fn effective_license<'a>(
    summary: &'a RepoSummary,
    registry: Option<&'a RegistryInfo>,
) -> Option<&'a str> {
    if license_known(summary.license_spdx.as_deref()) {
        summary.license_spdx.as_deref()
    } else {
        registry.and_then(|r| r.license.as_deref())
    }
}

pub(crate) fn license_is_copyleft(spdx: &str, copyleft: &[String]) -> bool {
    spdx.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | '/'))
        .filter(|token| !token.is_empty())
        .any(|token| {
            let id = token.to_ascii_lowercase();
            let base = id
                .strip_suffix("-only")
                .or_else(|| id.strip_suffix("-or-later"))
                .or_else(|| id.strip_suffix('+'))
                .unwrap_or(&id);
            copyleft.iter().any(|configured| {
                configured.eq_ignore_ascii_case(&id) || configured.eq_ignore_ascii_case(base)
            })
        })
}

fn readiness_score(
    summary: &RepoSummary,
    detail: Option<&RepoDetails>,
    registry: Option<&RegistryInfo>,
    deps: Option<&DepsDevSignal>,
    copyleft: &[String],
) -> f64 {
    let mut score: f64 = 0.0;
    if let Some(spdx) = effective_license(summary, registry) {
        if license_known(Some(spdx)) && !license_is_copyleft(spdx, copyleft) {
            score += 1.0;
        } else if license_known(Some(spdx)) {
            score += 0.5;
        }
    }
    let has_any_release = summary.latest_release.is_some()
        || registry.and_then(|r| r.latest_version.as_ref()).is_some();
    if has_any_release {
        score += 1.0;
    }
    if detail.is_some_and(|d| !d.manifests.is_empty()) {
        score += 1.0;
    }
    if detail.is_some_and(|d| d.readme.is_some()) {
        score += 0.5;
    }
    if detail.is_some_and(|d| d.install_hook_present)
        || registry.is_some_and(|r| !r.install_hooks.is_empty())
    {
        score -= 1.0;
    }
    if deps.and_then(|d| d.osc_score).is_some_and(|s| s >= 7.0) {
        score += 0.5;
    }
    if deps
        .and_then(|d| d.transitive_deps)
        .is_some_and(|n| n > 150)
    {
        score -= 0.5;
    }
    score.clamp(0.0, 5.0)
}

pub fn score_repo(
    summary: &RepoSummary,
    detail: Option<&RepoDetails>,
    deps: Option<&DepsDevSignal>,
    registry: Option<&RegistryInfo>,
    query: &str,
    profile: &str,
    policy: &Policy,
) -> ScoredCandidate {
    let breakdown = ScoreBreakdown {
        maintenance: maintenance_score(summary),
        adoption: adoption_score(summary, registry),
        community: community_score(summary, detail),
        readiness: readiness_score(summary, detail, registry, deps, &policy.risk.copyleft_spdx),
        fit: fit_score(summary, query),
    };
    let w = policy.weights_for(profile);
    let denom = [w.maintenance, w.adoption, w.community, w.readiness, w.fit]
        .into_iter()
        .map(f64::from)
        .sum::<f64>();
    let weighted = w.maintenance as f64 * breakdown.maintenance
        + w.adoption as f64 * breakdown.adoption
        + w.community as f64 * breakdown.community
        + w.readiness as f64 * breakdown.readiness
        + w.fit as f64 * breakdown.fit;
    let mut total_score = if denom == 0.0 {
        0.0
    } else {
        (weighted / denom * 20.0 * 100.0).round() / 100.0
    };
    let minimal_deps = profile.to_ascii_lowercase().replace('-', "_") == "minimal_deps";
    if minimal_deps
        && let Some(dep_count) = deps.and_then(|d| d.transitive_deps)
        && dep_count > 50
    {
        let penalty = ((dep_count - 50) as f64 * 0.1).min(15.0);
        total_score = (total_score - penalty).max(0.0);
    }
    let core_term_count = core_query_terms(query, summary.language.as_deref()).len();
    if !is_own_slug(query, summary) && core_term_count >= 2 && breakdown.fit < 3.5 {
        let relevance_multiplier = 0.50 + 0.50 * (breakdown.fit / 5.0);
        total_score = (total_score * relevance_multiplier * 100.0).round() / 100.0;
    }

    let age_days = activity_days(summary);
    let is_stale_age = age_days.is_some_and(|d| d > policy.risk.stale_days_warn);
    let mature = !summary.archived
        && summary.stars >= policy.risk.stale_days_mature_override_stars
        && summary.open_issues <= MATURE_STABLE_MAX_OPEN_ISSUES;
    let stale = is_stale_age && !mature;

    let mut risk_flags = Vec::new();
    if summary.archived {
        risk_flags.push("archived".to_owned());
    }
    if summary.is_fork {
        risk_flags.push("fork".to_owned());
    }
    if mature && is_stale_age {
        risk_flags.push("mature_stable".to_owned());
    } else if stale {
        risk_flags.push("stale".to_owned());
    }
    let license = effective_license(summary, registry);
    if license.is_some_and(|s| license_is_copyleft(s, &policy.risk.copyleft_spdx)) {
        risk_flags.push("copyleft_license".to_owned());
    }
    if !license_known(license) {
        risk_flags.push("missing_license".to_owned());
    }
    let has_any_release = summary.latest_release.is_some()
        || registry.and_then(|r| r.latest_version.as_ref()).is_some();
    if !has_any_release {
        risk_flags.push("no_releases".to_owned());
    }
    if deps.is_some_and(|d| d.vuln_count >= HIGH_VULN_THRESHOLD) {
        risk_flags.push("high_vuln_count".to_owned());
    }
    if deps
        .and_then(|d| d.transitive_deps)
        .is_some_and(|n| n > 150)
    {
        risk_flags.push("heavy_dependencies".to_owned());
    }
    if detail.is_some_and(|d| d.install_hook_present)
        || registry.is_some_and(|r| !r.install_hooks.is_empty())
    {
        risk_flags.push("install_hook_present".to_owned());
    }
    if summary.prompt_injection_suspected || detail.is_some_and(|d| d.prompt_injection_suspected) {
        risk_flags.push("prompt_injection_suspected".to_owned());
    }

    ScoredCandidate {
        summary: summary.clone(),
        total_score,
        breakdown,
        risk_flags,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MATURE_STABLE_MAX_OPEN_ISSUES, Policy, RepoSummary, days_old, license_is_copyleft,
        parse_timestamp, score_repo,
    };

    const NANOS_PER_SECOND: i128 = 1_000_000_000;

    fn seconds(value: i64) -> i128 {
        i128::from(value) * NANOS_PER_SECOND
    }

    #[test]
    fn timestamp_parser_handles_dates_offsets_fractions_and_leap_seconds() {
        assert_eq!(parse_timestamp("1970-01-01"), Some(0));
        assert_eq!(parse_timestamp("1970-01-02"), Some(seconds(86_400)));
        assert_eq!(parse_timestamp("1969-12-31"), Some(seconds(-86_400)));
        assert_eq!(parse_timestamp("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_timestamp("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_timestamp("1969-12-31T23:00:00-01:00"), Some(0));
        assert_eq!(parse_timestamp("1970-01-01t00:00:00.000000001z"), Some(1));
        assert_eq!(parse_timestamp("1970-01-01 00:00:00Z"), Some(0));
        assert_eq!(parse_timestamp("1970-01-01T00:00:60Z"), Some(seconds(60)));
        assert_eq!(
            parse_timestamp("1970-01-01T00:00:00.1234567899Z"),
            Some(123_456_789)
        );
    }

    #[test]
    fn timestamp_parser_rejects_invalid_input() {
        for value in [
            "2023-02-29",
            "2024-02-30",
            "1970-01-01T24:00:00Z",
            "1970-01-01T00:60:00Z",
            "1970-01-01T00:00:61Z",
            "1970-01-01T00:00:00.Z",
            "1970-01-01T00:00:00+24:00",
            "1970-01-01T00:00:00+00:60",
            "1970-01-01T00:00:00",
        ] {
            assert_eq!(parse_timestamp(value), None, "{value}");
        }
    }

    #[test]
    fn future_timestamps_have_zero_age() {
        assert_eq!(days_old(Some("9999-01-01T00:00:00Z")), Some(0));
    }

    #[test]
    fn stale_repository_with_many_open_issues_is_not_mature() {
        let policy = Policy::default().unwrap();
        let mut repo = RepoSummary {
            pushed_at: Some("2000-01-01".into()),
            stars: policy.risk.stale_days_mature_override_stars,
            open_issues: MATURE_STABLE_MAX_OPEN_ISSUES + 1,
            ..RepoSummary::default()
        };
        let scored = score_repo(&repo, None, None, None, "repo", "production_safe", &policy);
        assert!(scored.risk_flags.iter().any(|flag| flag == "stale"));
        repo.open_issues -= 1;
        let scored = score_repo(&repo, None, None, None, "repo", "production_safe", &policy);
        assert!(scored.risk_flags.iter().any(|flag| flag == "mature_stable"));
        assert!(!scored.risk_flags.iter().any(|flag| flag == "stale"));
    }

    #[test]
    fn score_is_zero_when_all_weights_are_zero() {
        let mut policy = Policy::default().unwrap();
        policy.scoring.profiles.production_safe = crate::config::ScoreWeights {
            maintenance: 0,
            adoption: 0,
            community: 0,
            readiness: 0,
            fit: 0,
        };
        let scored = score_repo(
            &RepoSummary::default(),
            None,
            None,
            None,
            "repo",
            "production_safe",
            &policy,
        );
        assert_eq!(scored.total_score, 0.0);
    }

    #[test]
    fn copyleft_check_recognizes_identifiers_in_spdx_expressions() {
        let policy = Policy::default().unwrap();
        let copyleft = &policy.risk.copyleft_spdx;
        for expression in [
            "MIT OR GPL-3.0",
            "Apache-2.0 AND LGPL-3.0",
            "(MIT OR gpl-3.0-only WITH Classpath-exception-2.0)",
            "MIT, Apache-2.0/LGPL-2.1+",
            "AGPL-3.0-or-later",
        ] {
            assert!(license_is_copyleft(expression, copyleft), "{expression}");
        }
        for expression in ["MIT OR Apache-2.0", "GPL-3.00", "LicenseRef-GPL-3.0"] {
            assert!(!license_is_copyleft(expression, copyleft), "{expression}");
        }
    }
}
