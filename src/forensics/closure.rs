//! Closure checks between reported estimates, intervals, and derived metrics.

use crate::forensics::stats::{LineIndex, p_value_z, parse_reported_p, rounding_delta};
use crate::forensics::{ForensicFinding, ForensicSeverity};
use regex::{Captures, Regex};
use std::sync::OnceLock;

const POS: &str = r"(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)";

struct ClosureRegexes {
    ratio: Regex,
    auc: Regex,
    heterogeneity: Regex,
    f1: Regex,
    averaged: Regex,
}

fn regexes() -> &'static ClosureRegexes {
    static RE: OnceLock<ClosureRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let ci = format!(
            r"\s*(?:[=:,]|of|was|were)?\s*({POS})\s*[,;(\[]*\s*([0-9]+(?:\.[0-9]+)?)\s*%\s*(?:CI|confidence\s+interval)\s*[,:=]?\s*[(\[]?\s*({POS})\s*(?:-|to|,|;|\x{{2013}}|\x{{2014}}|\x{{2026}}|\x{{2212}})\s*({POS})"
        );
        let ratio = Regex::new(&format!(
            r"(?i)\b((?:odds|hazard|risk|rate)\s+ratios?|(?-i:a?OR|a?HR|a?RR|IRR))\b(?:\s*[(\[](?-i:a?OR|a?HR|a?RR|IRR)[)\]])?{ci}\s*[)\]]*(?:\s*[,;]?\s*p\s*(<=|>=|=|<|>|\x{{2264}}|\x{{2265}})\s*({POS}(?:(?:e|\s*\x{{00D7}}\s*10\s*\^\s*)[+\x{{2212}}-]?[0-9]+\b)?))?"
        ))
        .expect("valid ratio regex");
        let auc = Regex::new(&format!(r"(?i)\b(AUROC|AUC|C-index|C-statistic)\b{ci}"))
            .expect("valid AUC regex");
        let heterogeneity = Regex::new(&format!(
            r"(?i)(?:\bQ|\bchi\s*(?:2|\x{{00B2}}|\^2)|\x{{03C7}}\s*(?:2|\x{{00B2}}|\^2))\s*=\s*({POS})\s*[,;]?\s*\(?\s*df\s*=\s*([0-9]+)([^\n]{{0,40}}?)\bI\s*(?:2|\x{{00B2}}|\^2)\s*=\s*({POS})\s*%"
        ))
        .expect("valid heterogeneity regex");
        let eq = r"\s*(?:=|:|of)?\s*";
        let sep = r"[,;\s]*(?:and\s+)?(?:an?\s+)?";
        let f1 = Regex::new(&format!(
            r"(?i)\bprecision{eq}({POS})(\s*%)?{sep}recall{eq}({POS})(\s*%)?{sep}F1(?:[-\s]score)?{eq}({POS})\b(\s*%)?"
        ))
        .expect("valid F1 regex");
        let averaged =
            Regex::new(r"(?i)\b(?:macro|micro|weighted|averaged?)\b|\bmean\s*$").expect("valid averaging regex");
        ClosureRegexes {
            ratio,
            auc,
            heterogeneity,
            f1,
            averaged,
        }
    })
}

/// A reported value and the interval its printed precision allows.
#[derive(Clone, Copy)]
pub(crate) struct Reported {
    pub(crate) value: f64,
    pub(crate) lo: f64,
    pub(crate) hi: f64,
}

impl Reported {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let value: f64 = raw.parse().ok().filter(|v: &f64| v.is_finite())?;
        let half = rounding_delta(raw);
        Some(Self {
            value,
            lo: value - half,
            hi: value + half,
        })
    }

    pub(crate) fn non_negative(self) -> Self {
        Self {
            lo: self.lo.max(0.0),
            hi: self.hi.max(0.0),
            ..self
        }
    }

    pub(crate) fn probability(self) -> Self {
        Self {
            lo: self.lo.clamp(0.0, 1.0),
            hi: self.hi.clamp(0.0, 1.0),
            ..self
        }
    }

    fn capture(caps: &Captures<'_>, index: usize) -> Option<Self> {
        Self::parse(caps.get(index)?.as_str())
    }
}

fn finding(
    rule_id: &str,
    severity: ForensicSeverity,
    line: usize,
    detail: String,
    evidence: serde_json::Value,
    remediation: &str,
) -> ForensicFinding {
    ForensicFinding {
        rule_id: rule_id.to_owned(),
        category: "stats_closure".to_owned(),
        severity,
        location: format!("line {line}"),
        detail,
        evidence,
        remediation: remediation.to_owned(),
    }
}

fn outside_interval(point: Reported, low: Reported, high: Reported) -> bool {
    low.lo > high.hi || point.hi < low.lo || point.lo > high.hi
}

/// Returns the smallest log-scale asymmetry compatible with rounding.
fn log_asymmetry(point: Reported, low: Reported, high: Reported) -> f64 {
    let min = 2.0 * point.lo.ln() - low.hi.ln() - high.hi.ln();
    let max = 2.0 * point.hi.ln() - low.lo.ln() - high.lo.ln();
    if min <= 0.0 && max >= 0.0 {
        0.0
    } else {
        min.abs().min(max.abs())
    }
}

/// Returns the Wald p-value range implied by a ratio and its 95% CI.
pub(super) fn critical(level: f64) -> Option<f64> {
    match level {
        80.0 => Some(1.281_551_565_545),
        90.0 => Some(1.644_853_626_951),
        95.0 => Some(1.959_963_984_540),
        98.0 => Some(2.326_347_874_041),
        99.0 => Some(2.575_829_303_549),
        99.9 => Some(3.290_526_731_492),
        _ => None,
    }
}

fn implied_p_range(z: f64, point: Reported, low: Reported, high: Reported) -> Option<(f64, f64)> {
    let narrow = (high.lo / low.hi).ln();
    let wide = (high.hi / low.lo).ln();
    if !(narrow > 0.0 && wide.is_finite()) {
        return None;
    }
    let (a, b) = (point.lo.ln(), point.hi.ln());
    let near = if a <= 0.0 && b >= 0.0 {
        0.0
    } else {
        a.abs().min(b.abs())
    };
    let far = a.abs().max(b.abs());
    let full_width = 2.0 * z;
    Some((
        p_value_z(far * full_width / narrow)?,
        p_value_z(near * full_width / wide)?,
    ))
}

/// Checks whether a reported p crosses 0.05 and differs at least twofold.
fn p_contradicts(op: &str, p: Reported, implied: (f64, f64)) -> bool {
    let p = if op == "=" {
        p.probability()
    } else {
        Reported {
            lo: p.value,
            hi: p.value,
            ..p
        }
    };
    let too_small = implied.0 > 0.05 && implied.0 > 2.0 * p.hi && p.hi <= 0.051;
    let too_large = implied.1 < 0.05 && 2.0 * implied.1 < p.lo && p.lo >= 0.049;
    match op {
        "=" => too_small || too_large,
        "<" | "<=" | "\u{2264}" => too_small,
        _ => too_large,
    }
}

/// Returns `None` when not applicable, else the finding if one was raised.
type Check = Option<Option<ForensicFinding>>;

fn check_ratio(caps: &Captures<'_>, line: usize) -> Check {
    let metric = caps.get(1)?.as_str();
    let point = Reported::capture(caps, 2)?;
    let level = caps.get(3)?.as_str().parse().ok()?;
    let z = critical(level)?;
    let low = Reported::capture(caps, 4)?.non_negative();
    let high = Reported::capture(caps, 5)?.non_negative();
    let mut evidence = serde_json::json!({
        "metric": metric,
        "confidence_percent": level,
        "point": point.value,
        "ci_low": low.value,
        "ci_high": high.value,
    });
    let shown = format!(
        "{metric} {} ({level}% CI {} to {})",
        point.value, low.value, high.value
    );
    if outside_interval(point, low, high) {
        return Some(Some(finding(
            "stat_ratio_ci_bounds_impossible",
            ForensicSeverity::High,
            line,
            format!("{shown}: the estimate cannot lie outside its own interval."),
            evidence,
            "Verify the estimate and interval limits against the model output.",
        )));
    }
    // A bound printed as 0.00 is a rounded small value and has no usable log.
    if low.lo <= 0.0 || point.lo <= 0.0 {
        return Some(None);
    }
    let log_width = (high.value / low.value).ln();
    let asymmetry = log_asymmetry(point, low, high);
    if log_width > 0.1 && asymmetry > 0.25 * log_width {
        evidence["log_asymmetry"] = asymmetry.into();
        evidence["log_width"] = log_width.into();
        return Some(Some(finding(
            "stat_ratio_ci_asymmetry",
            ForensicSeverity::Medium,
            line,
            format!("{shown} is strongly asymmetric on the log scale."),
            evidence,
            "Check for transcription errors; exact, bootstrap, and Bayesian intervals can be asymmetric.",
        )));
    }
    if let (Some(op), Some(p_match)) = (caps.get(6), caps.get(7))
        && let Some((value, half)) = parse_reported_p(p_match.as_str())
        && let Some(implied) = implied_p_range(z, point, low, high)
        && p_contradicts(
            op.as_str(),
            Reported {
                value,
                lo: value - half,
                hi: value + half,
            },
            implied,
        )
    {
        evidence["reported_p"] = format!("{}{}", op.as_str(), value).into();
        evidence["implied_p_min"] = implied.0.into();
        evidence["implied_p_max"] = implied.1.into();
        return Some(Some(finding(
            "stat_ratio_ci_p_mismatch",
            ForensicSeverity::Medium,
            line,
            format!(
                "{shown} implies a Wald p between {:.4} and {:.4}, contradicting the reported p{}{}.",
                implied.0,
                implied.1,
                op.as_str(),
                value
            ),
            evidence,
            "Confirm which test produced the p-value; log-rank and Wald tests can differ near the threshold.",
        )));
    }
    Some(None)
}

fn check_auc(caps: &Captures<'_>, line: usize) -> Check {
    let metric = caps.get(1)?.as_str();
    let point = Reported::capture(caps, 2)?.probability();
    let level = caps.get(3)?.as_str().parse().ok()?;
    critical(level)?;
    let low = Reported::capture(caps, 4)?.non_negative();
    let high = Reported::capture(caps, 5)?.non_negative();
    if point.value > 1.0 {
        return None;
    }
    let outside = outside_interval(point, low, high);
    if !outside && high.lo <= 1.0 {
        return Some(None);
    }
    let (severity, reason) = if outside {
        (
            ForensicSeverity::High,
            "the estimate lies outside its own interval",
        )
    } else {
        (
            ForensicSeverity::Medium,
            "the upper limit exceeds the maximum possible value of 1",
        )
    };
    Some(Some(finding(
        "stat_auc_ci_bounds_impossible",
        severity,
        line,
        format!(
            "{metric} {} ({level}% CI {} to {}): {reason}.",
            point.value, low.value, high.value
        ),
        serde_json::json!({
            "metric": metric,
        "confidence_percent": level,
            "point": point.value,
            "ci_low": low.value,
            "ci_high": high.value,
        }),
        "Recompute the interval with a bounded method such as DeLong on the logit scale.",
    )))
}

fn check_heterogeneity(caps: &Captures<'_>, line: usize) -> Check {
    // A second df in the gap means the I2 belongs to a different test.
    if caps.get(3)?.as_str().to_ascii_lowercase().contains("df") {
        return None;
    }
    let q = Reported::capture(caps, 1)?;
    let df: f64 = caps.get(2)?.as_str().parse().ok()?;
    let reported = Reported::capture(caps, 4)?;
    if df <= 0.0 {
        return None;
    }
    let i2 = |q: f64| {
        if q <= 0.0 {
            0.0
        } else {
            (100.0 * (q - df) / q).max(0.0)
        }
    };
    let (min, max) = (i2(q.lo), i2(q.hi));
    if reported.hi >= min && reported.lo <= max {
        return Some(None);
    }
    Some(Some(finding(
        "stat_i2_closure_mismatch",
        ForensicSeverity::Medium,
        line,
        format!(
            "Reported I2 = {}% but Q = {} with df = {df} gives {:.1}%.",
            reported.value,
            q.value,
            i2(q.value)
        ),
        serde_json::json!({
            "q": q.value,
            "df": df,
            "reported_i2": reported.value,
            "recomputed_i2_min": min,
            "recomputed_i2_max": max,
        }),
        "Recompute I2 as (Q - df) / Q; tau2-based estimators such as REML can differ.",
    )))
}

fn check_f1(caps: &Captures<'_>, line: usize) -> Check {
    let rate = |i| {
        let mut v = Reported::capture(caps, i)?;
        if caps.get(i + 1).is_some() || v.value > 1.0 {
            v.value /= 100.0;
            v.lo /= 100.0;
            v.hi /= 100.0;
        }
        (v.value <= 1.0).then_some(v.probability())
    };
    let (p, r, f) = (rate(1)?, rate(3)?, rate(5)?);
    let harmonic = |p: f64, r: f64| {
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    };
    let (min, max) = (harmonic(p.lo, r.lo), harmonic(p.hi, r.hi));
    if !min.is_finite() || (f.hi >= min && f.lo <= max) {
        return Some(None);
    }
    Some(Some(finding(
        "stat_f1_closure_mismatch",
        ForensicSeverity::Medium,
        line,
        format!(
            "Reported F1 = {} but precision {} and recall {} give {:.4}.",
            f.value,
            p.value,
            r.value,
            harmonic(p.value, r.value)
        ),
        serde_json::json!({
            "precision": p.value,
            "recall": r.value,
            "reported_f1": f.value,
            "recomputed_f1_min": min,
            "recomputed_f1_max": max,
        }),
        "Recompute F1, or state the averaging scheme if the metrics are macro-averaged.",
    )))
}

/// Checks intervals, p-values, I2, and F1 for mutual consistency.
pub(crate) fn scan_closure_claims(text: &str, lines: &LineIndex) -> (usize, Vec<ForensicFinding>) {
    let re = regexes();
    let mut checked = 0;
    let mut findings = Vec::new();
    let mut collect = |result: Check| {
        if let Some(found) = result {
            checked += 1;
            findings.extend(found);
        }
    };
    let start = |caps: &Captures<'_>| caps.get(0).map_or(0, |m| m.start());
    let line = |caps: &Captures<'_>| lines.line(start(caps));
    for caps in re.ratio.captures_iter(text) {
        collect(check_ratio(&caps, line(&caps)));
    }
    for caps in re.auc.captures_iter(text) {
        collect(check_auc(&caps, line(&caps)));
    }
    for caps in re.heterogeneity.captures_iter(text) {
        collect(check_heterogeneity(&caps, line(&caps)));
    }
    for caps in re.f1.captures_iter(text) {
        // Averaged metrics are not bound by the harmonic-mean identity.
        let before = &text[..start(&caps)];
        let after = &text[caps[0].len() + start(&caps)..];
        let boundary = |c: &char| !matches!(c, '.' | ';' | '!' | '?' | '\n');
        let left: Vec<_> = before.chars().rev().take(48).take_while(boundary).collect();
        let left: String = left.into_iter().rev().collect();
        let right: String = after.chars().take(48).take_while(boundary).collect();
        if !re.averaged.is_match(&left) && !re.averaged.is_match(&right) {
            collect(check_f1(&caps, line(&caps)));
        }
    }
    (checked, findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn respects_local_averaging_units_and_bound_precision() {
        let scan = |text: &str| scan_closure_claims(text, &LineIndex::new(text));
        for text in [
            "precision 100%, recall 80%, F1 88.9%",
            "precision 0.50%, recall 0.50%, F1 0.50%",
        ] {
            assert_eq!(scan(text), (1, vec![]));
        }
        for text in [
            "micro precision 100%, recall 80%, F1 10%",
            "precision 0.50%, recall 0.50%, F1 0.50 (weighted)",
        ] {
            assert_eq!(scan(text).0, 0);
        }
        for text in [
            "mean weight. precision 0.50%, recall 0.50%, F1 0.50",
            "Q=10.000, df=5, I2=50.20%",
            "OR 1.10 (95% CI 0.80-1.51), p < .05",
            "OR 1.10 (95% CI 0.80-1.51), p < .050",
        ] {
            assert_eq!(scan(text).1.len(), 1, "{text}");
        }
    }

    #[test]
    fn detects_each_inconsistent_claim() {
        for (text, rule) in [
            (
                "OR = 2.50 (95% CI 3.10-4.20)",
                "stat_ratio_ci_bounds_impossible",
            ),
            (
                "hazard ratio, 1.80 (95% CI, 1.75 to 4.50)",
                "stat_ratio_ci_asymmetry",
            ),
            (
                "HR 0.75 (95% CI 0.60\u{2013}0.94; P = 0.40)",
                "stat_ratio_ci_p_mismatch",
            ),
            (
                "aOR 1.10 (95% CI 0.80-1.51), p < 0.001",
                "stat_ratio_ci_p_mismatch",
            ),
            (
                "AUROC = 0.92 (95% CI 0.95-0.98)",
                "stat_auc_ci_bounds_impossible",
            ),
            (
                "AUC 0.97 (95% CI 0.90-1.04)",
                "stat_auc_ci_bounds_impossible",
            ),
            (
                "Chi\u{b2} = 12.34, df = 5 (P = 0.03); I\u{b2} = 82%",
                "stat_i2_closure_mismatch",
            ),
            (
                "precision of 0.90, recall of 0.60, and an F1-score of 0.85",
                "stat_f1_closure_mismatch",
            ),
        ] {
            let (_, findings) = scan_closure_claims(text, &LineIndex::new(text));
            let ids: Vec<_> = findings.iter().map(|f| f.rule_id.as_str()).collect();
            assert_eq!(ids, [rule], "{text}");
        }
    }

    #[test]
    fn accepts_consistent_and_rounded_claims() {
        for (text, count) in [
            ("HR 0.75 (95% CI 0.60-0.94; p = 0.012)", 1),
            ("OR 0.05 (95% CI 0.00-0.35)", 1),
            ("OR = 1.2 (95% CI 1.21-1.28)", 1),
            ("RR 0.1 (95% CI 0.1-0.2)", 1),
            ("AUC = 0.99 (95% CI 0.98-1.00)", 1),
            ("AUC = 92.1 (95% CI 89.0-95.0)", 0),
            ("AUC 350 (95% CI 300-410)", 0),
            ("Q = 12.34, df = 5; I2 = 59%", 1),
            ("Q = 3.10, df = 5; I2 = 0%", 1),
            ("precision 90.0%, recall 60.0%, F1 72.0%", 1),
            ("macro-averaged precision 0.90, recall 0.60, F1 0.60", 0),
            ("either 3 or 2.5 (95% CI 3.1-4.2)", 0),
            ("OR = 2.00 (95% CI 1.47-2.72), p = 1e-5", 1),
            ("OR = 2.00 (95% CI 1.47-2.72), p = 2.3e-4", 1),
        ] {
            let (checked, findings) = scan_closure_claims(text, &LineIndex::new(text));
            assert!(findings.is_empty(), "{text}: {findings:?}");
            assert_eq!(checked, count, "{text}");
        }

        for bad in [
            "OR = 1.10 (95% CI 0.80-1.51), p = 1e-5",
            "HR 1.10 (95% CI 0.80-1.51), p = 2.3e-4",
        ] {
            let (_, findings) = scan_closure_claims(bad, &LineIndex::new(bad));
            assert_eq!(
                findings
                    .iter()
                    .map(|f| f.rule_id.as_str())
                    .collect::<Vec<_>>(),
                ["stat_ratio_ci_p_mismatch"],
                "{bad}"
            );
        }
    }
}
