//! Consistency checks over the rows of labelled tables.

use crate::forensics::closure::{Reported, scan_closure_claims};
use crate::forensics::stats::LineIndex;
use crate::forensics::{ForensicFinding, ForensicSeverity};
use regex::Regex;
use std::sync::OnceLock;

/// A rectangular table whose merged cells were already repeated.
#[derive(Debug, Default, Clone)]
pub struct Table {
    pub label: String,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

struct TableRegexes {
    ratio: Regex,
    numbers: Regex,
    level: Regex,
    p_header: Regex,
    p_cell: Regex,
    group_n: Regex,
    count_pct: Regex,
}

fn regexes() -> &'static TableRegexes {
    static RE: OnceLock<TableRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let new = |pattern: &str| Regex::new(pattern).expect("valid table regex");
        TableRegexes {
            ratio: new(
                r"(?i:\b(?:odds|hazard|risk|rate)\s+ratios?\b)|\b(?:a?OR|a?HR|a?RR|IRR|[Aa]dj(?:usted)?\.?\s*(?:OR|HR|RR))s?\b",
            ),
            numbers: new(r"[0-9]+(?:\.[0-9]+)?|\.[0-9]+"),
            level: new(r"(?i)([0-9]+(?:\.[0-9]+)?)\s*%\s*(?:ci|confidence\s+intervals?)?"),
            p_header: new(r"(?i)^\s*p[\s-]*(?:values?)?\s*$"),
            p_cell: new(r"^\s*(?i:p\s*)?(<=|>=|=|<|>|\x{2264}|\x{2265})?\s*([0-9]*\.[0-9]+)\s*\*{0,3}\s*$"),
            group_n: new(r"(?i)\bn\s*=\s*([0-9][0-9,]*)"),
            count_pct: new(r"^\s*([0-9][0-9,]*)\s*\(\s*([0-9]+(?:\.[0-9]+)?)\s*%?\s*\)\s*$"),
        }
    })
}

/// Rewrites typographic dashes, spaces, and middle-dot decimals to ASCII.
fn plain(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
            '\u{00B7}' => '.',
            '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' => ' ',
            _ => c,
        })
        .collect()
}

struct Row<'a> {
    table: &'a Table,
    cells: &'a [String],
    index: usize,
    findings: Vec<ForensicFinding>,
    checked: usize,
}

impl Row<'_> {
    fn location(&self) -> String {
        let row: String = self.cells.first().map_or("", String::as_str).into();
        let row = crate::clients::clean(&row, 60).0;
        format!("{} row {} ({row})", self.table.label, self.index + 1)
    }

    fn column(&self, names: &[&str]) -> Option<usize> {
        self.table.headers.iter().position(|header| {
            let header = header.to_lowercase();
            let header = header
                .trim()
                .trim_end_matches("(%)")
                .trim_end_matches(", %")
                .trim_end_matches('%')
                .trim();
            names.contains(&header)
        })
    }

    fn value(&self, names: &[&str]) -> Option<Reported> {
        let cell = self.cells.get(self.column(names)?)?;
        Reported::parse(cell.trim().trim_end_matches('%').trim())
    }

    /// Reads a proportion, accepting percentages marked in the header or cell.
    fn rate(&self, names: &[&str]) -> Option<Reported> {
        let column = self.column(names)?;
        let value = self.value(names)?;
        let marked = self.table.headers[column].contains('%') || self.cells[column].contains('%');
        let factor = if marked || value.value > 1.0 {
            0.01
        } else {
            1.0
        };
        let rate = Reported {
            value: value.value * factor,
            lo: value.lo * factor,
            hi: value.hi * factor,
        };
        (0.0..=1.0)
            .contains(&rate.value)
            .then_some(rate.probability())
    }

    fn report(
        &mut self,
        rule: &str,
        severity: ForensicSeverity,
        detail: String,
        evidence: serde_json::Value,
        remediation: &str,
    ) {
        self.findings.push(ForensicFinding {
            rule_id: rule.to_owned(),
            category: "stats_closure".to_owned(),
            severity,
            location: self.location(),
            detail,
            evidence,
            remediation: remediation.to_owned(),
        });
    }

    /// Rephrases ratio cells as prose so one implementation judges both.
    fn check_ratios(&mut self) {
        let re = regexes();
        let headers = &self.table.headers;
        for (i, header) in headers.iter().enumerate() {
            let lower = header.to_lowercase();
            if lower
                .split(|c: char| !c.is_alphanumeric())
                .any(|word| matches!(word, "log" | "ln" | "beta" | "\u{03b2}"))
            {
                continue;
            }
            let Some(metric) = re.ratio.find(header) else {
                continue;
            };
            let Some(cell) = self.cells.get(i) else {
                continue;
            };
            let numbers = |text: &str| -> Vec<String> {
                let text = re.level.replace_all(text, " ");
                re.numbers
                    .find_iter(&text)
                    .map(|m| m.as_str().to_owned())
                    .collect()
            };
            let is_interval = |h: &str| {
                let h = h.to_lowercase();
                h.contains("ci") || h.contains("confidence")
            };
            let mut values = numbers(cell);
            let mut last = i;
            if values.len() == 1
                && headers.get(i + 1).is_some_and(|h| is_interval(h))
                && let Some(next) = self.cells.get(i + 1)
            {
                values.extend(numbers(next));
                last = i + 1;
            } else if !is_interval(header) && !cell.contains(['(', '[']) {
                continue;
            }
            let mut level = None;
            let mut valid = true;
            for text in headers[i..=last].iter().chain(&self.cells[i..=last]) {
                for c in re.level.captures_iter(text) {
                    let next = c[1].parse::<f64>().ok();
                    if next.and_then(super::closure::critical).is_none()
                        || (level.is_some() && next != level)
                    {
                        valid = false;
                    }
                    level = next;
                }
            }
            for text in &self.cells[i..=last] {
                if text.match_indices('-').any(|(offset, _)| {
                    !text[..offset]
                        .trim_end()
                        .ends_with(|c: char| c.is_ascii_digit())
                }) {
                    valid = false;
                }
            }
            let Some(level) = level.filter(|_| valid) else {
                continue;
            };
            let [point, low, high] = values.as_slice() else {
                continue;
            };
            let p = headers
                .get(last + 1)
                .filter(|h| re.p_header.is_match(h))
                .and_then(|_| re.p_cell.captures(self.cells.get(last + 1)?))
                .map(|c| format!("; p {} {}", c.get(1).map_or("=", |m| m.as_str()), &c[2]))
                .unwrap_or_default();
            let name = metric.as_str().to_lowercase();
            let kind = if name.contains("hazard") || name.contains("hr") {
                "HR"
            } else if name.contains("odds") || name.contains("or") {
                "OR"
            } else {
                "RR"
            };
            let sentence = format!("{kind} {point} ({level}% CI {low} to {high}{p})");
            let (checked, findings) = scan_closure_claims(&sentence, &LineIndex::new(&sentence));
            self.checked += checked;
            let location = self.location();
            self.findings.extend(findings.into_iter().map(|mut f| {
                f.location.clone_from(&location);
                f
            }));
        }
    }

    fn check_diagnostics(&mut self) {
        const SENSITIVITY: &[&str] = &["sensitivity", "sens", "sen", "recall", "tpr"];
        const SPECIFICITY: &[&str] = &["specificity", "spec", "spe", "tnr"];
        const PPV: &[&str] = &["ppv", "positive predictive value", "precision"];
        const NPV: &[&str] = &["npv", "negative predictive value"];
        const ACCURACY: &[&str] = &["accuracy", "acc"];
        let sens = self.rate(SENSITIVITY);
        let spec = self.rate(SPECIFICITY);
        let ppv = self.rate(PPV);
        let npv = self.rate(NPV);
        let accuracy = self.rate(ACCURACY);
        let count = |names: &[&str]| self.value(names).map(|v| v.value);
        if let (Some(tp), Some(fp), Some(tn), Some(fneg)) = (
            count(&["tp", "true positive", "true positives"]),
            count(&["fp", "false positive", "false positives"]),
            count(&["tn", "true negative", "true negatives"]),
            count(&["fn", "false negative", "false negatives"]),
        ) {
            let total = tp + fp + tn + fneg;
            for (name, reported, numerator, denominator) in [
                ("sensitivity", sens, tp, tp + fneg),
                ("specificity", spec, tn, tn + fp),
                ("PPV", ppv, tp, tp + fp),
                ("NPV", npv, tn, tn + fneg),
                ("accuracy", accuracy, tp + tn, total),
            ] {
                let Some(reported) = reported.filter(|_| denominator > 0.0) else {
                    continue;
                };
                self.checked += 1;
                let expected = numerator / denominator;
                if expected < reported.lo || expected > reported.hi {
                    let severity = if (expected - reported.value).abs() > 0.05 {
                        ForensicSeverity::High
                    } else {
                        ForensicSeverity::Low
                    };
                    self.report(
                        "table_confusion_matrix_mismatch",
                        severity,
                        format!(
                            "Reported {name} {:.4} but the listed counts give {expected:.4}.",
                            reported.value
                        ),
                        serde_json::json!({
                            "metric": name, "reported": reported.value, "recomputed": expected,
                            "tp": tp, "fp": fp, "tn": tn, "fn": fneg,
                        }),
                        "Recompute the metric from the confusion matrix.",
                    );
                }
            }
        }
        let (Some(sens), Some(spec)) = (sens, spec) else {
            return;
        };
        if let Some(accuracy) = accuracy {
            self.checked += 1;
            if accuracy.hi < sens.lo.min(spec.lo) || accuracy.lo > sens.hi.max(spec.hi) {
                self.report(
                    "table_accuracy_out_of_range",
                    ForensicSeverity::Medium,
                    format!(
                        "Accuracy {:.3} lies outside sensitivity {:.3} and specificity {:.3}, although it is their weighted mean.",
                        accuracy.value, sens.value, spec.value
                    ),
                    serde_json::json!({
                        "accuracy": accuracy.value,
                        "sensitivity": sens.value,
                        "specificity": spec.value,
                    }),
                    "Confirm that all three metrics use the same threshold and sample.",
                );
            }
        }
        if let Some(youden) = self.rate(&["youden", "youden index", "youden's index", "youden's j"])
        {
            self.checked += 1;
            if youden.hi < sens.lo + spec.lo - 1.0 || youden.lo > sens.hi + spec.hi - 1.0 {
                self.report(
                    "table_youden_mismatch",
                    ForensicSeverity::Low,
                    format!(
                        "Youden index {:.3} differs from sensitivity + specificity - 1 = {:.3}.",
                        youden.value,
                        sens.value + spec.value - 1.0
                    ),
                    serde_json::json!({
                        "youden": youden.value,
                        "sensitivity": sens.value,
                        "specificity": spec.value,
                    }),
                    "Recompute the Youden index at the reported threshold.",
                );
            }
        }
        if let (Some(ppv), Some(npv)) = (ppv, npv)
            && [sens, spec, ppv, npv]
                .iter()
                .all(|v| v.lo > 0.0 && v.hi < 1.0)
        {
            self.checked += 1;
            // PPV and NPV each determine the prevalence odds of the same sample.
            let from_ppv = |p: f64, se: f64, sp: f64| p / (1.0 - p) * (1.0 - sp) / se;
            let from_npv = |n: f64, se: f64, sp: f64| (1.0 - n) / n * sp / (1.0 - se);
            let ppv_range = (
                from_ppv(ppv.lo, sens.hi, spec.hi),
                from_ppv(ppv.hi, sens.lo, spec.lo),
            );
            let npv_range = (
                from_npv(npv.hi, sens.lo, spec.lo),
                from_npv(npv.lo, sens.hi, spec.hi),
            );
            if ppv_range.0 > npv_range.1 || npv_range.0 > ppv_range.1 {
                let prevalence = |odds: f64| odds / (1.0 + odds);
                let a = prevalence(from_ppv(ppv.value, sens.value, spec.value));
                let b = prevalence(from_npv(npv.value, sens.value, spec.value));
                self.report(
                    "table_prevalence_contradiction",
                    if (a - b).abs() > 0.05 {
                        ForensicSeverity::High
                    } else {
                        ForensicSeverity::Low
                    },
                    format!("PPV implies a prevalence of {a:.3} but NPV implies {b:.3}."),
                    serde_json::json!({
                        "sensitivity": sens.value, "specificity": spec.value,
                        "ppv": ppv.value, "npv": npv.value,
                        "prevalence_from_ppv": a, "prevalence_from_npv": b,
                    }),
                    "Confirm that all four metrics describe the same sample and threshold.",
                );
            }
        }
    }

    /// Checks that a standard deviation fits between the reported extremes.
    fn check_spread(&mut self) {
        let (Some(mean), Some(sd), Some(min), Some(max)) = (
            self.value(&["mean"]),
            self.value(&["sd", "std", "standard deviation"]),
            self.value(&["min", "minimum"]),
            self.value(&["max", "maximum"]),
        ) else {
            return;
        };
        self.checked += 1;
        let n = self
            .value(&["n", "sample size"])
            .map_or(2.0, |n| n.value.max(2.0));
        let sd = sd.non_negative();
        let middle = (min.value / 2.0 + max.value / 2.0)
            .max(mean.lo)
            .min(mean.hi);
        let variance = (max.hi - middle) * (middle - min.lo) * n / (n - 1.0);
        let limit = variance.max(0.0).sqrt();
        let outside = mean.hi < min.lo || mean.lo > max.hi;
        if outside || sd.lo > limit {
            self.report(
                "table_spread_impossible",
                ForensicSeverity::Medium,
                format!(
                    "Mean {} with SD {} cannot occur between {} and {} (largest possible SD {limit:.3}).",
                    mean.value, sd.value, min.value, max.value
                ),
                serde_json::json!({
                    "mean": mean.value, "sd": sd.value, "min": min.value,
                    "max": max.value, "n": n, "max_sd": limit,
                }),
                "Check whether the row mixes groups or reports a standard error.",
            );
        }
    }

    /// Checks `count (percent)` cells against the group size in the header.
    fn check_counts(&mut self) {
        let re = regexes();
        let integer = |s: &str| s.replace(',', "").parse::<f64>().ok();
        let row_label = self.cells.first().cloned().unwrap_or_default();
        for i in 1..self.cells.len().min(self.table.headers.len()) {
            let header = &self.table.headers[i];
            let cell = &self.cells[i];
            if !(cell.contains('%') || row_label.contains('%') || header.contains('%')) {
                continue;
            }
            let Some(n) = re.group_n.captures(header).and_then(|c| integer(&c[1])) else {
                continue;
            };
            let Some(caps) = re.count_pct.captures(cell) else {
                continue;
            };
            let (Some(k), Some(pct)) = (integer(&caps[1]), Reported::parse(&caps[2])) else {
                continue;
            };
            if !n.is_finite() || n <= 0.0 || k > n || pct.value > 100.0 {
                self.report(
                    "table_percentage_invalid",
                    ForensicSeverity::Medium,
                    format!("Count {k} ({}%) is invalid for group size {n}.", pct.value),
                    serde_json::json!({"count":k,"reported_pct":pct.value,"group_n":n}),
                    "Verify the group size and percentage domain.",
                );
                continue;
            }

            self.checked += 1;
            // Missing data only shrinks the denominator, so a lower percentage
            // than k/n would need more participants than the group has.
            if pct.hi < 100.0 * k / n {
                self.report(
                    "table_percentage_exceeds_group",
                    ForensicSeverity::Low,
                    format!(
                        "{k} ({}%) would need a denominator of {:.0}, but the group has {n}.",
                        pct.value,
                        100.0 * k / pct.value.max(1e-9)
                    ),
                    serde_json::json!({
                        "count": k, "reported_pct": pct.value, "group_n": n,
                        "expected_pct": 100.0 * k / n,
                    }),
                    "Check the count, the percentage, and whether percentages are row-wise.",
                );
            }
        }
    }
}

/// Runs every row check and returns how many claims were recomputed.
pub fn scan_table(table: &Table) -> (usize, Vec<ForensicFinding>) {
    let table = Table {
        label: table.label.clone(),
        headers: table.headers.iter().map(|h| plain(h)).collect(),
        rows: table
            .rows
            .iter()
            .map(|r| r.iter().map(|c| plain(c)).collect())
            .collect(),
    };
    let mut checked = 0;
    let mut findings = Vec::new();
    for (index, cells) in table.rows.iter().enumerate() {
        let mut row = Row {
            table: &table,
            cells,
            index,
            findings: Vec::new(),
            checked: 0,
        };
        row.check_ratios();
        row.check_diagnostics();
        row.check_spread();
        row.check_counts();
        checked += row.checked;
        findings.append(&mut row.findings);
    }
    // Row-wise percentages contradict every group size, so one table repeats it.
    let repeated = |f: &ForensicFinding| f.rule_id == "table_percentage_exceeds_group";
    let count = findings.iter().filter(|f| repeated(f)).count();
    if count > 3 {
        let mut seen = false;
        findings.retain_mut(|f| {
            if !repeated(f) {
                return true;
            }
            if seen {
                return false;
            }
            seen = true;
            f.detail = format!(
                "{count} percentage discrepancies. First example: {}",
                f.detail
            );
            f.evidence["discrepancies"] = count.into();
            true
        });
    }
    (checked, findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ratio_domains_and_count_summary() {
        for header in [
            "ln HR (95% CI)",
            "log HR (95% CI)",
            "Beta HR (95% CI)",
            "HR (93% CI)",
        ] {
            assert_eq!(scan(header, "0.69 (1.10 to 1.29)").0, 0);
        }
        assert_eq!(scan("HR (95% CI)", "-0.69 (-1.10 to -0.29)").0, 0);
        for level in [90, 99] {
            let t = Table {
                headers: vec![format!("HR ({level}% CI)")],
                rows: vec![vec!["0.69 (1.10 to 1.29)".into()]],
                ..Default::default()
            };
            assert_eq!(
                scan_table(&t).1[0].evidence["confidence_percent"].as_f64(),
                Some(level as f64)
            );
        }
        let invalid = scan("Trait|Cases (n=20)", "A|21 (105%)");
        assert_eq!(invalid.0, 0);
        assert_eq!(invalid.1, ["table_percentage_invalid"]);
        let t = Table {
            headers: vec!["Trait".into(), "Cases (n=20)".into()],
            rows: vec![vec!["A".into(), "12 (40%)".into()]; 5],
            ..Default::default()
        };
        assert_eq!(scan_table(&t).1[0].evidence["discrepancies"], 5);
    }

    fn scan(headers: &str, row: &str) -> (usize, Vec<String>) {
        let split = |s: &str| s.split('|').map(str::to_owned).collect::<Vec<_>>();
        let table = Table {
            label: "Table 1".into(),
            headers: split(headers),
            rows: vec![split(row)],
        };
        let (checked, findings) = scan_table(&table);
        (checked, findings.into_iter().map(|f| f.rule_id).collect())
    }

    #[test]
    fn detects_contradictory_rows() {
        let diagnostics = "Model|Sensitivity (%)|Specificity (%)|PPV (%)|NPV (%)";
        for (headers, row, rule) in [
            (
                "Factor|OR (95% CI)",
                "Age|0.72 (1.20\u{2013}1.80)",
                "stat_ratio_ci_bounds_impossible",
            ),
            (
                "Factor|Hazard ratio|95% CI|P value",
                "Age|1.10|0.80-1.51|<0.001",
                "stat_ratio_ci_p_mismatch",
            ),
            (
                diagnostics,
                "A|80|90|30|82",
                "table_prevalence_contradiction",
            ),
            (
                "Model|TP|FP|TN|FN|Accuracy",
                "A|80|10|90|20|0.95",
                "table_confusion_matrix_mismatch",
            ),
            (
                "Model|Sensitivity|Specificity|Accuracy",
                "A|0.80|0.85|0.93",
                "table_accuracy_out_of_range",
            ),
            (
                "Model|Sensitivity|Specificity|Youden index",
                "A|0.80|0.85|0.75",
                "table_youden_mismatch",
            ),
            (
                "Item|N|Mean|SD|Min|Max",
                "Q1|30|3.0|2.9|1|5",
                "table_spread_impossible",
            ),
            (
                "Trait|Cases (n = 200)",
                "Female, n (%)|120 (45.0)",
                "table_percentage_exceeds_group",
            ),
        ] {
            assert_eq!(scan(headers, row).1, [rule], "{headers} / {row}");
        }
    }

    #[test]
    fn accepts_consistent_rows() {
        for (headers, row, count) in [
            ("Factor|OR (95% CI)|P", "Age|1.31 (1.21-1.42)|<0.001", 1),
            (
                "Factor|HR|95% CI",
                "Age|0\u{b7}75|0\u{b7}60 to 0\u{b7}94",
                1,
            ),
            ("Factor|OR (95% CI)", "Reference|1.00", 0),
            (
                "Model|Sensitivity (%)|Specificity (%)|PPV (%)|NPV (%)",
                "A|80|90|88.9|81.8",
                1,
            ),
            ("Model|TP|FP|TN|FN|Accuracy (%)", "A|80|10|90|20|85.0", 1),
            ("Item|N|Mean|SD|Min|Max", "Q1|30|3.0|1.4|1|5", 1),
            ("Trait|Cases (n = 200)", "Female, n (%)|120 (60.0)", 1),
            // Missing data raises the percentage, which stays plausible.
            ("Trait|Cases (n = 200)", "Smoker, n (%)|60 (32.4)", 1),
            ("Trait|Cases (n = 200)", "Age, mean (SD)|60 (12.4)", 0),
        ] {
            assert_eq!(scan(headers, row), (count, vec![]), "{headers} / {row}");
        }
    }

    #[test]
    fn whole_word_log_scale_exclusion() {
        for header in ["Oncology HR (95% CI)", "HR (95% CI) for illness"] {
            let (checked, findings) = scan(header, "2.50 (3.10 to 4.20)");
            assert_eq!(checked, 1, "{header}");
            assert_eq!(findings, ["stat_ratio_ci_bounds_impossible"], "{header}");
        }
        for header in ["ln HR (95% CI)", "Log odds ratio (95% CI)"] {
            assert_eq!(scan(header, "2.50 (3.10 to 4.20)"), (0, vec![]), "{header}");
        }
    }
}
