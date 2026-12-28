//! Checks printed primers, siRNA duplexes, and control oligos.

use crate::forensics::tables::Table;
use crate::forensics::{ForensicFinding, ForensicSeverity};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, Read};
use std::sync::OnceLock;

const MIN_OLIGO: usize = 16;
const MAX_OLIGO: usize = 60;
const SEED: usize = 16;
const MAX_ROWS: usize = 20_000;
const MAX_CONTEXT: usize = 16 * 1024 * 1024;
const MAX_SEQUENCE: usize = 64 * 1024 * 1024;

struct ReagentRegexes {
    oligo: Regex,
    grouped: Regex,
    primer: Regex,
    duplex: Regex,
    sirna: Regex,
    designed_overlap: Regex,
    control: Regex,
    symbol: Regex,
}

fn regexes() -> &'static ReagentRegexes {
    static RE: OnceLock<ReagentRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let new = |pattern: &str| Regex::new(pattern).expect("valid reagent regex");
        ReagentRegexes {
            oligo: new(r"\b(?:[ACGTU]{16,60}|[acgtu]{16,60})(?:d?T(?:d?T)?)?\b"),
            grouped: new(r"\b(?:[ACGTU]{3,10}[ -]){3,}[ACGTU]{1,10}\b"),
            primer: new(r"(?i)\b(?:primers?|forward|reverse|fwd|rev|q?PCR|amplicon)\b"),
            duplex: new(r"(?i)\banti-?sense\b|\bguide\b"),
            sirna: new(r"(?i)\bsi-?RNA|\bRNAi\b|\bduplex"),
            // These designs use complementary or shared oligos on purpose.
            designed_overlap: new(
                r"(?i)mutagen|mutant|mutation|quik|site[- ]directed|probe|sh-?RNA|hairpin|anneal|EMSA|adapter|linker|sgRNA|gRNA|CRISPR|morpholino|FISH|cloning|aptamer|decoy|si-?RNA",
            ),
            control: new(
                r"(?i)\b(?:scrambled?|negative\s+control|non-?targeting|non-?silencing|control\s+si-?RNA|si-?RNA\s+control|si-?control|si-?NC|sh-?NC|mock)\b",
            ),
            symbol: new(r"^(?:si|sh|h)?-?([A-Z][A-Z0-9]{1,9}(?:-?[A-Z0-9]{1,4})?)\b"),
        }
    })
}

fn complement(sequence: &str) -> String {
    sequence
        .bytes()
        .rev()
        .map(|b| match b {
            b'A' => 'T',
            b'T' => 'A',
            b'C' => 'G',
            _ => 'C',
        })
        .collect()
}

/// Rejects repeats and homopolymers, which match by chance.
fn is_complex(sequence: &str) -> bool {
    let bytes = sequence.as_bytes();
    let triples: BTreeSet<&[u8]> = bytes.windows(3).collect();
    triples.len() * 2 >= bytes.len()
}

struct OligoRow {
    label: String,
    context: String,
    location: String,
    oligos: Vec<String>,
}

fn oligos_in(text: &str) -> Vec<String> {
    let re = regexes();
    let joined = re.grouped.replace_all(text, |caps: &regex::Captures<'_>| {
        let compact: String = caps[0].chars().filter(char::is_ascii_alphabetic).collect();
        if (MIN_OLIGO..=MAX_OLIGO).contains(&compact.len()) {
            compact
        } else {
            caps[0].to_owned()
        }
    });
    re.oligo
        .find_iter(&joined)
        .map(|m| {
            m.as_str()
                .trim_end_matches("dTdT")
                .to_ascii_uppercase()
                .replace('U', "T")
        })
        .filter(|s| s.len() >= MIN_OLIGO && is_complex(s))
        .collect()
}

fn collect(paragraphs: &[String], tables: &[Table]) -> (Vec<OligoRow>, bool) {
    let mut remaining = MAX_CONTEXT;
    let mut rows = Vec::new();
    for table in tables {
        let headers = table.headers.join(" ");
        let mut previous = String::new();
        for (index, cells) in table.rows.iter().enumerate() {
            let text = cells.join(" | ");
            if rows.len() >= MAX_ROWS || text.len() > remaining {
                return (rows, true);
            }
            let label = cells
                .iter()
                .map(|c| c.trim())
                .find(|c| !c.is_empty() && oligos_in(c).is_empty())
                .unwrap_or("")
                .chars()
                .take(128)
                .collect::<String>();
            let label = if label.is_empty() {
                previous.clone()
            } else {
                label
            };
            previous.clone_from(&label);
            let oligos = oligos_in(&text);
            if !oligos.is_empty() {
                let cost = headers.len() + text.len() + oligos.len() * 512;
                if cost > remaining {
                    return (rows, true);
                }
                remaining -= cost;
                rows.push(OligoRow {
                    label: crate::clients::clean(&label, 80).0,
                    context: format!("{headers} | {text}"),
                    location: format!("{} row {}", table.label, index + 1),
                    oligos,
                });
            }
        }
    }
    for (index, paragraph) in paragraphs.iter().enumerate() {
        // One sentence rarely describes more than one reagent.
        for sentence in paragraph.split(['.', ';']) {
            if rows.len() >= MAX_ROWS || sentence.len() > remaining {
                return (rows, true);
            }
            let oligos = oligos_in(sentence);
            if !oligos.is_empty() {
                let cost = sentence.len() + oligos.len() * 512;
                if cost > remaining {
                    return (rows, true);
                }
                remaining -= cost;
                rows.push(OligoRow {
                    label: String::new(),
                    context: sentence.to_owned(),
                    location: format!("paragraph {}", index + 1),
                    oligos,
                });
            }
        }
    }
    (rows, false)
}

fn finding(
    rule: &str,
    severity: ForensicSeverity,
    location: String,
    detail: String,
    evidence: serde_json::Value,
    remediation: &str,
) -> ForensicFinding {
    ForensicFinding {
        rule_id: rule.to_owned(),
        category: "reagent_forensics".to_owned(),
        severity,
        location,
        detail,
        evidence,
        remediation: remediation.to_owned(),
    }
}

/// Returns the fewest mismatches over small shifts of an ungapped alignment.
fn fewest_mismatches(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut best = usize::MAX;
    for shift in 0..=4 {
        for (x, y) in [(a, b), (b, a)] {
            let Some(x) = x.get(shift..) else { continue };
            if x.len().min(y.len()) >= 15 {
                best = best.min(x.iter().zip(y).filter(|(p, q)| p != q).count());
            }
        }
    }
    best
}

fn check_row(row: &OligoRow) -> Option<ForensicFinding> {
    let re = regexes();
    let [a, b] = row.oligos.as_slice() else {
        return None;
    };
    let evidence = serde_json::json!({ "label": row.label, "sequence_a": a, "sequence_b": b });
    if re.sirna.is_match(&row.context) && re.duplex.is_match(&row.context) {
        if a.len() > 27 || b.len() > 27 {
            return None;
        }
        let reversed: String = b.chars().rev().collect();
        // Strands are sometimes printed 3' to 5' or as the target complement.
        let best = [
            complement(b),
            reversed,
            complement(b).chars().rev().collect::<String>(),
        ]
        .iter()
        .map(|candidate| fewest_mismatches(a, candidate))
        .min()?;
        return (best >= 6 && best != usize::MAX && a != b).then(|| {
            finding(
                "reagent_duplex_not_complementary",
                ForensicSeverity::Medium,
                row.location.clone(),
                format!("The siRNA strands cannot pair: at least {best} mismatches at any offset."),
                evidence,
                "Check whether the row lists two different siRNAs or a transcription error.",
            )
        });
    }
    if !re.primer.is_match(&row.context) || re.designed_overlap.is_match(&row.context) {
        return None;
    }
    let problem = if a == b {
        "are identical"
    } else if *a == complement(b) {
        "are exact reverse complements, so they pair with each other instead of flanking a target"
    } else {
        return None;
    };
    Some(finding(
        "reagent_primer_pair_invalid",
        ForensicSeverity::Medium,
        row.location.clone(),
        format!("The two primers {problem}."),
        evidence,
        "Check the primer table against the ordering record.",
    ))
}

/// Finds one oligo pair or siRNA that is listed under contradictory labels.
fn check_labels(rows: &[OligoRow]) -> Vec<ForensicFinding> {
    let re = regexes();
    let mut findings = Vec::new();
    let labelled = || rows.iter().filter(|r| !r.label.is_empty());
    let normalized = |label: &str| -> String {
        label
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let is_control = |r: &OligoRow| re.control.is_match(&r.label);
    let mut targets: HashMap<&str, &OligoRow> = HashMap::new();
    for row in labelled().filter(|r| !is_control(r)) {
        for oligo in &row.oligos {
            targets.entry(oligo).or_insert(row);
        }
    }
    let mut seen = BTreeSet::new();
    for row in labelled().filter(|r| is_control(r)) {
        for oligo in &row.oligos {
            let flipped = complement(oligo);
            let Some(target) = targets
                .get(oligo.as_str())
                .or_else(|| targets.get(flipped.as_str()))
            else {
                continue;
            };
            let orientation = if target.oligos.contains(oligo) {
                "forward"
            } else {
                "reverse-complement"
            };
            if seen.insert(oligo.clone()) {
                findings.push(finding(
                    "reagent_control_targets_gene",
                    ForensicSeverity::High,
                    format!("{}, {}", row.location, target.location),
                    format!(
                        "The control `{}` matches `{}` in the {orientation} orientation.",
                        row.label, target.label
                    ),
                    serde_json::json!({
                        "control": row.label, "target": target.label, "sequence": oligo, "orientation":orientation,
                    }),
                    "Confirm the control sequence; a control that hits the target invalidates the comparison.",
                ));
            }
        }
    }
    let mut pairs: BTreeMap<(&str, &str), &OligoRow> = BTreeMap::new();
    for row in labelled().filter(|r| !is_control(r) && r.oligos.len() == 2) {
        let key = (row.oligos[0].as_str(), row.oligos[1].as_str());
        match pairs.get(&key) {
            Some(first) => {
                let (a, b) = (normalized(&first.label), normalized(&row.label));
                if !a.is_empty() && !b.is_empty() && !a.contains(&b) && !b.contains(&a) {
                    findings.push(finding(
                        "reagent_pair_reused_for_two_targets",
                        ForensicSeverity::Medium,
                        format!("{}, {}", first.location, row.location),
                        format!(
                            "The same oligo pair is listed for `{}` and `{}`.",
                            first.label, row.label
                        ),
                        serde_json::json!({
                            "labels": [first.label, row.label],
                            "sequences": row.oligos,
                        }),
                        "Check which target the pair belongs to; aliases of one gene are legitimate.",
                    ));
                }
            }
            None => {
                pairs.insert(key, row);
            }
        }
    }
    findings
}

fn limit_finding(scope: &str) -> ForensicFinding {
    finding(
        "reagent_analysis_truncated",
        ForensicSeverity::Medium,
        scope.into(),
        format!("The {scope} analysis reached its resource limit and is incomplete."),
        serde_json::json!({"scope":scope}),
        "Review the unexamined material separately.",
    )
}

/// Checks reagents using only what the article itself prints.
pub fn scan_reagents(paragraphs: &[String], tables: &[Table]) -> (usize, Vec<ForensicFinding>) {
    let (rows, truncated) = collect(paragraphs, tables);
    let mut findings: Vec<_> = rows.iter().filter_map(check_row).collect();
    findings.extend(check_labels(&rows));
    if truncated {
        findings.push(limit_finding("article"));
    }
    let count = rows.iter().map(|r| r.oligos.len()).sum();
    (count, findings)
}

/// Compares labelled oligos with a transcript FASTA (GENCODE headers).
pub fn verify_targets(
    paragraphs: &[String],
    tables: &[Table],
    reference: impl Read,
) -> std::io::Result<Vec<ForensicFinding>> {
    verify_with_limit(paragraphs, tables, reference, MAX_SEQUENCE)
}

fn verify_with_limit(
    paragraphs: &[String],
    tables: &[Table],
    reference: impl Read,
    limit: usize,
) -> std::io::Result<Vec<ForensicFinding>> {
    let re = regexes();
    let (collected, truncated) = collect(paragraphs, tables);
    let rows: Vec<(OligoRow, String)> = collected
        .into_iter()
        .filter(|r| !re.control.is_match(&r.label))
        .filter_map(|row| {
            let symbol = re.symbol.captures(&row.label)?[1].to_owned();
            Some((row, symbol))
        })
        .collect();
    let mut oligos: Vec<String> = Vec::new();
    let mut ids: HashMap<String, usize> = HashMap::new();
    for oligo in rows.iter().flat_map(|(r, _)| &r.oligos) {
        ids.entry(oligo.clone()).or_insert_with(|| {
            oligos.push(oligo.clone());
            oligos.len() - 1
        });
    }
    // Index a fixed-length seed of both strands, then compare the full oligo.
    let mut seeds: HashMap<[u8; SEED], Vec<(usize, Vec<u8>)>> = HashMap::new();
    for (id, oligo) in oligos.iter().enumerate() {
        for strand in [oligo.clone(), complement(oligo)] {
            let bytes = strand.into_bytes();
            if let Some(seed) = bytes.first_chunk::<SEED>() {
                seeds.entry(*seed).or_default().push((id, bytes));
            }
        }
    }
    // Two distinct labels already rule out a unique attribution.
    let mut hits: Vec<BTreeMap<String, &str>> = vec![BTreeMap::new(); oligos.len()];
    let mut symbols: BTreeSet<String> = BTreeSet::new();
    let wanted: BTreeSet<&str> = rows.iter().map(|(_, s)| s.as_str()).collect();
    let mut gene = String::new();
    let mut sequence: Vec<u8> = Vec::new();
    let mut scan = |gene: &str, sequence: &mut Vec<u8>| {
        sequence.make_ascii_uppercase();
        for (start, window) in sequence.windows(SEED).enumerate() {
            let Some(candidates) = window.first_chunk::<SEED>().and_then(|w| seeds.get(w)) else {
                continue;
            };
            for (id, full) in candidates {
                if !gene.is_empty() && hits[*id].len() < 2 && sequence[start..].starts_with(full) {
                    let orientation = if full == oligos[*id].as_bytes() {
                        "forward"
                    } else {
                        "reverse-complement"
                    };
                    hits[*id]
                        .entry(gene.to_owned())
                        .and_modify(|v| {
                            if *v != orientation {
                                *v = "both"
                            }
                        })
                        .or_insert(orientation);
                }
            }
        }
        sequence.clear();
    };
    let mut lines = std::io::BufReader::new(reference);
    let mut line = Vec::new();
    loop {
        line.clear();
        // Bound one line so a non-FASTA file cannot exhaust memory.
        let read = (&mut lines)
            .take(MAX_SEQUENCE as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        if line.len() > MAX_SEQUENCE {
            return Ok(vec![limit_finding("FASTA")]);
        }
        if line.first() == Some(&b'>') {
            scan(&gene, &mut sequence);
            let header = String::from_utf8_lossy(&line[1..]).into_owned();
            let field = header.split('|').nth(5);
            gene = field
                .or_else(|| header.split_ascii_whitespace().next())
                .unwrap_or("")
                .trim()
                .to_owned();
            if gene.len() > 128 {
                return Ok(vec![limit_finding("FASTA")]);
            }
            if wanted.contains(gene.as_str()) {
                symbols.insert(gene.clone());
            }
        } else {
            let bases = line.iter().copied().filter(u8::is_ascii_alphabetic);
            if bases.clone().count() > limit - sequence.len() {
                return Ok(vec![limit_finding("FASTA")]);
            }
            sequence.extend(bases);
        }
    }
    scan(&gene, &mut sequence);
    let mut findings = Vec::new();
    if truncated {
        findings.push(limit_finding("article"));
    }
    for (row, claimed) in &rows {
        if !symbols.contains(claimed) {
            continue;
        }
        let matched: Vec<_> = row.oligos.iter().map(|o| &hits[ids[o]]).collect();
        let Some((gene, _)) = matched.first().and_then(|m| m.first_key_value()) else {
            continue;
        };
        if gene == claimed
            || matched
                .iter()
                .any(|m| m.len() != 1 || !m.contains_key(gene))
        {
            continue;
        }
        let family = claimed.trim_end_matches(|c: char| c.is_ascii_digit());
        if family.len() >= 3 && gene.starts_with(family) {
            continue;
        }
        let orientations: Vec<_> = matched.iter().map(|m| m[gene]).collect();
        let gene = crate::clients::clean(gene, 128).0;
        findings.push(finding(
            "reagent_targets_other_gene",
            ForensicSeverity::Medium,
            row.location.clone(),
            format!(
                "Sequences listed for {claimed} match only {gene} in the supplied reference (orientation: {}).",
                orientations.join(", ")
            ),
            serde_json::json!({
                "label": row.label, "claimed": claimed,
                "matched": [gene], "orientations": orientations, "sequences": row.oligos,
            }),
            "Confirm the target with BLAST; the label may be an alias or refer to another species.",
        ));
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orientation_ambiguity_and_cumulative_limit() {
        let t = table("Gene|Sequence", &[&format!("TP53|{F}")]);
        let reference = format!(">TP53\n{X}\n>OTHER\n{}\n", complement(F));
        let findings = verify_targets(&[], &t, reference.as_bytes()).unwrap();
        assert_eq!(
            findings[0].evidence["orientations"][0],
            "reverse-complement"
        );
        let ambiguous = format!("{reference}>SECOND\n{F}\n");
        assert!(
            verify_targets(&[], &t, ambiguous.as_bytes())
                .unwrap()
                .is_empty()
        );
        let truncated = verify_with_limit(&[], &t, &b">A\nAAAA\nCCCC\n"[..], 6).unwrap();
        assert_eq!(truncated[0].rule_id, "reagent_analysis_truncated");
        let t = table(
            "Gene|Sequence",
            &[
                &format!("TP53|{F}"),
                &format!("Negative control|{}", complement(F)),
            ],
        );
        assert_eq!(
            scan_reagents(&[], &t).1[0].evidence["orientation"],
            "reverse-complement"
        );
    }

    const F: &str = "ACTGGACTTAACGTACGATC";
    const R: &str = "AGCAAAGGCTATGGCACGTT";
    const X: &str = "GATTCCGAGTCAAGCTTGCA";

    fn table(headers: &str, rows: &[&str]) -> Vec<Table> {
        let split = |s: &str| s.split('|').map(str::to_owned).collect::<Vec<_>>();
        vec![Table {
            label: "Table S1".into(),
            headers: split(headers),
            rows: rows.iter().map(|r| split(r)).collect(),
        }]
    }

    fn rules(headers: &str, rows: &[&str]) -> Vec<String> {
        let (_, findings) = scan_reagents(&[], &table(headers, rows));
        findings.into_iter().map(|f| f.rule_id).collect()
    }

    #[test]
    fn detects_invalid_pairs_duplexes_and_controls() {
        let primers = "Gene|Forward primer|Reverse primer";
        let strands = "siRNA|Sense|Antisense";
        let flipped = complement(F);
        assert_eq!(
            rules(primers, &[&format!("GAPDH|{F}|{flipped}")]),
            ["reagent_primer_pair_invalid"]
        );
        assert_eq!(
            rules(strands, &[&format!("TP53|{F}|{R}")]),
            ["reagent_duplex_not_complementary"]
        );
        assert_eq!(
            rules(
                "Name|siRNA sequence",
                &[&format!("TP53|{F}"), &format!("Negative control|{F}")]
            ),
            ["reagent_control_targets_gene"]
        );
        assert_eq!(
            rules(
                primers,
                &[&format!("GAPDH|{F}|{R}"), &format!("TP53|{F}|{R}")]
            ),
            ["reagent_pair_reused_for_two_targets"]
        );
    }

    #[test]
    fn accepts_valid_and_deliberately_complementary_designs() {
        let flipped = complement(F);
        let spaced: String = F
            .as_bytes()
            .chunks(3)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(" ");
        for (headers, row) in [
            (
                "Gene|Forward primer|Reverse primer",
                format!("GAPDH|{F}|{R}"),
            ),
            (
                "Mutagenesis primer|Forward|Reverse",
                format!("K27M|{F}|{flipped}"),
            ),
            (
                "siRNA|Sense|Antisense",
                format!("TP53|{F}dTdT|{flipped}dTdT"),
            ),
            ("siRNA|Sense|Antisense", format!("TP53|{spaced}|{flipped}")),
            (
                "Gene|Forward primer|Reverse primer",
                "GAPDH|ATATATATATATATATATAT|ATATATATATATATATATAT".into(),
            ),
        ] {
            assert!(rules(headers, &[&row]).is_empty(), "{headers} / {row}");
        }
    }

    #[test]
    fn compares_labels_with_reference_transcripts() {
        let filler = "C".repeat(80);
        let reference = format!(
            ">t1|g|||t1|TP53|\n{filler}{X}\n>t2|g|||t2|GAPDH|\n{F}\n{filler}{}\n",
            complement(R)
        );
        let check = |row: String| {
            let tables = table("Gene|Forward primer|Reverse primer", &[&row]);
            verify_targets(&[], &tables, reference.as_bytes()).unwrap()
        };
        let wrong = check(format!("TP53|{F}|{R}"));
        assert_eq!(wrong[0].rule_id, "reagent_targets_other_gene");
        assert_eq!(wrong[0].evidence["matched"][0], "GAPDH");
        assert!(check(format!("GAPDH|{F}|{R}")).is_empty());
        // An unknown label or a single matching oligo is not evidence.
        assert!(check(format!("ABCD9|{F}|{R}")).is_empty());
        assert!(check(format!("TP53|{F}|{}", complement(X))).is_empty());
    }
}
