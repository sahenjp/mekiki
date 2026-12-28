use crate::forensics::{
    ArtifactScrutinyReport, ExtractedRefs, ForensicFinding, ForensicSeverity, build_report,
    common_text_findings, location_line, sha256_hex,
};
use crate::security::dlp::scrub_secrets;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

struct LlmRule {
    id: &'static str,
    severity: ForensicSeverity,
    pattern: Regex,
    remediation: &'static str,
}

fn llm_rules() -> &'static [LlmRule] {
    static RULES: OnceLock<Vec<LlmRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let defs: &[(&str, ForensicSeverity, &str, &str)] = &[
            (
                "llm_self_reference",
                ForensicSeverity::High,
                r"(?i)\b(?:as\s+an?\s+(?:(?:ai|artificial\s+intelligence)(?:\s+language\s+model|\s+model|\s+assistant)?|large\s+language\s+model|llm)\s*,?\s+i\b|i(?:\s+am|'m)\s+an?\s+(?:ai|artificial\s+intelligence|llm|large\s+language\s+model))\b",
                "Remove assistant self-identification text from the artifact.",
            ),
            // A leading role with an imperative implies a speaker but omits "I".
            (
                "llm_self_reference",
                ForensicSeverity::Medium,
                r"(?i)^\s*as\s+an?\s+(?:ai\s+(?:language\s+model|assistant)|llm|large\s+language\s+model),\s*(?:see|please|consider|ignore|note|refer|remember|review)\b",
                "Verify the speaker of the introductory role statement.",
            ),
            (
                "llm_capability_boilerplate",
                ForensicSeverity::Medium,
                r"(?i)\b(?:as\s+of\s+my\s+(?:last\s+|most\s+recent\s+)?(?:knowledge|training)|(?:knowledge|training|model)\s+cutoff(?:\s+date)?|cutoff\s+date\s+(?:for|of)\s+(?:my\s+|the\s+)?(?:model|training)|i\s+(?:cannot|can't)\s+(?:browse|access)\s+(?:the\s+)?(?:internet|web|live|real-?time|external\s+data)|i\s+(?:do\s+not|don't)\s+have\s+(?:access\s+to\s+)?(?:the\s+internet|real-?time\s+data|live\s+data)|i\s+am\s+unable\s+to\s+(?:browse|access)\s+(?:the\s+internet|the\s+web))\b",
                "Remove model capability disclaimers from the artifact.",
            ),
            (
                "llm_chat_residue",
                ForensicSeverity::Medium,
                r"(?im)(?:^\s*(?:assistant|ai|chatgpt|claude|gemini|copilot|language\s+model)\s*[:>]|^\s*###\s*(?:instruction|response|input|output)\s*:?|\b(?:sure|certainly|of\s+course)[!,]\s+(?:here(?:'s|\s+is|\s+are)|below\s+(?:is|are)|i(?:'ll|\s+will))|\b(?:i\s+hope\s+this\s+helps|let\s+me\s+know\s+if\s+you(?:'d|\s+would)?\s+like|feel\s+free\s+to\s+ask|happy\s+to\s+help)\b)",
                "Remove conversational residue left by an assistant.",
            ),
            (
                "llm_generation_attribution",
                ForensicSeverity::Medium,
                r"(?i)\b(?:generated|written|composed|produced|drafted|rewritten|authored|created)\s+(?:by|with|using)\s+(?:an?\s+)?(?:ai|artificial\s+intelligence|chatgpt|gpt-?[0-9][a-z0-9.-]*|claude|gemini|copilot|large\s+language\s+model|llm)\b",
                "Disclose or remove generation attribution consistently.",
            ),
            (
                "llm_placeholder_text",
                ForensicSeverity::Low,
                r"(?i)\[(?:insert|add|cite|reference\s+(?:needed|here)|fill\s+in|placeholder)\b[^\]]{0,80}\]|\blorem\s+ipsum\b|\[citation\s+needed\]",
                "Replace unfinished placeholder text before publication.",
            ),
        ];
        defs.iter()
            .map(|(id, severity, pattern, remediation)| LlmRule {
                id,
                severity: *severity,
                pattern: Regex::new(pattern).expect("valid llm rule regex"),
                remediation,
            })
            .collect()
    })
}

/// Detect assistant self-reference, boilerplate, chat residue, and placeholders.
pub fn scan_llm_leakage(text: &str, location_prefix: &str) -> Vec<ForensicFinding> {
    let mut findings = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        if raw.trim_start().starts_with('>') {
            continue;
        }
        static QUOTES: OnceLock<Regex> = OnceLock::new();
        let quotes = QUOTES.get_or_init(|| {
            Regex::new(r#""[^"]*"|“[^”]*”|‘[^’]*’|(?:^|\s)'[^']*'"#).expect("quoted text")
        });
        let prose = quotes.replace_all(raw, " ");
        for rule in llm_rules() {
            let Some(matched) = rule.pattern.find(&prose) else {
                continue;
            };
            let excerpt = crate::clients::clean(raw.trim(), 160).0;
            if findings.len() >= 200 {
                return findings;
            }
            findings.push(ForensicFinding {
                rule_id: rule.id.to_owned(),
                category: "llm_leakage".to_owned(),
                severity: rule.severity,
                location: location_line(location_prefix, line),
                detail: format!("LLM leakage signal `{}` matched: {}", rule.id, excerpt),
                evidence: serde_json::json!({
                    "rule": rule.id,
                    "line": line,
                    "excerpt": excerpt,
                    "match": crate::clients::clean(matched.as_str(),160).0,
                }),
                remediation: rule.remediation.to_owned(),
            });
        }
    }
    findings
}

/// Detect and redact credential-like secrets without mutating report evidence.
pub fn scan_secret_exposure(text: &str, location_prefix: &str) -> Vec<ForensicFinding> {
    let mut findings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let scrubbed = scrub_secrets(line);
        if scrubbed == line {
            continue;
        }
        let redaction_count = scrubbed.matches("[REDACTED]").count();
        let excerpt: String = scrubbed.trim().chars().take(200).collect();
        let line_no = idx + 1;
        findings.push(ForensicFinding {
            rule_id: "secret_exposure".to_owned(),
            category: "llm_leakage".to_owned(),
            severity: ForensicSeverity::High,
            location: location_line(location_prefix, line_no),
            detail: format!(
                "Credential-like secret detected and redacted at line {line_no} ({redaction_count} redaction(s))."
            ),
            evidence: serde_json::json!({
                "line": line_no,
                "redacted_text": excerpt,
                "redaction_count": redaction_count,
            }),
            remediation: "Remove secrets from the artifact and rotate any exposed credential.".to_owned(),
        });
    }
    findings
}

struct CodeRegexes {
    rng: Regex,
    r_rng: Regex,
    output: Regex,
    ingestion: Regex,
}

fn code_regexes() -> &'static CodeRegexes {
    static RE: OnceLock<CodeRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let rng = Regex::new(
            r"(?i)(?:\b(?:np|numpy|torch|tf|tensorflow|jax)\.random\.[a-z_][a-z_0-9]*\s*\(|\btorch\.(?:randn|rand|randint|normal|uniform)\s*\(|\b(?:RandomState|Generator)\s*\(|\brandom\.[a-z_]+\s*\(|\bMath\.random\s*\(|\brand::[a-z_:]+|\brng\.(?:gen|random|sample|gen_range|next)\b|\bsecrets\.(?:randbelow|choice|token_bytes|randbits)\b|\bseed\s*\(|\bdefault_rng\s*\(|\bnew\s+Random\s*\(|\bRAND(?:OM)?\s*\(|\bRANDBETWEEN\s*\(|\bmanual_seed\s*\(|\bmt19937\b|\bgetrandom\b|\bpcg\s*\()",
        )
        .expect("valid rng regex");
        let output = Regex::new(
            r#"(?i)(?:\bprint\s*\(|\b(?:write\.csv|write\.table|saveRDS|savefig|to_csv|to_excel|to_json|to_parquet|to_pickle|savetxt|savez|savez_compressed|savemat|write_csv|write_excel|json\.dump|pickle\.dump|joblib\.dump|yaml\.dump|writelines?|write_text|write_bytes|File::create|create_file)\s*\(|\b(?:plt|pyplot)\.(?:savefig|show|plot)\b|\b(?:np|numpy)\.save\s*\(|\bfs\.writeFile(?:Sync)?\s*\(|\bstd::fs::write\s*\(|\bopen\s*\([^)]*['"][wa]b?\+?['"]|\bconsole\.log\s*\(|\bprintln!\s*\(|\beprintln!\s*\(|\bprintf\s*\()"#,
        )
        .expect("valid output regex");
        let ingestion = Regex::new(
            r#"(?i)(?:\b(?:read\.csv|read\.table|readRDS)\s*\(|\bread_csv\s*\(|\bread_excel\s*\(|\bread_json\s*\(|\bread_table\s*\(|\bread_parquet\s*\(|\bread_feather\s*\(|\bread_pickle\s*\(|\bread_sql\s*\(|\bread_html\s*\(|\bread_xml\s*\(|\bread_fwf\s*\(|\bpd\.read_|\.read_|\bopen_dataset\s*\(|\bloadtxt\s*\(|\bgenfromtxt\s*\(|\bnp\.load\s*\(|\bnp\.loadtxt|\bjson\.load\s*\(|\byaml\.(?:safe_)?load\s*\(|\bpickle\.load\s*\(|\bjoblib\.load\s*\(|\bFile\.open\s*\(|\bOpenOptions::new|read_to_string\s*\(|\bread_to_end\s*\(|fs::read\s*\(|fs::read_to_string\s*\(|\bFileReader\b|\bBufReader\b|\bcsv\.reader\s*\(|\bDictReader\b|\bDataLoader\b|\bload_dataset\s*\(|\brequests\.(?:get|post)\s*\(|\burllib\b|\bhttpx\b|\bfetch\s*\(|\baxios\.|\bfs\.readFile|\breadFileSync\s*\(|\bsqlite3\.connect\b|\bpsycopg\b|\bsqlalchemy\b|\bsys\.stdin\b|\binput\s*\(|\bopen\s*\([^)]*['"][rwabt+]*r[rwabt+]*['"]|\bopen\s*\(\s*['"][^'"]+['"]\s*\))"#,
        )
        .expect("valid ingestion regex");
        CodeRegexes {
            rng,
            r_rng:Regex::new(r"\b(?:rnorm|runif|rbinom|sample)\s*\(").expect("R generation"),
            output,
            ingestion,
        }
    })
}

fn collect_matches<'a>(regex: &Regex, text: &'a str) -> Vec<(usize, &'a str)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let lines = super::stats::LineIndex::new(text);
    for m in regex.find_iter(text) {
        let line = lines.line(m.start());
        let token = m.as_str().trim();
        if seen.insert((line, token.to_owned())) {
            out.push((line, token));
        }
        if out.len() >= 16 {
            break;
        }
    }
    out
}

/// Detect RNG-fed output scripts that never ingest external data.
pub fn scan_code_synthesis(code: &str, filename: &str) -> Vec<ForensicFinding> {
    let re = code_regexes();
    let mut rng = collect_matches(&re.rng, code);
    if filename.to_ascii_lowercase().ends_with(".r")
        || ["write.csv", "write.table", "saveRDS"]
            .iter()
            .any(|token| code.contains(token))
    {
        rng.extend(collect_matches(&re.r_rng, code));
    }
    let filename = crate::clients::clean(filename, 255).0;
    let output = collect_matches(&re.output, code);
    let ingestion = collect_matches(&re.ingestion, code);
    if rng.is_empty() || output.is_empty() || !ingestion.is_empty() {
        return Vec::new();
    }
    let first_line = rng.first().map(|(line, _)| *line).unwrap_or(1);
    let rng_tokens: Vec<&str> = rng.iter().map(|(_, t)| *t).collect();
    let output_tokens: Vec<&str> = output.iter().map(|(_, t)| *t).collect();
    let rng_details: Vec<serde_json::Value> = rng
        .iter()
        .map(|(line, token)| serde_json::json!({"line": line, "token": token}))
        .collect();
    let output_details: Vec<serde_json::Value> = output
        .iter()
        .map(|(line, token)| serde_json::json!({"line": line, "token": token}))
        .collect();
    vec![ForensicFinding {
        rule_id: "code_rng_synthesis_no_input".to_owned(),
        category: "code_synthesis".to_owned(),
        severity: ForensicSeverity::High,
        location: location_line("", first_line),
        detail: format!(
            "Code in `{filename}` uses RNG ({}) and writes output ({}) without any detected data ingestion.",
            rng_tokens.join(", "),
            output_tokens.join(", ")
        ),
        evidence: serde_json::json!({
            "filename": filename,
            "rng_calls": rng_details,
            "output_calls": output_details,
            "ingestion_calls": [],
            "code_lines": code.lines().count(),
        }),
        remediation:
            "Add explicit data ingestion or document that outputs are synthetic simulations."
                .to_owned(),
    }]
}

fn push_ref(target: &mut Vec<String>, seen: &mut BTreeSet<String>, value: String) {
    let trimmed = value
        .trim()
        .trim_end_matches(['.', ',', ';', ':', ']', '}', '\'', '"']);
    if trimmed.is_empty() {
        return;
    }
    let key = trimmed.to_ascii_lowercase();
    if seen.insert(key) {
        target.push(trimmed.to_owned());
    }
}

fn trim_doi(raw: &str) -> String {
    let mut value = raw.trim_end_matches(['.', ',', ';', ':']);
    let excess = value
        .matches(')')
        .count()
        .saturating_sub(value.matches('(').count());
    for _ in 0..excess {
        let Some(prefix) = value.strip_suffix(')') else {
            break;
        };
        value = prefix.trim_end_matches(['.', ',', ';', ':']);
    }
    value.to_owned()
}

macro_rules! static_regex {
    ($pattern:literal) => {{
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new($pattern).expect("valid reference pattern"))
    }};
}

fn collect_captures(
    text: &str,
    regex: &Regex,
    group: usize,
    target: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
    transform: impl Fn(&str) -> String,
) {
    for caps in regex.captures_iter(text) {
        if let Some(m) = caps.get(group) {
            let value = transform(m.as_str());
            push_ref(target, seen, value);
        }
    }
}

/// Extract verifiable identifiers (DOI, arXiv, NCT, PMID, CVE, GHSA, GitHub).
pub fn extract_verifiable_refs(text: &str) -> ExtractedRefs {
    let mut refs = ExtractedRefs::default();
    let mut seen_doi = BTreeSet::new();
    let mut seen_arxiv = BTreeSet::new();
    let mut seen_nct = BTreeSet::new();
    let mut seen_pmid = BTreeSet::new();
    let mut seen_cve = BTreeSet::new();
    let mut seen_ghsa = BTreeSet::new();
    let mut seen_github = BTreeSet::new();

    let doi_re = static_regex!(r"(?i)\b10\.[0-9]{4,9}/[-._;()/:a-z0-9]+");
    for m in doi_re.find_iter(text) {
        let value = trim_doi(m.as_str());
        push_ref(&mut refs.dois, &mut seen_doi, value);
    }

    collect_captures(
        text,
        static_regex!(
            r"(?i)\barxiv\s*:\s*([0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?|[a-z\-]+(?:\.[a-z]{2})?/[0-9]{7}(?:v[0-9]+)?)"
        ),
        1,
        &mut refs.arxiv_ids,
        &mut seen_arxiv,
        |s| s.to_owned(),
    );
    collect_captures(
        text,
        static_regex!(
            r"(?i)\barxiv\.org/(?:abs|pdf)/([0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?|[a-z\-]+(?:\.[a-z]{2})?/[0-9]{7}(?:v[0-9]+)?)"
        ),
        1,
        &mut refs.arxiv_ids,
        &mut seen_arxiv,
        |s| s.to_owned(),
    );
    collect_captures(
        text,
        static_regex!(r"(?:^|[\s(])([0-9]{2}(?:0[1-9]|1[0-2])\.[0-9]{4,5}(?:v[0-9]+)?)\b"),
        1,
        &mut refs.arxiv_ids,
        &mut seen_arxiv,
        |s| s.to_owned(),
    );

    collect_captures(
        text,
        static_regex!(r"(?i)\b(NCT[0-9]{8})\b"),
        1,
        &mut refs.nct_ids,
        &mut seen_nct,
        |s| s.to_ascii_uppercase(),
    );
    collect_captures(
        text,
        static_regex!(r"(?i)\bPMID\s*:?\s*([0-9]{1,9})\b"),
        1,
        &mut refs.pmids,
        &mut seen_pmid,
        |s| s.to_owned(),
    );
    collect_captures(
        text,
        static_regex!(r"(?i)pubmed\.ncbi\.nlm\.nih\.gov/([0-9]{1,9})\b"),
        1,
        &mut refs.pmids,
        &mut seen_pmid,
        |s| s.to_owned(),
    );
    collect_captures(
        text,
        static_regex!(r"(?i)\b(CVE-[0-9]{4}-[0-9]{4,})\b"),
        1,
        &mut refs.cve_ids,
        &mut seen_cve,
        |s| s.to_ascii_uppercase(),
    );
    collect_captures(
        text,
        static_regex!(r"(?i)\b(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b"),
        1,
        &mut refs.ghsa_ids,
        &mut seen_ghsa,
        |s| s.to_owned(),
    );
    let github_re = static_regex!(
        r"(?i)(?:(?:https?://)?(?:www\.)?github\.com/|git@github\.com:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)"
    );
    for caps in github_re.captures_iter(text) {
        let (Some(owner), Some(repo)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let owner = owner
            .as_str()
            .trim_end_matches(['.', ',', ';', ')', ']', '}']);
        let mut repo = repo
            .as_str()
            .trim_end_matches(['.', ',', ';', ')', ']', '}'])
            .to_owned();
        if let Some(stripped) = repo.strip_suffix(".git") {
            repo = stripped.to_owned();
        }
        let repo = repo.trim_end_matches(['.', ',', ';', ')', ']', '}']);
        if owner.is_empty() || repo.is_empty() || owner == "." || owner == ".." {
            continue;
        }
        let slug = format!("{owner}/{repo}");
        push_ref(&mut refs.github_slugs, &mut seen_github, slug);
    }

    refs
}

/// Audit source code for synthetic RNG-to-output behavior and text-level leaks.
pub fn scrutinize_code(source: &str, filename: &str, code: &str) -> ArtifactScrutinyReport {
    let mut findings = scan_code_synthesis(code, filename);
    findings.extend(common_text_findings(code, ""));
    let refs = extract_verifiable_refs(code);
    let checks = vec![
        "sha256".to_owned(),
        "code_synthesis".to_owned(),
        "llm_leakage".to_owned(),
        "prompt_injection".to_owned(),
        "secret_scrub".to_owned(),
        "reference_extraction".to_owned(),
    ];
    build_report(
        source,
        "code",
        sha256_hex(code.as_bytes()),
        checks,
        findings,
        refs,
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_rng_and_r_synthesis() {
        assert!(scan_code_synthesis("np.savetxt('out',np.mean(x))", "a.py").is_empty());
        for call in ["rnorm(10)", "runif(100)", "rbinom(10,1,.5)", "sample(x)"] {
            for write in ["write.csv", "write.table", "saveRDS"] {
                assert_eq!(
                    scan_code_synthesis(&format!("x <- {call}\n{write}(x,'f')"), "gen.R").len(),
                    1
                );
            }
        }
        assert!(scan_code_synthesis("x=read.csv('f');write.csv(sample(x),'a')", "a.R").is_empty());
    }

    #[test]
    fn only_unquoted_assistant_self_identification() {
        for text in [
            "We evaluated the system as an AI assistant.",
            "The cutoff date was June 1.",
            "The reply was \"As an AI assistant, I cannot browse the web.\"",
            "“I am an AI assistant.”",
        ] {
            assert!(scan_llm_leakage(text, "").is_empty(), "{text}");
        }
        assert!(!scan_llm_leakage("My training cutoff date was June 1.", "").is_empty());
        let refs = extract_verifiable_refs("2401.12345v2 (10.1234/a(b)).");
        assert_eq!(refs.arxiv_ids, ["2401.12345v2"]);
        assert_eq!(refs.dois, ["10.1234/a(b)"]);
    }
    use crate::verify::VerifyStatus;

    #[test]
    fn placeholder_rule_ignores_citation_dates_and_reference_groups() {
        let count = |text: &str| scan_llm_leakage(text, "").len();
        assert_eq!(count("SEER [cited 2025 Jan 30]. Women 1.00 [reference]"), 0);
        assert_eq!(count("As shown before [insert citation here]."), 1);
        assert_eq!(count("As shown before [reference needed]."), 1);
    }

    #[test]
    fn reference_extraction_finds_all_classes() {
        let text = "See https://doi.org/10.1234/abc.5678 and arXiv:2401.12345v2. \
                    Trial NCT01234567, PMID: 12345678, CVE-2024-12345, GHSA-4jq9-2xhw-jpx7, \
                    code at https://github.com/owner-org/project.git.";
        let refs = extract_verifiable_refs(text);
        assert_eq!(refs.dois, vec!["10.1234/abc.5678"]);
        assert_eq!(refs.arxiv_ids, vec!["2401.12345v2"]);
        assert_eq!(refs.nct_ids, vec!["NCT01234567"]);
        assert_eq!(refs.pmids, vec!["12345678"]);
        assert_eq!(refs.cve_ids, vec!["CVE-2024-12345"]);
        assert_eq!(refs.ghsa_ids, vec!["GHSA-4jq9-2xhw-jpx7"]);
        assert_eq!(refs.github_slugs, vec!["owner-org/project"]);
    }

    #[test]
    fn reference_extraction_negative_control() {
        let text = "Plain prose with version 2024.12345 and no identifiers at all.";
        let refs = extract_verifiable_refs(text);
        assert_eq!(refs, ExtractedRefs::default());
    }

    #[test]
    fn llm_leakage_positive_and_negative() {
        let positive =
            "As an AI language model, I cannot browse the internet.\nSure, here is the draft.";
        let findings = scan_llm_leakage(positive, "");
        assert!(findings.iter().any(|f| f.rule_id == "llm_self_reference"));
        assert!(findings.iter().any(|f| f.rule_id == "llm_chat_residue"));
        let clean = "This study evaluates language models on scientific abstracts.";
        assert!(scan_llm_leakage(clean, "").is_empty());
    }

    #[test]
    fn code_synthesis_positive_and_clean_control() {
        let synthetic = "import numpy as np\nx = np.random.normal(size=50)\nnp.savetxt('out.csv', x)\nprint('done')\n";
        let findings = scan_code_synthesis(synthetic, "make_figures.py");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "code_rng_synthesis_no_input");
        assert_eq!(findings[0].location, "line 2");

        let analysis = "import pandas as pd\nimport numpy as np\n\
                        df = pd.read_csv('data.csv')\n\
                        boot = [np.random.choice(df['x'], len(df)).mean() for _ in range(200)]\n\
                        print(np.mean(boot))\ndf.to_csv('table.csv')\n";
        let findings = scan_code_synthesis(analysis, "analysis.py");
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn scrutinize_code_report_clean_and_dirty() {
        let clean_code = "import pandas as pd\ndf = pd.read_csv('d.csv')\nprint(df.describe())\n";
        let report = scrutinize_code("analysis.py", "analysis.py", clean_code);
        assert_eq!(report.verdict, VerifyStatus::Pass);
        assert_eq!(report.artifact_kind, "code");

        let dirty_code = "import random\nvalues = [random.random() for _ in range(100)]\nopen('results.txt', 'w').write(str(values))\n";
        let report = scrutinize_code("gen.py", "gen.py", dirty_code);
        assert_eq!(report.verdict, VerifyStatus::Fail);
    }
}
