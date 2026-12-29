use super::{Engine, EngineError, MAX_DISCOVER_LIMIT};
use crate::clients::{
    ClientError, clean,
    huggingface::{self, HfArtifactInfo},
    osv::{self, OsvAdvisory},
    rustcrawl::{self, CrawlDocument, MAX_CRAWL_BYTES},
    rustxng::{self, SearchHit},
    scholar::{self, ClinicalTrialInfo, PaperSummary},
    url_encode,
};
use crate::config::PrivacyProfile;
use crate::forensics::{self, ArtifactScrutinyReport};
use crate::security::{validate_query, validate_safe_arg};
use crate::verify::{
    VerifyCheck,
    VerifyStatus::{self, Fail, Pass, Warn},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize)]
pub struct PaperVerifyParams {
    pub target: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaperVerifyReport {
    pub target: String,
    pub status: VerifyStatus,
    pub recommended_action: String,
    pub checks: Vec<VerifyCheck>,
    pub risk_flags: Vec<String>,
    pub paper: Option<PaperSummary>,
    pub clinical_trials: Vec<ClinicalTrialInfo>,
    pub crawled_url: Option<String>,
    pub forensics: Option<ArtifactScrutinyReport>,
    pub reproducible_checks: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PaperDiscoverParams {
    #[serde(alias = "target")]
    pub query: String,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PaperDiscoverResult {
    pub query: String,
    pub field: Option<String>,
    pub privacy: PrivacyProfile,
    pub papers: Vec<PaperSummary>,
    pub web_hits: Vec<SearchHit>,
    pub warnings: Vec<String>,
}

fn default_citation_direction() -> String {
    "refs".to_owned()
}

#[derive(Debug, Clone, Deserialize)]
pub struct PaperCitationParams {
    pub target: String,
    #[serde(default = "default_citation_direction", alias = "mode")]
    pub direction: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PaperCitationResult {
    pub target: String,
    pub direction: String,
    pub privacy: PrivacyProfile,
    pub papers: Vec<PaperSummary>,
    pub warnings: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelVerifyParams {
    pub id: String,
    #[serde(default)]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelVerifyReport {
    pub id: String,
    pub kind: String,
    pub status: VerifyStatus,
    pub recommended_action: String,
    pub checks: Vec<VerifyCheck>,
    pub risk_flags: Vec<String>,
    pub artifact: Option<HfArtifactInfo>,
    pub linked_papers: Vec<PaperSummary>,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelSearchParams {
    pub query: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelSearchResult {
    pub query: String,
    pub kind: String,
    pub privacy: PrivacyProfile,
    pub artifacts: Vec<HfArtifactInfo>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdvisoryVerifyParams {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryVerifyReport {
    pub id: String,
    pub status: VerifyStatus,
    pub recommended_action: String,
    pub checks: Vec<VerifyCheck>,
    pub risk_flags: Vec<String>,
    pub advisory: Option<OsvAdvisory>,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UrlScrutinyParams {
    pub url: String,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub profile: forensics::ScrutinyProfile,
}

#[derive(Debug, Clone, Serialize)]
pub struct UrlScrutinyReport {
    pub url: String,
    pub status: VerifyStatus,
    pub recommended_action: String,
    pub document: Option<CrawlDocument>,
    pub forensics: Option<ArtifactScrutinyReport>,
    pub verified_papers: Vec<PaperVerifyReport>,
    pub verified_advisories: Vec<AdvisoryVerifyReport>,
    pub verified_trials: Vec<ClinicalTrialInfo>,
    pub warnings: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InlineArtifactParams {
    pub kind: String,
    pub content: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub profile: forensics::ScrutinyProfile,
}

fn worst(a: VerifyStatus, b: VerifyStatus) -> VerifyStatus {
    match (a, b) {
        (Fail, _) | (_, Fail) => Fail,
        (Warn, _) | (_, Warn) => Warn,
        _ => Pass,
    }
}

fn action(status: VerifyStatus, success: &str) -> String {
    match status {
        Pass => success,
        Warn => "review_warnings",
        Fail => "reject",
    }
    .into()
}

#[derive(Default)]
struct Assessment {
    checks: Vec<VerifyCheck>,
    flags: Vec<String>,
}

impl Assessment {
    fn add(&mut self, name: &str, status: VerifyStatus, detail: impl Into<String>, flag: &str) {
        self.checks.push(VerifyCheck {
            name: name.into(),
            status,
            detail: detail.into(),
        });
        if status != Pass && !flag.is_empty() {
            self.flags.push(flag.into());
        }
    }

    fn status(&self) -> VerifyStatus {
        self.checks.iter().map(|c| c.status).fold(Pass, worst)
    }

    fn injection(&mut self, suspect: bool) {
        if suspect {
            self.add(
                "prompt_injection",
                Warn,
                "Possible instructions in untrusted content",
                "prompt_injection_suspected",
            );
        } else {
            self.add(
                "prompt_injection",
                Pass,
                "No injection indicators detected in available text",
                "",
            );
        }
    }

    fn publication(&mut self, p: &PaperSummary) {
        if retracted(p) {
            self.add(
                "retraction_status",
                Fail,
                "Retraction reported",
                "paper_retracted",
            );
        } else if p.is_retracted == Some(false) {
            self.add("retraction_status", Pass, "Reported as not retracted", "");
        } else {
            self.add(
                "retraction_status",
                Warn,
                "No definitive retraction status",
                "retraction_status_unknown",
            );
        }
        if p.withdrawn {
            self.add(
                "withdrawal_status",
                Fail,
                "Withdrawal reported",
                "paper_withdrawn",
            );
        } else {
            self.add("withdrawal_status", Pass, "No withdrawal found", "");
        }
        if p.expression_of_concern {
            self.add(
                "correction_status",
                Warn,
                "Expression of concern reported",
                "expression_of_concern",
            );
            if !p.correction_notices.is_empty() {
                self.flags.push("paper_corrected".into());
            }
        } else if !p.correction_notices.is_empty() {
            self.add(
                "correction_status",
                Warn,
                "Correction reported",
                "paper_corrected",
            );
        } else {
            self.add(
                "correction_status",
                Pass,
                "No correction or concern found",
                "",
            );
        }
    }
}

fn retracted(p: &PaperSummary) -> bool {
    p.is_retracted == Some(true) || !p.retraction_notices.is_empty()
}

fn paper_links(target: &str, paper: Option<&PaperSummary>) -> Vec<String> {
    let mut links = Vec::new();
    if let Some(doi) = scholar::detect_doi(target).or_else(|| paper?.doi.clone()) {
        let doi = url_encode(&doi);
        links.push(format!("https://api.crossref.org/works/{doi}"));
        links.push(format!(
            "https://api.openalex.org/works/https://doi.org/{doi}"
        ));
    }
    if let Some(id) = scholar::detect_arxiv_id(target).or_else(|| paper?.arxiv_id.clone()) {
        links.push(format!(
            "https://export.arxiv.org/api/query?id_list={}",
            url_encode(&id)
        ));
    }
    if let Some(id) = scholar::detect_pmid(target).or_else(|| paper?.pmid.clone()) {
        links.push(format!(
            "https://pubmed.ncbi.nlm.nih.gov/{}/",
            url_encode(&id)
        ));
    }
    if links.is_empty() {
        links.push(format!(
            "https://api.openalex.org/works?search={}&per-page=3",
            url_encode(target)
        ));
    }
    links
}

fn trial_ids<'a>(ids: impl Iterator<Item = &'a String>, limit: usize) -> Vec<String> {
    let mut unique = Vec::new();
    for id in ids.filter_map(|v| scholar::normalize_nct_id(v)) {
        if !unique.contains(&id) {
            unique.push(id);
            if unique.len() == limit {
                break;
            }
        }
    }
    unique
}

fn model_kind(kind: Option<&str>) -> Result<&'static str, EngineError> {
    huggingface::artifact_kind(kind.unwrap_or("model"))
        .ok_or_else(|| EngineError::Invalid("expected model or dataset".into()))
}

impl Engine {
    fn public_url(&self, raw: &str) -> Result<String, EngineError> {
        let url = validate_safe_arg(raw, &self.cfg.policy.dlp)?;
        if !rustcrawl::crawl_target_ok(&url) {
            return Err(EngineError::Invalid("expected a public HTTP(S) URL".into()));
        }
        Ok(url)
    }

    async fn crawl(&self, url: &str, cap: usize) -> Result<CrawlDocument, String> {
        match rustcrawl::fetch_page(&self.cfg, &self.cache, url, cap).await {
            Ok(Some(document)) => Ok(document),
            Ok(None) if self.cfg.crawl_url.is_none() => Err(
                "Configure RUSTCRAWL_URL or MEKIKI_CRAWL_URL to fetch pages with RustCrawl".into(),
            ),
            Ok(None) => {
                Err("RustCrawl unavailable under this privacy profile or configuration".into())
            }
            Err(_) => Err("RustCrawl fetch failed. Check the service with mekiki doctor".into()),
        }
    }

    async fn trials(&self, ids: &[String]) -> Vec<ClinicalTrialInfo> {
        let mut tasks = tokio::task::JoinSet::new();
        for id in ids {
            if validate_safe_arg(id, &self.cfg.policy.dlp).is_err() {
                continue;
            }
            // An offline miss has the same shape as a confirmed 404.
            if self.cfg.privacy == PrivacyProfile::Offline
                && self
                    .cache
                    .get_fresh(&format!("scholar:trial:{id}"))
                    .ok()
                    .flatten()
                    .is_none()
            {
                continue;
            }
            let cfg = self.cfg.clone();
            let cache = self.cache.clone();
            let id = id.clone();
            tasks.spawn(async move { scholar::lookup_clinical_trial(&cfg, &cache, &id).await });
        }
        let mut trials = Vec::new();
        while let Some(result) = tasks.join_next().await {
            if let Ok(Ok(trial)) = result {
                trials.push(trial);
            }
        }
        trials.sort_by_key(|trial| ids.iter().position(|id| id == &trial.nct_id));
        trials
    }

    pub async fn verify_paper(
        &self,
        params: PaperVerifyParams,
    ) -> Result<PaperVerifyReport, EngineError> {
        let target = validate_query(&params.target, &self.cfg.policy.dlp)?;
        let url = params
            .url
            .as_deref()
            .map(|u| self.public_url(u))
            .transpose()?;
        if let Some(text) = params.text.as_deref()
            && text.len() > 16 * 1024 * 1024
        {
            return Err(EngineError::Invalid(
                "local paper text exceeds 16 MiB limit".to_owned(),
            ));
        }
        let mut a = Assessment::default();
        let paper = match scholar::lookup_paper(&self.cfg, &self.cache, &target).await {
            Ok(Some(p)) => {
                a.add("existence", Pass, "Paper found", "");
                a.publication(&p);
                Some(p)
            }
            Ok(None) if self.cfg.privacy != PrivacyProfile::Offline => {
                a.add("existence", Fail, "Paper not found", "paper_not_found");
                None
            }
            _ => {
                a.add(
                    "existence",
                    Warn,
                    "Paper evidence incomplete (lookup failed or offline cache miss)",
                    "paper_unavailable",
                );
                None
            }
        };
        let document = if let Some(url) = &url {
            match self.crawl(url, MAX_CRAWL_BYTES).await {
                Ok(doc) => Some(doc),
                Err(warning) => {
                    a.add("crawl", Warn, warning, "crawl_unavailable");
                    None
                }
            }
        } else {
            None
        };
        let combined = [
            paper.as_ref().map(|p| p.title.as_str()),
            paper.as_ref().and_then(|p| p.abstract_excerpt.as_deref()),
            params.text.as_deref(),
            document.as_ref().map(|d| d.content.as_str()),
        ]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
        let forensics =
            (!combined.is_empty()).then(|| forensics::scrutinize_text(&target, &combined));
        let ids = trial_ids(
            paper
                .iter()
                .flat_map(|p| &p.clinical_trial_ids)
                .chain(forensics.iter().flat_map(|f| &f.extracted_refs.nct_ids)),
            usize::MAX,
        );
        let clinical_trials = self.trials(&ids[..ids.len().min(5)]).await;
        if ids.len() > 5 {
            a.add(
                "trial_coverage",
                Warn,
                format!(
                    "{} discovered, 5 attempted, {} checked, {} omitted",
                    ids.len(),
                    clinical_trials.len(),
                    ids.len() - 5
                ),
                "trial_limit",
            );
        }
        if ids.is_empty() {
            a.add(
                "clinical_trials",
                Pass,
                "no clinical trial IDs referenced",
                "",
            );
        } else if clinical_trials.iter().any(|t| !t.exists) {
            a.add(
                "clinical_trials",
                Fail,
                "Referenced trial not found",
                "clinical_trial_missing",
            );
        } else if clinical_trials.len() != ids.len().min(5) {
            a.add(
                "clinical_trials",
                Warn,
                "Some trial lookups unavailable",
                "clinical_trial_unavailable",
            );
        } else {
            a.add("clinical_trials", Pass, "Referenced trials found", "");
        }
        let mut reproducible_checks = paper_links(&target, paper.as_ref());
        reproducible_checks.extend(
            ids.iter()
                .take(5)
                .map(|id| format!("https://clinicaltrials.gov/api/v2/studies/{id}")),
        );
        if let Some(doc) = &document {
            reproducible_checks.push(doc.url.clone());
        }
        if let Some(report) = &forensics {
            a.add(
                "forensic_integrity",
                report.verdict,
                &report.summary,
                "forensic_findings",
            );
            reproducible_checks.push(format!(
                "mekiki scrutinize combined.txt --kind text --json  # SHA256 {}",
                report.sha256
            ));
        } else {
            a.add(
                "forensic_integrity",
                Warn,
                "No text available to scan",
                "forensics_unavailable",
            );
        }
        a.injection(
            paper.as_ref().is_some_and(|p| p.prompt_injection_suspected)
                || document
                    .as_ref()
                    .is_some_and(|d| d.prompt_injection_suspected)
                || clinical_trials.iter().any(|t| t.prompt_injection_suspected)
                || forensics
                    .as_ref()
                    .is_some_and(|r| r.findings.iter().any(|f| f.category == "prompt_injection")),
        );
        let status = a.status();
        Ok(PaperVerifyReport {
            summary: format!("Paper {target}: {status:?}"),
            target,
            status,
            recommended_action: action(status, "cite_or_use"),
            checks: a.checks,
            risk_flags: a.flags,
            paper,
            clinical_trials,
            crawled_url: document.map(|d| d.url),
            forensics,
            reproducible_checks,
        })
    }

    pub async fn discover_papers(
        &self,
        params: PaperDiscoverParams,
    ) -> Result<PaperDiscoverResult, EngineError> {
        let query = validate_query(&params.query, &self.cfg.policy.dlp)?;
        let field = params
            .field
            .as_deref()
            .map(|f| validate_query(f, &self.cfg.policy.dlp))
            .transpose()?;
        let limit = params.limit.unwrap_or(10).clamp(1, MAX_DISCOVER_LIMIT);
        let (papers, web) = tokio::join!(
            scholar::discover_papers(&self.cfg, &self.cache, &query, field.as_deref(), limit),
            rustxng::search_with_engines(
                &self.cfg,
                &self.cache,
                &query,
                None,
                Some("arxiv,openalex,crossref,pubmed"),
                limit
            )
        );
        let (papers, mut warnings) =
            papers.unwrap_or_else(|_| (vec![], vec!["Scholar search unavailable".into()]));
        let web_hits = web.unwrap_or_else(|_| {
            warnings.push("RustXNG search unavailable".into());
            vec![]
        });
        if self.cfg.privacy == PrivacyProfile::Offline && papers.is_empty() && web_hits.is_empty() {
            warnings.push("No cached paper results available offline".into());
        }
        Ok(PaperDiscoverResult {
            query,
            field,
            privacy: self.cfg.privacy,
            papers,
            web_hits,
            warnings,
        })
    }

    pub async fn paper_citations(
        &self,
        params: PaperCitationParams,
    ) -> Result<PaperCitationResult, EngineError> {
        let target = validate_query(&params.target, &self.cfg.policy.dlp)?;
        let direction = params.direction.trim().to_ascii_lowercase();
        if !matches!(direction.as_str(), "refs" | "cites") {
            return Err(EngineError::Invalid(
                "citation direction must be refs or cites".into(),
            ));
        }
        let limit = params.limit.unwrap_or(10).clamp(1, MAX_DISCOVER_LIMIT);
        let mut warnings = Vec::new();
        let papers =
            match scholar::lookup_citations(&self.cfg, &self.cache, &target, &direction, limit)
                .await
            {
                Ok(papers) => papers,
                Err(e @ ClientError::Invalid(_)) => return Err(e.into()),
                Err(e) => {
                    warnings.push(format!(
                        "Citation lookup unavailable: {}",
                        clean(&e.to_string(), 200).0
                    ));
                    Vec::new()
                }
            };
        if self.cfg.privacy == PrivacyProfile::Offline && papers.is_empty() {
            warnings.push("No cached citation results available offline".into());
        }
        let summary = format!(
            "Citations ({direction}) for {target}: {} paper(s)",
            papers.len()
        );
        Ok(PaperCitationResult {
            target,
            direction,
            privacy: self.cfg.privacy,
            papers,
            warnings,
            summary,
        })
    }

    pub async fn search_models(
        &self,
        params: ModelSearchParams,
    ) -> Result<ModelSearchResult, EngineError> {
        let query = validate_query(&params.query, &self.cfg.policy.dlp)?;
        let kind = model_kind(params.kind.as_deref())?;
        let limit = params.limit.unwrap_or(10).clamp(1, MAX_DISCOVER_LIMIT);
        let artifacts = huggingface::search(&self.cfg, &self.cache, kind, &query, limit).await?;
        let mut warnings = Vec::new();
        if self.cfg.privacy == PrivacyProfile::Offline && artifacts.is_empty() {
            warnings.push("No cached Hub results available offline".into());
        }
        Ok(ModelSearchResult {
            query,
            kind: kind.into(),
            privacy: self.cfg.privacy,
            artifacts,
            warnings,
        })
    }

    pub async fn verify_model(
        &self,
        params: ModelVerifyParams,
    ) -> Result<ModelVerifyReport, EngineError> {
        let id = validate_safe_arg(&params.id, &self.cfg.policy.dlp)?;
        let kind = model_kind(params.kind.as_deref())?;
        if huggingface::validate_hf_id(&id).as_deref() != Some(&id) {
            return Err(EngineError::Invalid(
                "expected a Hub owner/name identifier".into(),
            ));
        }
        let mut a = Assessment::default();
        let artifact = match huggingface::lookup(&self.cfg, &self.cache, kind, &id).await {
            Ok(info) if info.exists || info.fetch_attempted => Some(info),
            Err(e @ ClientError::Invalid(_)) => return Err(e.into()),
            _ => None,
        };
        let mut linked_papers = Vec::new();
        match &artifact {
            None => a.add(
                "existence",
                Warn,
                "Hub lookup unavailable or offline cache miss",
                "artifact_unavailable",
            ),
            Some(info) if !info.exists => a.add(
                "existence",
                Fail,
                "Artifact not found on the Hub",
                "artifact_missing",
            ),
            Some(info) => {
                a.add("existence", Pass, "Hub artifact found", "");
                for (name, files) in [
                    ("unsafe_pickle_weights", &info.unsafe_pickle_files),
                    ("custom_remote_code", &info.custom_code_files),
                ] {
                    if files.is_empty() {
                        a.add(name, Pass, "No matching files reported", "");
                    } else {
                        a.add(
                            name,
                            Warn,
                            format!("Review {} matching files before use", files.len()),
                            name,
                        );
                    }
                }
                if kind == "model" {
                    if info.safetensors_present {
                        a.add("safetensors", Pass, "Safetensors present", "");
                    } else {
                        a.add(
                            "safetensors",
                            Warn,
                            "No safetensors reported",
                            "safetensors_missing",
                        );
                    }
                }
                if let Some(license) = info.license.as_deref().filter(|s| !s.trim().is_empty()) {
                    a.add("license", Pass, license, "");
                } else {
                    a.add("license", Warn, "License unavailable", "license_unknown");
                }
                let mut attempted = 0;
                for raw in info.arxiv_ids.iter().take(3) {
                    if scholar::detect_arxiv_id(raw).is_none()
                        || validate_query(raw, &self.cfg.policy.dlp).is_err()
                    {
                        continue;
                    }
                    attempted += 1;
                    if let Ok(Some(paper)) =
                        scholar::lookup_paper(&self.cfg, &self.cache, raw).await
                    {
                        linked_papers.push(paper);
                    }
                }
                if info.arxiv_ids.len() > attempted {
                    a.add(
                        "paper_coverage",
                        Warn,
                        format!(
                            "{} discovered, {attempted} attempted, {} checked, {} omitted",
                            info.arxiv_ids.len(),
                            linked_papers.len(),
                            info.arxiv_ids.len() - attempted
                        ),
                        "paper_limit",
                    );
                }
                if linked_papers.iter().any(|p| retracted(p) || p.withdrawn) {
                    a.add(
                        "linked_papers",
                        Fail,
                        "Linked paper retracted or withdrawn",
                        "linked_paper_retracted",
                    );
                } else if linked_papers.len() != info.arxiv_ids.len().min(3)
                    || linked_papers.iter().any(|p| p.is_retracted.is_none())
                {
                    a.add(
                        "linked_papers",
                        Warn,
                        "Linked paper status unavailable",
                        "linked_paper_unknown",
                    );
                } else {
                    a.add(
                        "linked_papers",
                        Pass,
                        format!("Checked {} linked papers", linked_papers.len()),
                        "",
                    );
                }
                a.injection(
                    info.prompt_injection_suspected
                        || linked_papers.iter().any(|p| p.prompt_injection_suspected),
                );
            }
        }
        let status = a.status();
        Ok(ModelVerifyReport {
            summary: format!("Hub {kind} {id}: {status:?}"),
            id,
            kind: kind.into(),
            status,
            recommended_action: action(status, "use"),
            checks: a.checks,
            risk_flags: a.flags,
            artifact,
            linked_papers,
        })
    }

    pub async fn verify_advisory(
        &self,
        params: AdvisoryVerifyParams,
    ) -> Result<AdvisoryVerifyReport, EngineError> {
        let id = validate_safe_arg(&params.id, &self.cfg.policy.dlp)?;
        let mut a = Assessment::default();
        let advisory = match osv::lookup_advisory(&self.cfg, &self.cache, &id).await {
            Ok(info) if info.exists => {
                a.add("existence", Pass, "Advisory found in OSV", "");
                if let Some(date) = &info.withdrawn {
                    a.add(
                        "withdrawal_status",
                        Warn,
                        format!("Withdrawn on {date}"),
                        "advisory_withdrawn",
                    );
                } else {
                    a.add("withdrawal_status", Pass, "No withdrawal reported", "");
                }
                a.injection(info.prompt_injection_suspected);
                Some(info)
            }
            Ok(info)
                if self.cfg.privacy != PrivacyProfile::Offline
                    || self
                        .cache
                        .get_fresh(&format!("osv:advisory:{}", id.to_ascii_uppercase()))?
                        .is_some() =>
            {
                a.add(
                    "existence",
                    Fail,
                    "Advisory not found in OSV",
                    "advisory_missing",
                );
                Some(info)
            }
            Err(e @ ClientError::Invalid(_)) => return Err(e.into()),
            _ => {
                a.add(
                    "existence",
                    Warn,
                    "OSV unavailable or offline cache miss",
                    "advisory_unavailable",
                );
                None
            }
        };
        let status = a.status();
        Ok(AdvisoryVerifyReport {
            summary: format!("Advisory {id}: {status:?}"),
            id,
            status,
            recommended_action: action(status, "reference"),
            checks: a.checks,
            risk_flags: a.flags,
            advisory,
        })
    }

    pub async fn scrutinize_url(
        &self,
        params: UrlScrutinyParams,
    ) -> Result<UrlScrutinyReport, EngineError> {
        let url = self.public_url(&params.url)?;
        let mut warnings = Vec::new();
        let document = match self
            .crawl(&url, params.max_bytes.unwrap_or(MAX_CRAWL_BYTES))
            .await
        {
            Ok(doc) => {
                if doc.prompt_injection_suspected {
                    warnings.push("Possible prompt injection on page".into());
                }
                if doc.content.trim().is_empty() {
                    warnings.push("No page text available".into());
                }
                Some(doc)
            }
            Err(message) => {
                warnings.push(message);
                None
            }
        };
        let forensics = document
            .as_ref()
            .map(|d| forensics::scrutinize_text(&url, &d.content))
            .map(|r| forensics::apply_profile(r, params.profile));
        let mut verified_papers = Vec::new();
        let mut verified_advisories = Vec::new();
        let mut verified_trials = Vec::new();
        let mut status = Warn;
        let mut coverage = String::new();
        if let Some(report) = &forensics {
            status = report.verdict;
            let refs = &report.extracted_refs;
            for target in refs.dois.iter().chain(&refs.arxiv_ids).take(3) {
                match self
                    .verify_paper(PaperVerifyParams {
                        target: target.clone(),
                        text: None,
                        url: None,
                    })
                    .await
                {
                    Ok(result) => {
                        status = worst(status, result.status);
                        verified_papers.push(result);
                    }
                    Err(_) => warnings.push("Unable to verify a paper reference".into()),
                }
            }
            for id in refs.cve_ids.iter().chain(&refs.ghsa_ids).take(3) {
                match self
                    .verify_advisory(AdvisoryVerifyParams { id: id.clone() })
                    .await
                {
                    Ok(result) => {
                        status = worst(status, result.status);
                        verified_advisories.push(result);
                    }
                    Err(_) => warnings.push("Unable to verify an advisory reference".into()),
                }
            }
            let ids = trial_ids(refs.nct_ids.iter(), 3);
            verified_trials = self.trials(&ids).await;
            let papers = refs.dois.len() + refs.arxiv_ids.len();
            let advisories = refs.cve_ids.len() + refs.ghsa_ids.len();
            let discovered = papers
                + advisories
                + refs.nct_ids.len()
                + refs.pmids.len()
                + refs.github_slugs.len();
            let attempted = papers.min(3) + advisories.min(3) + ids.len();
            let checked = verified_papers
                .iter()
                .filter(|r| !r.risk_flags.iter().any(|f| f == "paper_unavailable"))
                .count()
                + verified_advisories
                    .iter()
                    .filter(|r| r.advisory.is_some())
                    .count()
                + verified_trials.len();
            let omitted = discovered - attempted;
            coverage = format!(
                " Reference coverage was {discovered} discovered, {attempted} attempted, {checked} checked, {omitted} omitted. Checks cover up to 3 each for DOI/arXiv papers, advisories and trials. PMIDs and repositories are excluded."
            );
            if omitted > 0 || checked < attempted {
                warnings.push(coverage.trim().to_owned());
            }
            if verified_trials.len() != ids.len() {
                warnings.push("Some trial lookups unavailable".into());
            }
            if verified_trials.iter().any(|t| !t.exists) {
                status = Fail;
            }
            if verified_trials.iter().any(|t| t.prompt_injection_suspected) {
                warnings.push("Possible injection in trial metadata".into());
            }
        }
        if !warnings.is_empty() {
            status = worst(status, Warn);
        }
        Ok(UrlScrutinyReport {
            summary: format!("Page {url}: {status:?}{coverage}"),
            url,
            status,
            recommended_action: action(status, "accept"),
            document,
            forensics,
            verified_papers,
            verified_advisories,
            verified_trials,
            warnings,
        })
    }
}

const MAX_BINARY: usize = 2 * 1024 * 1024;

fn decode_base64(content: &str) -> Result<Vec<u8>, EngineError> {
    let invalid = || EngineError::Invalid("invalid or oversized base64 artifact".into());
    if content.is_empty()
        || !content.len().is_multiple_of(4)
        || content.len() > MAX_BINARY.div_ceil(3) * 4
    {
        return Err(invalid());
    }
    let mut bytes = Vec::with_capacity(content.len() / 4 * 3);
    let mut bits = 0;
    let mut buffer = 0u16;
    let data = content.trim_end_matches('=');
    if content.len() - data.len() > 2 {
        return Err(invalid());
    }
    for byte in data.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(invalid()),
        };
        buffer = (buffer << 6) | u16::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    if bytes.len() > MAX_BINARY || buffer & ((1 << bits) - 1) != 0 {
        return Err(invalid());
    }
    Ok(bytes)
}

pub fn scrutinize_artifact_inline(
    source: &str,
    kind: &str,
    content: &str,
    filename: Option<&str>,
) -> Result<ArtifactScrutinyReport, EngineError> {
    for label in [Some(source), filename].into_iter().flatten() {
        if label.is_empty()
            || label.len() > 255
            || label.contains(['/', '\\', ':'])
            || matches!(label, "." | "..")
            || label.chars().any(char::is_control)
        {
            return Err(EngineError::Invalid(
                "expected a short artifact label without a path".into(),
            ));
        }
    }
    let source = clean(source, 255).0;
    let source = source.as_str();
    match kind {
        "text" => Ok(forensics::scrutinize_text(source, content)),
        "xml" | "jats" if forensics::jats::is_article(content) => {
            Ok(forensics::scrutinize_jats(source, content))
        }
        "xml" => Ok(forensics::scrutinize_text(source, content)),
        "jats" => Err(EngineError::Invalid("expected a JATS article root".into())),
        "csv" => Ok(forensics::scrutinize_csv(source, content)),
        "code" => Ok(forensics::scrutinize_code(
            source,
            &clean(filename.unwrap_or(source), 255).0,
            content,
        )),
        "xlsx_base64" => forensics::scrutinize_xlsx_bytes(source, &decode_base64(content)?)
            .map_err(EngineError::Invalid),
        "image_base64" => forensics::scrutinize_image_bytes(source, &decode_base64(content)?)
            .map_err(EngineError::Invalid),
        "pdf_base64" => forensics::scrutinize_pdf_bytes(source, &decode_base64(content)?)
            .map_err(EngineError::Invalid),
        "binary_base64" => forensics::scrutinize_binary_bytes(source, &decode_base64(content)?)
            .map_err(EngineError::Invalid),
        "model_base64" => forensics::scrutinize_model_bytes(source, &decode_base64(content)?)
            .map_err(EngineError::Invalid),
        _ => Err(EngineError::Invalid(
            "unsupported inline artifact kind".into(),
        )),
    }
}
