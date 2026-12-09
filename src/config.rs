use serde::{Deserialize, Serialize};
use std::{env, fs, path::PathBuf};
use thiserror::Error;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub enum PrivacyProfile {
    Strict,
    SelfHosted,
    #[default]
    Standard,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlpPolicy {
    pub max_query_len: usize,
    pub block_local_paths: bool,
    pub block_emails: bool,
    pub block_private_ips: bool,
    pub block_high_entropy: bool,
    pub high_entropy_min_len: usize,
    pub high_entropy_threshold: f64,
    #[serde(default)]
    pub allowlist_tokens: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreWeights {
    pub maintenance: u32,
    pub adoption: u32,
    pub community: u32,
    pub readiness: u32,
    pub fit: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringProfiles {
    pub production_safe: ScoreWeights,
    pub fast_modern: ScoreWeights,
    pub minimal_deps: ScoreWeights,
}
fn default_min_scorecard_warn() -> f64 {
    6.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskPolicy {
    pub stale_days_warn: i64,
    pub stale_days_mature_override_stars: u64,
    pub slopsquat_max_age_days: i64,
    pub slopsquat_min_downloads: u64,
    #[serde(default = "default_min_scorecard_warn")]
    pub min_scorecard_warn: f64,
    pub copyleft_spdx: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub dlp: DlpPolicy,
    pub scoring: Scoring,
    pub risk: RiskPolicy,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scoring {
    pub profiles: ScoringProfiles,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read policy: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid policy: {0}")]
    Parse(#[from] toml::de::Error),
}
impl Policy {
    #[allow(clippy::should_implement_trait)]
    pub fn default() -> Result<Self, ConfigError> {
        Ok(toml::from_str(include_str!(
            "../config/default_policy.toml"
        ))?)
    }
    pub fn load(path: Option<&str>) -> Result<Self, ConfigError> {
        match path {
            Some(p) => Ok(toml::from_str(&fs::read_to_string(p)?)?),
            None => Self::default(),
        }
    }
    pub fn weights_for(&self, profile: &str) -> &ScoreWeights {
        match profile.to_ascii_lowercase().replace('-', "_").as_str() {
            "fast_modern" => &self.scoring.profiles.fast_modern,
            "minimal_deps" => &self.scoring.profiles.minimal_deps,
            _ => &self.scoring.profiles.production_safe,
        }
    }
}
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub privacy: PrivacyProfile,
    pub policy: Policy,
    pub search_url: Option<String>,
    pub ca_bundle: Option<PathBuf>,
    pub cache_path: PathBuf,
    pub allow_unauth_github: bool,
}
impl RuntimeConfig {
    pub fn from_env(policy_path: Option<&str>) -> Result<Self, ConfigError> {
        let privacy = env::var("MEKIKI_PRIVACY")
            .ok()
            .and_then(|s| match s.to_ascii_lowercase().as_str() {
                "strict" => Some(PrivacyProfile::Strict),
                "selfhosted" | "self-hosted" => Some(PrivacyProfile::SelfHosted),
                "offline" => Some(PrivacyProfile::Offline),
                "standard" => Some(PrivacyProfile::Standard),
                _ => None,
            })
            .unwrap_or_default();
        let path = env::var("MEKIKI_POLICY").ok();
        let policy = Policy::load(policy_path.or(path.as_deref()))?;
        let search_url = ["MEKIKI_SEARCH_URL", "RUSTXNG_URL", "SEARXNG_URL"]
            .iter()
            .find_map(|k| env::var(k).ok());
        let ca_bundle = env::var("MEKIKI_CA_BUNDLE")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let cache_path = env::var_os("MEKIKI_CACHE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                dirs::cache_dir()
                    .unwrap_or_else(env::temp_dir)
                    .join("mekiki")
                    .join("cache.db")
            });
        let allow_unauth_github = env::var("MEKIKI_ALLOW_UNAUTH_GITHUB")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(true);
        Ok(Self {
            privacy,
            policy,
            search_url,
            ca_bundle,
            cache_path,
            allow_unauth_github,
        })
    }
}
