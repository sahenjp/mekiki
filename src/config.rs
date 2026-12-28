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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct ScoreWeights {
    pub maintenance: u32,
    pub adoption: u32,
    pub community: u32,
    pub readiness: u32,
    pub fit: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoringProfiles {
    pub production_safe: ScoreWeights,
    pub fast_modern: ScoreWeights,
    pub minimal_deps: ScoreWeights,
}
fn default_min_scorecard_warn() -> f64 {
    6.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskPolicy {
    pub stale_days_warn: i64,
    pub stale_days_mature_override_stars: u64,
    pub slopsquat_max_age_days: i64,
    pub slopsquat_min_downloads: u64,
    #[serde(default = "default_min_scorecard_warn")]
    pub min_scorecard_warn: f64,
    pub copyleft_spdx: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrustedRegistry {
    pub ecosystem: String,
    pub url_prefix: String,
    pub packages: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HookPolicy {
    pub trusted_registries: Vec<TrustedRegistry>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub dlp: DlpPolicy,
    pub scoring: Scoring,
    pub risk: RiskPolicy,
    #[serde(default)]
    pub hook: HookPolicy,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scoring {
    pub profiles: ScoringProfiles,
}

const MAX_POLICY_BYTES: u64 = 256 * 1024;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read policy: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid policy: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid policy: {0}")]
    Invalid(String),
}

fn merge_toml_tables(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_map), toml::Value::Table(overlay_map)) => {
            for (k, v) in overlay_map {
                if let Some(existing) = base_map.get_mut(&k) {
                    merge_toml_tables(existing, v);
                } else {
                    base_map.insert(k, v);
                }
            }
        }
        (base_slot, overlay_val) => {
            *base_slot = overlay_val;
        }
    }
}

pub fn user_policy_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("mekiki").join("policy.toml"))
}

impl Policy {
    #[allow(clippy::should_implement_trait)]
    pub fn default() -> Result<Self, ConfigError> {
        Ok(toml::from_str(include_str!(
            "../config/default_policy.toml"
        ))?)
    }

    /// Parse a partial or complete policy TOML, merging specified keys onto
    /// the embedded default policy while rejecting unknown fields.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let mut base: toml::Value = toml::from_str(include_str!("../config/default_policy.toml"))?;
        let overlay: toml::Value = toml::from_str(raw)?;
        if !overlay.is_table() {
            return Err(ConfigError::Invalid(
                "policy root must be a TOML table".to_owned(),
            ));
        }
        merge_toml_tables(&mut base, overlay);
        base.try_into::<Policy>().map_err(ConfigError::Parse)
    }

    fn load_file_checked(
        path: &std::path::Path,
        reject_symlink: bool,
    ) -> Result<Self, ConfigError> {
        use std::io::Read as _;

        let meta = if reject_symlink {
            let sym_meta = fs::symlink_metadata(path)?;
            if sym_meta.file_type().is_symlink() {
                return Err(ConfigError::Invalid(format!(
                    "refusing symlink policy file: {}",
                    path.display()
                )));
            }
            sym_meta
        } else {
            fs::metadata(path)?
        };
        if !meta.is_file() {
            return Err(ConfigError::Invalid(format!(
                "policy path is not a regular file: {}",
                path.display()
            )));
        }
        if meta.len() > MAX_POLICY_BYTES {
            return Err(ConfigError::Invalid(format!(
                "policy file exceeds {} KiB limit: {}",
                MAX_POLICY_BYTES / 1024,
                path.display()
            )));
        }
        let mut raw = String::new();
        fs::File::open(path)?
            .take(MAX_POLICY_BYTES + 1)
            .read_to_string(&mut raw)?;
        if raw.len() as u64 > MAX_POLICY_BYTES {
            return Err(ConfigError::Invalid(format!(
                "policy file exceeds {} KiB limit: {}",
                MAX_POLICY_BYTES / 1024,
                path.display()
            )));
        }
        Self::from_toml_str(&raw)
    }

    pub fn load(path: Option<&str>) -> Result<Self, ConfigError> {
        match path {
            Some(p) => Self::load_file_checked(std::path::Path::new(p), false),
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
    pub crawl_url: Option<String>,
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
        let env_policy = env::var("MEKIKI_POLICY")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let policy = if let Some(explicit) = policy_path.or(env_policy.as_deref()) {
            Policy::load(Some(explicit))?
        } else if let Some(user_path) = user_policy_path() {
            match fs::symlink_metadata(&user_path) {
                Ok(_) => Policy::load_file_checked(&user_path, true)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Policy::default()?,
                Err(e) => return Err(ConfigError::Io(e)),
            }
        } else {
            Policy::default()?
        };
        let first_url = |keys: &[&str]| {
            keys.iter()
                .filter_map(|key| env::var(key).ok())
                .map(|s| s.trim().to_owned())
                .find(|s| !s.is_empty())
        };
        let search_url = first_url(&["MEKIKI_SEARCH_URL", "RUSTXNG_URL", "SEARXNG_URL"]);
        let crawl_url = first_url(&["MEKIKI_CRAWL_URL", "RUSTCRAWL_URL"]);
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
            crawl_url,
            ca_bundle,
            cache_path,
            allow_unauth_github,
        })
    }
}
