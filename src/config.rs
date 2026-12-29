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

impl PrivacyProfile {
    /// Parses a profile name, rejecting anything unrecognized.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "selfhosted" | "self-hosted" | "self_hosted" => Ok(Self::SelfHosted),
            "offline" => Ok(Self::Offline),
            "standard" => Ok(Self::Standard),
            _ => Err(ConfigError::Invalid(format!(
                "unknown privacy profile {:?} (expected strict, self-hosted, offline, or standard)",
                raw.trim()
            ))),
        }
    }

    // A typo must never downgrade to the more permissive default.
    fn from_env_value(raw: Option<&std::ffi::OsStr>) -> Result<Self, ConfigError> {
        let Some(raw) = raw else {
            return Ok(Self::default());
        };
        let text = raw
            .to_str()
            .ok_or_else(|| ConfigError::Invalid("MEKIKI_PRIVACY is not valid UTF-8".to_owned()))?;
        if text.trim().is_empty() {
            Ok(Self::default())
        } else {
            Self::parse(text)
        }
    }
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
const MAX_QUERY_LEN_LIMIT: usize = 8192;
const ENTROPY_THRESHOLD_RANGE: std::ops::RangeInclusive<f64> = 1.0..=8.0;

/// Marks a cache path that must stay in memory.
pub const IN_MEMORY_CACHE: &str = ":memory:";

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

fn symlink_refused(path: &std::path::Path) -> ConfigError {
    ConfigError::Invalid(format!("refusing symlink policy file: {}", path.display()))
}

#[cfg(unix)]
fn open_error(path: &std::path::Path, reject_symlink: bool, error: std::io::Error) -> ConfigError {
    if reject_symlink && error.raw_os_error() == Some(libc::ELOOP) {
        symlink_refused(path)
    } else {
        ConfigError::Io(error)
    }
}

#[cfg(not(unix))]
fn open_error(_: &std::path::Path, _: bool, error: std::io::Error) -> ConfigError {
    ConfigError::Io(error)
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
        let policy = base.try_into::<Policy>().map_err(ConfigError::Parse)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Rejects numeric settings that would silently disable DLP checks.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=MAX_QUERY_LEN_LIMIT).contains(&self.dlp.max_query_len) {
            return Err(ConfigError::Invalid(format!(
                "dlp.max_query_len must be within 1..={MAX_QUERY_LEN_LIMIT}"
            )));
        }
        // `contains` is false for NaN, so non-finite values are rejected too.
        if !ENTROPY_THRESHOLD_RANGE.contains(&self.dlp.high_entropy_threshold) {
            return Err(ConfigError::Invalid(format!(
                "dlp.high_entropy_threshold must be within {:.1}..={:.1}",
                ENTROPY_THRESHOLD_RANGE.start(),
                ENTROPY_THRESHOLD_RANGE.end()
            )));
        }
        Ok(())
    }

    fn open_policy_file(
        path: &std::path::Path,
        reject_symlink: bool,
    ) -> Result<fs::File, ConfigError> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // O_NONBLOCK keeps a FIFO from hanging the open before its type is checked.
            let nofollow = if reject_symlink { libc::O_NOFOLLOW } else { 0 };
            options.custom_flags(libc::O_NONBLOCK | nofollow);
        }
        #[cfg(not(unix))]
        if reject_symlink && fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(symlink_refused(path));
        }
        options
            .open(path)
            .map_err(|e| open_error(path, reject_symlink, e))
    }

    fn load_file_checked(
        path: &std::path::Path,
        reject_symlink: bool,
    ) -> Result<Self, ConfigError> {
        use std::io::Read as _;

        let file = Self::open_policy_file(path, reject_symlink)?;
        // Inspect the opened handle so the checked file is the file that is read.
        let meta = file.metadata()?;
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
        file.take(MAX_POLICY_BYTES + 1).read_to_string(&mut raw)?;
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
// A shared temp directory would let other local users plant the database.
fn resolve_cache_path(explicit: Option<std::ffi::OsString>, cache_dir: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit.filter(|p| !p.is_empty()) {
        return PathBuf::from(path);
    }
    cache_dir
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("mekiki").join("cache.db"))
        .unwrap_or_else(|| PathBuf::from(IN_MEMORY_CACHE))
}

impl RuntimeConfig {
    pub fn from_env(policy_path: Option<&str>) -> Result<Self, ConfigError> {
        let privacy = PrivacyProfile::from_env_value(env::var_os("MEKIKI_PRIVACY").as_deref())?;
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
        let cache_path = resolve_cache_path(env::var_os("MEKIKI_CACHE"), dirs::cache_dir());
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{OsStr, OsString};

    #[test]
    fn privacy_parse_accepts_known_names_only() {
        for (raw, expected) in [
            ("strict", PrivacyProfile::Strict),
            (" Strict\n", PrivacyProfile::Strict),
            ("selfhosted", PrivacyProfile::SelfHosted),
            ("self-hosted", PrivacyProfile::SelfHosted),
            ("SELF_HOSTED", PrivacyProfile::SelfHosted),
            ("offline", PrivacyProfile::Offline),
            ("Standard", PrivacyProfile::Standard),
        ] {
            assert_eq!(PrivacyProfile::parse(raw).unwrap(), expected, "{raw:?}");
        }
        for raw in ["", "  ", "offine", "strict,offline", "none", "0"] {
            assert!(
                matches!(PrivacyProfile::parse(raw), Err(ConfigError::Invalid(_))),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn privacy_env_defaults_only_when_unset_or_blank() {
        for raw in [None, Some(""), Some(" \t")] {
            assert_eq!(
                PrivacyProfile::from_env_value(raw.map(OsStr::new)).unwrap(),
                PrivacyProfile::Standard
            );
        }
        assert!(PrivacyProfile::from_env_value(Some(OsStr::new("ofline"))).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            assert!(PrivacyProfile::from_env_value(Some(OsStr::from_bytes(b"\xff"))).is_err());
        }
    }

    #[test]
    fn cache_path_never_falls_back_to_a_shared_directory() {
        let memory = PathBuf::from(IN_MEMORY_CACHE);
        assert_eq!(resolve_cache_path(None, None), memory);
        assert_eq!(resolve_cache_path(Some(OsString::new()), None), memory);
        assert_eq!(resolve_cache_path(None, Some("relative".into())), memory);
        let base = std::env::temp_dir();
        assert_eq!(
            resolve_cache_path(None, Some(base.clone())),
            base.join("mekiki").join("cache.db")
        );
        assert_eq!(
            resolve_cache_path(Some("x.db".into()), None),
            PathBuf::from("x.db")
        );
    }

    #[cfg(unix)]
    #[test]
    fn checked_load_refuses_symlinks_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        std::fs::write(&real, "").unwrap();
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = Policy::load_file_checked(&link, true).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(Policy::load_file_checked(&link, false).is_ok());

        let fifo = dir.path().join("fifo.toml");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: c_path is a NUL-terminated string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let err = Policy::load_file_checked(&fifo, false).unwrap_err();
        assert!(err.to_string().contains("regular file"), "{err}");
    }
}
