use crate::config::{PrivacyProfile, RuntimeConfig};
use crate::security::{SafeHttpClient, scrub_secrets};
#[cfg(any(unix, windows))]
use rand::Rng;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
#[cfg(any(unix, windows))]
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const RELEASE_API: &str = "https://api.github.com/repos/sahenjp/mekiki/releases/latest";
const RELEASE_DOWNLOAD_BASE: &str = "https://github.com/sahenjp/mekiki/releases/download";
const MAX_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
/// Bounds the whole archive stream, including members that are skipped.
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;
const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseCheck {
    pub current_version: String,
    pub tag_name: String,
    pub latest_version: String,
    pub html_url: String,
    pub update_available: bool,
}

pub fn parse_version_tuple(tag: &str) -> Option<(u64, u64, u64)> {
    let core = tag
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['+', '-'])
        .next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer(current: &str, candidate: &str) -> bool {
    match (
        parse_version_tuple(current),
        parse_version_tuple(candidate.trim()),
    ) {
        (Some(current), Some(version)) => valid_release_tag(candidate.trim()) && version > current,
        _ => false,
    }
}

pub fn current_release_target() -> Option<(&'static str, &'static str)> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return Some(("x86_64-unknown-linux-gnu", "tar.gz"));
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        return Some(("aarch64-unknown-linux-gnu", "tar.gz"));
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        return Some(("aarch64-apple-darwin", "tar.gz"));
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        return Some(("x86_64-pc-windows-msvc", "zip"));
    }
    #[allow(unreachable_code)]
    None
}

fn valid_release_tag(tag: &str) -> bool {
    let core = tag
        .strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(tag);
    core.bytes().all(|b| b.is_ascii_digit() || b == b'.') && parse_version_tuple(core).is_some()
}

pub fn verify_sha256_manifest(
    checksums: &str,
    filename: &str,
    actual_hex: &str,
) -> Result<(), String> {
    let actual = actual_hex.trim().to_ascii_lowercase();
    if actual.len() != 64 || !actual.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("internal error: computed SHA-256 is malformed".to_owned());
    }
    for line in checksums.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.split_whitespace();
        let Some(expected) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else { continue };
        let name = name.strip_prefix('*').unwrap_or(name);
        if name != filename {
            continue;
        }
        if expected.len() == 64
            && expected.bytes().all(|b| b.is_ascii_hexdigit())
            && expected.eq_ignore_ascii_case(&actual)
        {
            return Ok(());
        }
        return Err(format!("SHA-256 mismatch for {filename}; refusing update"));
    }
    Err(format!(
        "SHA256SUMS.txt does not contain an entry for {filename}; refusing update"
    ))
}

pub async fn check_latest_release(cfg: &RuntimeConfig) -> Result<ReleaseCheck, String> {
    if cfg.privacy == PrivacyProfile::Offline {
        return Err(
            "offline privacy profile: update check requires network access; rerun with a non-offline privacy profile or use `cargo install mekiki`"
                .to_owned(),
        );
    }
    let client = SafeHttpClient::new_with_ca(cfg.search_url.as_deref(), cfg.ca_bundle.as_deref())
        .map_err(|e| {
        format!(
            "update client setup failed: {}",
            scrub_secrets(&e.to_string())
        )
    })?;
    let body = client
        .get_json::<Value>(RELEASE_API, None)
        .await
        .map_err(|e| {
            format!(
                "failed to check latest release: {}",
                scrub_secrets(&e.to_string())
            )
        })?;
    release_from_response(&body)
}

fn release_from_response(body: &Value) -> Result<ReleaseCheck, String> {
    let tag_name = body
        .get("tag_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "latest release response did not contain tag_name".to_owned())?
        .to_owned();
    let html_url = body
        .get("html_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.starts_with("https://github.com/sahenjp/mekiki/releases/"))
        .unwrap_or("https://github.com/sahenjp/mekiki/releases/latest")
        .to_owned();
    let current_version = env!("CARGO_PKG_VERSION").to_owned();
    let latest_version = tag_name.trim_start_matches(['v', 'V']).to_owned();
    let update_available = body.get("prerelease").and_then(Value::as_bool) != Some(true)
        && is_newer(&current_version, &tag_name);
    Ok(ReleaseCheck {
        current_version,
        tag_name,
        latest_version,
        html_url,
        update_available,
    })
}

fn is_allowed_download_host(host: Option<&str>) -> bool {
    host.is_some_and(|host| {
        ALLOWED_DOWNLOAD_HOSTS
            .iter()
            .any(|allowed| host.eq_ignore_ascii_case(allowed))
    })
}

fn update_download_client(cfg: &RuntimeConfig) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= MAX_REDIRECT_HOPS {
                attempt.error("too many redirects")
            } else if is_allowed_download_host(attempt.url().host_str()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("mekiki/", env!("CARGO_PKG_VERSION")));
    if let Some(path) = &cfg.ca_bundle {
        let certs = crate::security::net::load_ca_bundle(path).map_err(|e| {
            format!(
                "update CA bundle setup failed: {}",
                scrub_secrets(&e.to_string())
            )
        })?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| format!("update download client setup failed: {e}"))
}

async fn download_capped(
    client: &reqwest::Client,
    url: &str,
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut response = client.get(url).send().await.map_err(|e| {
        format!(
            "failed to download {label}: {}",
            scrub_secrets(&e.to_string())
        )
    })?;
    if !response.status().is_success() {
        return Err(format!(
            "failed to download {label}: HTTP {}",
            response.status()
        ));
    }
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_DOWNLOAD_BYTES)
    {
        return Err(format!("{label} exceeds 32 MiB download limit"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read {label}: {}", scrub_secrets(&e.to_string())))?
    {
        if out.len().saturating_add(chunk.len()) > MAX_DOWNLOAD_BYTES {
            return Err(format!("{label} exceeds 32 MiB download limit"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "mekiki.exe"
    } else {
        "mekiki"
    }
}

fn archive_path_status(path: &Path) -> Result<bool, String> {
    let mut saw_binary = false;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => saw_binary = part == std::ffi::OsStr::new(binary_name()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "archive member `{}` is unsafe (path traversal or absolute path)",
                    path.display()
                ));
            }
        }
    }
    Ok(saw_binary && path.file_name() == Some(std::ffi::OsStr::new(binary_name())))
}

fn read_binary_limited(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut limited = reader.take((MAX_DOWNLOAD_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("failed to read archived binary: {e}"))?;
    if out.len() > MAX_DOWNLOAD_BYTES {
        return Err("extracted binary exceeds 32 MiB limit".to_owned());
    }
    if out.is_empty() {
        return Err("extracted binary is empty".to_owned());
    }
    Ok(out)
}

/// Fails once more than `remaining` bytes have been read.
struct CappedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.remaining = self.remaining.checked_sub(read as u64).ok_or_else(|| {
            std::io::Error::other("release archive exceeds the decompressed size limit")
        })?;
        Ok(read)
    }
}

fn extract_tar_gz(archive: &[u8], limit: u64) -> Result<Vec<u8>, String> {
    let decoder = CappedReader {
        inner: flate2::read::GzDecoder::new(std::io::Cursor::new(archive)),
        remaining: limit,
    };
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| format!("failed to read release archive: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("failed to read release archive: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("failed to read archive member path: {e}"))?
            .into_owned();
        if !archive_path_status(&path)? {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(format!(
                "archive member `{}` is not a regular file",
                path.display()
            ));
        }
        return read_binary_limited(&mut entry);
    }
    Err("release archive did not contain the mekiki binary".to_owned())
}

fn zip_raw_path_is_unsafe(name: &str) -> bool {
    name.starts_with(['/', '\\'])
        || name.as_bytes().get(1) == Some(&b':')
        || name.split(['/', '\\']).any(|part| part == "..")
}

fn extract_zip(archive: &[u8]) -> Result<Vec<u8>, String> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(archive))
        .map_err(|e| format!("failed to read release archive: {e}"))?;
    for index in 0..archive.len() {
        let mut file = archive
            .by_index(index)
            .map_err(|e| format!("failed to read release archive: {e}"))?;
        let raw_name = file
            .name()
            .map(|n| n.into_owned())
            .unwrap_or_else(|_| "<invalid>".to_owned());
        if zip_raw_path_is_unsafe(&raw_name) {
            return Err(format!(
                "archive member `{raw_name}` is unsafe (path traversal or absolute path)"
            ));
        }
        let path = file
            .enclosed_name()
            .ok_or_else(|| format!("archive member `{raw_name}` is unsafe"))?;
        if !archive_path_status(&path)? {
            continue;
        }
        if !file.is_file() {
            return Err(format!(
                "archive member `{}` is not a regular file",
                path.display()
            ));
        }
        return read_binary_limited(&mut file);
    }
    Err("release archive did not contain the mekiki binary".to_owned())
}

fn install_guidance() -> &'static str {
    "Install manually with `cargo install mekiki` or `cargo binstall mekiki`."
}

fn replace_error(target: &Path, action: &str, error: std::io::Error) -> String {
    format!(
        "failed to {action} `{}`: {error}. {}",
        target.display(),
        install_guidance()
    )
}

#[cfg(any(unix, windows))]
fn stage_binary(binary: &[u8], target: &Path) -> Result<PathBuf, String> {
    let dir = target
        .parent()
        .ok_or_else(|| "current executable has no parent directory".to_owned())?;
    let mut nonce = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce);
    let path = dir.join(format!(".mekiki-update-{}", hex::encode(nonce)));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut staged = options
        .open(&path)
        .map_err(|e| replace_error(target, "stage update beside", e))?;
    let result = staged
        .write_all(binary)
        .map_err(|e| replace_error(target, "stage update beside", e));
    #[cfg(unix)]
    let result = result.and_then(|()| {
        use std::os::unix::fs::PermissionsExt;
        staged
            .set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|e| replace_error(target, "mark update executable for", e))
    });
    // Flush to disk before the rename can expose a partial file after a crash.
    let result = result.and_then(|()| {
        staged
            .sync_all()
            .map_err(|e| replace_error(target, "flush update beside", e))
    });
    drop(staged);
    if result.is_err() {
        let _ = fs::remove_file(&path);
    }
    result.map(|()| path)
}

#[cfg(unix)]
fn replace_current_exe(new_binary: &[u8]) -> Result<PathBuf, String> {
    let target =
        std::env::current_exe().map_err(|e| format!("failed to locate current executable: {e}"))?;
    let tmp = stage_binary(new_binary, &target)?;
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(replace_error(&target, "replace", e));
    }
    Ok(target)
}

#[cfg(windows)]
fn replace_current_exe(new_binary: &[u8]) -> Result<PathBuf, String> {
    let target =
        std::env::current_exe().map_err(|e| format!("failed to locate current executable: {e}"))?;
    let old = target.with_file_name(format!(
        "{}.old",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mekiki.exe")
    ));
    let tmp = stage_binary(new_binary, &target)?;
    let result = (|| {
        if old.exists() {
            fs::remove_file(&old).map_err(|e| replace_error(&old, "remove previous backup", e))?;
        }
        fs::rename(&target, &old)
            .map_err(|e| replace_error(&target, "move current executable", e))?;
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::rename(&old, &target);
            return Err(replace_error(&target, "install updated executable", e));
        }
        Ok(target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(not(any(unix, windows)))]
fn replace_current_exe(_new_binary: &[u8]) -> Result<PathBuf, String> {
    Err(format!(
        "self-update is unsupported on this platform. {}",
        install_guidance()
    ))
}

pub async fn apply_update(cfg: &RuntimeConfig, release: &ReleaseCheck) -> Result<PathBuf, String> {
    let Some((target, archive_ext)) = current_release_target() else {
        return Err(format!(
            "self-update is unsupported for this OS/architecture. {}",
            install_guidance()
        ));
    };
    let tag = release.tag_name.trim();
    if !valid_release_tag(tag) {
        return Err(format!(
            "release tag `{tag}` is not a strict vMajor.Minor.Patch CalVer tag; refusing update"
        ));
    }
    let filename = format!("mekiki-{tag}-{target}.{archive_ext}");
    let base = format!("{RELEASE_DOWNLOAD_BASE}/{tag}");
    let archive_url = format!("{base}/{filename}");
    let sums_url = format!("{base}/SHA256SUMS.txt");
    let client = update_download_client(cfg)?;
    let (archive, sums) = tokio::join!(
        download_capped(&client, &archive_url, &filename),
        download_capped(&client, &sums_url, "SHA256SUMS.txt")
    );
    let archive = archive?;
    let sums = sums?;
    let sums =
        String::from_utf8(sums).map_err(|_| "SHA256SUMS.txt is not valid UTF-8".to_owned())?;
    let digest = Sha256::digest(&archive);
    verify_sha256_manifest(&sums, &filename, &hex::encode(digest))?;

    let binary = if archive_ext == "zip" {
        extract_zip(&archive)?
    } else {
        extract_tar_gz(&archive, MAX_DECOMPRESSED_BYTES)?
    };
    replace_current_exe(&binary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_version_tuple_accepts_calver_and_prefixed_semver() {
        assert_eq!(parse_version_tuple("0.4.0"), Some((0, 4, 0)));
        assert_eq!(parse_version_tuple("v2026.12.4"), Some((2026, 12, 4)));
        assert_eq!(parse_version_tuple("2027.1.0"), Some((2027, 1, 0)));
        assert_eq!(parse_version_tuple("1.2"), None);
        assert_eq!(parse_version_tuple("1.2.x"), None);
        assert_eq!(parse_version_tuple("1.2.3.4"), None);
        assert!(valid_release_tag("v2026.12.4"));
        assert!(!valid_release_tag("v2026.12.4+../../evil"));
        assert!(!valid_release_tag("v2026.12.4-rc.1"));
    }

    #[test]
    fn is_newer_orders_old_semver_and_calver() {
        assert!(is_newer("0.4.0", "2026.12.0"));
        assert!(is_newer("2026.12.0", "2026.12.4"));
        assert!(is_newer("2026.12.4", "v2027.1.0"));
        assert!(!is_newer("2026.12.4", "2026.12.4"));
        assert!(!is_newer("2026.12.4", "2026.12.3"));
        assert!(!is_newer("bad", "2026.12.4"));
    }

    #[test]
    fn latest_release_check_ignores_tags_that_cannot_be_applied() {
        for tag in [
            "v9999.1.2-rc.1",
            "v9999.1.2+build",
            "vv9999.1.2",
            "v9999.1.a",
            "v18446744073709551616.1.2",
        ] {
            assert!(!valid_release_tag(tag), "{tag}");
            assert!(
                !release_from_response(&serde_json::json!({"tag_name": tag}))
                    .unwrap()
                    .update_available,
                "{tag}"
            );
        }
        for prerelease in [true, false] {
            let release = release_from_response(
                &serde_json::json!({"tag_name": "v9999.1.2", "prerelease": prerelease}),
            )
            .unwrap();
            assert_eq!(release.update_available, !prerelease);
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn stages_updates_at_distinct_paths_beside_the_executable() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("mekiki");
        let predictable = dir
            .path()
            .join(format!(".mekiki-update-{}", std::process::id()));
        fs::write(&target, b"current").unwrap();
        fs::write(&predictable, b"sentinel").unwrap();
        let first = stage_binary(b"verified", &target).unwrap();
        let second = stage_binary(b"verified", &target).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, predictable);
        assert_eq!(first.parent(), Some(dir.path()));
        assert_eq!(fs::read(first).unwrap(), b"verified");
        assert_eq!(fs::read(second).unwrap(), b"verified");
        assert_eq!(fs::read(predictable).unwrap(), b"sentinel");
        assert_eq!(fs::read(target).unwrap(), b"current");
    }

    fn tar_gz(members: &[(&str, &[u8])]) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (name, data) in members {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn skipped_members_count_against_the_decompression_cap() {
        let padding = vec![0u8; 64 * 1024];
        let binary = format!("release/{}", binary_name());
        let archive = tar_gz(&[("release/README", &padding), (&binary, b"verified")]);
        assert_eq!(extract_tar_gz(&archive, 1 << 20).unwrap(), b"verified");
        let error = extract_tar_gz(&archive, 32 * 1024).unwrap_err();
        assert!(error.contains("decompressed size limit"), "{error}");
    }

    #[test]
    fn redirects_stay_on_release_hosts() {
        assert!(is_allowed_download_host(Some("GitHub.com")));
        assert!(!is_allowed_download_host(Some("github.com.example")));
        assert!(!is_allowed_download_host(None));
    }

    #[test]
    fn verify_sha256_manifest_accepts_exact_matching_entry() {
        let hash = "a".repeat(64);
        let manifest = format!(
            "{}  mekiki-v2026.12.4-x86_64-unknown-linux-gnu.tar.gz\n",
            hash
        );
        assert!(
            verify_sha256_manifest(
                &manifest,
                "mekiki-v2026.12.4-x86_64-unknown-linux-gnu.tar.gz",
                &hash
            )
            .is_ok()
        );
    }

    #[test]
    fn verify_sha256_manifest_rejects_mismatch_missing_entry_and_bad_hash() {
        let good = "a".repeat(64);
        let bad = "b".repeat(64);
        let file = "mekiki-v2026.12.4-x86_64-unknown-linux-gnu.tar.gz";
        let manifest = format!("{good}  {file}\n");
        assert!(verify_sha256_manifest(&manifest, file, &bad).is_err());
        assert!(verify_sha256_manifest(&manifest, "other.tar.gz", &good).is_err());
        assert!(verify_sha256_manifest(&manifest, file, "not-a-hash").is_err());
    }
}
