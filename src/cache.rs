use crate::{config::IN_MEMORY_CACHE, security::scrub_secrets};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
};
use thiserror::Error;
#[derive(Debug, Error)]
pub enum CacheError {
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("unsafe cache path: {0}")]
    Unsafe(String),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: i64,
    pub fresh_entries: i64,
}
pub struct Cache {
    state: Mutex<State>,
    put_count: AtomicU64,
}

struct State {
    conn: Connection,
    l1: L1,
    // SQLite bumps this only for commits made by other connections.
    data_version: i64,
    // Upper bound on stored payload bytes; `None` until it must be recounted.
    l2_bytes: Option<u64>,
}

#[derive(Default)]
struct L1 {
    entries: HashMap<String, (i64, String)>,
    bytes: usize,
}

impl L1 {
    fn fresh(&self, key: &str, now: i64) -> Option<String> {
        self.entries
            .get(key)
            .filter(|(expires_at, _)| *expires_at > now)
            .map(|(_, payload)| payload.clone())
    }

    fn retain_expiring_at_least(&mut self, cutoff: i64) {
        self.entries
            .retain(|_, (expires_at, _)| *expires_at >= cutoff);
        self.bytes = self.entries.values().map(|(_, p)| p.len()).sum();
    }

    fn remove(&mut self, key: &str) {
        if let Some((_, payload)) = self.entries.remove(key) {
            self.bytes -= payload.len();
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }

    fn insert(&mut self, key: String, expires_at: i64, payload: String, now: i64) {
        self.remove(&key);
        let full =
            |l1: &Self| l1.entries.len() >= L1_CAPACITY || l1.bytes + payload.len() > L1_MAX_BYTES;
        if full(self) {
            self.retain_expiring_at_least(now.saturating_add(1));
            if full(self) {
                self.clear();
            }
        }
        self.bytes += payload.len();
        self.entries.insert(key, (expires_at, payload));
    }
}

const EXPIRED_PRUNE_GRACE_SECS: i64 = 7 * 24 * 60 * 60;
const PRUNE_EVERY_PUTS: u64 = 32;
const L1_CAPACITY: usize = 1024;
const L1_MAX_BYTES: usize = 32 * 1024 * 1024;
const L2_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const PRUNE_SQL: &str = "DELETE FROM entries WHERE expires_at < ?1";

fn scrub_json(value: &mut serde_json::Value) {
    use serde_json::Value;
    match value {
        Value::String(s) => *s = scrub_secrets(s),
        Value::Array(values) => values.iter_mut().for_each(scrub_json),
        Value::Object(fields) => {
            let mut repeats = HashMap::<String, usize>::new();
            for (key, mut field) in std::mem::take(fields) {
                scrub_json(&mut field);
                let scrubbed = scrub_secrets(&key);
                // Distinct secret keys redact to the same text, so number the repeats.
                let mut unique = scrubbed.clone();
                while fields.contains_key(&unique) {
                    let n = repeats.entry(scrubbed.clone()).or_insert(1);
                    *n += 1;
                    unique = format!("{scrubbed}#{n}");
                }
                fields.insert(unique, field);
            }
        }
        _ => {}
    }
}

fn unsafe_path(path: &Path, reason: &str) -> CacheError {
    CacheError::Unsafe(format!("{}: {reason}", path.display()))
}

// Returns the resolved directory, or `None` when no trustworthy one can be had.
fn safe_cache_dir(parent: &Path) -> Option<PathBuf> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(parent).ok()?;
    #[cfg(not(unix))]
    let dir = parent.to_path_buf();
    #[cfg(unix)]
    let dir = {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // Symlinked parents such as a relocated `~/.cache` are legitimate, so resolve them.
        let dir = std::fs::canonicalize(parent).ok()?;
        let meta = std::fs::metadata(&dir).ok()?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let mine = meta.uid() == unsafe { libc::geteuid() };
        let shared_without_sticky = meta.mode() & 0o002 != 0 && meta.mode() & 0o1000 == 0;
        if !mine && (meta.uid() != 0 || shared_without_sticky) {
            return None;
        }
        // Never chmod a directory the user merely pointed us at, such as `/tmp`.
        if mine && dir.file_name().is_some_and(|name| name == "mekiki") {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok()?;
        }
        dir
    };
    Some(dir)
}

// Creates the database privately, or verifies and tightens an existing file.
fn secure_file(path: &Path, create: bool) -> Result<(), CacheError> {
    let io = |e: std::io::Error| unsafe_path(path, &e.to_string());
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(());
            }
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            return match options.open(path) {
                Ok(_) => Ok(()),
                // Another process won the race, so check what it created.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => secure_file(path, false),
                Err(e) => Err(io(e)),
            };
        }
        Err(e) => return Err(io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(unsafe_path(path, "refusing symlink"));
    }
    if !meta.is_file() {
        return Err(unsafe_path(path, "not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // SAFETY: geteuid has no preconditions and cannot fail.
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(unsafe_path(path, "owned by another user"));
        }
        if meta.mode() & 0o7777 != 0o600 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(io)?;
        }
    }
    Ok(())
}

impl Cache {
    /// Opens a private on-disk cache, staying in memory without a safe directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CacheError> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() || path == Path::new(IN_MEMORY_CACHE) {
            return Self::open_in_memory();
        }
        let Some(name) = path.file_name() else {
            return Err(unsafe_path(path, "missing file name"));
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let Some(dir) = safe_cache_dir(parent) else {
            tracing::warn!("no safe cache directory; caching in memory only");
            return Self::open_in_memory();
        };
        let database = dir.join(name);
        secure_file(&database, true)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut side = database.clone().into_os_string();
            side.push(suffix);
            secure_file(Path::new(&side), false)?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        Self::init(Connection::open_with_flags(database, flags)?)
    }
    pub fn open_in_memory() -> Result<Self, CacheError> {
        Self::init(Connection::open_in_memory()?)
    }
    fn init(c: Connection) -> Result<Self, CacheError> {
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.busy_timeout(std::time::Duration::from_millis(5000))?;
        c.execute_batch(
            "PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -8000;
             CREATE TABLE IF NOT EXISTS entries (key TEXT PRIMARY KEY, namespace TEXT NOT NULL, payload TEXT NOT NULL, etag TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_entries_expires_at ON entries(expires_at);",
        )?;
        // Older releases stored some keys as plaintext paths.
        c.execute(
            "DELETE FROM entries WHERE length(key) != 64 OR key GLOB '*[^0-9a-f]*'",
            [],
        )?;
        let data_version = Self::data_version(&c)?;
        let cache = Self {
            state: Mutex::new(State {
                conn: c,
                l1: L1::default(),
                data_version,
                l2_bytes: None,
            }),
            put_count: AtomicU64::new(0),
        };
        cache.prune_expired(EXPIRED_PRUNE_GRACE_SECS)?;
        Ok(cache)
    }
    fn data_version(conn: &Connection) -> rusqlite::Result<i64> {
        conn.query_row("PRAGMA data_version", [], |r| r.get(0))
    }
    // Drops memory state that another instance's writes have made stale.
    fn state(&self) -> Result<MutexGuard<'_, State>, CacheError> {
        let mut state = self.state.lock().expect("cache mutex poisoned");
        let version = Self::data_version(&state.conn)?;
        if version != state.data_version {
            state.data_version = version;
            state.l1.clear();
            state.l2_bytes = None;
        }
        Ok(state)
    }
    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }
    pub fn prune_expired(&self, grace_secs: i64) -> Result<usize, CacheError> {
        // Comparing the bare column lets SQLite use the expiry index.
        let cutoff = Self::now().saturating_sub(grace_secs);
        let mut state = self.state()?;
        let deleted = state.conn.execute(PRUNE_SQL, params![cutoff])?;
        state.l1.retain_expiring_at_least(cutoff);
        Ok(deleted)
    }

    pub fn normalize_key(key: &str) -> String {
        // Keys carry repository and file paths, so none is stored in the clear.
        hex::encode(Sha256::digest(key.as_bytes()))
    }
    pub fn get_fresh(&self, key: &str) -> Result<Option<String>, CacheError> {
        let k = Self::normalize_key(key);
        let now = Self::now();
        let mut state = self.state()?;
        if let Some(payload) = state.l1.fresh(&k, now) {
            return Ok(Some(payload));
        }
        let row = state
            .conn
            .query_row(
                "SELECT payload, expires_at FROM entries WHERE key=?1 AND expires_at>?2",
                params![k, now],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?;
        if let Some((payload, expires_at)) = row {
            state.l1.insert(k, expires_at, payload.clone(), now);
            Ok(Some(payload))
        } else {
            Ok(None)
        }
    }
    pub fn get_stale(&self, key: &str) -> Result<Option<String>, CacheError> {
        let k = Self::normalize_key(key);
        Ok(self
            .state()?
            .conn
            .query_row(
                "SELECT payload FROM entries WHERE key=?1",
                params![k],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub fn get_etag(&self, key: &str) -> Result<Option<String>, CacheError> {
        let k = Self::normalize_key(key);
        Ok(self
            .state()?
            .conn
            .query_row("SELECT etag FROM entries WHERE key=?1", params![k], |r| {
                r.get(0)
            })
            .optional()?
            .flatten())
    }
    /// Stores a scrubbed payload; one over 4 MiB only evicts the old entry.
    pub fn put(
        &self,
        key: &str,
        namespace: &str,
        payload: &str,
        etag: Option<&str>,
        ttl_secs: i64,
    ) -> Result<(), CacheError> {
        let k = Self::normalize_key(key);
        let now = Self::now();
        let expires_at = now.saturating_add(ttl_secs);
        let scrubbed = (payload.len() <= MAX_PAYLOAD_BYTES)
            .then(|| {
                if let Ok(mut value) = serde_json::from_str(payload) {
                    scrub_json(&mut value);
                    value.to_string()
                } else {
                    scrub_secrets(payload)
                }
            })
            .filter(|p| p.len() <= MAX_PAYLOAD_BYTES);
        // A secret-bearing ETag is useless once altered, so it is dropped whole.
        let etag = etag.filter(|tag| scrub_secrets(tag) == *tag);
        {
            let mut state = self.state()?;
            let Some(payload) = scrubbed else {
                // Not an error: callers must not fail a fetch over an uncacheable body.
                state
                    .conn
                    .execute("DELETE FROM entries WHERE key=?1", params![k])?;
                state.l1.remove(&k);
                return Ok(());
            };
            state.conn.execute("INSERT INTO entries(key,namespace,payload,etag,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(key) DO UPDATE SET namespace=excluded.namespace,payload=excluded.payload,etag=excluded.etag,created_at=excluded.created_at,expires_at=excluded.expires_at",params![k,namespace,&payload,etag,now,expires_at])?;
            let added = payload.len() as u64;
            state.l1.insert(k, expires_at, payload, now);
            Self::enforce_size(&mut state, added, L2_MAX_BYTES)?;
        }
        if (self.put_count.fetch_add(1, Ordering::Relaxed) + 1).is_multiple_of(PRUNE_EVERY_PUTS) {
            self.prune_expired(EXPIRED_PRUNE_GRACE_SECS)?;
        }
        Ok(())
    }
    fn stored_bytes(conn: &Connection) -> rusqlite::Result<u64> {
        conn.query_row(
            "SELECT COALESCE(SUM(octet_length(payload)), 0) FROM entries",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n.max(0) as u64)
    }
    // Keeps the newest rows that fit; recounts only once the running bound overflows.
    fn enforce_size(state: &mut State, added: u64, limit: u64) -> Result<(), CacheError> {
        let bound = match state.l2_bytes {
            Some(bytes) if bytes.saturating_add(added) <= limit => bytes + added,
            _ => Self::stored_bytes(&state.conn)?,
        };
        if bound <= limit {
            state.l2_bytes = Some(bound);
            return Ok(());
        }
        state.conn.execute(
            "DELETE FROM entries WHERE key IN (SELECT key FROM (SELECT key, SUM(octet_length(payload)) OVER (ORDER BY created_at DESC, rowid DESC) AS running FROM entries) WHERE running > ?1)",
            params![i64::try_from(limit).unwrap_or(i64::MAX)],
        )?;
        state.l1.clear();
        state.l2_bytes = Some(Self::stored_bytes(&state.conn)?);
        Ok(())
    }
    pub fn touch(&self, key: &str, ttl_secs: i64) -> Result<bool, CacheError> {
        let k = Self::normalize_key(key);
        let expires_at = Self::now().saturating_add(ttl_secs);
        let mut state = self.state()?;
        let n = state.conn.execute(
            "UPDATE entries SET expires_at=?2 WHERE key=?1",
            params![k, expires_at],
        )?;
        if n > 0
            && let Some((l1_expires_at, _)) = state.l1.entries.get_mut(&k)
        {
            *l1_expires_at = expires_at;
        }
        Ok(n > 0)
    }
    pub fn clear(&self) -> Result<(), CacheError> {
        let mut state = self.state()?;
        state.conn.execute("DELETE FROM entries", [])?;
        state.l1.clear();
        state.l2_bytes = Some(0);
        // Rows are already gone, so a busy database only postpones the space reclaim.
        if let Err(e) = state
            .conn
            .execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
        {
            tracing::warn!("cache vacuum skipped: {e}");
        }
        Ok(())
    }
    pub fn stats(&self) -> Result<CacheStats, CacheError> {
        let now = Self::now();
        let state = self.state()?;
        let entries = state
            .conn
            .query_row("SELECT COUNT(*) FROM entries", [], |r| r.get(0))?;
        let fresh_entries = state.conn.query_row(
            "SELECT COUNT(*) FROM entries WHERE expires_at>?1",
            params![now],
            |r| r.get(0),
        )?;
        Ok(CacheStats {
            entries,
            fresh_entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_keys(cache: &Cache) -> Vec<String> {
        let state = cache.state().unwrap();
        let mut statement = state.conn.prepare("SELECT key FROM entries").unwrap();
        statement
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn every_key_is_hashed_and_legacy_plaintext_keys_are_purged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let cache = Cache::open(&path).unwrap();
        cache
            .put("owner/repo/src/lib.rs", "files", "x", None, 60)
            .unwrap();
        for key in raw_keys(&cache) {
            assert_eq!(key.len(), 64);
            assert!(!key.contains('/'));
        }
        cache
            .state()
            .unwrap()
            .conn
            .execute(
                "INSERT INTO entries VALUES('owner/old','n','p',NULL,0,9999999999)",
                [],
            )
            .unwrap();
        drop(cache);
        let reopened = Cache::open(&path).unwrap();
        assert_eq!(raw_keys(&reopened).len(), 1);
    }

    #[test]
    fn another_instance_invalidates_memory_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let first = Cache::open(&path).unwrap();
        let second = Cache::open(&path).unwrap();
        first.put("k", "n", "old", None, 60).unwrap();
        assert_eq!(first.get_fresh("k").unwrap().as_deref(), Some("old"));
        second.put("k", "n", "new", None, 60).unwrap();
        assert_eq!(first.get_fresh("k").unwrap().as_deref(), Some("new"));
        second.clear().unwrap();
        assert_eq!(first.get_fresh("k").unwrap(), None);
    }

    #[test]
    fn pruning_uses_the_expiry_index() {
        let cache = Cache::open_in_memory().unwrap();
        let plan: String = cache
            .state()
            .unwrap()
            .conn
            .query_row(
                &format!("EXPLAIN QUERY PLAN {PRUNE_SQL}"),
                params![0],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("idx_entries_expires_at"), "{plan}");
        cache.put("old", "n", "x", None, -100).unwrap();
        assert_eq!(cache.prune_expired(1000).unwrap(), 0);
        assert_eq!(cache.prune_expired(i64::MAX).unwrap(), 0);
        assert_eq!(cache.prune_expired(0).unwrap(), 1);
    }

    #[test]
    fn oversized_payloads_are_not_stored() {
        let cache = Cache::open_in_memory().unwrap();
        cache.put("k", "n", "old", None, 60).unwrap();
        let huge = "a ".repeat(MAX_PAYLOAD_BYTES / 2 + 1);
        cache.put("k", "n", &huge, None, 60).unwrap();
        assert_eq!(cache.get_stale("k").unwrap(), None);
        assert_eq!(cache.get_fresh("k").unwrap(), None);
    }

    #[test]
    fn memory_tier_is_bounded_by_bytes() {
        let mut l1 = L1::default();
        let payload = "a".repeat(MAX_PAYLOAD_BYTES);
        for i in 0..20 {
            l1.insert(i.to_string(), i64::MAX, payload.clone(), 0);
            assert!(l1.bytes <= L1_MAX_BYTES);
        }
        assert_eq!(
            l1.bytes,
            l1.entries.values().map(|(_, p)| p.len()).sum::<usize>()
        );
        for i in 0..=L1_CAPACITY {
            l1.insert(format!("s{i}"), i64::MAX, "x".into(), 0);
        }
        assert!(l1.entries.len() <= L1_CAPACITY);
    }

    #[test]
    fn disk_tier_evicts_the_oldest_rows_first() {
        let cache = Cache::open_in_memory().unwrap();
        for (i, key) in ["a", "b", "c"].into_iter().enumerate() {
            cache.put(key, "n", "0123456789", None, 60).unwrap();
            cache
                .state()
                .unwrap()
                .conn
                .execute(
                    "UPDATE entries SET created_at=?2 WHERE key=?1",
                    params![Cache::normalize_key(key), i as i64],
                )
                .unwrap();
        }
        let mut state = cache.state().unwrap();
        state.l2_bytes = None;
        Cache::enforce_size(&mut state, 0, 25).unwrap();
        assert_eq!(state.l2_bytes, Some(20));
        drop(state);
        assert_eq!(cache.get_stale("a").unwrap(), None);
        assert!(cache.get_stale("b").unwrap().is_some());
        assert!(cache.get_stale("c").unwrap().is_some());
    }

    #[test]
    fn object_keys_and_etags_are_scrubbed() {
        let cache = Cache::open_in_memory().unwrap();
        let one = ["gh", "p_aaaaaaaaaaaaaaaaaaaa"].concat();
        let two = ["gh", "p_bbbbbbbbbbbbbbbbbbbb"].concat();
        let payload = format!(r#"{{"{one}":1,"{two}":2}}"#);
        cache.put("k", "n", &payload, Some(&one), 60).unwrap();
        assert_eq!(
            cache.get_fresh("k").unwrap().unwrap(),
            r##"{"[REDACTED]":1,"[REDACTED]#2":2}"##
        );
        assert_eq!(cache.get_etag("k").unwrap(), None);
        cache.put("k", "n", "{}", Some("W/\"abc\""), 60).unwrap();
        assert_eq!(cache.get_etag("k").unwrap().as_deref(), Some("W/\"abc\""));
    }

    #[test]
    fn memory_marker_never_touches_the_filesystem() {
        let cache = Cache::open(IN_MEMORY_CACHE).unwrap();
        cache.put("k", "n", "v", None, 60).unwrap();
        assert!(!Path::new(IN_MEMORY_CACHE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private_and_symlinks_are_refused() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("mekiki");
        let path = dir.join("cache.db");
        let cache = Cache::open(&path).unwrap();
        cache.put("k", "n", "v", None, 60).unwrap();
        assert_eq!(mode(&dir), 0o700);
        for name in ["cache.db", "cache.db-wal", "cache.db-shm"] {
            assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
        }
        drop(cache);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        Cache::open(&path).unwrap();
        assert_eq!(mode(&path), 0o600);

        let link = dir.join("link.db");
        symlink(&path, &link).unwrap();
        assert!(matches!(Cache::open(&link), Err(CacheError::Unsafe(_))));

        let side = dir.join("other.db-wal");
        symlink(&path, &side).unwrap();
        assert!(matches!(
            Cache::open(dir.join("other.db")),
            Err(CacheError::Unsafe(_))
        ));

        // A symlinked parent is resolved, not refused.
        let moved = root.path().join("moved");
        symlink(&dir, &moved).unwrap();
        let through = Cache::open(moved.join("cache.db")).unwrap();
        assert_eq!(through.stats().unwrap().entries, 1);
    }

    #[cfg(unix)]
    #[test]
    fn an_unusable_directory_falls_back_to_memory() {
        let root = tempfile::tempdir().unwrap();
        let blocker = root.path().join("file");
        std::fs::write(&blocker, "").unwrap();
        let cache = Cache::open(blocker.join("sub").join("cache.db")).unwrap();
        cache.put("k", "n", "v", None, 60).unwrap();
        assert_eq!(cache.get_fresh("k").unwrap().as_deref(), Some("v"));
    }
}
