use crate::security::scrub_secrets;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use thiserror::Error;
#[derive(Debug, Error)]
pub enum CacheError {
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: i64,
    pub fresh_entries: i64,
}
pub struct Cache {
    conn: Arc<Mutex<Connection>>,
    put_count: AtomicU64,
}

const EXPIRED_PRUNE_GRACE_SECS: i64 = 7 * 24 * 60 * 60;
const PRUNE_EVERY_PUTS: u64 = 32;
impl Cache {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CacheError> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                CacheError::Sql(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
            })?;
        }
        let c = Connection::open(path)?;
        Self::init(c)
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
        let cache = Self {
            conn: Arc::new(Mutex::new(c)),
            put_count: AtomicU64::new(0),
        };
        cache.prune_expired(EXPIRED_PRUNE_GRACE_SECS)?;
        Ok(cache)
    }
    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }
    pub fn prune_expired(&self, grace_secs: i64) -> Result<usize, CacheError> {
        let now = Self::now();
        let deleted = self.conn.lock().expect("cache mutex poisoned").execute(
            "DELETE FROM entries WHERE expires_at + ?1 < ?2",
            params![grace_secs, now],
        )?;
        Ok(deleted)
    }

    pub fn normalize_key(key: &str) -> String {
        if key.contains('/') && !key.contains(char::is_whitespace) {
            key.to_string()
        } else {
            let mut h = Sha256::new();
            h.update(key.as_bytes());
            hex::encode(h.finalize())
        }
    }
    pub fn get_fresh(&self, key: &str) -> Result<Option<String>, CacheError> {
        let k = Self::normalize_key(key);
        let now = Self::now();
        Ok(self
            .conn
            .lock()
            .expect("cache mutex poisoned")
            .query_row(
                "SELECT payload FROM entries WHERE key=?1 AND expires_at>?2",
                params![k, now],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub fn get_stale(&self, key: &str) -> Result<Option<String>, CacheError> {
        let k = Self::normalize_key(key);
        Ok(self
            .conn
            .lock()
            .expect("cache mutex poisoned")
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
            .conn
            .lock()
            .expect("cache mutex poisoned")
            .query_row("SELECT etag FROM entries WHERE key=?1", params![k], |r| {
                r.get(0)
            })
            .optional()?
            .flatten())
    }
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
        let payload = scrub_secrets(payload);
        self.conn.lock().expect("cache mutex poisoned").execute("INSERT INTO entries(key,namespace,payload,etag,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(key) DO UPDATE SET namespace=excluded.namespace,payload=excluded.payload,etag=excluded.etag,created_at=excluded.created_at,expires_at=excluded.expires_at",params![k,namespace,&payload,etag,now,now+ttl_secs])?;
        if (self.put_count.fetch_add(1, Ordering::Relaxed) + 1).is_multiple_of(PRUNE_EVERY_PUTS) {
            self.prune_expired(EXPIRED_PRUNE_GRACE_SECS)?;
        }
        Ok(())
    }
    pub fn touch(&self, key: &str, ttl_secs: i64) -> Result<bool, CacheError> {
        let k = Self::normalize_key(key);
        let n = self.conn.lock().expect("cache mutex poisoned").execute(
            "UPDATE entries SET expires_at=?2 WHERE key=?1",
            params![k, Self::now() + ttl_secs],
        )?;
        Ok(n > 0)
    }
    pub fn clear(&self) -> Result<(), CacheError> {
        self.conn
            .lock()
            .expect("cache mutex poisoned")
            .execute("DELETE FROM entries", [])?;
        Ok(())
    }
    pub fn stats(&self) -> Result<CacheStats, CacheError> {
        let now = Self::now();
        let conn = self.conn.lock().expect("cache mutex poisoned");
        let entries = conn.query_row("SELECT COUNT(*) FROM entries", [], |r| r.get(0))?;
        let fresh_entries = conn.query_row(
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
