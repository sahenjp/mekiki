use crate::security::scrub_secrets;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc, Mutex, RwLock,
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
    l1: RwLock<HashMap<String, (i64, String)>>,
    put_count: AtomicU64,
}

const EXPIRED_PRUNE_GRACE_SECS: i64 = 7 * 24 * 60 * 60;
const PRUNE_EVERY_PUTS: u64 = 32;
const L1_CAPACITY: usize = 1024;
fn scrub_json(value: &mut serde_json::Value) {
    use serde_json::Value;
    match value {
        Value::String(s) => *s = scrub_secrets(s),
        Value::Array(values) => values.iter_mut().for_each(scrub_json),
        Value::Object(fields) => fields.values_mut().for_each(scrub_json),
        _ => {}
    }
}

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
            l1: RwLock::new(HashMap::new()),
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
        let mut l1 = self.l1.write().expect("cache l1 lock poisoned");
        let deleted = self.conn.lock().expect("cache mutex poisoned").execute(
            "DELETE FROM entries WHERE expires_at + ?1 < ?2",
            params![grace_secs, now],
        )?;
        l1.retain(|_, (expires_at, _)| expires_at.saturating_add(grace_secs) >= now);
        Ok(deleted)
    }

    fn insert_l1(
        l1: &mut HashMap<String, (i64, String)>,
        key: String,
        expires_at: i64,
        payload: String,
        now: i64,
    ) {
        if !l1.contains_key(&key) && l1.len() >= L1_CAPACITY {
            l1.retain(|_, (expires, _)| *expires > now);
            if l1.len() >= L1_CAPACITY {
                l1.clear();
            }
        }
        l1.insert(key, (expires_at, payload));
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
        if let Some((expires_at, payload)) = self.l1.read().expect("cache l1 lock poisoned").get(&k)
            && *expires_at > now
        {
            return Ok(Some(payload.clone()));
        }

        let mut l1 = self.l1.write().expect("cache l1 lock poisoned");
        if let Some((expires_at, payload)) = l1.get(&k)
            && *expires_at > now
        {
            return Ok(Some(payload.clone()));
        }
        let payload = self
            .conn
            .lock()
            .expect("cache mutex poisoned")
            .query_row(
                "SELECT payload, expires_at FROM entries WHERE key=?1 AND expires_at>?2",
                params![k, now],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?;
        if let Some((payload, expires_at)) = payload {
            Self::insert_l1(&mut l1, k, expires_at, payload.clone(), now);
            Ok(Some(payload))
        } else {
            Ok(None)
        }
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
        let expires_at = now + ttl_secs;
        let payload = if let Ok(mut value) = serde_json::from_str(payload) {
            scrub_json(&mut value);
            value.to_string()
        } else {
            scrub_secrets(payload)
        };
        {
            let mut l1 = self.l1.write().expect("cache l1 lock poisoned");
            self.conn.lock().expect("cache mutex poisoned").execute("INSERT INTO entries(key,namespace,payload,etag,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(key) DO UPDATE SET namespace=excluded.namespace,payload=excluded.payload,etag=excluded.etag,created_at=excluded.created_at,expires_at=excluded.expires_at",params![k,namespace,&payload,etag,now,expires_at])?;
            Self::insert_l1(&mut l1, k, expires_at, payload, now);
        }
        if (self.put_count.fetch_add(1, Ordering::Relaxed) + 1).is_multiple_of(PRUNE_EVERY_PUTS) {
            self.prune_expired(EXPIRED_PRUNE_GRACE_SECS)?;
        }
        Ok(())
    }
    pub fn touch(&self, key: &str, ttl_secs: i64) -> Result<bool, CacheError> {
        let k = Self::normalize_key(key);
        let expires_at = Self::now() + ttl_secs;
        let mut l1 = self.l1.write().expect("cache l1 lock poisoned");
        let n = self.conn.lock().expect("cache mutex poisoned").execute(
            "UPDATE entries SET expires_at=?2 WHERE key=?1",
            params![k, expires_at],
        )?;
        if n > 0
            && let Some((l1_expires_at, _)) = l1.get_mut(&k)
        {
            *l1_expires_at = expires_at;
        }
        Ok(n > 0)
    }
    pub fn clear(&self) -> Result<(), CacheError> {
        let mut l1 = self.l1.write().expect("cache l1 lock poisoned");
        self.conn
            .lock()
            .expect("cache mutex poisoned")
            .execute("DELETE FROM entries", [])?;
        l1.clear();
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
