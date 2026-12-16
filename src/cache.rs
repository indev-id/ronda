//! Remembers answers of the slow and rate-limited services on disk.
//!
//! Only complete, version-independent answers are stored, so a changed version in
//! the configuration is always evaluated against the same facts.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use chrono::{DateTime, Duration, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::http::{HttpError, Result};

/// Increase when the stored types change; older files are then ignored.
const FORMAT: u32 = 1;
/// An older answer is not good enough to replace a failed request.
const MAX_STALE_DAYS: i64 = 7;

#[derive(Debug, Serialize, Deserialize)]
struct Entry<T> {
    format: u32,
    key: String,
    saved: DateTime<Utc>,
    value: T,
}

/// An answer, and why it is old if it could not be renewed.
#[derive(Debug)]
pub struct Cached<T> {
    pub value: T,
    pub stale: Option<Stale>,
}

#[derive(Debug)]
pub struct Stale {
    pub saved: DateTime<Utc>,
    pub reason: HttpError,
}

#[derive(Debug)]
pub struct Cache {
    directory: Option<PathBuf>,
    max_age: Duration,
    /// Answers saved since then are good enough whatever `max_age` says, so
    /// projects that share software cost one request.
    started: DateTime<Utc>,
    /// Two components with the same product must not ask twice at once.
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Used without a directory, so one scan never asks for the same thing twice.
    memory: std::sync::Mutex<HashMap<String, Vec<u8>>>,
}

impl Cache {
    /// Without a directory nothing is remembered after this scan.
    pub fn new(directory: Option<PathBuf>, max_age_hours: u32) -> Self {
        Self {
            directory,
            max_age: Duration::hours(max_age_hours.into()),
            started: Utc::now(),
            locks: Mutex::new(HashMap::new()),
            memory: std::sync::Mutex::default(),
        }
    }

    /// Returns a recent answer, else fetches one, else falls back to an older one.
    pub async fn get_or_fetch<T, F>(&self, key: &str, fetch: F) -> Result<Cached<T>>
    where
        T: Serialize + DeserializeOwned,
        F: Future<Output = Result<T>>,
    {
        let lock = {
            let mut locks = self.locks.lock().await;
            Arc::clone(locks.entry(key.to_owned()).or_default())
        };
        let _guard = lock.lock().await;

        let entry = self.read::<T>(key);
        let age = |entry: &Entry<T>| Utc::now() - entry.saved;
        let entry = match entry {
            // A negative age means that the clock changed.
            Some(entry)
                if entry.saved >= self.started
                    || (age(&entry) >= Duration::zero() && age(&entry) < self.max_age) =>
            {
                tracing::debug!(key, "using saved answer");
                return Ok(Cached {
                    value: entry.value,
                    stale: None,
                });
            }
            other => other,
        };
        match (fetch.await, entry) {
            (Ok(value), _) => {
                let entry = Entry {
                    format: FORMAT,
                    key: key.to_owned(),
                    saved: Utc::now(),
                    value,
                };
                self.write(key, &entry);
                Ok(Cached {
                    value: entry.value,
                    stale: None,
                })
            }
            // "Not found" is an answer, not a failure to get one.
            (Err(HttpError::NotFound), _) => Err(HttpError::NotFound),
            (Err(reason), Some(entry)) if age(&entry) < Duration::days(MAX_STALE_DAYS) => {
                Ok(Cached {
                    stale: Some(Stale {
                        saved: entry.saved,
                        reason,
                    }),
                    value: entry.value,
                })
            }
            (Err(reason), _) => Err(reason),
        }
    }

    /// When an answer was last saved; `None` sorts first, so that a limited
    /// budget goes to what was never fetched, then to what is oldest.
    pub fn last_saved(&self, key: &str) -> Option<SystemTime> {
        std::fs::metadata(self.path(key)?).ok()?.modified().ok()
    }

    fn path(&self, key: &str) -> Option<PathBuf> {
        let name = hex::encode(&Sha256::digest(key.as_bytes())[..16]);
        Some(self.directory.as_ref()?.join(format!("{name}.json")))
    }

    fn read<T: DeserializeOwned>(&self, key: &str) -> Option<Entry<T>> {
        let bytes = match self.path(key) {
            Some(path) => std::fs::read(path).ok()?,
            None => self.memory.lock().ok()?.get(key)?.clone(),
        };
        let entry: Entry<T> = serde_json::from_slice(&bytes).ok()?;
        (entry.format == FORMAT && entry.key == key).then_some(entry)
    }

    /// Failing to save costs a request later, so it never fails a scan.
    fn write<T: Serialize>(&self, key: &str, entry: &Entry<T>) {
        let Some(path) = self.path(key) else {
            if let (Ok(mut memory), Ok(bytes)) = (self.memory.lock(), serde_json::to_vec(entry)) {
                memory.insert(key.to_owned(), bytes);
            }
            return;
        };
        let write = |path: &Path| -> std::io::Result<()> {
            if let Some(directory) = path.parent() {
                std::fs::create_dir_all(directory)?;
            }
            let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
            std::fs::write(&temporary, serde_json::to_vec(entry)?)?;
            std::fs::rename(&temporary, path)
        };
        if let Err(error) = write(&path) {
            tracing::debug!(key, %error, "could not save answer");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    async fn get(cache: &Cache, answer: Result<u32>) -> Result<Cached<u32>> {
        cache.get_or_fetch("key", async { answer }).await
    }

    fn age(cache: &Cache, by: Duration) {
        let mut entry = cache.read::<u32>("key").unwrap();
        entry.saved = Utc::now() - by;
        cache.write("key", &entry);
    }

    #[tokio::test]
    async fn fresh_then_renewed_then_stale_then_failed() {
        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::new(Some(directory.path().join("cache")), 6);
        assert!(cache.last_saved("key").is_none());
        assert_eq!(get(&cache, Ok(1)).await.unwrap().value, 1);
        assert_eq!(get(&cache, Ok(2)).await.unwrap().value, 1);
        assert!(cache.last_saved("key").is_some());

        age(&cache, Duration::hours(7));
        assert_eq!(get(&cache, Ok(3)).await.unwrap().value, 3);

        age(&cache, Duration::hours(7));
        let stale = get(&cache, Err(HttpError::RateLimited)).await.unwrap();
        assert_eq!(stale.value, 3);
        assert!(stale.stale.is_some());
        assert!(get(&cache, Err(HttpError::NotFound)).await.is_err());

        age(&cache, Duration::days(8));
        assert!(get(&cache, Err(HttpError::RateLimited)).await.is_err());
    }

    #[tokio::test]
    async fn works_without_or_with_damaged_storage() {
        // Only for this scan.
        let none = Cache::new(None, 6);
        assert_eq!(get(&none, Ok(1)).await.unwrap().value, 1);
        assert_eq!(get(&none, Ok(2)).await.unwrap().value, 1);

        let directory = tempfile::tempdir().unwrap();
        let cache = Cache::new(Some(directory.path().to_owned()), 6);
        std::fs::write(cache.path("key").unwrap(), "{").unwrap();
        assert_eq!(get(&cache, Ok(5)).await.unwrap().value, 5);
    }
}
