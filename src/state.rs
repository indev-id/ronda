//! Remembers what each channel has already been told.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::config::EventKind;
use crate::event::Event;

const FORMAT: u32 = 1;
const FORGET_AFTER_DAYS: i64 = 180;

#[derive(Debug, Serialize, Deserialize)]
pub struct State {
    version: u32,
    /// Channel name, then fingerprint. Tracked per channel so that a failed
    /// delivery is retried there without repeating the message elsewhere.
    channels: BTreeMap<String, BTreeMap<String, Delivery>>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Delivery {
    sent: DateTime<Utc>,
    seen: DateTime<Utc>,
    /// There was no patch when the channel heard about it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unpatched: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            version: FORMAT,
            channels: BTreeMap::new(),
        }
    }
}

impl State {
    pub fn load(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", path.display()));
            }
        };
        let state: Self = serde_json::from_str(&text).with_context(|| {
            format!(
                "{} is damaged; delete it to start over (findings will be sent again)",
                path.display()
            )
        })?;
        ensure!(
            state.version == FORMAT,
            "{} was written by another version of Ronda",
            path.display()
        );
        Ok(state)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_json(path, self)
    }

    pub fn is_due(
        &self,
        channel: &str,
        event: &Event,
        now: DateTime<Utc>,
        remind_after_days: Option<u32>,
    ) -> bool {
        let delivery = |fingerprint: &str| self.channels.get(channel)?.get(fingerprint);
        if let Some(earlier) = &event.follows
            && !delivery(earlier).is_some_and(|d| d.unpatched)
        {
            return false;
        }
        let delivery = delivery(&event.fingerprint);
        match (delivery, remind_after_days) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(delivery), Some(days)) => now - delivery.sent >= Duration::days(days.into()),
        }
    }

    /// When the channel last heard something.
    pub fn last_sent(&self, channel: &str) -> Option<DateTime<Utc>> {
        self.channels.get(channel)?.values().map(|d| d.sent).max()
    }

    pub fn mark_sent(&mut self, channel: &str, events: &[Event], now: DateTime<Utc>) {
        let sent = self.channels.entry(channel.to_owned()).or_default();
        for event in events {
            sent.insert(
                event.fingerprint.clone(),
                Delivery {
                    sent: now,
                    seen: now,
                    unpatched: event.kind == EventKind::Unpatched,
                },
            );
        }
    }

    /// Keeps current findings fresh and forgets the ones that are gone.
    pub fn refresh(&mut self, current: &[Event], components: &[String], now: DateTime<Utc>) {
        let fingerprints = current
            .iter()
            .map(|event| event.fingerprint.as_str())
            .collect::<HashSet<_>>();
        // A source that recovered must be reported if it fails again.
        let errors = components
            .iter()
            .map(|name| format!("{name}|scan_error|"))
            .collect::<Vec<_>>();
        for sent in self.channels.values_mut() {
            sent.retain(|fingerprint, delivery| {
                if fingerprints.contains(fingerprint.as_str()) {
                    delivery.seen = now;
                    return true;
                }
                !errors.iter().any(|prefix| fingerprint.starts_with(prefix))
                    && now - delivery.seen < Duration::days(FORGET_AFTER_DAYS)
            });
        }
    }
}

/// Writes to a temporary file first, so a crash never leaves half a file.
pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let directory = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(directory) = directory {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("cannot create {}", directory.display()))?;
    }
    let temporary = path.with_extension("tmp");
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::File::create(&temporary)?;
        serde_json::to_writer_pretty(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    };
    write().with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::event::tests::sample;

    #[test]
    fn sends_once_per_channel_and_reminds() {
        let event = sample("redis", EventKind::Major, "8.0");
        let now = Utc::now();
        let later = now + Duration::days(7);
        let mut state = State::default();
        assert!(state.is_due("slack", &event, now, None));
        state.mark_sent("slack", std::slice::from_ref(&event), now);
        assert!(!state.is_due("slack", &event, later, None));
        assert!(state.is_due("email", &event, now, None));
        assert!(!state.is_due("slack", &event, later, Some(8)));
        assert!(state.is_due("slack", &event, later, Some(7)));
    }

    #[test]
    fn forgets_old_findings_and_recovered_errors() {
        let mut old = sample("redis", EventKind::Major, "8.0");
        old.fingerprint = "redis|update|8.0".into();
        let mut error = sample("redis", EventKind::ScanError, "nvd");
        error.fingerprint = "redis|scan_error|nvd".into();
        let now = Utc::now();
        let mut state = State::default();
        state.mark_sent("slack", &[old.clone(), error.clone()], now);

        let names = ["redis".to_owned()];
        state.refresh(&[], &names, now + Duration::days(1));
        assert!(!state.is_due("slack", &old, now, None));
        assert!(state.is_due("slack", &error, now, None));

        state.refresh(&[], &names, now + Duration::days(FORGET_AFTER_DAYS));
        assert!(state.is_due("slack", &old, now, None));
    }

    #[test]
    fn survives_a_round_trip() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested/state.json");
        let event = sample("redis", EventKind::Major, "8.0");
        let mut state = State::load(&path).unwrap();
        state.mark_sent("slack", std::slice::from_ref(&event), Utc::now());
        state.save(&path).unwrap();
        assert!(
            !State::load(&path)
                .unwrap()
                .is_due("slack", &event, Utc::now(), None)
        );
        std::fs::write(&path, "{").unwrap();
        assert!(State::load(&path).is_err());
    }
}
