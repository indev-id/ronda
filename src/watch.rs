//! `ronda watch`: scans on a schedule until told to stop.

use std::path::Path;

use anyhow::{Context, Result};
use chrono::Utc;
use tokio::time::{Duration, sleep};

use crate::config::{self, Loaded};
use crate::history::{History, Scope};
use crate::http::Http;
use crate::model::Report;
use crate::scan::Scanner;
use crate::state::State;
use crate::{event, notify};

pub async fn run(path: &Path, http: &Http) -> Result<()> {
    let mut loaded = config::load(path, config::Scope::Full)?;
    // Fail at start, not after the first scan, when the state cannot be written.
    State::load(&loaded.state_file)?.save(&loaded.state_file)?;
    if loaded.channels.is_empty() {
        tracing::warn!("no notifications are configured; findings will only be logged");
    }

    if let Some(hint) = loaded.token_hint() {
        tracing::warn!("{hint}");
    }

    let stop = shutdown_signal();
    tokio::pin!(stop);
    let mut scan_now = loaded.config.settings.run_on_start;
    loop {
        if scan_now {
            tokio::select! {
                () = &mut stop => break,
                result = cycle(&loaded, http) => {
                    if let Err(error) = result {
                        tracing::error!(error = format!("{error:#}"), "scan failed");
                    }
                }
            }
        }
        scan_now = true;

        let (cron, timezone) = loaded.config.settings.cron()?;
        let next = cron
            .find_next_occurrence(&Utc::now().with_timezone(&timezone), false)
            .context("settings.schedule never matches")?;
        tracing::info!(next = %next.to_rfc3339(), "waiting for next scan");
        tokio::select! {
            () = &mut stop => break,
            () = sleep_until(next.with_timezone(&Utc)) => {}
        }

        // Pick up edits without a restart, but never stop watching over a typo.
        match config::load(path, config::Scope::Full) {
            Ok(fresh) => loaded = fresh,
            Err(error) => tracing::error!(
                error = format!("{error:#}"),
                "configuration is invalid; continuing with the previous one"
            ),
        }
    }
    tracing::info!("stopped");
    Ok(())
}

async fn cycle(loaded: &Loaded, http: &Http) -> Result<()> {
    let scanner = Scanner::new(
        http.clone(),
        loaded.config.settings.clone(),
        Some(loaded.cache_directory()),
    );
    let mut report = scanner
        .scan_all(&loaded.components, &loaded.repositories)
        .await;
    tracing::info!(
        components = report.components.len(),
        vulnerabilities = report
            .components
            .iter()
            .map(|c| c.vulnerabilities.len())
            .sum::<usize>(),
        complete = report.is_complete(),
        "scan finished"
    );
    let scope = Scope {
        command: "watch",
        projects: &[],
        components: &[],
    };
    if let Err(error) = compare(loaded, &mut report, scope, true) {
        tracing::warn!(error = format!("{error:#}"), "changes are not recorded");
    } else if let Some(changes) = report.changes.as_ref().filter(|c| c.since.is_some()) {
        tracing::info!(
            new = changes.new.len(),
            fixed = changes.fixed.len(),
            open = changes.still_open,
            "compared with the last scan"
        );
    }
    notify_about(loaded, http, &report).await?;
    Ok(())
}

/// Adds to the report what changed since the last scan of this kind.
pub fn compare(loaded: &Loaded, report: &mut Report, scope: Scope<'_>, save: bool) -> Result<()> {
    let path = loaded.history_file();
    let mut history = History::load(&path)?;
    report.changes = Some(history.record(report, scope));
    if save {
        history.save(&path)?;
    }
    Ok(())
}

/// Sends what is new and saves what was sent.
pub async fn notify_about(
    loaded: &Loaded,
    http: &Http,
    report: &Report,
) -> Result<Vec<notify::DeliveryResult>> {
    let mut state = State::load(&loaded.state_file)?;
    let events = event::from_report(report);
    let results = notify::deliver(
        http,
        report,
        &events,
        &loaded.channels,
        &mut state,
        loaded.config.settings.remind_after_days,
        &loaded.report_file(),
    )
    .await;
    state.save(&loaded.state_file)?;
    Ok(results)
}

/// Sleeps in short steps, so a laptop waking up late still scans on time.
async fn sleep_until(target: chrono::DateTime<Utc>) {
    while let Ok(remaining) = (target - Utc::now()).to_std() {
        if remaining.is_zero() {
            break;
        }
        sleep(remaining.min(Duration::from_secs(30))).await;
    }
}

async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => tokio::select! {
                () = interrupt => {}
                _ = terminate.recv() => {}
            },
            Err(_) => interrupt.await,
        }
    }
    #[cfg(not(unix))]
    interrupt.await;
}
