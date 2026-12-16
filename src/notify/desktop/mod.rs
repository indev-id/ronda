//! Notifications on the computer Ronda runs on. A click opens the Markdown report.
//!
//! Every system has its own way, and none needs extra software: a small script app
//! that is put together on first use on macOS, PowerShell on Windows, and
//! `notify-send` on Linux.

use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use super::Digest;
use super::message::blocks;
use crate::model::truncate;

const MAX_LINE: usize = 90;
const PATIENCE: Duration = Duration::from_secs(20);

const MAC_APP: &str = include_str!("ronda.js");
const WINDOWS_TOAST: &str = include_str!("toast.ps1");
const LINUX_NOTIFY: &str = include_str!("notify.sh");

pub async fn send(digest: &Digest, report: &Path) -> Result<()> {
    let text = text(digest);
    let report = std::path::absolute(report)?;
    match std::env::consts::OS {
        "macos" => macos(&text, &report).await,
        "windows" => windows(&text, &report).await,
        "linux" => linux(&text, &report).await,
        other => bail!("desktop notifications are not available on {other}"),
    }
}

/// What it is about, and the first thing to do. There is no room for more.
fn text(digest: &Digest) -> String {
    let title = digest
        .title
        .strip_prefix("Ronda: ")
        .unwrap_or(&digest.title);
    let blocks = blocks(&digest.findings, &digest.actions);
    let todo = blocks.iter().find(|b| b.numbered).or(blocks.first());
    let Some((block, item)) = todo.and_then(|b| Some((b, b.items.first()?))) else {
        return title.to_owned();
    };
    let first = if block.numbered {
        format!("First: {}", item.lead)
    } else if item.text.is_empty() {
        item.lead.clone()
    } else {
        format!("{}: {}", item.lead, item.text)
    };
    format!("{title}\n{}", truncate(&first, MAX_LINE))
}

async fn run(command: &mut Command) -> Result<Output> {
    let name = command
        .as_std()
        .get_program()
        .to_string_lossy()
        .into_owned();
    let output = command.stdin(Stdio::null()).kill_on_drop(true).output();
    let output = timeout(PATIENCE, output)
        .await
        .with_context(|| format!("`{name}` did not finish"))?
        .with_context(|| format!("cannot run `{name}`"))?;
    ensure!(
        output.status.success(),
        "`{name}` failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output)
}

async fn macos(text: &str, report: &Path) -> Result<()> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    let folder = PathBuf::from(home).join("Library/Application Support/Ronda");
    let app = folder.join("Ronda.app");
    let source = folder.join("Ronda.js");
    // macOS asks for permission again if the app changes, so it is kept.
    if !app.exists() || std::fs::read_to_string(&source).ok().as_deref() != Some(MAC_APP) {
        std::fs::create_dir_all(&folder)
            .with_context(|| format!("cannot create {}", folder.display()))?;
        let _ = std::fs::remove_dir_all(&app);
        let draft = folder.join("draft.js");
        std::fs::write(&draft, MAC_APP)?;
        run(Command::new("osacompile")
            .args(["-l", "JavaScript", "-o"])
            .arg(&app)
            .arg(&draft))
        .await?;
        let info = app.join("Contents/Info.plist");
        for (key, kind, value) in [
            ("CFBundleIdentifier", "-string", "id.indev.ronda"),
            ("CFBundleName", "-string", "Ronda"),
            // No icon in the Dock.
            ("LSUIElement", "-bool", "true"),
        ] {
            let arguments = ["-replace", key, kind, value];
            run(Command::new("plutil").args(arguments).arg(&info)).await?;
        }
        run(Command::new("codesign").args(["-f", "-s", "-"]).arg(&app)).await?;
        std::fs::rename(&draft, &source)?;
    }
    std::fs::write(folder.join("report"), report.to_string_lossy().as_bytes())?;
    let message = folder.join("message");
    let result = folder.join("result");
    let _ = std::fs::remove_file(&result);
    std::fs::write(&message, text)?;
    run(Command::new("open").arg("-g").arg(&app)).await?;
    // The first time, macOS waits for the user's answer.
    for _ in 0..325 {
        sleep(Duration::from_millis(200)).await;
        let Ok(answer) = std::fs::read_to_string(&result) else {
            continue;
        };
        return match answer.split_once(' ').unwrap_or((&answer, "")) {
            ("ok", _) => Ok(()),
            ("failed", reason) => bail!("macOS refused the notification: {reason}"),
            _ => {
                bail!("macOS does not allow it yet; allow Ronda in System Settings > Notifications")
            }
        };
    }
    let _ = std::fs::remove_file(&message);
    bail!("{} did not answer", app.display())
}

async fn windows(text: &str, report: &Path) -> Result<()> {
    // The text travels in variables, so nothing in it can become code.
    let mut command = Command::new("powershell.exe");
    command
        .args(["-NoProfile", "-NonInteractive", "-Command", WINDOWS_TOAST])
        .env("RONDA_TOAST_TEXT", text)
        .env("RONDA_TOAST_REPORT", report);
    run(&mut command).await.map(drop)
}

async fn linux(text: &str, report: &Path) -> Result<()> {
    run(Command::new("notify-send").arg("--version"))
        .await
        .context("install `notify-send` (package libnotify-bin or libnotify)")?;
    let text = text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let mut child = Command::new("sh")
        .args(["-c", LINUX_NOTIFY, "ronda", &text])
        .arg(report)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    // It stays until the notification is clicked or closed, even after Ronda ended.
    let Ok(status) = timeout(Duration::from_secs(2), child.wait()).await else {
        return Ok(());
    };
    ensure!(
        status?.success(),
        "`notify-send` failed; is there a desktop session?"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::config::EventKind;
    use crate::event::tests::sample;

    #[test]
    fn says_the_most_important_thing() {
        let findings = vec![
            sample("a", EventKind::Vulnerability, "CVE-1: Bad"),
            sample(
                "b",
                EventKind::SecurityUpdate,
                "Security update: upgrade to 2 or later",
            ),
        ];
        let digest = Digest::new(findings, &[], Utc::now());
        assert_eq!(
            text(&digest),
            "1 vulnerability, 1 upgrade to do\nFirst: b 1.0"
        );
        assert!(text(&Digest::test()).starts_with("test message"));
    }

    #[test]
    fn the_windows_script_survives_the_command_line() {
        // Double quotes would be lost on the way to PowerShell.
        assert!(!WINDOWS_TOAST.contains('"'));
    }
}
