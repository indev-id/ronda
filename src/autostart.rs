//! `ronda autostart`: runs `ronda watch` whenever the user is logged in.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};

const LABEL: &str = "id.indev.ronda";
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

fn home() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty());
    home.map(PathBuf::from).context("HOME is not set")
}

fn run(program: &str, arguments: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .with_context(|| format!("cannot run `{program}`"))?;
    ensure!(
        output.status.success(),
        "`{program}` failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Returns what to tell the user.
pub fn enable(config: &Path) -> Result<String> {
    let program = std::env::current_exe()?;
    let config = std::path::absolute(config)?;
    let (program, config) = (program.to_string_lossy(), config.to_string_lossy());
    match std::env::consts::OS {
        "macos" => {
            let home = home()?;
            let file = agent(&home);
            let log = home.join("Library/Logs/ronda.log");
            write(&file, &plist(&program, &config, &log.to_string_lossy()))?;
            let domain = mac_domain()?;
            // Replaces an earlier one; it is no error if there is none.
            let _ = run("launchctl", &["bootout", &format!("{domain}/{LABEL}")]);
            run(
                "launchctl",
                &["bootstrap", &domain, &file.to_string_lossy()],
            )?;
            Ok(format!(
                "Ronda is running and starts when you log in. Log: {}",
                log.display()
            ))
        }
        "linux" => {
            write(&desktop_entry()?, &entry(&program, &config))?;
            Ok(LATER.into())
        }
        "windows" => {
            let command = windows_command(&program, &config);
            run(
                "reg",
                &["add", RUN_KEY, "/v", "Ronda", "/d", &command, "/f"],
            )?;
            Ok(LATER.into())
        }
        other => bail!("autostart is not available on {other}"),
    }
}

const LATER: &str = "Ronda starts the next time you log in. To start it now, run `ronda watch`.";

pub fn disable() -> Result<String> {
    let remove = |file: &Path| match std::fs::remove_file(file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("cannot remove {}", file.display()))
        }
        _ => Ok(()),
    };
    match std::env::consts::OS {
        "macos" => {
            remove(&agent(&home()?))?;
            let _ = run(
                "launchctl",
                &["bootout", &format!("{}/{LABEL}", mac_domain()?)],
            );
        }
        "linux" => remove(&desktop_entry()?)?,
        "windows" => {
            // It fails if there was nothing to remove.
            let _ = run("reg", &["delete", RUN_KEY, "/v", "Ronda", "/f"]);
        }
        other => bail!("autostart is not available on {other}"),
    }
    Ok("Ronda no longer starts when you log in.".into())
}

fn write(file: &Path, text: &str) -> Result<()> {
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder)
            .with_context(|| format!("cannot create {}", folder.display()))?;
    }
    std::fs::write(file, text).with_context(|| format!("cannot write {}", file.display()))
}

fn mac_domain() -> Result<String> {
    let id = Command::new("id").arg("-u").output()?;
    Ok(format!(
        "gui/{}",
        String::from_utf8_lossy(&id.stdout).trim()
    ))
}

fn agent(home: &Path) -> PathBuf {
    home.join(format!("Library/LaunchAgents/{LABEL}.plist"))
}

fn plist(program: &str, config: &str, log: &str) -> String {
    let xml = |text: &str| {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array>
    <string>{}</string>
    <string>--config</string><string>{}</string>
    <string>watch</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>60</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardErrorPath</key><string>{}</string>
</dict></plist>
"#,
        xml(program),
        xml(config),
        xml(log)
    )
}

fn desktop_entry() -> Result<PathBuf> {
    let folder = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(folder) => folder.into(),
        None => home()?.join(".config"),
    };
    Ok(folder.join("autostart/ronda.desktop"))
}

fn entry(program: &str, config: &str) -> String {
    // Escaped once for the argument and once for the value.
    let quote = |text: &str| {
        let mut quoted = String::from("\"");
        for c in text.chars() {
            match c {
                '\\' => quoted.push_str(r"\\\\"),
                '"' | '`' | '$' => quoted.extend([r"\\", &c.to_string()]),
                '%' => quoted.push_str("%%"),
                _ => quoted.push(c),
            }
        }
        quoted + "\""
    };
    format!(
        "[Desktop Entry]\nType=Application\nName=Ronda\n\
         Comment=Watches the open-source software you run\n\
         Exec={} --config {} watch\nTerminal=false\n",
        quote(program),
        quote(config)
    )
}

/// `conhost --headless` keeps the console window away.
fn windows_command(program: &str, config: &str) -> String {
    format!("conhost.exe --headless \"{program}\" --config \"{config}\" watch")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_quoted() {
        let text = entry("/opt/my apps/ronda", "/home/a/50% $x/ronda.yaml");
        assert!(text.contains(
            r#"Exec="/opt/my apps/ronda" --config "/home/a/50%% \\$x/ronda.yaml" watch"#
        ));
        assert!(plist("/a&b/ronda", "c", "d").contains("<string>/a&amp;b/ronda</string>"));
        assert!(
            windows_command(r"C:\My Apps\ronda.exe", "c").contains(r#""C:\My Apps\ronda.exe""#)
        );
    }
}
