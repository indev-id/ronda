//! Judges whether a vulnerability can reach what a project really runs.
//!
//! The answer only changes the order and adds a label. Nothing is hidden and no
//! rating is changed, because these are signs and not proof.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{Severity, Vulnerability};

/// An operating system that software runs on.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum System {
    Linux,
    Macos,
    Windows,
}

/// Why a vulnerability can wait for others with the same rating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LessUrgent {
    OnlyLinux,
    OnlyMacos,
    OnlyWindows,
    /// Every file that mentions the software is marked as `local_only`.
    LocalOnly,
    /// It only comes with packages that the project lists for development.
    Development,
}

impl LessUrgent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnlyLinux => "only affects Linux",
            Self::OnlyMacos => "only affects macOS",
            Self::OnlyWindows => "only affects Windows",
            Self::LocalOnly => "only used locally",
            Self::Development => "only from development packages",
        }
    }
}

impl From<System> for LessUrgent {
    fn from(system: System) -> Self {
        match system {
            System::Linux => Self::OnlyLinux,
            System::Macos => Self::OnlyMacos,
            System::Windows => Self::OnlyWindows,
        }
    }
}

/// What is known about where a component is used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    /// Empty if nobody knows.
    pub runs_on: Vec<System>,
    pub local_only: bool,
    pub development: bool,
}

impl Usage {
    /// For software that is used in two places.
    pub fn or(&mut self, other: Self) {
        if self.runs_on.is_empty() || other.runs_on.is_empty() {
            self.runs_on.clear();
        } else {
            self.runs_on.extend(other.runs_on);
            self.runs_on.sort_unstable();
            self.runs_on.dedup();
        }
        self.local_only &= other.local_only;
        self.development &= other.development;
    }

    pub fn judge(&self, vulnerability: &Vulnerability) -> Option<LessUrgent> {
        // Malicious packages attack the computers of developers first.
        if vulnerability.all_ids().any(|id| id.starts_with("MAL-")) {
            return None;
        }
        let elsewhere = only_on(&vulnerability.summary)
            .filter(|system| !self.runs_on.is_empty() && !self.runs_on.contains(system));
        elsewhere
            .map(LessUrgent::from)
            .or(self.local_only.then_some(LessUrgent::LocalOnly))
            .or(self.development.then_some(LessUrgent::Development))
    }
}

/// The severity for sorting: what is less urgent queues up with the low ones.
pub fn urgency(severity: Severity, less_urgent: Option<LessUrgent>) -> Severity {
    if less_urgent.is_some() {
        severity.min(Severity::Low)
    } else {
        severity
    }
}

/// Words that make it doubtful whether the named system is the only one, or
/// whether it is the server's or the visitor's.
const DOUBT: &[&str] = &[
    "also",
    "android",
    "browser",
    "browsers",
    "bsd",
    "client",
    "clients",
    "download",
    "downloaded",
    "especially",
    "except",
    "freebsd",
    "including",
    "ios",
    "non",
    "not",
    "other",
    "outside",
    "particularly",
    "posix",
    "subsystem",
    "unix",
    "wsl",
];

/// The system in titles such as "Command injection on Windows". Databases have no
/// field for it.
fn only_on(title: &str) -> Option<System> {
    let words = title
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>();
    let lower = words.iter().map(|w| w.to_lowercase()).collect::<Vec<_>>();
    if lower.iter().any(|word| DOUBT.contains(&word.as_str())) {
        return None;
    }
    let system = |word: &str| match word {
        "linux" => Some(System::Linux),
        "macos" | "osx" | "darwin" => Some(System::Macos),
        "windows" | "win32" => Some(System::Windows),
        _ => None,
    };
    let mut only = None;
    let mut stated = false;
    for (index, word) in lower.iter().enumerate() {
        let Some(found) = system(word) else { continue };
        if only.is_some_and(|known| known != found) {
            return None;
        }
        only = Some(found);
        let before = |steps: usize| index.checked_sub(steps).map(|i| lower[i].as_str());
        let preposition = if before(1) == Some("microsoft") {
            before(2)
        } else {
            before(1)
        };
        // Without a capital letter it may be about other kinds of windows.
        let is_name = words[index].starts_with(char::is_uppercase);
        stated |= match preposition {
            Some("on") => true,
            Some("in" | "under") => is_name,
            _ => false,
        };
        stated |= lower.get(index + 1).is_some_and(|next| next == "only");
    }
    only.filter(|_| stated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_system_from_the_title() {
        for title in [
            "cross-spawn: Command injection on Windows when spawning batch files",
            "Unauthenticated remote code execution on windows-hosted servers",
            "Path traversal under Microsoft Windows",
            "Windows-only: argument injection",
        ] {
            assert_eq!(only_on(title), Some(System::Windows), "{title}");
        }
        assert_eq!(only_on("Crash on Linux"), Some(System::Linux));
        assert_eq!(
            only_on("Privilege escalation on macOS"),
            Some(System::Macos)
        );
    }

    #[test]
    fn doubt_changes_nothing() {
        for title in [
            "Command injection",
            "Command injection on Windows and Linux",
            "Command injection, especially on Windows",
            "Path traversal on non-Windows systems",
            "Script execution on Windows browsers",
            "Path traversal with Windows device names",
            "Memory leak in windows of the flow control",
            "Escape on Windows Subsystem for Linux",
        ] {
            assert_eq!(only_on(title), None, "{title}");
        }
    }

    #[test]
    fn one_real_use_is_enough() {
        let linux = Usage {
            runs_on: vec![System::Linux],
            local_only: true,
            development: true,
        };
        let mut both = linux.clone();
        both.or(Usage {
            runs_on: vec![System::Windows],
            ..Usage::default()
        });
        assert_eq!(both.runs_on, [System::Linux, System::Windows]);
        assert!(!both.local_only && !both.development);
        both.or(Usage::default());
        assert!(both.runs_on.is_empty());
    }

    #[test]
    fn less_urgent_is_not_unrated() {
        let why = Some(LessUrgent::LocalOnly);
        assert_eq!(urgency(Severity::Critical, why), Severity::Low);
        assert_eq!(urgency(Severity::Unknown, why), Severity::Unknown);
        assert_eq!(urgency(Severity::Critical, None), Severity::Critical);
    }
}
