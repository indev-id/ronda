//! Types shared by scanning, rendering and notifying.

use std::collections::BTreeSet;

use chrono::{DateTime, NaiveDate, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::detect::graph::Graph;
use crate::urgency::{LessUrgent, urgency};
use crate::version::{Level, Version, VersionRange};

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
    clap::ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// No source published a rating. Always passes severity filters.
    #[default]
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_score(score: f64) -> Self {
        match score {
            s if s >= 9.0 => Self::Critical,
            s if s >= 7.0 => Self::High,
            s if s >= 4.0 => Self::Medium,
            s if s > 0.0 => Self::Low,
            _ => Self::Unknown,
        }
    }

    pub fn from_label(label: &str) -> Self {
        match label.to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" | "moderate" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Unknown,
        }
    }

    /// An unrated vulnerability is never hidden by a filter: no rating is not
    /// evidence of low impact.
    pub fn passes(self, minimum: Self) -> bool {
        self == Self::Unknown || self >= minimum
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Whether the version in use was proven to be in an affected range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// An advisory exists but its affected range is missing or ambiguous.
    Possible,
    Confirmed,
}

#[derive(Debug, Clone, Serialize)]
pub struct Vulnerability {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f64>,
    pub confidence: Confidence,
    /// Smallest version known to contain the fix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<Version>,
    /// Listed in the CISA Known Exploited Vulnerabilities catalog.
    pub known_exploited: bool,
    /// Probability of exploitation in the next 30 days, from FIRST.org.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    pub url: String,
    pub sources: Vec<&'static str>,
    /// The project itself published an advisory about it.
    pub confirmed_by_maintainers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published: Option<DateTime<Utc>>,
    /// Why it can wait for others with the same rating.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub less_urgent: Option<LessUrgent>,
    /// The only doubt is that the advisory names neither a last affected version nor
    /// a patch. That can be true, or left over from before the patch.
    #[serde(skip)]
    pub open_ended: bool,
    #[serde(skip)]
    pub ranges: Vec<VersionRange>,
}

impl Vulnerability {
    pub fn all_ids(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.id.as_str()).chain(self.aliases.iter().map(String::as_str))
    }

    /// The severity for sorting.
    pub fn urgency(&self) -> Severity {
        urgency(self.severity, self.less_urgent)
    }

    /// Whether one of `others` is about the same vulnerability.
    pub fn is_one_of(&self, others: &[Self]) -> bool {
        others.iter().any(|other| {
            let mut ids = other.all_ids();
            ids.any(|id| self.all_ids().any(|own| own.eq_ignore_ascii_case(id)))
        })
    }

    pub fn cve(&self) -> Option<&str> {
        self.all_ids().find(|id| id.starts_with("CVE-"))
    }

    /// It certainly affects the version in use, and no version fixes it. Malicious
    /// packages do not count: they are removed, not patched.
    pub fn is_unpatched(&self) -> bool {
        self.confidence == Confidence::Confirmed
            && self.fixed_in.is_none()
            && !self.all_ids().any(|id| id.starts_with("MAL-"))
    }
}

/// A published version of a component.
#[derive(Debug, Clone)]
pub struct Release {
    pub version: Version,
    pub url: Option<String>,
    pub published: Option<DateTime<Utc>>,
    pub prerelease: bool,
    /// Deprecated or yanked: still in use somewhere, but nothing to upgrade to.
    pub withdrawn: bool,
}

impl Release {
    pub fn new(version: Version) -> Self {
        let prerelease = version.is_prerelease();
        Self {
            version,
            url: None,
            published: None,
            prerelease,
            withdrawn: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Update {
    pub level: Level,
    pub version: Version,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Introduced {
    pub id: String,
    pub severity: Severity,
    pub url: String,
}

/// An upgrade that gets rid of known vulnerabilities.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityUpdate {
    pub version: Version,
    /// False when the source does not list this version. Some vendors release
    /// fixes for old versions to paying customers only.
    pub published: bool,
    pub level: Level,
    pub severity: Severity,
    pub fixes: Vec<String>,
    /// Known vulnerabilities that this version has and the one in use does not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub introduces: Vec<Introduced>,
    /// A source failed, so `introduces` may be incomplete.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unchecked: bool,
    /// The release, or an advisory about the fix if it is not published.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EolStatus {
    Supported,
    EndingSoon,
    EndOfLife,
}

#[derive(Debug, Clone, Serialize)]
pub struct Eol {
    pub cycle: String,
    pub status: EolStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<NaiveDate>,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceError {
    pub source: &'static str,
    pub message: String,
    /// Where the missing information can be looked up by hand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Software in a watched repository that cannot be checked, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub file: String,
    pub names: Vec<String>,
    pub reason: String,
}

/// What was read from a watched repository.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RepositoryReport {
    pub project: String,
    pub name: String,
    /// Folder or address.
    pub location: String,
    /// Files in which components were found.
    pub files: Vec<String>,
    pub direct: usize,
    /// Dependencies of dependencies; only vulnerable ones become components.
    pub indirect: usize,
    /// Packages for development that were left out.
    pub development: usize,
    pub skipped: Vec<Skipped>,
    /// Why the repository could not be read completely.
    pub problems: Vec<String>,
    /// Stands for a group whose repositories are not known because of `problems`.
    #[serde(skip)]
    pub is_group: bool,
    #[serde(skip)]
    pub graphs: Vec<Graph>,
}

impl RepositoryReport {
    /// Stands in for a component name; parentheses keep it apart from real ones.
    pub fn label(&self) -> String {
        format!("(repository {})", self.name)
    }

    pub fn key(&self) -> String {
        qualified(Some(&self.project), &self.label())
    }
}

/// The part of a report a component belongs to, most urgent first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    Security,
    EndOfLife,
    /// Something failed or looks wrong, so silence would be misleading.
    Unclear,
    Upgrade,
    Quiet,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComponentReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub name: String,
    pub source: String,
    pub url: String,
    pub current: Version,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<Version>,
    pub updates: Vec<Update>,
    /// From least to most disruptive; every entry fixes more than the previous
    /// one that is published.
    pub security_updates: Vec<SecurityUpdate>,
    pub vulnerabilities: Vec<Vulnerability>,
    pub ignored_vulnerabilities: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eol: Option<Eol>,
    /// NVD and endoflife.date were not asked, because neither the catalog nor the
    /// configuration says what this component is called there.
    pub limited_coverage: bool,
    /// Sources that failed. The absence of findings proves nothing for these.
    pub errors: Vec<SourceError>,
    pub notes: Vec<String>,
    /// Files of a watched repository that mention it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Pulled in by another dependency.
    pub indirect: bool,
    /// How it gets into the project: for every direct dependency that needs it, the
    /// shortest way from there to the package that asks for it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pulled_in_by: Vec<Vec<String>>,
    /// Found in a repository, but unknown to the public registry.
    #[serde(skip)]
    pub not_public: bool,
}

impl ComponentReport {
    pub fn key(&self) -> String {
        qualified(self.project.as_deref(), &self.name)
    }

    /// The direct dependencies that lead to an indirect one.
    pub fn roots(&self) -> Vec<String> {
        let mut roots: Vec<String> = Vec::new();
        for root in self.pulled_in_by.iter().filter_map(|chain| chain.first()) {
            if !roots.contains(root) {
                roots.push(root.clone());
            }
        }
        roots
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.vulnerabilities.iter().map(|v| v.severity).max()
    }

    pub fn max_urgency(&self) -> Option<Severity> {
        self.vulnerabilities
            .iter()
            .map(Vulnerability::urgency)
            .max()
    }

    pub fn section(&self) -> Section {
        if !self.vulnerabilities.is_empty() {
            Section::Security
        } else if self
            .eol
            .as_ref()
            .is_some_and(|eol| eol.status != EolStatus::Supported)
        {
            Section::EndOfLife
        } else if !self.errors.is_empty() || !self.notes.is_empty() {
            Section::Unclear
        } else if !self.updates.is_empty() {
            Section::Upgrade
        } else {
            Section::Quiet
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Change a version that the project itself asks for.
    Upgrade,
    /// Update indirect packages within the ranges that are already allowed.
    Refresh,
    /// Force a version that the packages in between do not ask for.
    Override,
    /// Leave a release line that gets no fixes any more.
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub name: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Fixed {
    pub component: String,
    pub id: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub less_urgent: Option<LessUrgent>,
}

/// One thing to do, with everything that it solves.
#[derive(Debug, Clone, Serialize)]
pub struct Action {
    pub kind: ActionKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub title: String,
    pub changes: Vec<Change>,
    /// The most disruptive of the changes.
    pub level: Level,
    /// Files in which the versions are written down.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Folder for the command, relative to the repository; empty for its top.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub directory: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub fixes: Vec<Fixed>,
    /// Known vulnerabilities in the new versions that the old ones do not have.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub new_vulnerabilities: Vec<Fixed>,
    pub known_exploited: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Action {
    pub fn severity(&self) -> Option<Severity> {
        self.fixes.iter().map(|f| f.severity).max()
    }

    pub fn urgency(&self) -> Option<Severity> {
        let all = self.fixes.iter();
        all.map(|f| urgency(f.severity, f.less_urgent)).max()
    }

    /// Why all of it, or a part, can wait.
    pub fn less_urgent(&self) -> Option<String> {
        let reasons = self.fixes.iter().filter_map(|f| f.less_urgent);
        let count = reasons.clone().count();
        if count == 0 {
            return None;
        }
        let reasons = reasons.collect::<BTreeSet<_>>();
        let reasons = reasons.into_iter().map(LessUrgent::as_str);
        let reasons = reasons.collect::<Vec<_>>().join(", ");
        Some(if count == self.fixes.len() {
            format!("Less urgent: {reasons}")
        } else {
            format!("{count} of {} less urgent: {reasons}", self.fixes.len())
        })
    }
}

/// A vulnerability in a component, as remembered between scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub component: String,
    pub id: String,
    pub severity: Severity,
    pub summary: String,
    pub url: String,
    pub known_exploited: bool,
}

/// What is different from an earlier scan.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Changes {
    /// When the earlier scan ran; nothing if there was none.
    pub since: Option<DateTime<Utc>>,
    /// Found for the first time, or exploited for the first time.
    pub new: Vec<Finding>,
    /// The affected version is not in use any more.
    pub fixed: Vec<Finding>,
    /// The version is still in use, but the advisory was withdrawn, corrected or
    /// is now ignored by a rule.
    pub no_longer_reported: Vec<Finding>,
    pub still_open: usize,
    /// Found earlier, but this scan was not complete enough to say more.
    pub not_rechecked: usize,
    /// Projects that the earlier scan did not know yet.
    pub first_scan_of: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub ronda_version: &'static str,
    pub generated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<Changes>,
    /// What to do about the security issues, most urgent first.
    pub actions: Vec<Action>,
    pub components: Vec<ComponentReport>,
    /// Failures that affect the whole report, such as missing EPSS scores.
    pub errors: Vec<SourceError>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<RepositoryReport>,
    /// Project, source and version of everything that was checked.
    #[serde(skip)]
    pub inventory: BTreeSet<(Option<String>, String, String)>,
}

impl Report {
    pub fn is_complete(&self) -> bool {
        self.errors.is_empty()
            && self.components.iter().all(|c| c.errors.is_empty())
            && self.repositories.iter().all(|r| r.problems.is_empty())
    }

    pub fn has_at_least(&self, minimum: Severity) -> bool {
        self.components
            .iter()
            .flat_map(|c| &c.vulnerabilities)
            .any(|v| v.severity.passes(minimum))
    }
}

/// A name that is unique in the whole configuration.
pub fn qualified(project: Option<&str>, name: &str) -> String {
    match project {
        Some(project) => format!("{project}/{name}"),
        None => name.to_owned(),
    }
}

/// `redis 7.2.4`, or just the name if it already ends with the version.
pub fn with_version(name: &str, version: &str) -> String {
    let repeated = name
        .strip_suffix(version)
        .is_some_and(|rest| rest.ends_with('@'));
    if repeated || version.is_empty() {
        name.to_owned()
    } else {
        format!("{name} {version}")
    }
}

/// Makes text from advisories and servers safe for terminals and chat: one line,
/// no control characters, so it cannot carry escape sequences.
pub fn clean_text(text: &str) -> String {
    text.split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Shortens text to at most `max` characters.
pub fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let cut = text.chars().take(max.saturating_sub(1)).collect::<String>();
    format!("{}…", cut.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_text_is_defused() {
        assert_eq!(clean_text("a\u{1b}[31m\r\n  b\u{7}"), "a [31m b");
        assert_eq!(truncate("héllo wörld", 7), "héllo…");
        assert_eq!(truncate("short", 7), "short");
    }

    #[test]
    fn unrated_vulnerabilities_pass_filters() {
        assert!(Severity::Unknown.passes(Severity::Critical));
        assert!(!Severity::Medium.passes(Severity::High));
    }
}
