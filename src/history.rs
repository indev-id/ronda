//! Remembers the vulnerabilities of earlier scans, to tell what changed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{Changes, Finding, Report, Severity, Vulnerability};
use crate::state;

const FORMAT: u32 = 1;
const FORGET_AFTER_DAYS: i64 = 180;

#[derive(Debug, Serialize, Deserialize)]
pub struct History {
    version: u32,
    /// When each kind of scan last ran. Every kind compares with its own past, so
    /// that a report after a scan still shows everything since the last report.
    runs: BTreeMap<String, DateTime<Utc>>,
    /// First scan of every project; the main stack has no name.
    projects: BTreeMap<String, DateTime<Utc>>,
    findings: Vec<Known>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Known {
    project: Option<String>,
    /// Identifies the component: names may change with the configuration, and a
    /// vulnerability that survives an upgrade is not a new one.
    source: String,
    version: String,
    component: String,
    ids: Vec<String>,
    severity: Severity,
    summary: String,
    url: String,
    first_seen: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exploited: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closed: Option<Closed>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Closed {
    at: DateTime<Utc>,
    /// False if the affected version is still in use.
    fixed: bool,
}

/// What a scan looked at. Everything else keeps its last known state.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    /// Name of the command.
    pub command: &'a str,
    /// Selected projects; empty for all.
    pub projects: &'a [String],
    /// Selected components; empty for all.
    pub components: &'a [String],
}

impl Scope<'_> {
    fn key(&self) -> String {
        let sorted = |names: &[String]| names.iter().cloned().collect::<BTreeSet<_>>();
        if self.projects.is_empty() && self.components.is_empty() {
            return self.command.to_owned();
        }
        let selection = (sorted(self.projects), sorted(self.components));
        format!("{} {selection:?}", self.command)
    }
}

impl Default for History {
    fn default() -> Self {
        Self {
            version: FORMAT,
            runs: BTreeMap::new(),
            projects: BTreeMap::new(),
            findings: Vec::new(),
        }
    }
}

impl Known {
    fn new(
        project: Option<&String>,
        source: &str,
        version: &str,
        component: &str,
        vulnerability: &Vulnerability,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            project: project.cloned(),
            source: source.to_owned(),
            version: version.to_owned(),
            component: component.to_owned(),
            ids: vulnerability.all_ids().map(str::to_owned).collect(),
            severity: vulnerability.severity,
            summary: vulnerability.summary.clone(),
            url: vulnerability.url.clone(),
            first_seen: now,
            exploited: vulnerability.known_exploited.then_some(now),
            closed: None,
        }
    }

    /// Sources may rename a vulnerability, but they keep its other names.
    fn is_same(&self, other: &Self) -> bool {
        self.project == other.project
            && self.source == other.source
            && self.ids.iter().any(|id| other.ids.contains(id))
    }

    fn finding(&self) -> Finding {
        Finding {
            project: self.project.clone(),
            component: self.component.clone(),
            id: self.ids.first().cloned().unwrap_or_default(),
            severity: self.severity,
            summary: self.summary.clone(),
            url: self.url.clone(),
            known_exploited: self.exploited.is_some(),
        }
    }
}

impl History {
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
        let history: Self = serde_json::from_str(&text)
            .with_context(|| format!("{} is damaged; delete it to start over", path.display()))?;
        ensure!(
            history.version == FORMAT,
            "{} was written by another version of Ronda",
            path.display()
        );
        Ok(history)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        state::write_json(path, self)
    }

    /// Takes in a report and tells what is different from the last scan of this
    /// kind, or from the last scan at all if there was none of this kind.
    pub fn record(&mut self, report: &Report, scope: Scope<'_>) -> Changes {
        let now = report.generated_at;
        let key = scope.key();
        let since = self.runs.get(&key).or(self.runs.values().max()).copied();
        self.runs.insert(key, now);

        let name = |project: Option<&String>| project.cloned().unwrap_or_default();
        let scanned = report
            .inventory
            .iter()
            .map(|(project, ..)| name(project.as_ref()))
            .chain(report.repositories.iter().map(|r| r.project.clone()))
            .collect::<BTreeSet<_>>();
        // A repository that could not be read has not been scanned yet.
        for project in &scanned {
            let failed = |r: &crate::model::RepositoryReport| {
                r.project == *project && r.files.is_empty() && !r.problems.is_empty()
            };
            if !report.repositories.iter().any(failed) {
                self.projects.entry(project.clone()).or_insert(now);
            }
        }

        let mut current: Vec<Known> = Vec::new();
        for c in &report.components {
            for v in &c.vulnerabilities {
                let (project, version) = (c.project.as_ref(), c.current.as_str());
                let new = Known::new(project, &c.source, version, &c.name, v, now);
                if !current.iter().any(|known| known.is_same(&new)) {
                    current.push(new);
                }
            }
        }
        let mut not_rechecked = 0;
        for known in self.findings.iter_mut().filter(|k| k.closed.is_none()) {
            if let Some(position) = current.iter().position(|new| new.is_same(known)) {
                let new = current.swap_remove(position);
                *known = Known {
                    first_seen: known.first_seen,
                    exploited: new.exploited.map(|at| known.exploited.unwrap_or(at)),
                    ..new
                };
            } else if in_scope(known, report, scope) {
                match verdict(known, report) {
                    Some(fixed) => known.closed = Some(Closed { at: now, fixed }),
                    None => not_rechecked += 1,
                }
            }
        }
        self.findings.extend(current);
        // Forget what is long gone, and projects that are not watched any more.
        let everything = scope.projects.is_empty() && scope.components.is_empty();
        self.findings.retain(|k| {
            let recent = |c: &Closed| now - c.at < Duration::days(FORGET_AFTER_DAYS);
            k.closed.as_ref().is_none_or(recent)
                && !(everything && !scanned.contains(&name(k.project.as_ref())))
        });
        if everything {
            self.projects.retain(|project, _| scanned.contains(project));
        }

        let Some(since) = since else {
            return Changes::default();
        };
        let mut changes = Changes {
            since: Some(since),
            not_rechecked,
            ..Changes::default()
        };
        let is_first = |project: &String| self.projects.get(project).is_some_and(|at| *at > since);
        let unnamed = |project: &String| !project.is_empty();
        changes.first_scan_of = scanned.iter().filter(|p| is_first(p)).cloned().collect();
        for known in self.findings.iter().filter(|k| in_scope(k, report, scope)) {
            let project = name(known.project.as_ref());
            match &known.closed {
                Some(closed) if closed.at > since && known.first_seen <= since => {
                    let list = if closed.fixed {
                        &mut changes.fixed
                    } else {
                        &mut changes.no_longer_reported
                    };
                    list.push(known.finding());
                }
                Some(_) => {}
                None if is_first(&project) => changes.still_open += 1,
                None if known.first_seen > since
                    || known.exploited.is_some_and(|at| at > since) =>
                {
                    changes.new.push(known.finding());
                }
                None => changes.still_open += 1,
            }
        }
        changes.first_scan_of.retain(unnamed);
        changes.still_open = changes.still_open.saturating_sub(not_rechecked);
        for list in [
            &mut changes.new,
            &mut changes.fixed,
            &mut changes.no_longer_reported,
        ] {
            list.sort_by(|a, b| {
                (b.known_exploited, b.severity)
                    .cmp(&(a.known_exploited, a.severity))
                    .then_with(|| (&a.component, &a.id).cmp(&(&b.component, &b.id)))
            });
        }
        changes
    }
}

fn in_scope(known: &Known, report: &Report, scope: Scope<'_>) -> bool {
    if !scope.components.is_empty() {
        // Whether the rest is still in use was not looked at.
        return versions(known, report).next().is_some();
    }
    scope.projects.is_empty()
        || known
            .project
            .as_ref()
            .is_some_and(|project| scope.projects.contains(project))
}

/// Versions of the same component that are in use now.
fn versions<'a>(known: &'a Known, report: &'a Report) -> impl Iterator<Item = &'a str> {
    report
        .inventory
        .iter()
        .filter(|(project, source, _)| *project == known.project && *source == known.source)
        .map(|(_, _, version)| version.as_str())
}

/// Whether a vulnerability that was not found again is fixed (`true`) or just not
/// reported any more. `None` if a failure may have hidden it.
fn verdict(known: &Known, report: &Report) -> Option<bool> {
    let in_use = versions(known, report).collect::<Vec<_>>();
    if in_use.is_empty() {
        let of_project = |project: &String| Some(project) == known.project.as_ref();
        let is_read = report.repositories.iter().any(|r| of_project(&r.project));
        // It may belong to the group that could not be listed.
        let unread = report.repositories.iter().any(|r| {
            !r.problems.is_empty() && (of_project(&r.project) || (r.is_group && !is_read))
        });
        return (!unread).then_some(true);
    }
    let failed = report.errors.iter().any(|e| e.source == "osv")
        || report.components.iter().any(|c| {
            c.project == known.project && c.source == known.source && !c.errors.is_empty()
        });
    (!failed).then(|| !in_use.contains(&known.version.as_str()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::model::{ComponentReport, Confidence, RepositoryReport, SourceError};
    use crate::version::Version;

    const SCAN: Scope<'static> = Scope {
        command: "scan",
        projects: &[],
        components: &[],
    };

    fn report(day: i64, components: &[(&str, &str, &[&str])]) -> Report {
        let vulnerability = |id: &&str| Vulnerability {
            id: (*id).into(),
            aliases: vec![format!("ALIAS-{}", id.trim_start_matches("GHSA-"))],
            summary: String::new(),
            severity: Severity::High,
            cvss_score: None,
            confidence: Confidence::Confirmed,
            fixed_in: None,
            known_exploited: false,
            epss: None,
            url: String::new(),
            sources: Vec::new(),
            confirmed_by_maintainers: false,
            published: None,
            less_urgent: None,
            open_ended: false,
            ranges: Vec::new(),
        };
        let project = Some("app".to_owned());
        Report {
            ronda_version: "0",
            generated_at: DateTime::UNIX_EPOCH + Duration::days(day),
            changes: None,
            actions: Vec::new(),
            components: components
                .iter()
                .map(|(name, version, ids)| ComponentReport {
                    project: project.clone(),
                    name: (*name).into(),
                    source: format!("npm:{name}"),
                    url: String::new(),
                    current: Version::parse(version).unwrap(),
                    latest: None,
                    updates: Vec::new(),
                    security_updates: Vec::new(),
                    vulnerabilities: ids.iter().map(vulnerability).collect(),
                    ignored_vulnerabilities: 0,
                    eol: None,
                    limited_coverage: false,
                    errors: Vec::new(),
                    notes: Vec::new(),
                    files: Vec::new(),
                    indirect: false,
                    pulled_in_by: Vec::new(),
                    not_public: false,
                })
                .collect(),
            errors: Vec::new(),
            repositories: vec![RepositoryReport {
                project: "app".into(),
                files: vec!["package-lock.json".into()],
                ..RepositoryReport::default()
            }],
            inventory: components
                .iter()
                .map(|(name, version, _)| {
                    (project.clone(), format!("npm:{name}"), (*version).into())
                })
                .collect(),
        }
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn tells_new_fixed_and_open_apart() {
        let mut history = History::default();
        let first = report(
            1,
            &[
                ("a", "1.0.0", &["GHSA-1", "GHSA-2"]),
                ("b", "1.0.0", &["GHSA-3"]),
            ],
        );
        assert_eq!(history.record(&first, SCAN).since, None);
        // `a` was upgraded but one problem stays; the advisory of `b` is withdrawn.
        let second = report(
            2,
            &[
                ("a", "1.1.0", &["GHSA-2"]),
                ("b", "1.0.0", &[]),
                ("c", "1.0.0", &["GHSA-4"]),
            ],
        );
        let changes = history.record(&second, SCAN);
        assert_eq!(changes.since, Some(first.generated_at));
        assert_eq!(ids(&changes.new), ["GHSA-4"]);
        assert_eq!(ids(&changes.fixed), ["GHSA-1"]);
        assert_eq!(ids(&changes.no_longer_reported), ["GHSA-3"]);
        assert_eq!(changes.still_open, 1);
        let changes = history.record(&report(3, &[("a", "1.1.0", &["GHSA-2"])]), SCAN);
        assert_eq!(ids(&changes.fixed), ["GHSA-4"]);
        assert!(changes.new.is_empty());
        // A problem that comes back is news.
        let again = report(4, &[("a", "1.0.0", &["GHSA-1", "GHSA-2"])]);
        assert_eq!(ids(&history.record(&again, SCAN).new), ["GHSA-1"]);
    }

    #[test]
    fn a_failed_source_fixes_nothing() {
        let mut history = History::default();
        history.record(&report(1, &[("a", "1.0.0", &["GHSA-1"])]), SCAN);
        let failure = || SourceError {
            source: "osv",
            message: String::new(),
            url: None,
        };
        let mut unanswered = report(2, &[("a", "1.1.0", &[])]);
        unanswered.components[0].errors.push(failure());
        let mut unread = report(3, &[]);
        unread.repositories[0].problems.push("no access".into());
        let mut nothing = report(4, &[("a", "1.1.0", &[])]);
        nothing.errors.push(failure());
        for incomplete in [unanswered, unread, nothing] {
            let changes = history.record(&incomplete, SCAN);
            assert!(changes.fixed.is_empty() && changes.no_longer_reported.is_empty());
            assert_eq!((changes.not_rechecked, changes.still_open), (1, 0));
        }
        let complete = history.record(&report(5, &[("a", "1.1.0", &[])]), SCAN);
        assert_eq!(ids(&complete.fixed), ["GHSA-1"]);
    }

    #[test]
    fn every_command_has_its_own_past() {
        let mut history = History::default();
        let weekly = Scope {
            command: "report",
            ..SCAN
        };
        history.record(&report(1, &[("a", "1.0.0", &[])]), weekly);
        history.record(&report(2, &[("a", "1.0.0", &["GHSA-1"])]), SCAN);
        assert!(
            history
                .record(&report(3, &[("a", "1.0.0", &["GHSA-1"])]), SCAN)
                .new
                .is_empty()
        );
        let changes = history.record(&report(4, &[("a", "1.0.0", &["GHSA-1"])]), weekly);
        assert_eq!(ids(&changes.new), ["GHSA-1"]);
    }

    #[test]
    fn partial_scans_leave_the_rest_alone() {
        let mut history = History::default();
        let both = [
            ("a", "1.0.0", &["GHSA-1"][..]),
            ("b", "1.0.0", &["GHSA-2"][..]),
        ];
        history.record(&report(1, &both), SCAN);
        let only = ["a".to_owned()];
        let partial = Scope {
            components: &only,
            ..SCAN
        };
        let changes = history.record(&report(2, &both[..1]), partial);
        assert!(changes.fixed.is_empty());
        assert_eq!(changes.still_open, 1);
        let other = ["other".to_owned()];
        let elsewhere = Scope {
            projects: &other,
            ..SCAN
        };
        let mut empty = report(3, &[]);
        empty.repositories.clear();
        assert!(history.record(&empty, elsewhere).fixed.is_empty());
        assert_eq!(history.record(&report(4, &both), SCAN).still_open, 2);
    }

    #[test]
    fn a_new_project_is_not_a_flood_of_news() {
        let mut history = History::default();
        let mut empty = report(1, &[]);
        empty.repositories[0].project = "other".into();
        history.record(&empty, SCAN);
        let changes = history.record(&report(2, &[("a", "1.0.0", &["GHSA-1"])]), SCAN);
        assert!(changes.new.is_empty());
        assert_eq!(changes.first_scan_of, ["app"]);
        assert_eq!(changes.still_open, 1);
    }

    #[test]
    fn survives_a_round_trip() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested/history.json");
        let mut history = History::load(&path).unwrap();
        history.record(&report(1, &[("a", "1.0.0", &["GHSA-1"])]), SCAN);
        history.save(&path).unwrap();
        let mut history = History::load(&path).unwrap();
        let changes = history.record(&report(2, &[("a", "1.1.0", &[])]), SCAN);
        assert_eq!(ids(&changes.fixed), ["GHSA-1"]);
        std::fs::write(&path, "{").unwrap();
        assert!(History::load(&path).is_err());
    }
}
