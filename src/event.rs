//! Turns a report into individual findings that can be filtered and sent once.

use serde::Serialize;

use crate::config::{ChannelOptions, EventKind};
use crate::model::{
    ComponentReport, Confidence, EolStatus, Report, Severity, Vulnerability, qualified,
};
use crate::version::Level;

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    /// Stable identity, used to send every finding only once.
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub component: String,
    pub current_version: String,
    pub kind: EventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    pub title: String,
    /// The version that the finding is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The facts, for programs that should not have to read `title` and `detail`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vulnerability: Option<Box<Vulnerability>>,
    /// Only for channels that were told about this finding without a patch.
    #[serde(skip)]
    pub follows: Option<String>,
}

/// Every finding in the report, most urgent first within a component.
pub fn from_report(report: &Report) -> Vec<Event> {
    let components = report.components.iter().flat_map(from_component);
    let repositories = report.repositories.iter().flat_map(|repository| {
        repository.problems.iter().map(|problem| Event {
            fingerprint: format!("{}|scan_error|{problem}", repository.key()),
            project: Some(repository.project.clone()),
            component: repository.label(),
            current_version: String::new(),
            kind: EventKind::ScanError,
            severity: None,
            title: format!(
                "Repository {} could not be read completely",
                repository.name
            ),
            version: None,
            detail: problem.clone(),
            url: None,
            vulnerability: None,
            follows: None,
        })
    });
    components.chain(repositories).collect()
}

fn from_component(report: &ComponentReport) -> Vec<Event> {
    let event = |kind: EventKind, key: &str| Event {
        fingerprint: format!("{}|{}|{key}", report.key(), kind_key(kind)),
        project: report.project.clone(),
        component: report.name.clone(),
        current_version: report.current.to_string(),
        kind,
        severity: None,
        title: String::new(),
        version: None,
        detail: String::new(),
        url: None,
        vulnerability: None,
        follows: None,
    };
    let mut events = Vec::new();
    let roots = report.roots();
    let pulled_in = if roots.is_empty() {
        String::new()
    } else {
        format!(", pulled in by {}", crate::plan::shorten(&roots))
    };

    for update in &report.security_updates {
        events.push(Event {
            severity: Some(update.severity),
            title: format!("Security update: upgrade to {} or later", update.version),
            detail: format!(
                "{} upgrade{}, fixes {}",
                update.level.as_str(),
                if update.published {
                    ""
                } else {
                    " not published at the source"
                },
                plural(update.fixes.len(), "vulnerability", "vulnerabilities")
            ) + &pulled_in,
            url: update.url.clone(),
            version: Some(update.version.to_string()),
            ..event(EventKind::SecurityUpdate, &update.version.to_string())
        });
    }
    let (unpatched, others): (Vec<_>, Vec<_>) = report
        .vulnerabilities
        .iter()
        .partition(|vulnerability| vulnerability.is_unpatched());
    for vulnerability in unpatched.into_iter().chain(others) {
        // Evidence of exploitation is news even when the vulnerability is not.
        let key = if vulnerability.known_exploited {
            format!("{}|exploited", vulnerability.id)
        } else {
            vulnerability.id.clone()
        };
        // Same identity with and without a patch, so the patch alone repeats nothing.
        let told = event(EventKind::Vulnerability, &key).fingerprint;
        if let Some(version) = &vulnerability.fixed_in {
            let release = report
                .security_updates
                .iter()
                .find(|u| u.published && u.fixes.contains(&vulnerability.id));
            let version = release.map_or(version, |u| &u.version);
            events.push(Event {
                severity: Some(vulnerability.severity),
                title: format!(
                    "Patch released for {}: upgrade to {version}",
                    vulnerability.id
                ),
                detail: vulnerability.summary.clone(),
                url: release
                    .and_then(|u| u.url.clone())
                    .or_else(|| Some(vulnerability.url.clone())),
                vulnerability: Some(Box::new(vulnerability.clone())),
                follows: Some(told.clone()),
                ..event(EventKind::SecurityUpdate, &format!("{key}|patched"))
            });
        }
        events.push(Event {
            severity: Some(vulnerability.severity),
            title: if vulnerability.summary.is_empty() {
                vulnerability.id.clone()
            } else {
                format!("{}: {}", vulnerability.id, vulnerability.summary)
            },
            detail: vulnerability_detail(vulnerability),
            url: Some(vulnerability.url.clone()),
            vulnerability: Some(Box::new(vulnerability.clone())),
            fingerprint: told,
            ..event(
                if vulnerability.is_unpatched() {
                    EventKind::Unpatched
                } else {
                    EventKind::Vulnerability
                },
                &key,
            )
        });
    }
    if let Some(eol) = &report.eol
        && eol.status != EolStatus::Supported
    {
        let date = eol.date.map(|d| d.to_string());
        let (key, title) = match (eol.status, date) {
            (EolStatus::EndingSoon, date) => (
                "soon",
                format!(
                    "Release line {} reaches end of life on {}",
                    eol.cycle,
                    date.unwrap_or_default()
                ),
            ),
            (_, Some(date)) => (
                "ended",
                format!("Release line {} is end of life since {date}", eol.cycle),
            ),
            (_, None) => (
                "ended",
                format!("Release line {} is end of life", eol.cycle),
            ),
        };
        events.push(Event {
            title,
            url: Some(eol.url.clone()),
            ..event(EventKind::Eol, &format!("{}|{key}", eol.cycle))
        });
    }
    for update in &report.updates {
        let kind = match update.level {
            Level::Major => EventKind::Major,
            Level::Minor => EventKind::Minor,
            Level::Patch => EventKind::Patch,
        };
        events.push(Event {
            title: format!("New {} version {}", update.level.as_str(), update.version),
            detail: update
                .published
                .map(|date| format!("released {}", date.date_naive()))
                .unwrap_or_default(),
            url: update.url.clone(),
            version: Some(update.version.to_string()),
            ..event(kind, &update.version.to_string())
        });
    }
    for error in &report.errors {
        events.push(Event {
            title: format!("Check incomplete: {} failed", error.source),
            detail: error.message.clone(),
            url: error.url.clone(),
            ..event(EventKind::ScanError, error.source)
        });
    }
    events
}

pub fn vulnerability_detail(vulnerability: &Vulnerability) -> String {
    let mut parts = Vec::new();
    if vulnerability.known_exploited {
        parts.push("known to be exploited".to_owned());
    }
    if let Some(score) = vulnerability.cvss_score {
        parts.push(format!("CVSS {score:.1}"));
    }
    if let Some(epss) = vulnerability.epss.filter(|e| *e >= 0.01) {
        parts.push(format!("EPSS {:.0}%", epss * 100.0));
    }
    parts.push(match &vulnerability.fixed_in {
        Some(version) => format!("fixed in {version}"),
        None if vulnerability.is_unpatched() => "no patch yet".to_owned(),
        None => "no known fix".to_owned(),
    });
    if vulnerability.is_unpatched() && vulnerability.confirmed_by_maintainers {
        parts.push("confirmed by the maintainers".to_owned());
    }
    if vulnerability.confidence == Confidence::Possible {
        parts.push("unconfirmed, check the advisory".to_owned());
    }
    if let Some(reason) = vulnerability.less_urgent {
        parts.push(format!("less urgent: {}", reason.as_str()));
    }
    parts.join(", ")
}

pub fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn kind_key(kind: EventKind) -> &'static str {
    match kind {
        EventKind::Vulnerability | EventKind::Unpatched => "vulnerability",
        EventKind::SecurityUpdate => "security_update",
        EventKind::Major | EventKind::Minor | EventKind::Patch => "update",
        EventKind::Eol => "eol",
        EventKind::ScanError => "scan_error",
    }
}

impl Event {
    /// The component as `name`, or `project/name` inside a project.
    pub fn key(&self) -> String {
        qualified(self.project.as_deref(), &self.component)
    }

    /// The evidence is part of the identity, see `from_component`.
    pub fn is_exploited(&self) -> bool {
        self.fingerprint.ends_with("|exploited")
    }

    /// Whether it can wait for others with the same rating.
    pub fn is_less_urgent(&self) -> bool {
        let vulnerability = self.vulnerability.as_ref();
        vulnerability.is_some_and(|v| v.less_urgent.is_some())
    }

    pub fn wanted_by(&self, options: &ChannelOptions<'_>) -> bool {
        options.events.is_none_or(|kinds| {
            let related: &[EventKind] = match self.kind {
                EventKind::Unpatched => &[EventKind::Vulnerability],
                // The good news goes wherever the bad news went.
                _ if self.follows.is_some() => &[EventKind::Vulnerability, EventKind::Unpatched],
                _ => &[],
            };
            kinds.contains(&self.kind) || related.iter().any(|kind| kinds.contains(kind))
        }) && options
            .components
            .is_none_or(|names| names.contains(&self.component) || names.contains(&self.key()))
            && options.projects.is_none_or(|projects| {
                self.project
                    .as_ref()
                    .is_some_and(|project| projects.contains(project))
            })
            && self
                .severity
                .is_none_or(|severity| severity.passes(options.min_severity))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn sample(component: &str, kind: EventKind, title: &str) -> Event {
        Event {
            fingerprint: format!("{component}|{title}"),
            project: None,
            component: component.into(),
            current_version: "1.0".into(),
            kind,
            severity: (kind == EventKind::Vulnerability).then_some(Severity::Medium),
            title: title.into(),
            version: None,
            detail: String::new(),
            url: Some("https://example.com/a".into()),
            vulnerability: None,
            follows: None,
        }
    }

    #[test]
    fn unpatched_is_a_vulnerability_for_filters() {
        let options = |events| ChannelOptions {
            name: "c",
            enabled: true,
            min_severity: Severity::Low,
            events: Some(events),
            components: None,
            projects: None,
        };
        let unpatched = sample("redis", EventKind::Unpatched, "x");
        assert!(unpatched.wanted_by(&options(&[EventKind::Vulnerability])));
        assert!(unpatched.wanted_by(&options(&[EventKind::Unpatched])));
        assert!(!unpatched.wanted_by(&options(&[EventKind::SecurityUpdate])));
        let vulnerability = sample("redis", EventKind::Vulnerability, "x");
        assert!(!vulnerability.wanted_by(&options(&[EventKind::Unpatched])));
        let mut patch = sample("redis", EventKind::SecurityUpdate, "y");
        assert!(!patch.wanted_by(&options(&[EventKind::Unpatched])));
        patch.follows = Some(unpatched.fingerprint);
        assert!(patch.wanted_by(&options(&[EventKind::Unpatched])));
        assert!(!patch.wanted_by(&options(&[EventKind::Eol])));
    }

    #[test]
    fn channel_filters() {
        let vulnerability = sample("redis", EventKind::Vulnerability, "x");
        let major = sample("redis", EventKind::Major, "y");
        let names = ["nginx".to_owned()];
        let options = |min_severity, events, components| ChannelOptions {
            name: "c",
            enabled: true,
            min_severity,
            events,
            components,
            projects: None,
        };
        assert!(vulnerability.wanted_by(&options(Severity::Medium, None, None)));
        assert!(!vulnerability.wanted_by(&options(Severity::High, None, None)));
        // Severity filters do not silence ordinary updates.
        assert!(major.wanted_by(&options(Severity::High, None, None)));
        assert!(!major.wanted_by(&options(Severity::Low, Some(&[EventKind::Eol]), None)));
        assert!(!major.wanted_by(&options(Severity::Low, None, Some(&names))));
    }
}
