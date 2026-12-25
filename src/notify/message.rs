//! Decides what a digest says, independent of the platform: what to do first, and
//! only then what was found.

use std::cmp::Reverse;

use super::Digest;
use crate::config::EventKind;
use crate::event::{Event, plural};
use crate::model::{Action, Confidence, Severity, truncate, with_version};
use crate::render::{count_severities, gains};

const ACTIONS: usize = 5;
const VULNERABILITIES: usize = 3;
/// Up to this many, hiding some saves no space.
const ALL_VULNERABILITIES: usize = 5;
const UPDATES: usize = 8;
const ERRORS: usize = 5;
const MAX_TITLE: usize = 110;
const MAX_NOTE: usize = 160;

#[derive(Debug, Default)]
pub struct Block {
    pub icon: &'static str,
    pub heading: &'static str,
    pub numbered: bool,
    /// For tables; every item has a cell for each.
    pub columns: &'static [&'static str],
    pub items: Vec<Item>,
    /// What was left out, and where to find it.
    pub more: Option<String>,
}

impl Block {
    pub fn without_items(&self) -> Self {
        Self {
            icon: self.icon,
            heading: self.heading,
            numbered: self.numbered,
            columns: self.columns,
            ..Self::default()
        }
    }
}

const TODO: &[&str] = &["#", "What to do", "Change", "Fixes", "Note"];
const PROBLEMS: &[&str] = &[
    "Severity",
    "Software",
    "Vulnerability",
    "Problem",
    "Fixed in",
    "Note",
];
const RELEASES: &[&str] = &["Software", "New version", "Change", "Note"];
const OTHERS: &[&str] = &["Software", "Problem", "Note"];

#[derive(Debug, Default)]
pub struct Cell {
    pub text: String,
    pub url: Option<String>,
    /// Shows `text` as a rating.
    pub severity: Option<Severity>,
}

impl Cell {
    fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    fn link(text: impl Into<String>, url: Option<&String>) -> Self {
        Self {
            url: url.cloned(),
            ..Self::new(text)
        }
    }

    fn rating(severity: Option<Severity>) -> Self {
        let name = severity.map_or("", Severity::as_str);
        let (first, rest) = name.split_at(name.len().min(1));
        Self {
            severity,
            ..Self::new(first.to_uppercase() + rest)
        }
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

#[derive(Debug, Default)]
pub struct Item {
    pub severity: Option<Severity>,
    /// The software, in bold.
    pub lead: String,
    pub text: String,
    /// Where `text` leads, or `lead` if there is no text.
    pub url: Option<String>,
    pub detail: String,
    /// The same as a row, see `Block::columns`.
    pub cells: Vec<Cell>,
}

/// Keeps the first `shown` items; `command` shows the others.
fn cap(mut items: Vec<Item>, shown: usize, command: &str) -> (Vec<Item>, Option<String>) {
    let hidden = items.len().saturating_sub(shown);
    items.truncate(shown);
    let more = (hidden > 0).then(|| format!("… and {hidden} more: {command}"));
    (items, more)
}

/// The only project in a message is named once, in the title.
pub fn only_project(findings: &[Event]) -> Option<&str> {
    let first = findings.first()?.project.as_deref()?;
    findings
        .iter()
        .all(|e| e.project.as_deref() == Some(first))
        .then_some(first)
}

fn is_release(event: &Event) -> bool {
    matches!(
        event.kind,
        EventKind::Major | EventKind::Minor | EventKind::Patch
    )
}

/// What the message is about, e.g. `4 critical vulnerabilities, 2 upgrades to do`.
pub fn title(findings: &[Event], actions: &[Action]) -> String {
    let count = |test: &dyn Fn(&Event) -> bool| findings.iter().filter(|e| test(e)).count();
    let is_hole = |e: &Event| matches!(e.kind, EventKind::Vulnerability | EventKind::Unpatched);
    let mut parts = Vec::new();
    let add = |parts: &mut Vec<String>, count: usize, one: &str, many: &str| {
        if count > 0 {
            parts.push(plural(count, one, many));
        }
    };
    let worst = [Severity::Critical, Severity::High]
        .into_iter()
        .map(|s| {
            let urgent = |e: &Event| !e.is_less_urgent() && e.severity == Some(s);
            (s, count(&|e| is_hole(e) && urgent(e)))
        })
        .find(|(_, count)| *count > 0);
    match worst {
        Some((severity, count)) => add(
            &mut parts,
            count,
            &format!("{} vulnerability", severity.as_str()),
            &format!("{} vulnerabilities", severity.as_str()),
        ),
        None => add(
            &mut parts,
            count(&is_hole),
            "vulnerability",
            "vulnerabilities",
        ),
    }
    add(
        &mut parts,
        count(&|e| e.kind == EventKind::Unpatched),
        "without a patch",
        "without a patch",
    );
    add(
        &mut parts,
        count(&|e| e.follows.is_some()),
        "patch released",
        "patches released",
    );
    add(
        &mut parts,
        actions.len() + uncovered(findings, actions).len(),
        "upgrade to do",
        "upgrades to do",
    );
    if parts.is_empty() {
        add(
            &mut parts,
            count(&|e| e.kind == EventKind::Eol),
            "end-of-life notice",
            "end-of-life notices",
        );
        add(
            &mut parts,
            count(&is_release),
            "new version",
            "new versions",
        );
        add(
            &mut parts,
            count(&|e| e.kind == EventKind::ScanError),
            "incomplete check",
            "incomplete checks",
        );
    }
    let mut names = findings.iter().map(Event::key).collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    let about = match (names.as_slice(), only_project(findings)) {
        ([name], _) => format!(" in {name}"),
        (_, Some(project)) => format!(" in {project}"),
        _ => String::new(),
    };
    format!("Ronda: {}{about}", parts.join(", "))
}

/// The actions that the findings call for.
pub fn relevant(findings: &[Event], actions: &[Action]) -> Vec<Action> {
    let urgent = findings.iter().filter(|e| {
        e.follows.is_none()
            && matches!(
                e.kind,
                EventKind::SecurityUpdate | EventKind::Vulnerability | EventKind::Eol
            )
    });
    let urgent = urgent.collect::<Vec<_>>();
    actions
        .iter()
        .filter(|action| urgent.iter().any(|event| covers(action, event)))
        .cloned()
        .collect()
}

fn covers(action: &Action, event: &Event) -> bool {
    action.project == event.project
        && if event.kind == EventKind::Eol {
            action.changes.iter().any(|c| c.name == event.component)
        } else {
            action.fixes.iter().any(|f| f.component == event.component)
        }
}

/// Security updates that no action speaks of; the most complete one of each component.
fn uncovered<'a>(findings: &'a [Event], actions: &[Action]) -> Vec<&'a Event> {
    let mut left: Vec<&Event> = Vec::new();
    for event in findings {
        if event.kind != EventKind::SecurityUpdate
            || event.follows.is_some()
            || actions.iter().any(|action| covers(action, event))
        {
            continue;
        }
        match left.last_mut() {
            Some(last) if last.key() == event.key() => *last = event,
            _ => left.push(event),
        }
    }
    left
}

pub fn blocks(findings: &[Event], actions: &[Action]) -> Vec<Block> {
    let single = only_project(findings).is_some();
    let name = |event: &Event| {
        let name = if single {
            event.component.clone()
        } else {
            event.key()
        };
        with_version(&name, &event.current_version)
    };
    let item = |event: &Event| Item {
        severity: event.severity,
        lead: name(event),
        text: truncate(&event.title, MAX_TITLE),
        url: event.url.clone(),
        detail: event.detail.clone(),
        cells: Vec::new(),
    };
    let problem = |event: &Event| Item {
        cells: problem_cells(event, name(event)),
        ..item(event)
    };
    let other = |event: &Event| Item {
        cells: vec![
            Cell::new(name(event)),
            Cell::link(truncate(&event.title, MAX_TITLE), event.url.as_ref()),
            Cell::new(truncate(&event.detail, MAX_NOTE)),
        ],
        ..item(event)
    };
    let of = |kind: EventKind| findings.iter().filter(move |e| e.kind == kind);

    let mut todo = actions
        .iter()
        .map(|action| action_item(action, findings, single))
        .collect::<Vec<_>>();
    todo.extend(uncovered(findings, actions).into_iter().map(|event| Item {
        cells: vec![
            Cell::default(),
            Cell::link(
                truncate(&format!("{}: {}", name(event), event.title), MAX_NOTE),
                event.url.as_ref(),
            ),
            Cell::default(),
            Cell::default(),
            Cell::new(truncate(&event.detail, MAX_NOTE)),
        ],
        ..item(event)
    }));
    let (mut todo, more_todo) = cap(todo, ACTIONS, "`ronda todo`");
    for (index, item) in todo.iter_mut().enumerate() {
        item.cells[0] = Cell::new((index + 1).to_string());
    }

    let mut holes = of(EventKind::Vulnerability).collect::<Vec<_>>();
    holes.sort_by_key(|e| Reverse((!e.is_less_urgent(), e.is_exploited(), e.severity)));
    let shown = if holes.len() > ALL_VULNERABILITIES {
        VULNERABILITIES
    } else {
        holes.len()
    };
    let hidden = holes[shown..].iter().filter_map(|e| e.severity);
    let hidden = count_severities(&hidden.collect::<Vec<_>>());

    let (errors, more_errors) = cap(
        of(EventKind::ScanError).map(other).collect(),
        ERRORS,
        "`ronda scan`",
    );
    let (releases, more_releases) =
        cap(releases(findings, actions, &name), UPDATES, "`ronda scan`");
    let plain = |icon, heading, columns, items| Block {
        icon,
        heading,
        columns,
        items,
        ..Block::default()
    };
    let blocks = vec![
        plain(
            "🚨",
            "No patch yet",
            PROBLEMS,
            of(EventKind::Unpatched).map(problem).collect(),
        ),
        plain(
            "✅",
            "Patch released",
            PROBLEMS,
            findings
                .iter()
                .filter(|e| e.follows.is_some())
                .map(problem)
                .collect(),
        ),
        Block {
            numbered: true,
            more: more_todo,
            ..plain("🛡️", "Do this next", TODO, todo)
        },
        Block {
            more: (!hidden.is_empty()).then(|| format!("… and {hidden} more: `ronda scan`")),
            ..plain(
                "🔎",
                if hidden.is_empty() {
                    "Vulnerabilities"
                } else {
                    "Worst vulnerabilities"
                },
                PROBLEMS,
                holes[..shown].iter().map(|e| problem(e)).collect(),
            )
        },
        plain(
            "⏳",
            "End of life",
            OTHERS,
            of(EventKind::Eol).map(other).collect(),
        ),
        Block {
            more: more_releases,
            ..plain("⬆️", "New versions", RELEASES, releases)
        },
        Block {
            more: more_errors,
            ..plain("⚠️", "Not checked completely", OTHERS, errors)
        },
    ];
    blocks.into_iter().filter(|b| !b.items.is_empty()).collect()
}

fn problem_cells(event: &Event, name: String) -> Vec<Cell> {
    let mut cells = vec![Cell::rating(event.severity), Cell::new(name)];
    let Some(vulnerability) = &event.vulnerability else {
        cells.push(Cell::default());
        cells.push(Cell::link(
            truncate(&event.title, MAX_TITLE),
            event.url.as_ref(),
        ));
        cells.push(Cell::default());
        cells.push(Cell::new(truncate(&event.detail, MAX_NOTE)));
        return cells;
    };
    let mut note = Vec::new();
    if vulnerability.known_exploited {
        note.push("already exploited".to_owned());
    }
    if vulnerability.is_unpatched() && vulnerability.confirmed_by_maintainers {
        note.push("confirmed by the maintainers".to_owned());
    }
    if vulnerability.confidence == Confidence::Possible {
        note.push("unconfirmed, check the advisory".to_owned());
    }
    if let Some(reason) = vulnerability.less_urgent {
        note.push(format!("less urgent: {}", reason.as_str()));
    }
    // A released patch is named by the event, and may be newer than the first one.
    let fixed = match (&event.version, &vulnerability.fixed_in) {
        (Some(version), _) => version.clone(),
        (None, version) => version
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default(),
    };
    let release = event.url.as_ref().filter(|url| **url != vulnerability.url);
    cells.push(Cell::link(&vulnerability.id, Some(&vulnerability.url)));
    cells.push(Cell::new(truncate(&vulnerability.summary, MAX_TITLE)));
    cells.push(Cell::link(fixed, release));
    cells.push(Cell::new(note.join(", ")));
    cells
}

/// What a reader wants to know before the tables.
pub fn facts(digest: &Digest) -> Vec<(&'static str, String)> {
    if digest.findings.is_empty() {
        return Vec::new();
    }
    let mut facts = Vec::new();
    if let Some(project) = only_project(&digest.findings) {
        facts.push(("Project", project.to_owned()));
    }
    let holes = digest
        .findings
        .iter()
        .filter(|e| matches!(e.kind, EventKind::Vulnerability | EventKind::Unpatched));
    let holes = holes.filter_map(|e| e.severity).collect::<Vec<_>>();
    if !holes.is_empty() {
        facts.push(("Vulnerabilities", count_severities(&holes)));
    }
    let time = digest.generated_at.format("%-d %b %Y, %H:%M UTC");
    facts.push(("Checked", time.to_string()));
    facts
}

fn action_item(action: &Action, findings: &[Event], single: bool) -> Item {
    let mut detail = Vec::new();
    if action.known_exploited {
        detail.push("already exploited".to_owned());
    }
    detail.push(format!("{} change", action.level.as_str()));
    let gains = gains(action, count_severities);
    let mut note = Vec::new();
    if action.known_exploited {
        note.push("already exploited".to_owned());
    }
    if gains.is_empty() {
        note.extend(action.notes.first().cloned());
    }
    note.extend(action.less_urgent().map(|t| t.replace("Less", "less")));
    let fixes = gains.strip_prefix("fixes ").unwrap_or(&gains).to_owned();
    if gains.is_empty() {
        detail.extend(action.notes.first().cloned());
    } else {
        detail.push(gains);
    }
    detail.extend(action.less_urgent().map(|t| t.replace("Less", "less")));
    let release = findings.iter().find(|event| {
        event.project == action.project
            && action.changes.iter().any(|change| {
                change.name == event.component && event.version.as_ref() == Some(&change.to)
            })
    });
    let lead = match &action.project {
        Some(project) if !single => format!("{project}: {}", action.title),
        _ => action.title.clone(),
    };
    let url = release.and_then(|event| event.url.clone());
    Item {
        cells: vec![
            Cell::default(),
            Cell::link(truncate(&lead, MAX_NOTE), url.as_ref()),
            Cell::new(action.level.as_str()),
            Cell::new(truncate(&fixes, MAX_NOTE)),
            Cell::new(truncate(&note.join(", "), MAX_NOTE)),
        ],
        lead,
        url,
        detail: detail.join(", "),
        ..Item::default()
    }
}

/// Newer versions, without those that an action already asks for.
fn releases(findings: &[Event], actions: &[Action], name: &dyn Fn(&Event) -> String) -> Vec<Item> {
    findings
        .iter()
        .filter(|event| is_release(event))
        .filter(|event| {
            !actions.iter().any(|action| {
                action.project == event.project
                    && action.changes.iter().any(|change| {
                        change.name == event.component && Some(&change.to) == event.version.as_ref()
                    })
            })
        })
        .map(|event| Item {
            cells: vec![
                Cell::new(name(event)),
                Cell::link(
                    event.version.as_ref().unwrap_or(&event.title),
                    event.url.as_ref(),
                ),
                Cell::new(match event.kind {
                    EventKind::Major => "major",
                    EventKind::Minor => "minor",
                    _ => "patch",
                }),
                Cell::new(event.detail.clone()),
            ],
            lead: name(event),
            text: event.title.clone(),
            url: event.url.clone(),
            detail: event.detail.clone(),
            ..Item::default()
        })
        .collect()
}
