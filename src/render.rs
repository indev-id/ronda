//! Presents a report as terminal text, Markdown or JSON.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use anstyle::{AnsiColor, Style};

use crate::event::{plural, vulnerability_detail};
use crate::model::{
    Action, ActionKind, Changes, ComponentReport, EolStatus, Finding, Report, RepositoryReport,
    Section, Severity, Vulnerability, clean_text, qualified, truncate, with_version,
};
use crate::plan::shorten;
use crate::repository::describe;
use crate::version::{Level, Version};

const SHOWN_VULNERABILITIES: usize = 5;
const SHOWN_ACTIONS: usize = 10;
const SHOWN_UNPATCHED: usize = 5;
const UNTIL_PATCHED: &str = "Until then: look for a workaround in the advisory, limit who can reach it, \
     or replace the package.";
const SHOWN_CHANGES: usize = 10;
const SHOWN_CHAINS: usize = 3;
const SHOWN_NOTES: usize = 4;
const WIDTH: usize = 88;

const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const RED: Style = AnsiColor::Red.on_default().bold();
const YELLOW: Style = AnsiColor::Yellow.on_default();
const BADGE: Style = AnsiColor::White
    .on_default()
    .bg_color(Some(anstyle::Color::Ansi(AnsiColor::Red)))
    .bold();
const GREEN: Style = AnsiColor::Green.on_default();
const CYAN: Style = AnsiColor::Cyan.on_default();

fn severity_style(severity: Severity) -> Style {
    match severity {
        Severity::Critical => RED,
        Severity::High => AnsiColor::Red.on_default(),
        Severity::Medium => YELLOW,
        Severity::Low | Severity::Unknown => DIM,
    }
}

fn paint(style: Style, text: impl std::fmt::Display) -> String {
    format!("{style}{text}{style:#}")
}

fn severity_counts(report: &ComponentReport) -> String {
    let severities = report.vulnerabilities.iter().map(|v| v.severity);
    count_severities(&severities.collect::<Vec<_>>())
}

pub(crate) fn count_severities(severities: &[Severity]) -> String {
    format_severities(severities, |_, text| text)
}

/// The same with every count in the colour of its level.
fn paint_severities(severities: &[Severity]) -> String {
    format_severities(severities, |severity, text| {
        paint(severity_style(severity), text)
    })
}

fn format_severities(severities: &[Severity], format: fn(Severity, String) -> String) -> String {
    [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Unknown,
    ]
    .into_iter()
    .filter_map(|severity| {
        let count = severities.iter().filter(|s| **s == severity).count();
        let name = match severity {
            Severity::Unknown => "unrated",
            other => other.as_str(),
        };
        (count > 0).then(|| format(severity, format!("{count} {name}")))
    })
    .collect::<Vec<_>>()
    .join(", ")
}

fn eol_text(report: &ComponentReport) -> Option<(EolStatus, String)> {
    let eol = report.eol.as_ref()?;
    let date = eol.date.map(|d| d.to_string());
    let text = match (eol.status, date) {
        (EolStatus::EndOfLife, Some(date)) => format!("{} ended on {date}", eol.cycle),
        (EolStatus::EndOfLife, None) => format!("{} has ended", eol.cycle),
        (_, Some(date)) => format!("{} until {date}", eol.cycle),
        (_, None) => format!("{} is supported", eol.cycle),
    };
    Some((eol.status, text))
}

/// Project names are only worth showing when there are several.
fn project_count(report: &Report) -> usize {
    let projects = report.components.iter().map(|c| c.project.as_deref());
    let projects = projects.chain(report.repositories.iter().map(|r| Some(r.project.as_str())));
    projects.collect::<BTreeSet<_>>().len()
}

/// Runs of components that share a project, in the order of the report.
fn by_project<'a>(
    components: &[&'a ComponentReport],
) -> Vec<(Option<&'a str>, Vec<&'a ComponentReport>)> {
    let mut groups: Vec<(Option<&str>, Vec<&ComponentReport>)> = Vec::new();
    for component in components {
        let project = component.project.as_deref();
        match groups.iter_mut().find(|(name, _)| *name == project) {
            Some((_, group)) => group.push(component),
            None => groups.push((project, vec![component])),
        }
    }
    groups
}

const SECTIONS: [(Section, &str); 5] = [
    (Section::Security, "Security issues"),
    (Section::EndOfLife, "End of life"),
    (Section::Unclear, "Needs a look"),
    (Section::Upgrade, "Upgrades"),
    (Section::Quiet, "Nothing to do"),
];

fn in_section(report: &Report, section: Section) -> Vec<&ComponentReport> {
    let components = report.components.iter();
    components.filter(|c| c.section() == section).collect()
}

/// Number of vulnerabilities by severity, over all components.
fn total_severities(report: &Report, count: fn(&[Severity]) -> String) -> String {
    let all = report.components.iter().flat_map(|c| &c.vulnerabilities);
    count(&all.map(|v| v.severity).collect::<Vec<_>>())
}

fn link(url: &str) -> String {
    paint(DIM, clean_text(url))
}

/// The whole report in one line.
pub fn summary(report: &Report) -> String {
    let components = &report.components;
    let count =
        |test: &dyn Fn(&ComponentReport) -> bool| components.iter().filter(|c| test(c)).count();
    let mut text = format!(
        "{}: {} vulnerable, {} with updates, {} end of life",
        plural(components.len(), "component", "components"),
        count(&|c| !c.vulnerabilities.is_empty()),
        count(&|c| !c.updates.is_empty()),
        count(&|c| c
            .eol
            .as_ref()
            .is_some_and(|e| e.status == EolStatus::EndOfLife)),
    );
    let incomplete = count(&|c| !c.errors.is_empty())
        + report
            .repositories
            .iter()
            .filter(|r| !r.problems.is_empty())
            .count();
    if incomplete > 0 {
        let _ = write!(text, ", {incomplete} incomplete");
    }
    text
}

/// Text with ANSI colours; callers strip them when the target is not a terminal.
///
/// Security issues of all projects come first, then everything that can wait.
pub fn terminal(report: &Report, all: bool) -> String {
    let mut out = String::new();
    let show_project = project_count(report) > 1;
    terminal_changes(&mut out, report, all);
    terminal_actions(&mut out, report, all);
    terminal_unpatched(&mut out, report, all);
    if let ([component], []) = (&report.components[..], &report.repositories[..]) {
        terminal_component(&mut out, component, all, false);
    } else {
        for (section, title) in SECTIONS {
            let components = in_section(report, section);
            if components.is_empty() {
                continue;
            }
            let (style, detail) = match section {
                Section::Security => (RED, total_severities(report, paint_severities)),
                Section::EndOfLife | Section::Unclear => (YELLOW.bold(), String::new()),
                Section::Upgrade => (CYAN.bold(), String::new()),
                Section::Quiet => (GREEN.bold(), String::new()),
            };
            terminal_heading(&mut out, title, components.len(), style, &detail);
            match section {
                Section::Upgrade => terminal_updates(&mut out, &components, show_project),
                Section::Quiet => terminal_quiet(&mut out, &components),
                _ => {
                    for component in components {
                        terminal_component(&mut out, component, all, show_project);
                    }
                }
            }
        }
    }
    terminal_coverage(&mut out, &report.components, all);
    terminal_repositories(&mut out, &report.repositories, all);
    for error in &report.errors {
        let _ = writeln!(
            out,
            "  {} {}: {}",
            paint(YELLOW, "!"),
            error.source,
            error.message
        );
    }
    terminal_summary(&mut out, report);
    if !report.actions.is_empty() && report.changes.is_some() {
        let text = "`ronda todo` shows only what changed and what to do next.";
        let _ = writeln!(out, "{}", paint(DIM, text));
    }
    out
}

fn terminal_heading(out: &mut String, title: &str, count: usize, style: Style, detail: &str) {
    let title = format!("━━ {title} ({count})");
    let detail = if detail.is_empty() {
        String::new()
    } else {
        format!(" {detail}")
    };
    let visible = anstream::adapter::strip_str(&detail).to_string();
    let used = title.chars().count() + visible.chars().count() + 1;
    let _ = writeln!(
        out,
        "{} {}{}\n",
        paint(style, title),
        paint(DIM, "━".repeat(WIDTH.saturating_sub(used).max(3))),
        detail
    );
}

/// Names for running text, shortened unless everything was asked for.
fn name_list(names: &[String], all: bool) -> String {
    let shown = if all { names.len() } else { 6 };
    let mut text = names
        .iter()
        .take(shown)
        .map(|name| clean_text(name))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > shown {
        let _ = write!(text, " and {} more", names.len() - shown);
    }
    text
}

/// One line per reason; the same image is often used in several files.
fn skipped_by_reason(repository: &RepositoryReport) -> BTreeMap<&str, Vec<String>> {
    let mut reasons: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for skipped in &repository.skipped {
        let names = reasons.entry(&skipped.reason).or_default();
        for name in &skipped.names {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
    }
    // Often images of the project itself, and the least interesting ones.
    for names in reasons.values_mut() {
        names.sort_by_key(|name| name.ends_with(":latest"));
    }
    reasons
}

/// How an indirect dependency gets in, one line per direct dependency.
fn chains(report: &ComponentReport, all: bool) -> Vec<String> {
    let shown = if all { usize::MAX } else { SHOWN_CHAINS };
    let ways = report.pulled_in_by.iter().take(shown);
    let mut ways = ways
        .map(|way| clean_text(&way.join(" → ")))
        .collect::<Vec<_>>();
    let hidden = report.pulled_in_by.len() - ways.len();
    if hidden > 0 {
        ways.push(format!("{hidden} more"));
    }
    ways
}

/// Only what is new and what to do next.
pub fn todo(report: &Report, all: bool) -> String {
    let mut out = String::new();
    terminal_changes(&mut out, report, all);
    terminal_actions(&mut out, report, all);
    terminal_unpatched(&mut out, report, all);
    if report.actions.is_empty() {
        let text = if report
            .components
            .iter()
            .all(|c| c.vulnerabilities.is_empty())
        {
            "No known security issues."
        } else {
            "Nothing can be done about the open security issues yet."
        };
        let _ = writeln!(out, "  {} {text}\n", paint(GREEN, "✓"));
    }
    let unfixed = without_fix(report);
    if !unfixed.is_empty() {
        let _ = writeln!(
            out,
            "  {} {}\n",
            paint(YELLOW, "No known fix, check the advisories:"),
            name_list(&unfixed, all)
        );
    }
    if !report.is_complete() {
        let _ = writeln!(
            out,
            "  {} Some checks failed, see `ronda scan`.\n",
            paint(YELLOW, "!")
        );
    }
    terminal_summary(&mut out, report);
    out
}

/// Holes that are certain but have no patch, worst first.
fn unpatched(report: &Report) -> Vec<(&ComponentReport, &Vulnerability)> {
    let mut found = report
        .components
        .iter()
        .flat_map(|c| c.vulnerabilities.iter().map(move |v| (c, v)))
        .filter(|(_, v)| v.is_unpatched())
        .collect::<Vec<_>>();
    found.sort_by_key(|(_, v)| {
        std::cmp::Reverse((v.less_urgent.is_none(), v.known_exploited, v.severity))
    });
    found
}

fn terminal_unpatched(out: &mut String, report: &Report, all: bool) {
    let found = unpatched(report);
    if found.is_empty() {
        return;
    }
    terminal_heading(out, "No patch yet", found.len(), YELLOW.bold(), "");
    let show_project = project_count(report) > 1;
    let shown = if all { found.len() } else { SHOWN_UNPATCHED };
    for (component, vulnerability) in found.iter().take(shown) {
        let project = match &component.project {
            Some(project) if show_project => paint(CYAN, format!("  [{project}]")),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "  {} {}{project}",
            paint(severity_style(vulnerability.severity), "✗"),
            paint(
                BOLD,
                with_version(&component.name, component.current.as_str())
            ),
        );
        let roots = component.roots();
        if !roots.is_empty() {
            let _ = writeln!(
                out,
                "    {} {}",
                paint(DIM, "pulled in by"),
                name_list(&roots, all)
            );
        }
        terminal_vulnerability(out, vulnerability);
        out.push('\n');
    }
    if found.len() > shown {
        let text = format!("… {} more, use --all to see them", found.len() - shown);
        let _ = writeln!(out, "    {}\n", paint(DIM, text));
    }
    let _ = writeln!(out, "    {}\n", paint(DIM, UNTIL_PATCHED));
}

fn markdown_unpatched(out: &mut String, report: &Report) {
    let found = unpatched(report);
    if found.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n## No patch yet ({})\n", found.len());
    let show_project = project_count(report) > 1;
    for (component, vulnerability) in found {
        let project = match &component.project {
            Some(project) if show_project => format!(" ({})", cell(project)),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "- **{}** {}{project}: {} {} ({})",
            vulnerability.severity.as_str(),
            cell(&with_version(&component.name, component.current.as_str())),
            markdown_link(&vulnerability.id, Some(&vulnerability.url)),
            cell(&vulnerability.summary),
            vulnerability_detail(vulnerability)
        );
    }
    let _ = writeln!(out, "\n{UNTIL_PATCHED}");
}

fn without_fix(report: &Report) -> Vec<String> {
    report
        .components
        .iter()
        .filter(|c| !c.vulnerabilities.is_empty() && c.security_updates.is_empty())
        .filter(|c| !c.vulnerabilities.iter().any(Vulnerability::is_unpatched))
        .map(|c| with_version(&c.name, c.current.as_str()))
        .collect()
}

fn changes_line(changes: &Changes) -> String {
    let mut parts = vec![
        format!("{} new", changes.new.len()),
        format!("{} fixed", changes.fixed.len()),
        format!("{} still open", changes.still_open),
    ];
    if !changes.no_longer_reported.is_empty() {
        parts.push(format!(
            "{} no longer reported",
            changes.no_longer_reported.len()
        ));
    }
    if changes.not_rechecked > 0 {
        parts.push(format!(
            "{} could not be checked again",
            changes.not_rechecked
        ));
    }
    parts.join(", ")
}

fn terminal_changes(out: &mut String, report: &Report, all: bool) {
    let Some(changes) = &report.changes else {
        return;
    };
    let Some(since) = changes.since else {
        let text = "First scan. The next one will show what changed.";
        let _ = writeln!(out, "  {}\n", paint(DIM, text));
        return;
    };
    let _ = writeln!(
        out,
        "{} {}\n",
        paint(
            BOLD,
            format!("Since {}:", since.format("%Y-%m-%d %H:%M UTC"))
        ),
        changes_line(changes)
    );
    let mut list = |findings: &[Finding], mark: &str, style: Style, label: &str| {
        let shown = if all { findings.len() } else { SHOWN_CHANGES };
        for finding in findings.iter().take(shown) {
            let exploited = if finding.known_exploited {
                format!("{} ", paint(BADGE, " EXPLOITED "))
            } else {
                String::new()
            };
            let name = qualified(
                finding
                    .project
                    .as_deref()
                    .filter(|_| project_count(report) > 1),
                &finding.component,
            );
            let severity = match finding.severity {
                Severity::Unknown => "unrated",
                other => other.as_str(),
            };
            let used = name.chars().count() + finding.id.len() + severity.len() + 20;
            let _ = writeln!(
                out,
                "  {} {exploited}{} {} {}  {}",
                paint(style, format!("{mark} {label:<5}")),
                paint(severity_style(finding.severity), severity),
                paint(BOLD, name),
                finding.id,
                paint(
                    DIM,
                    truncate(
                        &clean_text(&finding.summary),
                        WIDTH.saturating_sub(used).max(20)
                    )
                )
            );
        }
        if findings.len() > shown {
            let text = format!("    … {} more {label}, use --all", findings.len() - shown);
            let _ = writeln!(out, "{}", paint(DIM, text));
        }
    };
    list(&changes.new, "+", RED, "new");
    list(&changes.fixed, "✓", GREEN, "fixed");
    list(&changes.no_longer_reported, "-", DIM, "gone");
    if !changes.first_scan_of.is_empty() {
        let names = name_list(&changes.first_scan_of, all);
        let _ = writeln!(out, "  {}", paint(DIM, format!("First scan of {names}")));
    }
    if !(changes.new.is_empty()
        && changes.fixed.is_empty()
        && changes.no_longer_reported.is_empty()
        && changes.first_scan_of.is_empty())
    {
        out.push('\n');
    }
}

/// `2 critical, 1 high in mongodb and ws`
pub(crate) fn gains(action: &Action, count: fn(&[Severity]) -> String) -> String {
    if action.fixes.is_empty() {
        return String::new();
    }
    let severities = action.fixes.iter().map(|f| f.severity).collect::<Vec<_>>();
    let mut names: Vec<String> = Vec::new();
    for fixed in &action.fixes {
        let own = action.changes.len() == 1 && action.changes[0].name == fixed.component;
        if !own && !names.contains(&fixed.component) {
            names.push(fixed.component.clone());
        }
    }
    let of = if names.is_empty() || action.changes.len() == names.len() {
        String::new()
    } else {
        format!(" in {}", shorten(&names))
    };
    let verb = if action.kind == ActionKind::Override {
        "open:"
    } else {
        "fixes"
    };
    format!("{verb} {}{of}", count(&severities))
}

/// The versions that change, if the title does not say it.
fn change_list(action: &Action) -> Vec<String> {
    if action.changes.len() == 1 && action.kind == ActionKind::Upgrade {
        return Vec::new();
    }
    if let (ActionKind::Refresh, [_]) = (action.kind, action.changes.as_slice()) {
        return Vec::new();
    }
    let changes = action.changes.iter();
    changes
        .map(|c| format!("{} {} → {}", c.name, c.from, c.to))
        .collect()
}

fn terminal_actions(out: &mut String, report: &Report, all: bool) {
    if report.actions.is_empty() {
        return;
    }
    terminal_heading(out, "Do this next", report.actions.len(), BOLD, "");
    let show_project = project_count(report) > 1;
    let shown = if all {
        report.actions.len()
    } else {
        SHOWN_ACTIONS
    };
    for (index, action) in report.actions.iter().take(shown).enumerate() {
        let style = action.severity().map_or(YELLOW, severity_style);
        let project = match &action.project {
            Some(project) if show_project => paint(CYAN, format!("  [{project}]")),
            _ => String::new(),
        };
        let exploited = if action.known_exploited {
            format!("  {}", paint(BADGE, " EXPLOITED "))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            " {} {}  {}{exploited}{project}",
            paint(style, format!("{:>2}.", index + 1)),
            paint(BOLD, clean_text(&action.title)),
            paint(DIM, action.level.as_str())
        );
        let mut line = |text: String| {
            let _ = writeln!(out, "     {text}");
        };
        let gains = gains(action, paint_severities);
        if !gains.is_empty() {
            line(gains);
        }
        let changes = change_list(action);
        if !changes.is_empty() {
            line(name_list(&changes, all));
        }
        match &action.command {
            Some(command) => {
                let place = if action.directory.is_empty() {
                    String::new()
                } else {
                    paint(DIM, format!("in {}: ", clean_text(&action.directory)))
                };
                line(format!("{place}{}", paint(CYAN, format!("$ {command}"))));
            }
            None if !action.files.is_empty() => {
                line(format!(
                    "{} {}",
                    paint(DIM, "in"),
                    name_list(&action.files, all)
                ));
            }
            None => {}
        }
        let hidden = action
            .notes
            .len()
            .saturating_sub(if all { usize::MAX } else { SHOWN_NOTES });
        for note in action.notes.iter().take(action.notes.len() - hidden) {
            line(paint(DIM, clean_text(note)));
        }
        if hidden > 0 {
            line(paint(DIM, format!("… {hidden} more notes, use --all")));
        }
        out.push('\n');
    }
    if report.actions.len() > shown {
        let text = format!(
            "    … {} more, use --all to see them",
            report.actions.len() - shown
        );
        let _ = writeln!(out, "{}\n", paint(DIM, text));
    }
}

fn markdown_changes(out: &mut String, report: &Report) {
    let Some((changes, since)) = report.changes.as_ref().and_then(|c| Some((c, c.since?))) else {
        return;
    };
    let _ = writeln!(
        out,
        "\n## Since {}\n\n{}.",
        since.format("%Y-%m-%d %H:%M UTC"),
        changes_line(changes)
    );
    if !changes.first_scan_of.is_empty() {
        let names = name_list(&changes.first_scan_of, true);
        let _ = writeln!(out, "\nFirst scan of {}.", cell(&names));
    }
    let lists = [
        ("New", &changes.new),
        ("Fixed", &changes.fixed),
        ("No longer reported", &changes.no_longer_reported),
    ];
    for (title, findings) in lists.into_iter().filter(|(_, f)| !f.is_empty()) {
        let _ = writeln!(out, "\n**{title}**\n");
        for f in findings {
            let name = qualified(
                f.project.as_deref().filter(|_| project_count(report) > 1),
                &f.component,
            );
            let _ = writeln!(
                out,
                "- {}{}: {} {}",
                f.severity.as_str(),
                if f.known_exploited {
                    ", known to be exploited"
                } else {
                    ""
                },
                cell(&name),
                markdown_link(&f.id, Some(&f.url))
            );
        }
    }
}

fn markdown_actions(out: &mut String, report: &Report) {
    if report.actions.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n## Do this next ({})", report.actions.len());
    let show_project = project_count(report) > 1;
    for (index, action) in report.actions.iter().enumerate() {
        let project = match &action.project {
            Some(project) if show_project => format!(" ({})", cell(project)),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "\n### {}. {}{project}\n",
            index + 1,
            cell(&clean_text(&action.title))
        );
        let mut item = |text: &str| {
            let _ = writeln!(out, "- {}", cell(&clean_text(text)));
        };
        item(&format!("{} change", action.level.as_str()));
        if action.known_exploited {
            item("Known to be exploited");
        }
        let gains = gains(action, count_severities);
        if !gains.is_empty() {
            item(&gains);
        }
        let changes = change_list(action);
        if !changes.is_empty() {
            item(&name_list(&changes, true));
        }
        if !action.files.is_empty() {
            item(&format!("in {}", name_list(&action.files, true)));
        }
        for note in &action.notes {
            item(note);
        }
        if let Some(command) = &action.command {
            let folder = if action.directory.is_empty() {
                String::new()
            } else {
                format!("In `{}`:\n\n", action.directory.replace('`', ""))
            };
            let _ = writeln!(out, "\n{folder}```bash\n{command}\n```");
        }
    }
}

/// What was read, and what could not be checked.
fn terminal_repositories(out: &mut String, repositories: &[RepositoryReport], all: bool) {
    for repository in repositories {
        let mark = if repository.problems.is_empty() {
            paint(GREEN, "✓")
        } else {
            paint(YELLOW, "!")
        };
        let _ = writeln!(
            out,
            "  {mark} {}  {}",
            paint(BOLD, &repository.name),
            paint(DIM, clean_text(&repository.location))
        );
        for problem in &repository.problems {
            let _ = writeln!(out, "    {} {}", paint(YELLOW, "!"), clean_text(problem));
        }
        if !repository.files.is_empty() {
            let _ = writeln!(
                out,
                "    {}\n    {}",
                describe(repository),
                paint(DIM, format!("from {}", name_list(&repository.files, all)))
            );
        }
        for (reason, names) in skipped_by_reason(repository) {
            let _ = writeln!(
                out,
                "    {} {} {}",
                paint(YELLOW, "not checked:"),
                name_list(&names, all),
                paint(DIM, format!("({reason})"))
            );
        }
        out.push('\n');
    }
}

fn terminal_summary(out: &mut String, report: &Report) {
    let count = |test: &dyn Fn(&ComponentReport) -> bool| {
        report.components.iter().filter(|c| test(c)).count()
    };
    let part = |count: usize, style: Style, label: &str| {
        let style = if count == 0 { DIM } else { style };
        paint(style, format!("{count} {label}"))
    };
    let mut parts = vec![
        part(count(&|c| !c.vulnerabilities.is_empty()), RED, "vulnerable"),
        part(count(&|c| !c.updates.is_empty()), CYAN, "with updates"),
        part(
            count(&|c| {
                c.eol
                    .as_ref()
                    .is_some_and(|e| e.status == EolStatus::EndOfLife)
            }),
            YELLOW,
            "end of life",
        ),
    ];
    let incomplete = count(&|c| !c.errors.is_empty())
        + report
            .repositories
            .iter()
            .filter(|r| !r.problems.is_empty())
            .count();
    if incomplete > 0 {
        parts.push(part(incomplete, YELLOW, "incomplete"));
    }
    let total = match project_count(report) {
        0 | 1 => plural(report.components.len(), "component", "components"),
        projects => format!(
            "{} in {}",
            plural(report.components.len(), "component", "components"),
            plural(projects, "project", "projects")
        ),
    };
    let _ = writeln!(
        out,
        "{}\n{}  {}",
        paint(DIM, "━".repeat(WIDTH)),
        paint(BOLD, total),
        parts.join(&paint(DIM, " · "))
    );
}

/// One aligned line per update.
fn terminal_updates(out: &mut String, components: &[&ComponentReport], show_project: bool) {
    let width = |text: &dyn Fn(&ComponentReport) -> Vec<String>| {
        let lengths = components.iter().flat_map(|c| text(c));
        lengths.map(|t| t.chars().count()).max().unwrap_or(0)
    };
    let name_width = width(&|c| vec![c.name.clone()]);
    let current_width = width(&|c| vec![c.current.to_string()]);
    let new_width = width(&|c| c.updates.iter().map(|u| u.version.to_string()).collect());
    for (project, components) in by_project(components) {
        if let (true, Some(project)) = (show_project, project) {
            let _ = writeln!(out, "  {}", paint(BOLD, project));
        }
        for component in components {
            terminal_update(out, component, [name_width, current_width, new_width]);
        }
        out.push('\n');
    }
}

fn terminal_update(out: &mut String, component: &ComponentReport, widths: [usize; 3]) {
    let [name_width, current_width, new_width] = widths;
    for (index, update) in component.updates.iter().enumerate() {
        let (mark, name, current) = if index == 0 {
            ("↑", component.name.as_str(), component.current.to_string())
        } else {
            (" ", "", String::new())
        };
        let style = if update.level == Level::Major {
            YELLOW
        } else {
            CYAN
        };
        let _ = writeln!(
            out,
            "  {} {name:<name_width$}  {}  {} {}  {}  {}",
            paint(CYAN, mark),
            paint(DIM, format!("{current:>current_width$}")),
            paint(DIM, "→"),
            paint(style, format!("{:<new_width$}", update.version.to_string())),
            paint(DIM, format!("{:<5}", update.level.as_str())),
            update.url.as_deref().map(link).unwrap_or_default()
        );
    }
}

/// Components without any finding, as running text.
fn terminal_quiet(out: &mut String, components: &[&ComponentReport]) {
    let mut column = WIDTH;
    for (index, component) in components.iter().enumerate() {
        let newest = match &component.latest {
            Some(latest) if *latest > component.current => format!(" (newest is {latest})"),
            Some(_) => String::new(),
            None => " (no releases found)".into(),
        };
        let comma = if index + 1 < components.len() {
            ","
        } else {
            ""
        };
        let name = with_version(&component.name, component.current.as_str());
        let text = format!(" {name}{newest}{comma}");
        let length = text.chars().count();
        if column + length > WIDTH {
            let mark = if index == 0 { "✓" } else { " " };
            let line = if index == 0 { "" } else { "\n" };
            let _ = write!(out, "{line}  {}", paint(GREEN, mark));
            column = 3;
        }
        out.push_str(&text);
        column += length;
    }
    out.push_str("\n\n");
}

/// Says what was not looked at, so that silence is not mistaken for safety.
fn terminal_coverage(out: &mut String, components: &[ComponentReport], all: bool) {
    let names = components
        .iter()
        .filter(|c| c.limited_coverage)
        .map(|c| c.name.clone())
        .collect::<Vec<_>>();
    if !names.is_empty() {
        let _ = writeln!(
            out,
            "  {} {}\n    {}\n",
            paint(YELLOW, "! Only partly checked:"),
            name_list(&names, all),
            paint(
                DIM,
                "Not in the built-in list, so NVD and end-of-life data were skipped. Set `cpe` and `eol` in `stack`."
            )
        );
    }
}

fn terminal_component(out: &mut String, report: &ComponentReport, all: bool, show_project: bool) {
    let (mark, style) = if !report.vulnerabilities.is_empty() {
        ("✗", report.max_severity().map_or(RED, severity_style))
    } else if !report.errors.is_empty() {
        ("?", YELLOW)
    } else if !report.updates.is_empty() {
        ("↑", CYAN)
    } else {
        ("✓", GREEN)
    };
    let counts = if !report.vulnerabilities.is_empty() {
        let severities = report.vulnerabilities.iter().map(|v| v.severity);
        paint_severities(&severities.collect::<Vec<_>>())
    } else if report.errors.is_empty() {
        paint(GREEN, "no known vulnerabilities")
    } else {
        paint(YELLOW, "could not be checked completely")
    };
    let version = report.current.to_string();
    let title = if with_version(&report.name, &version) == report.name {
        paint(BOLD, &report.name)
    } else {
        format!("{} {version}", paint(BOLD, &report.name))
    };
    let project = match &report.project {
        Some(project) if show_project => paint(CYAN, format!("  [{project}]")),
        _ => String::new(),
    };
    let _ = writeln!(
        out,
        "  {} {}  {counts}{project}\n    {}",
        paint(style, mark),
        title,
        link(&report.url)
    );
    if !report.files.is_empty() {
        let files = name_list(&report.files, all);
        let _ = writeln!(out, "    {} {files}", paint(DIM, "found in"));
    }
    if report.indirect {
        let ways = chains(report, all);
        let ways = if ways.is_empty() {
            vec!["another dependency".to_owned()]
        } else {
            ways
        };
        for (index, way) in ways.iter().enumerate() {
            let label = if index == 0 {
                "pulled in by"
            } else {
                "            "
            };
            let _ = writeln!(out, "    {} {way}", paint(DIM, label));
        }
    }
    let mut row = |label: &str, text: String| {
        let _ = writeln!(out, "    {} {text}", paint(DIM, format!("{label:<8}")));
    };

    for (index, update) in report.security_updates.iter().enumerate() {
        row(
            if index == 0 { "fix" } else { "" },
            format!(
                "{}  {} upgrade, fixes {}{}",
                paint(GREEN.bold(), format!("→ {}", update.version)),
                update.level.as_str(),
                plural(update.fixes.len(), "vulnerability", "vulnerabilities"),
                if update.published {
                    ""
                } else {
                    ", not published here"
                }
            ),
        );
        if let Some(url) = &update.url {
            row("", link(url));
        }
        if !update.introduces.is_empty() {
            let new = update
                .introduces
                .iter()
                .map(|v| format!("{} ({})", v.id, v.severity.as_str()))
                .collect::<Vec<_>>();
            let text = format!("brings new vulnerabilities: {}", crate::plan::shorten(&new));
            row("", paint(YELLOW, text));
        }
    }
    for (index, update) in report.updates.iter().enumerate() {
        let url = update.url.as_deref().map(link).unwrap_or_default();
        let text = format!(
            "{}  {}  {url}",
            paint(CYAN, format!("→ {}", update.version)),
            update.level.as_str(),
        );
        row(if index == 0 { "new" } else { "" }, text);
    }
    if let (true, Some(latest)) = (report.updates.is_empty(), &report.latest) {
        if *latest <= report.current {
            row("new", "up to date".into());
        } else {
            row("new", format!("newest is {latest}"));
        }
    }
    if let (Some((status, text)), Some(eol)) = (eol_text(report), &report.eol) {
        let style = match status {
            EolStatus::EndOfLife => RED,
            EolStatus::EndingSoon => YELLOW,
            EolStatus::Supported => Style::new(),
        };
        row(
            "support",
            format!("{}  {}", paint(style, text), link(&eol.url)),
        );
    }

    let shown = if all {
        report.vulnerabilities.len()
    } else {
        SHOWN_VULNERABILITIES
    };
    for vulnerability in report.vulnerabilities.iter().take(shown) {
        terminal_vulnerability(out, vulnerability);
    }
    let hidden = report.vulnerabilities.len().saturating_sub(shown);
    if hidden > 0 {
        let text = format!("… {hidden} more, use --all to see them");
        let _ = writeln!(out, "\n    {}", paint(DIM, text));
    }
    if report.ignored_vulnerabilities > 0 {
        let text = format!("{} ignored by your rules", report.ignored_vulnerabilities);
        let _ = writeln!(out, "    {}", paint(DIM, text));
    }
    for error in &report.errors {
        let _ = writeln!(
            out,
            "    {} {}: {}",
            paint(YELLOW, "!"),
            error.source,
            error.message
        );
        if let Some(url) = &error.url {
            let _ = writeln!(out, "      check by hand: {}", link(url));
        }
    }
    for note in &report.notes {
        let _ = writeln!(out, "    {} {note}", paint(YELLOW, "note:"));
    }
    out.push('\n');
}

fn terminal_vulnerability(out: &mut String, vulnerability: &Vulnerability) {
    let severity = vulnerability.severity;
    let label = match severity {
        Severity::Unknown => "UNRATED".to_owned(),
        other => other.as_str().to_uppercase(),
    };
    let style = if severity == Severity::Critical {
        BADGE
    } else {
        severity_style(severity)
    };
    let summary = if vulnerability.summary.is_empty() {
        "No description"
    } else {
        &vulnerability.summary
    };
    let _ = writeln!(
        out,
        "\n    {} {}",
        paint(style, format!(" {label:<8} ")),
        truncate(summary, WIDTH - 16)
    );
    let exploited = if vulnerability.known_exploited {
        format!("{} ", paint(BADGE, " EXPLOITED "))
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "               {exploited}{}  {}",
        paint(BOLD, &vulnerability.id),
        // The badge already says it.
        vulnerability_detail(vulnerability).trim_start_matches("known to be exploited, ")
    );
    let _ = writeln!(out, "               {}", link(&vulnerability.url));
}

pub fn json(report: &Report) -> serde_json::Result<String> {
    Ok(serde_json::to_string_pretty(report)? + "\n")
}

fn cell(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('<', "&lt;")
        .replace('[', "\\[")
        .replace('`', "\\`")
}

fn markdown_link(text: &str, url: Option<&str>) -> String {
    let usable =
        |url: &&str| url.starts_with("https://") && !url.contains(['(', ')', '|', '<', '>', ' ']);
    match url.filter(usable) {
        Some(url) => format!("[{}]({url})", cell(text)),
        None => cell(text),
    }
}

pub fn markdown(report: &Report) -> String {
    let mut out = format!(
        "# Ronda report\n\n{}. Generated {}.\n",
        summary(report),
        report.generated_at.format("%Y-%m-%d %H:%M UTC")
    );
    let severities = total_severities(report, count_severities);
    if !severities.is_empty() {
        let _ = writeln!(out, "\n**Vulnerabilities:** {severities}.");
    }
    markdown_changes(&mut out, report);
    markdown_actions(&mut out, report);
    markdown_unpatched(&mut out, report);
    let show_project = project_count(report) > 1;
    for (section, title) in SECTIONS {
        let components = in_section(report, section);
        if components.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n## {title} ({})", components.len());
        if section == Section::Quiet {
            let names = components.iter().map(|c| {
                let name = if show_project {
                    c.key()
                } else {
                    c.name.clone()
                };
                cell(&with_version(&name, c.current.as_str()))
            });
            let _ = writeln!(out, "\n{}.", names.collect::<Vec<_>>().join(", "));
            continue;
        }
        markdown_table(&mut out, &components, section, show_project);
        for component in components {
            markdown_component(&mut out, component, show_project);
        }
    }
    let limited = report
        .components
        .iter()
        .filter(|c| c.limited_coverage)
        .map(|c| cell(&c.name))
        .collect::<Vec<_>>();
    if !limited.is_empty() {
        let _ = writeln!(
            out,
            "\n**Only partly checked:** {}. Set `cpe` and `eol` to include NVD and \
             end-of-life data.",
            limited.join(", ")
        );
    }
    markdown_repositories(&mut out, &report.repositories);
    for error in &report.errors {
        let _ = writeln!(
            out,
            "\nIncomplete: {}: {}",
            error.source,
            cell(&error.message)
        );
    }
    out
}

fn markdown_repositories(out: &mut String, repositories: &[RepositoryReport]) {
    if repositories.is_empty() {
        return;
    }
    out.push_str("\n## Repositories\n");
    for repository in repositories {
        let _ = writeln!(
            out,
            "\n### {}\n\n- Location: {}",
            cell(&repository.name),
            cell(&clean_text(&repository.location))
        );
        for problem in &repository.problems {
            let _ = writeln!(out, "- **Incomplete**: {}", cell(&clean_text(problem)));
        }
        if !repository.files.is_empty() {
            let files = cell(&name_list(&repository.files, true));
            let _ = writeln!(out, "- Found: {}\n- Files: {files}", describe(repository));
        }
        for skipped in &repository.skipped {
            let _ = writeln!(
                out,
                "- Not checked ({}, {}): {}",
                skipped.reason,
                cell(&skipped.file),
                cell(&name_list(&skipped.names, true))
            );
        }
    }
}

fn markdown_table(
    out: &mut String,
    components: &[&ComponentReport],
    section: Section,
    show_project: bool,
) {
    let versions = |updates: Vec<(&Version, Option<&str>, String)>| {
        let updates = updates.into_iter().map(|(version, url, detail)| {
            format!("{} ({detail})", markdown_link(&version.to_string(), url))
        });
        updates.collect::<Vec<_>>().join(", ")
    };
    // Columns that cannot have content in a section are left out.
    let mut header = vec!["Component", "Current"];
    if show_project {
        header.insert(0, "Project");
    }
    match section {
        Section::Security => header.extend(["Vulnerabilities", "Fixed by", "Updates", "Support"]),
        Section::Upgrade => header.push("Updates"),
        _ => header.extend(["Support", "Updates"]),
    }
    let _ = writeln!(out, "\n| {} |", header.join(" | "));
    let _ = writeln!(out, "|{}", " --- |".repeat(header.len()));
    for c in components {
        let updates = versions(
            c.updates
                .iter()
                .map(|u| (&u.version, u.url.as_deref(), u.level.as_str().to_owned()))
                .collect(),
        );
        let fixes = versions(
            c.security_updates
                .iter()
                .map(|u| {
                    let detail = format!("fixes {}", u.fixes.len());
                    (&u.version, u.url.as_deref(), detail)
                })
                .collect(),
        );
        let support = eol_text(c)
            .map(|(_, text)| markdown_link(&text, c.eol.as_ref().map(|e| e.url.as_str())))
            .unwrap_or_default();
        let mut row = vec![
            markdown_link(&c.name, Some(&c.url)),
            cell(&c.current.to_string()),
        ];
        if show_project {
            row.insert(0, cell(c.project.as_deref().unwrap_or_default()));
        }
        match section {
            Section::Security => row.extend([severity_counts(c), fixes, updates, support]),
            Section::Upgrade => row.push(updates),
            _ => row.extend([support, updates]),
        }
        let _ = writeln!(out, "| {} |", row.join(" | "));
    }
}

fn markdown_component(out: &mut String, c: &ComponentReport, show_project: bool) {
    if c.vulnerabilities.is_empty() && c.errors.is_empty() && c.notes.is_empty() {
        return;
    }
    let project = match &c.project {
        Some(project) if show_project => format!(" ({})", cell(project)),
        _ => String::new(),
    };
    let name = with_version(&c.name, c.current.as_str());
    let _ = writeln!(out, "\n### {}{project}\n", cell(&name));
    if !c.files.is_empty() {
        let files = cell(&name_list(&c.files, true));
        let _ = writeln!(out, "- Found in {files}");
    }
    if c.indirect {
        match chains(c, false).as_slice() {
            [] => out.push_str("- Pulled in by another dependency\n"),
            ways => {
                let _ = writeln!(out, "- Pulled in by {}", cell(&ways.join("; ")));
            }
        }
    }
    for error in &c.errors {
        let _ = writeln!(
            out,
            "- **Incomplete**: {}: {}",
            markdown_link(error.source, error.url.as_deref()),
            cell(&error.message)
        );
    }
    for note in &c.notes {
        let _ = writeln!(out, "- Note: {}", cell(note));
    }
    if c.vulnerabilities.is_empty() {
        return;
    }
    out.push_str("\n| Severity | Vulnerability | Summary | Details |\n| --- | --- | --- | --- |\n");
    for v in &c.vulnerabilities {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            v.severity.as_str(),
            markdown_link(&v.id, Some(&v.url)),
            cell(&truncate(&v.summary, 140)),
            cell(&vulnerability_detail(v)),
        );
    }
}
