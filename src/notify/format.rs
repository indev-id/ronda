//! Renders a digest in the markup of each platform.

use super::Digest;
use crate::config::EventKind;
use crate::event::Event;
use crate::model::{Severity, truncate, with_version};

const MAX_TITLE: usize = 160;
const MAX_VULNERABILITIES: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Markup {
    /// Slack and Google Chat.
    Slack,
    /// Discord, Teams and Mattermost.
    Markdown,
    /// Telegram and email.
    Html,
    Plain,
}

impl Markup {
    pub fn escape(self, text: &str) -> String {
        match self {
            Self::Plain => text.to_owned(),
            Self::Slack | Self::Html => text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', if self == Self::Html { "&quot;" } else { "\"" }),
            Self::Markdown => text.chars().fold(String::new(), |mut out, c| {
                if "\\`*_{}[]()<>#|~@".contains(c) {
                    out.push('\\');
                }
                out.push(c);
                out
            }),
        }
    }

    fn bold(self, escaped: &str) -> String {
        match self {
            Self::Slack => format!("*{escaped}*"),
            Self::Markdown => format!("**{escaped}**"),
            Self::Html => format!("<b>{escaped}</b>"),
            Self::Plain => escaped.to_owned(),
        }
    }

    fn link(self, escaped: &str, url: &str) -> String {
        let safe = url.starts_with("https://") || url.starts_with("http://");
        if !safe || url.contains(['<', '>', '"', '|', ' ', '(', ')']) {
            return escaped.to_owned();
        }
        match self {
            Self::Slack => format!("<{url}|{}>", escaped.replace('|', "/")),
            Self::Markdown => format!("[{escaped}]({url})"),
            Self::Html => format!("<a href=\"{}\">{escaped}</a>", self.escape(url)),
            Self::Plain => format!("{escaped} ({url})"),
        }
    }
}

fn icon(event: &Event) -> &'static str {
    match (event.kind, event.severity) {
        (EventKind::SecurityUpdate, _) => "🛡️",
        (EventKind::Unpatched, _) => "🚨",
        (EventKind::Vulnerability, Some(Severity::Critical)) => "🔴",
        (EventKind::Vulnerability, Some(Severity::High)) => "🟠",
        (EventKind::Vulnerability, Some(Severity::Medium)) => "🟡",
        (EventKind::Vulnerability, _) => "⚪",
        (EventKind::Eol, _) => "⏳",
        (EventKind::ScanError, _) => "⚠️",
        (EventKind::Major | EventKind::Minor | EventKind::Patch, _) => "⬆️",
    }
}

fn line(event: &Event, markup: Markup) -> String {
    let title = markup.escape(&truncate(&event.title, MAX_TITLE));
    let title = match &event.url {
        Some(url) => markup.link(&title, url),
        None => title,
    };
    let severity = match (event.kind, event.severity) {
        (EventKind::Vulnerability, Some(severity)) => {
            format!("{} ", markup.bold(&severity.as_str().to_uppercase()))
        }
        (EventKind::Unpatched, severity) => {
            let severity = severity.filter(|s| *s != Severity::Unknown);
            let rating = severity.map(|s| format!("{}, ", s.as_str().to_uppercase()));
            let label = format!("{}NO PATCH YET", rating.unwrap_or_default());
            format!("{} ", markup.bold(&label))
        }
        _ => String::new(),
    };
    let detail = if event.detail.is_empty() {
        String::new()
    } else {
        format!(" ({})", markup.escape(&truncate(&event.detail, MAX_TITLE)))
    };
    format!("{} {severity}{title}{detail}", icon(event))
}

/// The digest as lines; empty lines separate components.
pub fn lines(digest: &Digest, markup: Markup) -> Vec<String> {
    let mut lines = vec![markup.bold(&markup.escape(&digest.title))];
    let mut component = None;
    let mut vulnerabilities = 0;
    let mut hidden = 0;
    let flush = |lines: &mut Vec<String>, hidden: &mut usize| {
        if *hidden > 0 {
            lines.push(markup.escape(&format!(
                "… and {hidden} more vulnerabilities; run `ronda scan` for the full list"
            )));
            *hidden = 0;
        }
    };
    for event in &digest.findings {
        if component.as_ref() != Some(&event.key()) {
            flush(&mut lines, &mut hidden);
            vulnerabilities = 0;
            component = Some(event.key());
            lines.push(String::new());
            lines.push(
                markup.bold(&markup.escape(&with_version(&event.key(), &event.current_version))),
            );
        }
        if event.kind == EventKind::Vulnerability {
            vulnerabilities += 1;
            if vulnerabilities > MAX_VULNERABILITIES {
                hidden += 1;
                continue;
            }
        } else {
            flush(&mut lines, &mut hidden);
        }
        lines.push(line(event, markup));
    }
    flush(&mut lines, &mut hidden);
    lines
}

/// Splits the digest into messages of at most `limit` bytes, between lines.
pub fn chunks(digest: &Digest, markup: Markup, limit: usize) -> Vec<String> {
    let mut messages = Vec::new();
    let mut current = String::new();
    for line in lines(digest, markup) {
        if !current.is_empty() && current.len() + 1 + line.len() > limit {
            messages.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push('\n');
        }
        // A message should not start with the blank line between components.
        if !(current.is_empty() && line.is_empty()) {
            current.push_str(&line);
        }
    }
    if !current.is_empty() {
        messages.push(current);
    }
    messages
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::event::tests::sample;

    #[test]
    fn external_text_cannot_inject_markup() {
        let event = sample(
            "a",
            EventKind::Vulnerability,
            "<b>[x](http://evil) @everyone",
        );
        assert!(line(&event, Markup::Slack).contains("&lt;b&gt;"));
        assert!(line(&event, Markup::Html).contains("&lt;b&gt;"));
        let markdown = line(&event, Markup::Markdown);
        assert!(
            markdown.contains(r"\[x\]\(http://evil\) \@everyone"),
            "{markdown}"
        );
        assert_eq!(Markup::Html.link("x", "javascript:alert(1)"), "x");
        assert_eq!(Markup::Markdown.link("x", "https://a/)b"), "x");
    }

    #[test]
    fn long_digests_are_capped_and_split() {
        let findings = ["a", "b"]
            .iter()
            .flat_map(|c| {
                (0..14).map(move |i| {
                    sample(
                        c,
                        EventKind::Vulnerability,
                        &format!("CVE-{i} {}", "x".repeat(60)),
                    )
                })
            })
            .collect();
        let digest = Digest::new(findings, Utc::now());
        let messages = chunks(&digest, Markup::Slack, 1000);
        assert!(messages.len() > 1);
        assert!(
            messages
                .iter()
                .all(|m| m.len() <= 1000 && !m.starts_with('\n'))
        );
        assert_eq!(messages.concat().matches("and 4 more").count(), 2);
    }
}
