//! Renders a digest in the markup of each platform.

use super::Digest;
use super::message::{Block, Item, blocks};
use crate::model::{Severity, truncate};

const MAX_DETAIL: usize = 160;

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

    pub fn bold(self, escaped: &str) -> String {
        match self {
            Self::Slack => format!("*{escaped}*"),
            Self::Markdown => format!("**{escaped}**"),
            Self::Html => format!("<b>{escaped}</b>"),
            Self::Plain => escaped.to_owned(),
        }
    }

    /// Escapes text of our own with a command in backticks.
    pub fn code(self, text: &str) -> String {
        if self != Self::Html {
            return text.to_owned();
        }
        let parts = text.split('`').enumerate().map(|(index, part)| {
            let part = self.escape(part);
            if index % 2 == 1 {
                format!("<code>{part}</code>")
            } else {
                part
            }
        });
        parts.collect()
    }

    pub fn link(self, escaped: &str, url: &str) -> String {
        if !is_safe(url) {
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

/// Whether a link can be shown without breaking the markup or running anything.
pub fn is_safe(url: &str) -> bool {
    let web = url.starts_with("https://") || url.starts_with("http://");
    web && !url.contains(['<', '>', '"', '|', ' ', '(', ')'])
}

pub fn dot(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "🔴",
        Severity::High => "🟠",
        Severity::Medium => "🟡",
        _ => "⚪",
    }
}

fn line(item: &Item, marker: &str, markup: Markup) -> String {
    let mut lead = markup.escape(&item.lead);
    let mut text = markup.escape(&item.text);
    if let Some(url) = &item.url {
        let target = if text.is_empty() {
            &mut lead
        } else {
            &mut text
        };
        *target = markup.link(target, url);
    }
    let mut line = format!("{marker} {}", markup.bold(&lead));
    if !text.is_empty() {
        line.push_str(": ");
        line.push_str(&text);
    }
    if !item.detail.is_empty() {
        line.push_str(&format!(
            " ({})",
            markup.escape(&truncate(&item.detail, MAX_DETAIL))
        ));
    }
    line
}

/// The digest as lines; empty lines separate its parts.
pub fn lines(digest: &Digest, markup: Markup) -> Vec<String> {
    let mut lines = vec![markup.bold(&markup.escape(&digest.title))];
    for block in blocks(&digest.findings, &digest.actions) {
        lines.push(String::new());
        lines.extend(block_lines(&block, markup));
    }
    lines
}

pub fn block_lines(block: &Block, markup: Markup) -> Vec<String> {
    let mut lines = vec![format!("{} {}", block.icon, markup.bold(block.heading))];
    for (index, item) in block.items.iter().enumerate() {
        let marker = match item.severity {
            _ if block.numbered => format!("{}.", index + 1),
            Some(severity) => dot(severity).to_owned(),
            None => "•".to_owned(),
        };
        lines.push(line(item, &marker, markup));
    }
    lines.extend(block.more.as_ref().map(|more| markup.code(more)));
    lines
}

/// Splits the digest into messages of at most `limit` bytes, between lines.
/// Every message after the first starts with a line naming Ronda, so none of
/// them can be mistaken for a message from something else.
pub fn chunks(digest: &Digest, markup: Markup, limit: usize) -> Vec<String> {
    let header = markup.bold("Ronda, continued");
    let mut messages = Vec::new();
    let mut current = String::new();
    for line in lines(digest, markup) {
        if !current.is_empty() && current.len() + 1 + line.len() > limit {
            messages.push(std::mem::take(&mut current));
        }
        if current.is_empty() {
            // A message should not start with the blank line between components.
            if line.is_empty() {
                continue;
            }
            if !messages.is_empty() && header.len() + 1 + line.len() <= limit {
                current.push_str(&header);
            }
        }
        if !current.is_empty() {
            current.push('\n');
        }
        current.push_str(&line);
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
    use crate::config::EventKind;
    use crate::event::Event;
    use crate::event::tests::sample;

    fn text(findings: Vec<Event>, markup: Markup) -> String {
        lines(&Digest::new(findings, &[], Utc::now()), markup).join("\n")
    }

    #[test]
    fn external_text_cannot_inject_markup() {
        let evil = || {
            vec![sample(
                "a",
                EventKind::Vulnerability,
                "<b>[x](http://evil) @everyone",
            )]
        };
        assert!(text(evil(), Markup::Slack).contains("&lt;b&gt;"));
        assert!(text(evil(), Markup::Html).contains("&lt;b&gt;"));
        let markdown = text(evil(), Markup::Markdown);
        assert!(
            markdown.contains(r"\[x\]\(http://evil\) \@everyone"),
            "{markdown}"
        );
        assert_eq!(Markup::Html.link("x", "javascript:alert(1)"), "x");
        assert_eq!(Markup::Markdown.link("x", "https://a/)b"), "x");
    }

    #[test]
    fn urgent_parts_come_first_and_the_rest_is_counted() {
        let mut findings = vec![
            sample("a", EventKind::Major, "New major version 9.0"),
            sample("a", EventKind::Eol, "Release line 1 is end of life"),
        ];
        findings.extend((0..9).map(|i| sample("a", EventKind::Vulnerability, &format!("CVE-{i}"))));
        findings[8].severity = Some(Severity::Critical);
        findings.push(sample("b", EventKind::Unpatched, "CVE-open"));
        let text = text(findings, Markup::Plain);
        let at = |part: &str| {
            text.find(part)
                .unwrap_or_else(|| panic!("{part} in {text}"))
        };
        assert!(text.starts_with("Ronda: 1 critical vulnerability, 1 without a patch"));
        assert!(at("CVE-open") < at("CVE-6") && at("CVE-6") < at("CVE-0"));
        assert!(at("CVE-0") < at("6 medium more"));
        assert!(at("6 medium more") < at("End of life") && at("End of life") < at("9.0"));
    }

    #[test]
    fn long_digests_are_split() {
        let findings = (0..30)
            .map(|i| {
                sample(
                    "a",
                    EventKind::Unpatched,
                    &format!("CVE-{i} {}", "x".repeat(60)),
                )
            })
            .collect();
        let messages = chunks(&Digest::new(findings, &[], Utc::now()), Markup::Slack, 1000);
        assert!(messages.len() > 1);
        assert!(
            messages
                .iter()
                .all(|m| m.len() <= 1000 && !m.starts_with('\n'))
        );
        // Every message says it comes from Ronda.
        assert!(messages[0].starts_with("*Ronda: "));
        assert!(
            messages[1..]
                .iter()
                .all(|m| m.starts_with("*Ronda, continued*\n") && !m.contains("continued*\n\n"))
        );
        // Nothing without a patch is ever left out.
        assert_eq!(messages.concat().matches("CVE-").count(), 30);
    }
}
