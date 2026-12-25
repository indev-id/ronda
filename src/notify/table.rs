//! Messages with real tables, for the platforms that can show them.

use serde_json::{Value, json};

use super::Digest;
use super::format::{Markup, block_lines, dot, is_safe};
use super::message::{Block, Cell, blocks, facts};
use crate::model::Severity;

/// Slack allows 10,000 characters in all tables of a message, Mattermost 16,383 in
/// the message with its markup.
const MAX_COST: usize = 9000;
/// Slack allows 100 with the header.
const MAX_ROWS: usize = 90;
const EMPTY: &str = "-";

/// A part of a digest that fits into one message.
pub struct Page {
    pub title: String,
    pub facts: Vec<(&'static str, String)>,
    pub blocks: Vec<Block>,
}

/// The columns of a block that say something, and its rows.
pub fn grid(block: &Block) -> (Vec<&'static str>, Vec<Vec<&Cell>>) {
    let used = (0..block.columns.len())
        .filter(|i| block.items.iter().any(|item| !item.cells[*i].is_empty()))
        .collect::<Vec<_>>();
    let rows = block.items.iter();
    let rows = rows.map(|item| used.iter().map(|i| &item.cells[*i]).collect());
    (
        used.iter().map(|i| block.columns[*i]).collect(),
        rows.collect(),
    )
}

/// Columns with sentences, which may take several lines.
pub fn is_wide(column: &str) -> bool {
    matches!(column, "What to do" | "Problem" | "Note")
}

/// Escaping can double the text, and links are part of it on some platforms.
fn cost(cell: &Cell) -> usize {
    2 * cell.text.len() + cell.url.as_ref().map_or(0, String::len) + 10
}

/// Tables stay together, unless one alone is too long for a message.
pub fn pages(digest: &Digest) -> Vec<Page> {
    let mut pages = vec![Page {
        title: digest.title.clone(),
        facts: facts(digest),
        blocks: Vec::new(),
    }];
    let next = || Page {
        title: "Ronda, continued".into(),
        facts: Vec::new(),
        blocks: Vec::new(),
    };
    let (mut costs, mut rows) = (0, 0);
    for mut block in blocks(&digest.findings, &digest.actions) {
        let price = |cells: &[Cell]| cells.iter().map(cost).sum::<usize>();
        let whole = block.items.iter().map(|i| price(&i.cells)).sum::<usize>();
        let fits = |costs, rows| costs <= MAX_COST && rows <= MAX_ROWS;
        if rows > 0 && !fits(costs + whole, rows + block.items.len()) {
            pages.push(next());
            (costs, rows) = (0, 0);
        }
        let items = std::mem::take(&mut block.items);
        let more = block.more.take();
        let mut part = block.without_items();
        for item in items {
            let price = price(&item.cells);
            if rows > 0 && !fits(costs + price, rows + 1) {
                let full = std::mem::replace(&mut part, block.without_items());
                if let Some(page) = pages.last_mut() {
                    page.blocks.push(full);
                }
                pages.push(next());
                (costs, rows) = (0, 0);
            }
            costs += price;
            rows += 1;
            part.items.push(item);
        }
        part.more = more;
        if let Some(page) = pages.last_mut() {
            page.blocks.push(part);
        }
    }
    pages
}

impl Page {
    /// The same without tables.
    pub fn text(&self, markup: Markup) -> String {
        let mut lines = vec![markup.bold(&markup.escape(&self.title))];
        for block in &self.blocks {
            lines.push(String::new());
            lines.extend(block_lines(block, markup));
        }
        lines.join("\n")
    }

    fn head(&self, markup: Markup) -> String {
        let mut lines = vec![markup.bold(&markup.escape(&self.title))];
        let facts = self.facts.iter();
        lines.extend(facts.map(|(name, value)| {
            let name = markup.bold(&format!("{name}:"));
            format!("• {name} {}", markup.escape(value))
        }));
        lines.join("\n")
    }

    pub fn slack(&self) -> Vec<Value> {
        let section = |text: String| {
            // Slack refuses longer ones.
            let text = crate::model::truncate(&text, 3000);
            json!({"type": "section", "text": {"type": "mrkdwn", "text": text}})
        };
        let mut out = vec![section(self.head(Markup::Slack))];
        for block in &self.blocks {
            let heading = Markup::Slack.bold(block.heading);
            out.push(section(format!("{} {heading}", block.icon)));
            let (columns, rows) = grid(block);
            let settings = columns.iter().map(|c| json!({"is_wrapped": is_wide(c)}));
            let settings = settings.collect::<Vec<_>>();
            let header = columns
                .iter()
                .map(|c| json!({"type": "raw_text", "text": c}));
            let mut table = vec![header.collect::<Vec<_>>()];
            table.extend(
                rows.iter()
                    .map(|r| r.iter().map(|c| slack_cell(c)).collect()),
            );
            out.push(json!({"type": "table", "column_settings": settings, "rows": table}));
            if let Some(more) = &block.more {
                let more = json!({"type": "mrkdwn", "text": Markup::Slack.code(more)});
                out.push(json!({"type": "context", "elements": [more]}));
            }
        }
        out
    }

    pub fn markdown(&self) -> String {
        let markup = Markup::Markdown;
        let mut out = self.head(markup).replace("\n• ", "\n- ");
        for block in &self.blocks {
            let (columns, rows) = grid(block);
            out.push_str(&format!(
                "\n\n{} {}\n\n",
                block.icon,
                markup.bold(block.heading)
            ));
            out.push_str(&format!("| {} |\n", columns.join(" | ")));
            out.push_str(&format!("|{}", " --- |".repeat(columns.len())));
            for row in rows {
                let cells = row.iter().map(|c| markdown_cell(c)).collect::<Vec<_>>();
                out.push_str(&format!("\n| {} |", cells.join(" | ")));
            }
            if let Some(more) = &block.more {
                out.push_str(&format!("\n\n{}", markup.code(more)));
            }
        }
        out
    }
}

/// Cells hold plain characters, so nothing in them can ping anyone.
fn slack_cell(cell: &Cell) -> Value {
    if cell.is_empty() {
        return json!({"type": "raw_text", "text": EMPTY});
    }
    let element = if let Some(severity) = cell.severity {
        let name = match severity {
            Severity::Critical => "red_circle",
            Severity::High => "large_orange_circle",
            Severity::Medium => "large_yellow_circle",
            _ => "white_circle",
        };
        vec![
            json!({"type": "emoji", "name": name}),
            json!({"type": "text", "text": format!(" {}", cell.text)}),
        ]
    } else if let Some(url) = cell.url.as_ref().filter(|url| is_safe(url)) {
        vec![json!({"type": "link", "url": url, "text": cell.text})]
    } else {
        return json!({"type": "raw_text", "text": cell.text});
    };
    let section = json!({"type": "rich_text_section", "elements": element});
    json!({"type": "rich_text", "elements": [section]})
}

fn markdown_cell(cell: &Cell) -> String {
    if cell.is_empty() {
        return EMPTY.into();
    }
    let text = Markup::Markdown.escape(&cell.text);
    match (cell.severity, &cell.url) {
        (Some(severity), _) => format!("{} {text}", dot(severity)),
        (None, Some(url)) => Markup::Markdown.link(&text, url),
        (None, None) => text,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::config::EventKind;
    use crate::event::tests::sample;

    #[test]
    fn slack_gets_a_table() {
        let mut findings = vec![
            sample("a", EventKind::Vulnerability, "<!channel> | x"),
            sample("b", EventKind::Eol, "Release line 1 is end of life"),
        ];
        findings[0].severity = Some(Severity::Critical);
        findings[0].project = Some("shop".into());
        findings[1].project = Some("shop".into());
        let pages = pages(&Digest::new(findings, &[], Utc::now()));
        assert_eq!(pages.len(), 1);
        let blocks = pages[0].slack();
        let head = blocks[0]["text"]["text"].as_str().unwrap();
        assert!(head.starts_with("*Ronda: 1 critical vulnerability"));
        assert!(head.contains("• *Project:* shop\n• *Vulnerabilities:* 1 critical\n"));
        let table = &blocks[2];
        assert_eq!(table["type"], "table");
        // Columns without content are left out.
        let header = table["rows"][0].as_array().unwrap().iter();
        let header = header
            .map(|c| c["text"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(header, ["Severity", "Software", "Problem"]);
        assert_eq!(table["column_settings"].as_array().unwrap().len(), 3);
        let row = &table["rows"][1];
        let severity = &row[0]["elements"][0]["elements"];
        assert_eq!(severity[0]["name"], "red_circle");
        assert_eq!(severity[1]["text"], " Critical");
        assert_eq!(row[2]["elements"][0]["elements"][0]["type"], "link");
        let markdown = pages[0].markdown();
        assert!(markdown.contains(
            "| Severity | Software | Problem |\n| --- | --- | --- |\n| 🔴 Critical | a 1.0 | ["
        ));
        assert!(markdown.contains(r"\<!channel\> \| x"), "{markdown}");
    }

    #[test]
    fn long_tables_are_split() {
        let findings = (0..200).map(|i| {
            let mut event = sample(
                "a",
                EventKind::Unpatched,
                &format!("CVE-{i} {}", "x".repeat(99)),
            );
            event.severity = Some(Severity::High);
            event
        });
        let mut findings = findings.collect::<Vec<_>>();
        findings.push(sample("b", EventKind::Eol, "Release line 1 is end of life"));
        let pages = pages(&Digest::new(findings, &[], Utc::now()));
        assert!(pages.len() > 1);
        let mut found = 0;
        for (index, page) in pages.iter().enumerate() {
            let blocks = page.slack();
            let title = blocks[0]["text"]["text"].as_str().unwrap();
            assert!(title.starts_with(if index == 0 {
                "*Ronda: "
            } else {
                "*Ronda, continued*"
            }));
            let rows = blocks.iter().filter_map(|b| b["rows"].as_array());
            let rows = rows.flatten().collect::<Vec<_>>();
            assert!(rows.len() <= 100);
            let (text, _) = page
                .blocks
                .iter()
                .flat_map(|b| &b.items)
                .flat_map(|i| &i.cells)
                .fold((0, 0), |(n, _), c| (n + c.text.chars().count(), 0));
            assert!(text < 10_000);
            assert!(page.markdown().chars().count() < 16_383);
            found +=
                page.markdown().matches("CVE\\-").count() + page.markdown().matches("CVE-").count();
            assert!(page.text(Markup::Slack).starts_with("*Ronda"));
        }
        // Nothing without a patch is ever left out.
        assert_eq!(found, 200);
        assert!(pages.last().unwrap().markdown().contains("End of life"));
    }
}
