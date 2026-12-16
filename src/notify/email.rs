//! Email over SMTP.

use std::fmt::Write;

use anyhow::{Context, Result};
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use super::Digest;
use super::format::{Markup, lines};
use super::message::{Item, blocks};
use crate::config::{Email, Encryption};
use crate::model::Severity;

pub async fn send(config: &Email, digest: &Digest) -> Result<()> {
    let message = message(config, digest)?;
    transport(config)?
        .send(message)
        .await
        .context("SMTP delivery failed")?;
    Ok(())
}

fn message(config: &Email, digest: &Digest) -> Result<Message> {
    let mut builder = Message::builder()
        .from(config.from.parse::<Mailbox>().context("invalid `from`")?)
        .subject(&digest.title);
    for recipient in &config.to {
        builder = builder.to(recipient.parse::<Mailbox>().context("invalid `to`")?);
    }
    let html = html(digest);
    let plain = lines(digest, Markup::Plain).join("\n");
    Ok(builder.multipart(MultiPart::alternative_plain_html(plain, html))?)
}

const TEXT: &str = "#1f2933";
const MUTED: &str = "#616e7c";
const LINE: &str = "#e4e7eb";

/// Text and background of a severity label.
fn colors(severity: Severity) -> (&'static str, &'static str) {
    match severity {
        Severity::Critical => ("#ffffff", "#c81e1e"),
        Severity::High => ("#9a3412", "#ffedd5"),
        Severity::Medium => ("#854d0e", "#fef9c3"),
        _ => ("#475569", "#f1f5f9"),
    }
}

/// Tables and inline styles, because mail programs ignore most other layout.
fn html(digest: &Digest) -> String {
    let title = digest
        .title
        .strip_prefix("Ronda: ")
        .unwrap_or(&digest.title);
    let mut body = String::new();
    for block in blocks(&digest.findings, &digest.actions) {
        let _ = write!(
            body,
            "<tr><td style=\"padding:24px 28px 4px;font-size:16px;font-weight:700\">{}</td></tr>",
            block.heading
        );
        for (index, item) in block.items.iter().enumerate() {
            let number = block.numbered.then_some(index + 1);
            let _ = write!(
                body,
                "<tr><td style=\"padding:10px 28px;border-bottom:1px solid {LINE}\">{}</td></tr>",
                html_item(item, number)
            );
        }
        if let Some(more) = &block.more {
            let _ = write!(
                body,
                "<tr><td style=\"padding:10px 28px;color:{MUTED};font-size:13px\">{}</td></tr>",
                Markup::Html.code(more)
            );
        }
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width\">\
         <meta name=\"color-scheme\" content=\"light\"></head>\
         <body style=\"margin:0;padding:0;background:#f5f7fa\">\
         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\">\
         <tr><td align=\"center\" style=\"padding:24px 12px\">\
         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
         style=\"max-width:620px;background:#ffffff;border:1px solid {LINE};border-radius:8px;\
         text-align:left;color:{TEXT};font:15px/1.5 -apple-system,'Segoe UI',Roboto,Arial,sans-serif\">\
         <tr><td style=\"padding:24px 28px 20px;background:#ecf9fb;border-radius:8px 8px 0 0\">\
         <div style=\"font-size:14px;font-weight:700\">Ronda\
         <span style=\"font-weight:400;color:{MUTED}\"> &nbsp;{}</span></div>\
         <div style=\"padding-top:6px;font-size:21px;line-height:1.35;font-weight:700\">{}</div>\
         </td></tr>{body}\
         <tr><td style=\"padding:20px 28px 24px;color:{MUTED};font-size:13px\">\
         Each finding is sent once. Run <code>ronda todo</code> for the commands to copy.\
         </td></tr></table></td></tr></table></body></html>\n",
        digest.generated_at.format("%-d %B %Y"),
        Markup::Html.escape(title),
    )
}

fn html_item(item: &Item, number: Option<usize>) -> String {
    let escape = |text: &str| Markup::Html.escape(text);
    let link = |text: &str| match &item.url {
        Some(url) => {
            Markup::Html
                .link(&escape(text), url)
                .replacen("<a ", "<a style=\"color:#0b6e99\" ", 1)
        }
        None => escape(text),
    };
    let mut html = String::new();
    if let Some(severity) = item.severity.filter(|_| number.is_none()) {
        let (text, background) = colors(severity);
        let _ = write!(
            html,
            "<span style=\"display:inline-block;padding:1px 7px;border-radius:4px;font-size:11px;\
             font-weight:700;color:{text};background:{background}\">{}</span> ",
            severity.as_str().to_uppercase()
        );
    }
    if let Some(number) = number {
        let _ = write!(html, "<b>{number}.</b> ");
    }
    if item.text.is_empty() {
        let _ = write!(html, "<b>{}</b>", link(&item.lead));
    } else {
        let _ = write!(
            html,
            "<b>{}</b><br>{}",
            escape(&item.lead),
            link(&item.text)
        );
    }
    if !item.detail.is_empty() {
        let _ = write!(
            html,
            "<div style=\"color:{MUTED};font-size:13px\">{}</div>",
            escape(&item.detail)
        );
    }
    html
}

fn transport(config: &Email) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    type Transport = AsyncSmtpTransport<Tokio1Executor>;
    let host = config.smtp_host.as_str();
    let (builder, default_port) = match config.encryption {
        Encryption::Starttls => (Transport::starttls_relay(host)?, 587),
        Encryption::Tls => (Transport::relay(host)?, 465),
        Encryption::None => (Transport::builder_dangerous(host), 25),
    };
    let mut builder = builder.port(config.smtp_port.unwrap_or(default_port));
    if let (Some(username), Some(password)) = (&config.username, &config.password) {
        builder = builder.credentials(Credentials::new(
            username.clone(),
            password.expose().to_owned(),
        ));
    }
    Ok(builder.build())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::config::EventKind;
    use crate::event::tests::sample;

    #[test]
    fn builds_a_multipart_message() {
        let config: Email = serde_yaml_ng::from_str(
            "{smtp_host: localhost, from: 'Ronda <ronda@example.com>', to: [ops@example.com, dev@example.com]}",
        )
        .unwrap();
        let digest = Digest::new(
            vec![sample("redis", EventKind::Major, "<8.0>")],
            &[],
            Utc::now(),
        );
        let message = message(&config, &digest).unwrap();
        assert_eq!(message.envelope().to().len(), 2);
        let text = String::from_utf8(message.formatted()).unwrap();
        assert!(text.contains("multipart/alternative"));
        assert!(text.contains("Subject: Ronda: 1 new version in redis"));
        assert!(html(&digest).contains("&lt;8.0&gt;"));
        transport(&config).unwrap();
    }
}
