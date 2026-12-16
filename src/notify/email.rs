//! Email over SMTP.

use anyhow::{Context, Result};
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use super::Digest;
use super::format::{Markup, lines};
use crate::config::{Email, Encryption};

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
    let html = format!(
        "<!doctype html><html><body style=\"font-family:sans-serif;line-height:1.6\">{}</body></html>",
        lines(digest, Markup::Html).join("<br>\n")
    );
    let plain = lines(digest, Markup::Plain).join("\n");
    Ok(builder.multipart(MultiPart::alternative_plain_html(plain, html))?)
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
        let digest = Digest::new(vec![sample("redis", EventKind::Major, "8.0")], Utc::now());
        let message = message(&config, &digest).unwrap();
        assert_eq!(message.envelope().to().len(), 2);
        let text = String::from_utf8(message.formatted()).unwrap();
        assert!(text.contains("multipart/alternative"));
        assert!(text.contains("Subject: Ronda: 1 finding for redis"));
        transport(&config).unwrap();
    }
}
