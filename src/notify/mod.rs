//! Delivers new findings to chat, email and webhooks.

mod email;
mod format;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::RequestBuilder;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;

use crate::config::{Channel, Route, Telegram, Webhook};
use crate::event::{Event, plural};
use crate::http::Http;
use crate::model::{ComponentReport, Report};
use crate::state::State;

pub use format::{Markup, chunks};

const TELEGRAM_API: &str = "https://api.telegram.org";

/// One message, however many findings it carries.
#[derive(Debug, Clone, Serialize)]
pub struct Digest {
    pub event: &'static str,
    pub ronda_version: &'static str,
    pub generated_at: DateTime<Utc>,
    pub title: String,
    pub findings: Vec<Event>,
}

impl Digest {
    pub fn new(findings: Vec<Event>, generated_at: DateTime<Utc>) -> Self {
        let mut components = findings.iter().map(Event::key).collect::<Vec<_>>();
        components.sort_unstable();
        components.dedup();
        let title = match components.as_slice() {
            [only] => format!(
                "Ronda: {} for {only}",
                plural(findings.len(), "finding", "findings")
            ),
            many => format!(
                "Ronda: {} in {} components",
                plural(findings.len(), "finding", "findings"),
                many.len()
            ),
        };
        Self {
            event: "findings",
            ronda_version: env!("CARGO_PKG_VERSION"),
            generated_at,
            title,
            findings,
        }
    }

    pub fn test() -> Self {
        Self {
            event: "test",
            ronda_version: env!("CARGO_PKG_VERSION"),
            generated_at: Utc::now(),
            title: "Ronda: test message. This channel is set up correctly.".into(),
            findings: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct DeliveryResult {
    pub channel: String,
    pub sent: usize,
    pub error: Option<String>,
}

/// The findings each enabled channel has not received yet.
pub fn pending(
    report: &Report,
    events: &[Event],
    channels: &[Route],
    state: &State,
    remind_after_days: Option<u32>,
) -> Vec<(usize, Digest)> {
    channels
        .iter()
        .enumerate()
        .filter(|(_, route)| route.channel.options().enabled)
        .filter_map(|(index, route)| {
            let name = route.name();
            let due = events
                .iter()
                .filter(|event| route.wants(event))
                .filter(|event| state.is_due(&name, event, report.generated_at, remind_after_days))
                .cloned()
                .collect::<Vec<_>>();
            (!due.is_empty()).then(|| (index, Digest::new(due, report.generated_at)))
        })
        .collect()
}

/// Sends pending findings and records the successful deliveries in `state`.
pub async fn deliver(
    http: &Http,
    report: &Report,
    events: &[Event],
    channels: &[Route],
    state: &mut State,
    remind_after_days: Option<u32>,
) -> Vec<DeliveryResult> {
    let components = report
        .components
        .iter()
        .map(ComponentReport::key)
        .chain(report.repositories.iter().map(|r| r.key()))
        .collect::<Vec<_>>();
    state.refresh(events, &components, report.generated_at);
    let mut results = Vec::new();
    for (index, digest) in pending(report, events, channels, state, remind_after_days) {
        let name = channels[index].name();
        let error = match send(http, &channels[index].channel, &digest).await {
            Ok(()) => {
                state.mark_sent(&name, &digest.findings, report.generated_at);
                tracing::info!(channel = %name, findings = digest.findings.len(), "notified");
                None
            }
            Err(error) => {
                let error = format!("{error:#}");
                tracing::error!(channel = %name, %error, "notification failed");
                Some(error)
            }
        };
        results.push(DeliveryResult {
            sent: if error.is_none() {
                digest.findings.len()
            } else {
                0
            },
            channel: name,
            error,
        });
    }
    results
}

pub async fn send(http: &Http, channel: &Channel, digest: &Digest) -> Result<()> {
    let post = |url: &str, body: Value| http.client().post(url).json(&body);
    let requests: Vec<RequestBuilder> = match channel {
        Channel::Email(config) => return email::send(config, digest).await,
        Channel::Webhook(config) => vec![webhook_request(http, config, digest)?],
        Channel::Telegram(config) => telegram_requests(http, TELEGRAM_API, config, digest),
        Channel::Slack(config) => chunks(digest, Markup::Slack, 3500)
            .into_iter()
            .map(|text| {
                let body = json!({"text": text, "unfurl_links": false, "unfurl_media": false});
                post(config.webhook_url.expose(), body)
            })
            .collect(),
        Channel::Mattermost(config) => chunks(digest, Markup::Markdown, 15_000)
            .into_iter()
            .map(|text| post(config.webhook_url.expose(), json!({ "text": text })))
            .collect(),
        Channel::GoogleChat(config) => chunks(digest, Markup::Slack, 3800)
            .into_iter()
            .map(|text| post(config.webhook_url.expose(), json!({ "text": text })))
            .collect(),
        Channel::Discord(config) => chunks(digest, Markup::Markdown, 3900)
            .into_iter()
            .map(|text| {
                let body = json!({
                    "username": "Ronda",
                    "embeds": [{"description": text}],
                    // Advisory text must never ping anyone.
                    "allowed_mentions": {"parse": []},
                });
                post(config.webhook_url.expose(), body)
            })
            .collect(),
        Channel::Teams(config) => chunks(digest, Markup::Markdown, 18_000)
            .into_iter()
            .map(|text| post(config.webhook_url.expose(), teams_card(&text)))
            .collect(),
    };
    for request in requests {
        http.send(request).await?;
    }
    Ok(())
}

/// Adaptive Card, the only format the Workflows app accepts.
fn teams_card(text: &str) -> Value {
    let blocks = text
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| json!({"type": "TextBlock", "text": line, "wrap": true, "spacing": "Small"}))
        .collect::<Vec<_>>();
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "msteams": {"width": "Full"},
                "body": blocks,
            }
        }]
    })
}

fn telegram_requests(
    http: &Http,
    api: &str,
    config: &Telegram,
    digest: &Digest,
) -> Vec<RequestBuilder> {
    let url = format!("{api}/bot{}/sendMessage", config.bot_token.expose());
    chunks(digest, Markup::Html, 3900)
        .into_iter()
        .map(|text| {
            let mut body = json!({
                "chat_id": config.chat_id,
                "text": text,
                "parse_mode": "HTML",
                "link_preview_options": {"is_disabled": true},
            });
            if let Some(thread) = config.thread_id {
                body["message_thread_id"] = thread.into();
            }
            http.client().post(&url).json(&body)
        })
        .collect()
}

fn webhook_request(http: &Http, config: &Webhook, digest: &Digest) -> Result<RequestBuilder> {
    let body = serde_json::to_vec(digest)?;
    let mut request = http
        .client()
        .post(config.url.expose())
        .header("content-type", "application/json");
    if let Some(secret) = &config.secret {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.expose().as_bytes())
            .context("invalid webhook secret")?;
        mac.update(&body);
        let signature = hex::encode(mac.finalize().into_bytes());
        request = request.header("x-ronda-signature-256", format!("sha256={signature}"));
    }
    for (name, value) in &config.headers {
        request = request.header(name, value.expose());
    }
    Ok(request.body(body))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use wiremock::matchers::{body_partial_json, header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::config::EventKind;
    use crate::event::tests::sample;

    fn channel(yaml: &str) -> Channel {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    fn digest() -> Digest {
        Digest::new(
            vec![sample(
                "redis",
                EventKind::Vulnerability,
                "CVE-1: <!channel> @everyone",
            )],
            Utc::now(),
        )
    }

    fn http() -> Http {
        Http::with_backoff(Duration::from_millis(1)).unwrap()
    }

    #[tokio::test]
    async fn sends_platform_payloads() {
        let server = MockServer::start().await;
        let cases = [
            ("slack", json!({"unfurl_links": false})),
            ("teams", json!({"type": "message"})),
            ("discord", json!({"allowed_mentions": {"parse": []}})),
            ("mattermost", json!({})),
            ("google_chat", json!({})),
        ];
        for (kind, body) in cases {
            Mock::given(method("POST"))
                .and(path(format!("/{kind}")))
                .and(body_partial_json(body))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&server)
                .await;
            let channel = channel(&format!(
                "{{type: {kind}, webhook_url: '{}/{kind}'}}",
                server.uri()
            ));
            send(&http(), &channel, &digest()).await.unwrap();
        }
        let slack = &server.received_requests().await.unwrap()[0];
        assert!(!String::from_utf8_lossy(&slack.body).contains("<!channel>"));
    }

    #[tokio::test]
    async fn signs_webhooks() {
        let server = MockServer::start().await;
        Mock::given(header_exists("x-ronda-signature-256"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let channel = channel(&format!(
            "{{type: webhook, url: '{}', secret: s3cret, headers: {{x-team: ops}}}}",
            server.uri()
        ));
        send(&http(), &channel, &digest()).await.unwrap();
        let request = &server.received_requests().await.unwrap()[0];
        assert_eq!(request.headers["x-team"], "ops");
        let mut mac = Hmac::<Sha256>::new_from_slice(b"s3cret").unwrap();
        mac.update(&request.body);
        let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(request.headers["x-ronda-signature-256"], expected.as_str());
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["findings"][0]["kind"], "vulnerability");
    }

    #[tokio::test]
    async fn telegram_request_shape() {
        let Channel::Telegram(config) =
            channel("{type: telegram, bot_token: '1:a', chat_id: '-100', thread_id: 7}")
        else {
            panic!("expected telegram");
        };
        let requests = telegram_requests(&http(), "http://localhost", &config, &digest());
        let request = requests.into_iter().next().unwrap().build().unwrap();
        assert_eq!(request.url().path(), "/bot1:a/sendMessage");
        let body: Value =
            serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(body["message_thread_id"], 7);
        assert!(body["text"].as_str().unwrap().contains("&lt;!channel&gt;"));
    }

    #[tokio::test]
    async fn failures_are_retried_later_and_hide_the_url() {
        let server = MockServer::start().await;
        Mock::given(path("/ok"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(path("/secret-token"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let route = |yaml: &str| Route {
            project: None,
            channel: channel(yaml),
        };
        let channels = [
            route(&format!(
                "{{type: slack, webhook_url: '{}/ok'}}",
                server.uri()
            )),
            route(&format!(
                "{{type: teams, webhook_url: '{}/secret-token'}}",
                server.uri()
            )),
        ];
        let report = Report {
            ronda_version: "0",
            generated_at: Utc::now(),
            changes: None,
            actions: Vec::new(),
            components: Vec::new(),
            errors: Vec::new(),
            repositories: Vec::new(),
            inventory: std::collections::BTreeSet::new(),
        };
        let events = [sample("redis", EventKind::Major, "8.0")];
        let mut state = State::default();
        let results = deliver(&http(), &report, &events, &channels, &mut state, None).await;
        assert!(results[0].error.is_none());
        let error = results[1].error.as_ref().unwrap();
        assert!(!error.contains("secret-token"), "{error}");
        let retry = pending(&report, &events, &channels, &state, None);
        assert_eq!(retry.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [1]);
    }
}
