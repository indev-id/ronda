//! Delivers new findings to chat, email and webhooks.

mod attachment;
mod desktop;
mod email;
mod format;
mod message;
mod table;

use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::RequestBuilder;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;

use crate::config::{Channel, EventKind, Route, Telegram, Webhook};
use crate::event::Event;
use crate::http::{Http, HttpError};
use crate::model::{Action, ComponentReport, Report, Severity};
use crate::render::markdown;
use crate::state::State;

pub use attachment::{Attachment, wanted as attaches_report};
pub use format::{Markup, chunks};

const TELEGRAM_API: &str = "https://api.telegram.org";

/// One message, however many findings it carries.
#[derive(Debug, Clone, Serialize)]
pub struct Digest {
    pub event: &'static str,
    pub ronda_version: &'static str,
    pub generated_at: DateTime<Utc>,
    pub title: String,
    /// What to do about the findings, most urgent first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<Action>,
    pub findings: Vec<Event>,
}

impl Digest {
    pub fn new(findings: Vec<Event>, actions: &[Action], generated_at: DateTime<Utc>) -> Self {
        let actions = message::relevant(&findings, actions);
        Self {
            event: "findings",
            ronda_version: env!("CARGO_PKG_VERSION"),
            generated_at,
            title: message::title(&findings, &actions),
            actions,
            findings,
        }
    }

    pub fn test() -> Self {
        Self {
            event: "test",
            ronda_version: env!("CARGO_PKG_VERSION"),
            generated_at: Utc::now(),
            title: "Ronda: test message. This channel is set up correctly.".into(),
            actions: Vec::new(),
            findings: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct DeliveryResult {
    pub channel: String,
    pub sent: usize,
    pub error: Option<String>,
    /// Why the message arrived without the report that belongs to it.
    pub report_error: Option<String>,
}

/// Whether a finding is worth breaking the quiet time for.
fn interrupts(event: &Event) -> bool {
    matches!(event.kind, EventKind::Vulnerability | EventKind::Unpatched)
        && !event.is_less_urgent()
        && (event.severity == Some(Severity::Critical) || event.is_exploited())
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
            if let Channel::Desktop(desktop) = &route.channel {
                let quiet = Duration::hours(desktop.quiet_hours.into());
                let last = state.last_sent(&name);
                // What is held back stays due and comes with the next one.
                if last.is_some_and(|last| report.generated_at - last < quiet)
                    && !due.iter().any(interrupts)
                {
                    tracing::debug!(channel = %name, findings = due.len(), "held back");
                    return None;
                }
            }
            (!due.is_empty()).then(|| {
                (
                    index,
                    Digest::new(due, &report.actions, report.generated_at),
                )
            })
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
    report_file: &Path,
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
        let channel = &channels[index].channel;
        let written = match channel {
            Channel::Desktop(_) => write_report(report_file, &markdown(report)),
            _ => Ok(()),
        };
        let attachment = Attachment::new(&channels[index], report);
        let sent = match written {
            Ok(()) => send(http, channel, &digest, report_file, attachment.as_ref()).await,
            Err(error) => Err(error),
        };
        let mut report_error = None;
        let error = match sent {
            // Without the file the findings still arrived, so they are not repeated.
            Ok(problem) => {
                if let Some(error) = &problem {
                    tracing::error!(channel = %name, %error, "report not attached");
                }
                report_error = problem;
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
            report_error,
        });
    }
    results
}

pub fn write_report(path: &Path, text: &str) -> Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    std::fs::write(path, text).with_context(|| format!("cannot write {}", path.display()))
}

/// Sends the message and then the file. Fails if the message did not arrive; returns
/// what went wrong if only the file did not. `report_file` is what a click on a desktop
/// notification opens.
pub async fn send(
    http: &Http,
    channel: &Channel,
    digest: &Digest,
    report_file: &Path,
    attachment: Option<&Attachment>,
) -> Result<Option<String>> {
    if let Channel::Email(config) = channel {
        email::send(config, digest, attachment).await?;
        return Ok(None);
    }
    send_message(http, channel, digest, report_file).await?;
    let Some(attachment) = attachment else {
        return Ok(None);
    };
    let uploaded = attachment::upload(http, &attachment::APIS, channel, attachment).await;
    Ok(uploaded.err().map(|error| format!("{error:#}")))
}

async fn send_message(
    http: &Http,
    channel: &Channel,
    digest: &Digest,
    report_file: &Path,
) -> Result<()> {
    let post = |url: &str, body: Value| http.client().post(url).json(&body);
    let requests: Vec<RequestBuilder> = match channel {
        Channel::Desktop(_) => return desktop::send(digest, report_file).await,
        Channel::Email(config) => return email::send(config, digest, None).await,
        Channel::Webhook(config) => vec![webhook_request(http, config, digest)?],
        Channel::Telegram(config) => telegram_requests(http, TELEGRAM_API, config, digest),
        Channel::Slack(config) => return slack(http, config.webhook_url.expose(), digest).await,
        Channel::Mattermost(config) => table::pages(digest)
            .iter()
            .map(|page| {
                let body = json!({ "text": page.markdown() });
                post(config.webhook_url.expose(), body)
            })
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

/// Tables, or the same as a list if the service behind the address refuses them.
async fn slack(http: &Http, url: &str, digest: &Digest) -> Result<()> {
    for page in table::pages(digest) {
        // Also what notifications show, and services that only imitate Slack.
        let text = page.text(Markup::Slack);
        let mut body = json!({"text": text, "unfurl_links": false, "unfurl_media": false});
        let list = http.client().post(url).json(&body);
        body["blocks"] = page.slack().into();
        match http.send(http.client().post(url).json(&body)).await {
            Err(HttpError::Status { status, body }) if status.is_client_error() => {
                tracing::debug!(%status, %body, "tables refused, sending a list");
                http.send(list).await?;
            }
            sent => {
                sent?;
            }
        }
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
    use wiremock::matchers::{body_partial_json, header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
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
            &[],
            Utc::now(),
        )
    }

    fn http() -> Http {
        Http::with_backoff(std::time::Duration::from_millis(1)).unwrap()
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
            send(&http(), &channel, &digest(), Path::new("unused"), None)
                .await
                .unwrap();
        }
        let slack = &server.received_requests().await.unwrap()[0];
        let slack: Value = serde_json::from_slice(&slack.body).unwrap();
        assert_eq!(slack["blocks"][2]["type"], "table");
        // Only cells hold it as it is, because nothing in them is interpreted.
        assert!(slack["text"].as_str().unwrap().contains("&lt;!channel&gt;"));
        assert!(!slack["blocks"][0].to_string().contains("<!channel>"));
    }

    #[tokio::test]
    async fn slack_gets_a_list_if_it_refuses_tables() {
        let server = MockServer::start().await;
        Mock::given(body_partial_json(json!({"blocks": [{"type": "section"}]})))
            .respond_with(ResponseTemplate::new(400).set_body_string("invalid_blocks"))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let channel = channel(&format!("{{type: slack, webhook_url: '{}'}}", server.uri()));
        send(&http(), &channel, &digest(), Path::new("unused"), None)
            .await
            .unwrap();
        let list = &server.received_requests().await.unwrap()[1];
        let list: Value = serde_json::from_slice(&list.body).unwrap();
        assert!(list["text"].as_str().unwrap().contains("CVE-1"));
        assert!(list.get("blocks").is_none());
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
        send(&http(), &channel, &digest(), Path::new("unused"), None)
            .await
            .unwrap();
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

    #[test]
    fn the_desktop_stays_quiet_unless_it_is_urgent() {
        let channels = [Route {
            project: None,
            channel: channel("{type: desktop}"),
        }];
        let start = Utc::now();
        let mut state = State::default();
        let event = |title: &str, kind, severity| Event {
            severity,
            ..sample("redis", kind, title)
        };
        let high = |title: &str| event(title, EventKind::Vulnerability, Some(Severity::High));
        let due = |events: &[Event], state: &State, hours: i64| {
            let report = Report {
                generated_at: start + Duration::hours(hours),
                ..report()
            };
            let pending = pending(&report, events, &channels, state, None);
            pending
                .first()
                .map_or(0, |(_, digest)| digest.findings.len())
        };
        // New versions and lesser problems never pop up by default.
        let calm = [
            event("8.0", EventKind::Major, None),
            event("m", EventKind::Vulnerability, Some(Severity::Medium)),
        ];
        assert_eq!(due(&calm, &state, 0), 0);

        assert_eq!(due(&[high("a")], &state, 0), 1);
        state.mark_sent("desktop", &[high("a")], start);
        // Hourly scans: nothing is repeated, and news waits for the next day.
        let news = [high("a"), high("b"), high("c")];
        assert_eq!(due(&news, &state, 1), 0);
        assert_eq!(due(&news, &state, 23), 0);
        assert_eq!(due(&news, &state, 24), 2);
        // Except for what cannot wait, which takes the rest along.
        let critical = event("d", EventKind::Vulnerability, Some(Severity::Critical));
        assert_eq!(due(&[&news[..], &[critical]].concat(), &state, 1), 3);
    }

    fn report() -> Report {
        Report {
            ronda_version: "0",
            generated_at: Utc::now(),
            changes: None,
            actions: Vec::new(),
            components: Vec::new(),
            errors: Vec::new(),
            repositories: Vec::new(),
            inventory: std::collections::BTreeSet::new(),
        }
    }

    /// A report about the vulnerable `redis` in two projects.
    fn two_projects() -> Report {
        let component = |project: &str| -> ComponentReport {
            ComponentReport {
                project: Some(project.into()),
                name: format!("redis-of-{project}"),
                source: "docker:redis".into(),
                url: String::new(),
                current: crate::version::Version::parse("7.0.0").unwrap(),
                latest: None,
                updates: Vec::new(),
                security_updates: Vec::new(),
                vulnerabilities: Vec::new(),
                ignored_vulnerabilities: 0,
                eol: None,
                limited_coverage: false,
                errors: Vec::new(),
                notes: Vec::new(),
                files: Vec::new(),
                indirect: false,
                pulled_in_by: Vec::new(),
                not_public: false,
            }
        };
        let repository = |project: &str| crate::model::RepositoryReport {
            name: format!("code-of-{project}"),
            project: project.into(),
            ..crate::model::RepositoryReport::default()
        };
        Report {
            changes: Some(crate::model::Changes {
                since: Some(Utc::now()),
                first_scan_of: vec!["blog".into()],
                ..crate::model::Changes::default()
            }),
            components: vec![component("shop"), component("blog")],
            repositories: vec![repository("shop"), repository("blog")],
            ..report()
        }
    }

    #[test]
    fn the_file_only_has_what_the_channel_is_about() {
        let discord = "type: discord, webhook_url: 'https://example.com', attach_report: true";
        let text = |project: Option<&str>, options: &str| {
            let route = Route {
                project: project.map(Into::into),
                channel: channel(&format!("{{{discord}{options}}}")),
            };
            Attachment::new(&route, &two_projects()).unwrap().text
        };
        let all = text(None, "");
        assert!(all.contains("shop") && all.contains("blog"), "{all}");
        for only_shop in [
            text(Some("shop"), ""),
            text(None, ", projects: [shop]"),
            text(None, ", components: [redis-of-shop]"),
        ] {
            assert!(only_shop.contains("redis-of-shop"), "{only_shop}");
            assert!(!only_shop.contains("blog"), "{only_shop}");
        }
        let route = Route {
            project: None,
            channel: channel("{type: discord, webhook_url: 'https://example.com'}"),
        };
        assert!(Attachment::new(&route, &two_projects()).is_none());
    }

    #[tokio::test]
    async fn findings_are_not_repeated_if_only_the_file_fails() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::header(
            "content-type",
            "application/json",
        ))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(413).set_body_string("too large"))
            .with_priority(9)
            .expect(1)
            .mount(&server)
            .await;
        let channels = [Route {
            project: None,
            channel: channel(&format!(
                "{{type: discord, webhook_url: '{}', attach_report: true}}",
                server.uri()
            )),
        }];
        let events = [sample("redis", EventKind::Major, "8.0")];
        let mut state = State::default();
        let unused = Path::new("unused");
        let results = deliver(
            &http(),
            &report(),
            &events,
            &channels,
            &mut state,
            None,
            unused,
        )
        .await;
        assert_eq!((results[0].sent, &results[0].error), (1, &None));
        let problem = results[0].report_error.as_ref().unwrap();
        assert!(problem.contains("too large"), "{problem}");
        assert!(pending(&report(), &events, &channels, &state, None).is_empty());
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
        let report = report();
        let events = [sample("redis", EventKind::Major, "8.0")];
        let mut state = State::default();
        let results = deliver(
            &http(),
            &report,
            &events,
            &channels,
            &mut state,
            None,
            Path::new("unused"),
        )
        .await;
        assert!(results[0].error.is_none());
        let error = results[1].error.as_ref().unwrap();
        assert!(!error.contains("secret-token"), "{error}");
        let retry = pending(&report, &events, &channels, &state, None);
        assert_eq!(retry.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [1]);
    }
}
