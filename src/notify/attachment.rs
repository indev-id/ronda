//! The full report as a Markdown file next to a message.

use anyhow::{Context, Result, bail};
use reqwest::RequestBuilder;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::config::{Channel, Route};
use crate::http::Http;
use crate::model::Report;
use crate::render::markdown;

/// Every message says who it is from, also the one with the file.
const CAPTION: &str = "Ronda: full report";

#[derive(Debug, Clone)]
pub struct Attachment {
    pub name: String,
    pub text: String,
}

impl Attachment {
    /// What `route` gets with its message, if it wants a file at all.
    pub fn new(route: &Route, report: &Report) -> Option<Self> {
        wanted(&route.channel).then(|| Self {
            name: format!("ronda-report-{}.md", report.generated_at.format("%Y-%m-%d")),
            text: markdown(&visible(route, report)),
        })
    }

    pub fn test(channel: &Channel) -> Option<Self> {
        wanted(channel).then(|| Self {
            name: "ronda-report-test.md".into(),
            text: "# Ronda report\n\nIt works. After a scan, your report is here.\n".into(),
        })
    }
}

pub fn wanted(channel: &Channel) -> bool {
    match channel {
        Channel::Slack(config) => config.attach_report,
        Channel::Discord(config) => config.attach_report,
        Channel::Telegram(config) => config.attach_report,
        Channel::Email(config) => config.attach_report,
        _ => false,
    }
}

/// The report without the projects and components that the channel is not about. Who
/// reads one project must not learn about the others.
fn visible(route: &Route, report: &Report) -> Report {
    let options = route.channel.options();
    let mut report = report.clone();
    if route.project.is_none() && options.projects.is_none() && options.components.is_none() {
        return report;
    }
    let project_ok = |project: Option<&String>| {
        (route.project.is_none() || route.project.as_ref() == project)
            && options
                .projects
                .is_none_or(|names| project.is_some_and(|p| names.contains(p)))
    };
    let named = |name: &String, key: &String| {
        options
            .components
            .is_none_or(|names| names.contains(name) || names.contains(key))
    };
    report
        .components
        .retain(|c| project_ok(c.project.as_ref()) && named(&c.name, &c.key()));
    report
        .repositories
        .retain(|r| project_ok(Some(&r.project)) && named(&r.name, &r.key()));
    let left = &report.components;
    report.actions.retain(|action| {
        left.iter().any(|c| {
            c.project == action.project
                && (action.fixes.iter().any(|f| f.component == c.name)
                    || action.changes.iter().any(|change| change.name == c.name))
        })
    });
    // Counts and names of all projects.
    report.changes = None;
    report
}

/// Services outside of tests.
pub struct Apis<'a> {
    pub slack: &'a str,
    pub telegram: &'a str,
}

pub const APIS: Apis<'static> = Apis {
    slack: "https://slack.com/api",
    telegram: super::TELEGRAM_API,
};

/// Sends the file on its own, after the message. Email has it inside instead.
pub async fn upload(
    http: &Http,
    apis: &Apis<'_>,
    channel: &Channel,
    file: &Attachment,
) -> Result<()> {
    match channel {
        Channel::Slack(config) => {
            let (Some(token), Some(channel)) = (&config.bot_token, &config.channel_id) else {
                bail!("set `bot_token` and `channel_id`");
            };
            slack(http, apis.slack, token.expose(), channel, file).await
        }
        Channel::Discord(config) => {
            let payload = json!({
                "username": "Ronda",
                "content": CAPTION,
                "allowed_mentions": {"parse": []},
            });
            let request = http.client().post(config.webhook_url.expose());
            let fields = [("payload_json", payload.to_string())];
            http.send(multipart(request, &fields, "files[0]", file))
                .await?;
            Ok(())
        }
        Channel::Telegram(config) => {
            let token = config.bot_token.expose();
            let url = format!("{}/bot{token}/sendDocument", apis.telegram);
            let mut fields = vec![
                ("chat_id", config.chat_id.clone()),
                ("caption", CAPTION.to_owned()),
            ];
            if let Some(thread) = config.thread_id {
                fields.push(("message_thread_id", thread.to_string()));
            }
            let request = http.client().post(url);
            http.send(multipart(request, &fields, "document", file))
                .await?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Built by hand because the forms of `reqwest` cannot be sent again after a failure.
fn multipart(
    request: RequestBuilder,
    fields: &[(&str, String)],
    file_field: &str,
    file: &Attachment,
) -> RequestBuilder {
    // Depends on the content, so the content cannot contain it.
    let boundary = format!("ronda-{}", hex::encode(Sha256::digest(&file.text)));
    let mut body = String::new();
    for (name, value) in fields {
        body += &format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        );
    }
    body += &format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; \
         filename=\"{}\"\r\nContent-Type: text/markdown; charset=utf-8\r\n\r\n{}\r\n--{boundary}--\r\n",
        file.name, file.text
    );
    request
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
}

/// Webhooks of Slack take no files, so this needs the token of the app.
async fn slack(
    http: &Http,
    api: &str,
    token: &str,
    channel: &str,
    file: &Attachment,
) -> Result<()> {
    #[derive(Deserialize)]
    struct Place {
        upload_url: String,
        file_id: String,
    }
    let request = http
        .client()
        .post(format!("{api}/files.getUploadURLExternal"))
        .bearer_auth(token)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("filename={}&length={}", file.name, file.text.len()));
    let place = slack_answer(http.json(request).await?)?;
    let place: Place = serde_json::from_value(place).context("unexpected answer from Slack")?;
    // The address is secret and enough by itself; the token stays with the API.
    let request = http.client().post(place.upload_url);
    http.send(
        request
            .header("content-type", "application/octet-stream")
            .body(file.text.clone()),
    )
    .await?;
    let request = http
        .client()
        .post(format!("{api}/files.completeUploadExternal"))
        .bearer_auth(token)
        .json(&json!({
            "files": [{"id": place.file_id, "title": file.name}],
            "channel_id": channel,
            "initial_comment": CAPTION,
        }));
    slack_answer(http.json(request).await?)?;
    Ok(())
}

/// Slack answers 200 even if it refuses.
fn slack_answer(answer: Value) -> Result<Value> {
    if answer["ok"] == true {
        return Ok(answer);
    }
    let error = answer["error"].as_str().unwrap_or("unknown error");
    match error {
        "not_in_channel" | "channel_not_found" => {
            bail!("{error}: check `channel_id`, and add the app to the channel with `/invite`")
        }
        "missing_scope" => {
            bail!("{error}: give the app the bot scope `files:write` and install it again")
        }
        "invalid_auth" | "not_authed" | "account_inactive" | "token_revoked" => {
            bail!("{error}: `bot_token` is not valid")
        }
        _ => bail!("Slack answered `{}`", crate::model::clean_text(error)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use wiremock::matchers::{body_partial_json, body_string, header, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn channel(yaml: &str) -> Channel {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    fn file() -> Attachment {
        Attachment {
            name: "ronda-report-2026-01-02.md".into(),
            text: "# Ronda report\n\n✓ é\n".into(),
        }
    }

    fn http() -> Http {
        Http::with_backoff(std::time::Duration::from_millis(1)).unwrap()
    }

    const SLACK: &str = "{type: slack, webhook_url: 'https://example.com', \
                         attach_report: true, bot_token: xoxb-1, channel_id: C1}";

    #[tokio::test]
    async fn uploads_to_slack() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let file = file();
        Mock::given(path("/files.getUploadURLExternal"))
            .and(header("authorization", "Bearer xoxb-1"))
            .and(body_string(format!(
                "filename=ronda-report-2026-01-02.md&length={}",
                file.text.len()
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "ok": true, "upload_url": format!("{uri}/upload"), "file_id": "F1"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/upload"))
            .and(body_string(file.text.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/files.completeUploadExternal"))
            .and(header("authorization", "Bearer xoxb-1"))
            .and(body_partial_json(json!({
                "files": [{"id": "F1"}], "channel_id": "C1", "initial_comment": CAPTION
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
            .expect(1)
            .mount(&server)
            .await;
        let apis = Apis {
            slack: &uri,
            telegram: &uri,
        };
        upload(&http(), &apis, &channel(SLACK), &file)
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        let sent = requests.iter().find(|r| r.url.path() == "/upload").unwrap();
        assert!(!sent.headers.contains_key("authorization"));
    }

    #[tokio::test]
    async fn says_what_slack_is_missing() {
        for (error, hint) in [
            ("missing_scope", "files:write"),
            ("not_in_channel", "/invite"),
            ("invalid_auth", "bot_token"),
        ] {
            let server = MockServer::start().await;
            let uri = server.uri();
            Mock::given(path("/files.getUploadURLExternal"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"ok": false, "error": error})),
                )
                .mount(&server)
                .await;
            let apis = Apis {
                slack: &uri,
                telegram: &uri,
            };
            let failed = upload(&http(), &apis, &channel(SLACK), &file()).await;
            let text = failed.unwrap_err().to_string();
            assert!(text.contains(hint) && !text.contains("xoxb"), "{text}");
        }
    }

    #[tokio::test]
    async fn uploads_to_discord_and_telegram_and_tries_again() {
        let server = MockServer::start().await;
        let uri = server.uri();
        for route in ["/discord", "/bot1:a/sendDocument"] {
            Mock::given(path(route))
                .respond_with(ResponseTemplate::new(502))
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&server)
                .await;
            Mock::given(path(route))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&server)
                .await;
        }
        let apis = Apis {
            slack: &uri,
            telegram: &uri,
        };
        let discord = format!("{{type: discord, webhook_url: '{uri}/discord'}}");
        let telegram = "{type: telegram, bot_token: '1:a', chat_id: '-100', thread_id: 7}";
        for (yaml, field) in [(discord.as_str(), "files[0]"), (telegram, "document")] {
            upload(&http(), &apis, &channel(yaml), &file())
                .await
                .unwrap();
            let request = server.received_requests().await.unwrap().pop().unwrap();
            let kind = request.headers["content-type"].to_str().unwrap();
            let boundary = kind.split_once("boundary=").unwrap().1;
            let body = String::from_utf8(request.body).unwrap();
            assert!(body.ends_with(&format!("\r\n--{boundary}--\r\n")));
            assert!(body.contains(&format!(
                "name=\"{field}\"; filename=\"ronda-report-2026-01-02.md\""
            )));
            assert!(
                body.contains(&file().text) && body.contains(CAPTION),
                "{body}"
            );
        }
    }
}
