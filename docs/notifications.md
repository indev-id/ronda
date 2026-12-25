# Notifications

Add any number of channels. Findings of one scan arrive as one message per
channel, split only when the platform's size limit requires it. Each finding is
sent once; if a delivery fails, that channel gets it after the next scan.

Every message starts with what matters most and leaves out parts without content:

1. **No patch yet**: never shortened
2. **Patch released**, for problems the channel heard about earlier
3. **Do this next**: up to five upgrades, with what each one fixes
4. **Vulnerabilities**: all of them up to five, otherwise the worst three and a count
5. **End of life**, **new versions** and **checks that were incomplete**

`ronda todo` and `ronda scan` show what was left out, and webhooks receive everything.
An upgrade can be shown next to a vulnerability even if the channel leaves out
`security_update`, because it says how to fix it.

Slack, email and Mattermost show each part as a table. The other channels get the same as
a list. So does any service that accepts messages for Slack but no tables.

Findings link to the page where you can read more: the advisory, the release, the
end-of-life page, or for a failed check the page to look at by hand.

Channels at the top level get the findings of all [projects](configuration.md#projects).
Channels inside a project only get the findings of that project.

## The report as a file

Email, Discord, Telegram and Slack can also get the full report as a Markdown file:

```yaml
notifications:
  - type: discord
    webhook_url: ${DISCORD_WEBHOOK_URL}
    attach_report: true
```

- It comes with a message about new findings, never alone, and shows everything the last
  scan found, not just the news. `min_severity` and `events` do not shorten it.
- A channel for some `projects` or `components`, or inside a project, gets a report about
  only those.
- [Slack](#slack) needs two more settings. Teams, Mattermost and Google Chat take no files
  from webhooks.
- If only the file fails, Ronda says so and does not repeat the message.

## Try a channel

Keep secrets out of the file with `${NAME}`, then try a channel:

```bash
ronda test-notify slack
```

## Options for every channel

| Key | Default | Meaning |
| --- | --- | --- |
| `type` | required | `slack`, `teams`, `discord`, `telegram`, `email`, `mattermost`, `google_chat`, `desktop` or `webhook` |
| `name` | the type | Must be unique within its project. Renaming a channel sends current findings again |
| `enabled` | `true` | `false` keeps the channel silent |
| `min_severity` | everything; `desktop`: `high` | Lowest severity for vulnerabilities and security updates |
| `events` | all; `desktop`: `vulnerability`, `unpatched` and `security_update` | Kinds of findings to send, see below |
| `components` | all | Names of the components this channel is about; `project/name` for one project |
| `projects` | all | Names of the projects this channel is about. Only at the top level |

| Event | Sent when |
| --- | --- |
| `vulnerability` | A vulnerability affects your version, or a known one is now being exploited |
| `unpatched` | A vulnerability certainly affects your version and no version fixes it, and later, when the patch is released. Included in `vulnerability` |
| `security_update` | A version that fixes known vulnerabilities is available |
| `major`, `minor`, `patch` | A release of that level appeared. `settings.updates` applies first |
| `eol` | End of life is near or has passed |
| `scan_error` | A source failed, so the check was incomplete |

`min_severity` does not affect ordinary updates; leave those out with `events`.
This sends urgent matters to one channel and everything else to another:

```yaml
notifications:
  - type: slack
    name: security
    webhook_url: ${SLACK_SECURITY_URL}
    min_severity: high
    events: [vulnerability, security_update]

  - type: slack
    name: platform-team
    webhook_url: ${SLACK_PLATFORM_URL}
    events: [major, minor, eol, scan_error]
    components: [redis]
```

### Vulnerabilities without a patch

These come first in every message and are never left out of a long one. It
says if the maintainers of the project have confirmed the problem. When a fixed version
appears, every channel that heard about the problem hears about the patch.

To send them to their own channel:

```yaml
notifications:
  - type: slack
    name: on-call
    webhook_url: ${SLACK_ONCALL_URL}
    min_severity: high
    events: [unpatched]
```

## Desktop

Optional, and off unless you add it: a notification on your own computer. Click it to open the full report as Markdown.

```yaml
notifications:
  - type: desktop
    quiet_hours: 24      # optional, this is the default
```

```bash
ronda test-notify desktop
```

It is made to leave you alone, even if Ronda scans every hour:

- At most one notification in 24 hours. What is found in between is added to the next one.
- Only new critical or exploited vulnerabilities do not wait.
- Each finding is sent once, and only if it is rated high or worse. New versions are in
  the report, but do not pop up; add them with `events`.
- No sound.

To keep Ronda running in the background while you are logged in:

```bash
ronda autostart
```

`ronda autostart --off` ends that. Programs started at login do not know the variables
of your shell, so keep them in a `.env` file next to `ronda.yaml`.

The report is `report.md` next to the state file, `.ronda/report.md` by default. It opens
in the program your computer uses for `.md` files and always shows the latest scan that
sent a notification.

| System | Good to know |
| --- | --- |
| macOS | Run `ronda test-notify desktop` and choose **Allow** when macOS asks; until then nothing is shown, and Ronda says so. You can change it in System Settings → Notifications → Ronda. Ronda puts a small app into `~/Library/Application Support/Ronda` |
| Linux | Needs `notify-send` 0.8 or newer for the click. Older versions show the path of the report |
| Windows | Windows 10 or newer |

This needs Ronda installed on the computer itself; a container cannot reach your desktop.

## Slack

[Create an app](https://api.slack.com/apps), enable *Incoming Webhooks* and add
one to a channel.

```yaml
notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
```

To also get [the report as a file](#the-report-as-a-file), Slack wants a bot token, because
its webhooks take no files:

1. In the same app, open *OAuth & Permissions*, add the bot scope `files:write`, and install
   the app again. Copy the *Bot User OAuth Token*.
2. In Slack, write `/invite @your-app` in the channel. The channel ID is at the bottom of the
   channel's details.

```yaml
notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
    attach_report: true
    bot_token: ${SLACK_BOT_TOKEN}
    channel_id: C0123456789
```

## Microsoft Teams

In the channel menu choose *Workflows*, then the template that posts to a channel
when a webhook request is received. Copy the URL. The older "Incoming Webhook"
connector is not supported.

```yaml
notifications:
  - type: teams
    webhook_url: ${TEAMS_WEBHOOK_URL}
```

## Discord

*Channel settings → Integrations → Webhooks → New Webhook*.

```yaml
notifications:
  - type: discord
    webhook_url: ${DISCORD_WEBHOOK_URL}
```

## Telegram

Create a bot with [@BotFather](https://t.me/BotFather) and add it to the chat. To
find the chat id, write a message in the chat and open
`https://api.telegram.org/bot<TOKEN>/getUpdates`. Group ids are negative.

```yaml
notifications:
  - type: telegram
    bot_token: ${TELEGRAM_BOT_TOKEN}
    chat_id: "-1001234567890"
    thread_id: 42        # optional, topic in a forum group
```

## Email

```yaml
notifications:
  - type: email
    smtp_host: smtp.example.com
    smtp_port: 587          # optional; 587 starttls, 465 tls, 25 none
    encryption: starttls    # starttls (default), tls or none
    username: ${SMTP_USERNAME}
    password: ${SMTP_PASSWORD}
    from: Ronda <ronda@example.com>
    to: [ops@example.com, security@example.com]
```

`smtp_port` is a number and cannot come from an environment variable. Leave out
`username` and `password` for a relay without login.

## Mattermost and Google Chat

```yaml
notifications:
  - type: mattermost
    webhook_url: ${MATTERMOST_WEBHOOK_URL}
  - type: google_chat
    webhook_url: ${GOOGLE_CHAT_WEBHOOK_URL}
```

## Webhook

Optional. Sends JSON to any HTTP address, for systems without their own channel type or
to automate what happens next. [Automation](automation.md) shows how to let an AI triage
the findings and create tasks.

```yaml
notifications:
  - type: webhook
    url: https://automation.example.com/ronda
    headers:
      Authorization: Bearer ${AUTOMATION_TOKEN}
    secret: ${WEBHOOK_SECRET}
```

```json
{
  "event": "findings",
  "ronda_version": "0.1.0",
  "generated_at": "2026-12-17T08:00:00Z",
  "title": "Ronda: 1 critical vulnerability, 1 upgrade to do in next",
  "actions": [
    {
      "kind": "upgrade",
      "title": "Upgrade next 14.2.0 → 15.5.29",
      "changes": [{ "name": "next", "from": "14.2.0", "to": "15.5.29" }],
      "level": "major",
      "fixes": [{ "component": "next", "id": "CVE-2025-29927", "severity": "critical" }],
      "known_exploited": false,
      "notes": ["Support for 14 ended on 2025-10-26"]
    }
  ],
  "findings": [
    {
      "fingerprint": "next|vulnerability|CVE-2025-29927",
      "component": "next",
      "current_version": "14.2.0",
      "kind": "vulnerability",
      "severity": "critical",
      "title": "CVE-2025-29927: Authorization Bypass in Next.js Middleware",
      "detail": "CVSS 9.1, EPSS 99%, fixed in 14.2.25",
      "url": "https://osv.dev/vulnerability/GHSA-f82v-jwr5-mffw",
      "vulnerability": {
        "id": "CVE-2025-29927",
        "aliases": ["GHSA-f82v-jwr5-mffw"],
        "summary": "Authorization Bypass in Next.js Middleware",
        "severity": "critical",
        "cvss_score": 9.1,
        "confidence": "confirmed",
        "fixed_in": "14.2.25",
        "known_exploited": false,
        "epss": 0.99225,
        "url": "https://osv.dev/vulnerability/GHSA-f82v-jwr5-mffw",
        "sources": ["osv"],
        "confirmed_by_maintainers": true,
        "published": "2025-03-21T15:20:12Z"
      }
    }
  ]
}
```

Findings of a project also have `project`, e.g. `"project": "shop"`. Updates have
`version`. Actions in a repository also have `files`, and `command` if one command does it.
If there is something to do about the findings, `actions` lists it in the same
form as `ronda scan --format json`.

`event` is `test` for `ronda test-notify`. With `secret` set, the header
`X-Ronda-Signature-256` contains `sha256=` and the hex HMAC-SHA256 of the raw
body. Answer with a 2xx status; 429 and 5xx are retried, so the same body can
arrive more than once.
