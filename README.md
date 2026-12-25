<p align="center">
  <a href="https://github.com/indev-id/ronda"><img src="assets/brand/banner.png" alt="Ronda by Indev. Watches the open-source software you run. Tells you what to fix first. From Developer to Developer." width="100%"></a>
</p>

# Ronda

<p>
  <a href="https://github.com/indev-id/ronda/actions/workflows/ci.yml"><img src="https://github.com/indev-id/ronda/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/indev-id/ronda/releases"><img src="https://img.shields.io/github/v/release/indev-id/ronda?label=release" alt="Release"></a>
  <a href="https://hub.docker.com/r/indevid/ronda"><img src="https://img.shields.io/docker/pulls/indevid/ronda?label=docker%20pulls" alt="Docker pulls"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue" alt="License: GPL-3.0-or-later"></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/contributions-welcome-brightgreen" alt="Contributions welcome"></a>
</p>

**AI writes your code faster than ever. It helps people break into it faster, too.**

In one 2025 attack, AI did [80 to 90% of the work](https://www.anthropic.com/news/disrupting-AI-espionage).
And new holes get exploited [sooner than before](https://www.infosecurity-magazine.com/news/exploitation-accelerates-in-2025/).
Ronda tells you early: which CVE hits you, how bad it is, and which upgrade fixes it.

<p align="center">
  <img src="assets/terminal.png" alt="Terminal: ronda check npm:next@14.2.0 npm:ip@2.0.1. Do this next: upgrade next 14.2.0 to 15.5.29, a major upgrade that fixes 4 critical, 13 high, 17 medium and 4 low vulnerabilities. No patch yet: ip 2.0.1, CVE-2024-29415, high, CVSS 8.1. Security issues: CVE-2025-29927, critical, authorization bypass in Next.js middleware, CVSS 9.1, EPSS 99%, and CVE-2026-75604, critical, unauthenticated remote code execution on windows-hosted servers." width="768">
</p>

<p align="center"><sub>A real scan, shortened to fit.</sub></p>

- **CVEs that hit you**, worst first, with links
- **The upgrade that fixes them**, even a major one
- **Upgrades that are checked too**: a new version with its own CVE is skipped, or you get a warning
- **No patch yet?** An alert now, and another when the patch is out
- **What's coming**: new versions and end-of-life dates

## Try it

```bash
docker run --rm -v "$PWD:/app:ro" indevid/ronda check /app
```

No account, no config, no API key. Your folder is read-only.

## What it needs

Not much. It's one program of about 10 MB, with nothing else to install.

| | |
| --- | --- |
| Memory | 128 MB is enough; about 5 MB while waiting for the next scan |
| CPU | Half a core is plenty |
| Disk | About 10 MB, or 22 MB as a Docker image |
| System | Linux, macOS or Windows; Intel or ARM |
| Network | Outgoing HTTPS only, no open ports, no database |

<sub>Measured on Linux (ARM) with a real project of about 1,140 dependencies: 17 seconds, 87 MB at peak.</sub>

## Install

Linux and macOS ([read the script](install.sh)):

```bash
curl -fsSL https://raw.githubusercontent.com/indev-id/ronda/main/install.sh | sh
```

Windows: download it from [Releases](https://github.com/indev-id/ronda/releases).

With Docker: [indevid/ronda](https://hub.docker.com/r/indevid/ronda).

With [Rust](https://rustup.rs) 1.88 or newer:

```bash
cargo install --locked --git https://github.com/indev-id/ronda
```

Ronda is at 0.x: it works, but commands and configuration can still
[change](CHANGELOG.md).

## Set it up

**1. Watch a project**, by folder or git address:

```bash
ronda add ../backend
```

**2. See what to fix first**, with commands to copy:

```bash
ronda todo
```

<details>
<summary><b>Private repositories</b>, or your whole organization</summary>

<br>

Give Ronda a token that can only read. On GitHub, create a
[fine-grained token](https://github.com/settings/personal-access-tokens/new) with
*Contents: read-only* and put it into a `.env` file next to `ronda.yaml`:

```bash
GITHUB_TOKEN=your-token
```

Then add one repository, or all of them at once:

```yaml
repositories:
  - url: https://github.com/your-company/backend    # one repository

  - group: https://github.com/your-company          # all of them, also new ones
    skip: [playground]

  - group: https://gitlab.com/your-group            # GitLab, including subgroups
    token: ${GITLAB_TOKEN}
```

The token is only sent to the host of the repository. Keep `.env` out of git.
[Tokens for every host](docs/configuration.md#private-repositories)

</details>

**3. Get notified.** Add a channel to `ronda.yaml`:

```yaml
settings:
  schedule: "0 8 * * *"      # every day at 08:00
  timezone: Asia/Jakarta

notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
```

```bash
ronda watch
```

Or let it start when you log in, with `ronda autostart`.

Want the full report as a Markdown file with the message? Set
[`attach_report: true`](docs/notifications.md#the-report-as-a-file) for email, Discord,
Telegram or Slack.

<details>
<summary><b>Optional:</b> notifications on your own computer</summary>

<br>

Don't want to set up a chat? Use `- type: desktop` as a channel, on macOS, Windows or
Linux. Click the notification to open the full report. It won't nag: at most one a day,
unless something critical comes up.

If you happen to use it on a Mac, run `ronda test-notify` once and choose **Allow** when
macOS asks. Missed it? It's in **System Settings → Notifications → Ronda**.

</details>

**Tip:** set `GITHUB_TOKEN` to a [token without permissions](https://github.com/settings/personal-access-tokens/new).
It's optional, but GitHub then allows 5,000 requests an hour instead of 60. The token for
private repositories does that too.

## Where it can notify you

<img src="assets/channels/slack.svg" alt="" width="18" height="18" align="texttop"> Slack &nbsp;
<img src="assets/channels/teams.svg" alt="" width="18" height="18" align="texttop"> Teams &nbsp;
<img src="assets/channels/discord.svg" alt="" width="18" height="18" align="texttop"> Discord &nbsp;
<img src="assets/channels/telegram.svg" alt="" width="18" height="18" align="texttop"> Telegram &nbsp;
<img src="assets/channels/email.svg" alt="" width="18" height="18" align="texttop"> Email &nbsp;
<img src="assets/channels/webhook.svg" alt="" width="18" height="18" align="texttop"> Webhook &nbsp;
and [more](docs/notifications.md)

**Want AI to pick it up from here?** Optional: send the findings to any HTTP address and
let your own automation sort them, create tasks or open a pull request.
[Here's how](docs/automation.md), with a script to start from.

## What leaves your computer

Only names and versions of public packages, and CVE numbers, to look them up. Never your
code, and there is no telemetry. Packages from your own registry are left out; add the rest with
`private_packages: ["@company/*"]`. [Details](docs/how-it-works.md#what-leaves-your-computer)

## "Isn't that just Dependabot?"

Fair question. Dependabot is good, and if your code is on GitHub you should turn it on.
It even does one thing Ronda doesn't: it opens the pull request for you. Here is where
they differ:

| | Dependabot | Ronda |
| --- | --- | --- |
| **Fixing** | Opens a pull request | Gives you the command, you run it |
| **What you get** | An alert per vulnerability | One short list: this upgrade fixes these 38 |
| **No patch yet** | No pull request, there is nothing to upgrade to | An alert now, and another when the patch is out |
| **Where CVEs come from** | Advisories reviewed by GitHub | OSV, the projects' own advisories, NVD and CISA's list of exploited ones |
| **Where your code lives** | Part of GitHub | Any git host, or a plain folder |
| **Outside your repositories** | No | Databases, proxies, anything you list |
| **Docker images** | Suggests newer tags | Newer tags, plus CVEs of the product inside |
| **End of life** | Not in its documentation | Yes, with dates |
| **Where you hear about it** | GitHub, email, command line | Slack, Teams, Discord, Telegram, email, your desktop and more |

Our honest advice: use both. Let Dependabot open the small pull requests, and let Ronda
tell you what's on fire across everything you run.

<sub>Based on [GitHub's documentation](https://docs.github.com/en/code-security/dependabot)
in December 2026. Something changed? [Tell us](https://github.com/indev-id/ronda/issues).</sub>

## What it can read

| | |
| --- | --- |
| JavaScript | npm, pnpm, Yarn, Bun |
| Python | pip, Poetry, uv, PDM, Pipenv |
| JVM | Maven, Gradle |
| Others | Cargo, Go modules, Composer, Bundler, NuGet, Swift packages |
| Infrastructure | Dockerfiles, Compose files, version files such as `.nvmrc` |

Something that isn't in a repository? List it in `ronda.yaml`:

```yaml
stack:
  - repo: postgres/postgres
    version: "16.2"
  - package: docker:nginx
    version: "1.25.3-alpine"
```

Private repositories and several projects in one file work too:
[Configuration](docs/configuration.md).

## Commands

| Command | What it does |
| --- | --- |
| `ronda check .` | Look at a folder, an address or `SOURCE@VERSION`, no config needed |
| `ronda add FOLDER\|URL` | Watch a repository, or a whole organization |
| `ronda todo` | What changed and what to do next |
| `ronda scan` | Everything; `--fail-on high` fails a CI job |
| `ronda report` | Full report as Markdown |
| `ronda watch` | Keep running and notify on a schedule |
| `ronda autostart` | Start `watch` when you log in |
| `ronda test-notify` | Send a test message |

The rest is in `ronda help`.

## Read more

[Configuration](docs/configuration.md) ·
[Notifications](docs/notifications.md) ·
[Automation](docs/automation.md) ·
[Deployment](docs/deployment.md) ·
[How it works](docs/how-it-works.md) ·
[Let an AI write your config](docs/ai-guide.md) ·
[Development](docs/development.md)

## Join in

Found a bug, or missing something? [Open an issue](https://github.com/indev-id/ronda/issues/new/choose).
Want to help? Start with [Contributing](CONTRIBUTING.md). Found a security problem?
[Report it privately](SECURITY.md).

Ronda is free software under the [GPL-3.0-or-later](LICENSE): use it, change it and share
it, also at work. If you pass on a changed version, share its source too.

## Made by Indev

<a href="https://indev.id/en"><img src="assets/brand/indev-mark.svg" alt="Indev" width="40"></a>

*Ronda* is Indonesian for the neighbourhood night watch. Made by
[Indev](https://indev.id/en), a digital product studio in Indonesia.
From Developer to Developer.
