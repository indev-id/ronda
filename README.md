<p align="center">
  <a href="https://github.com/indev-id/ronda"><img src="assets/brand/banner.png" alt="Ronda by Indev. Watches the open-source software you run. Tells you what to fix first. From Developer to Developer." width="100%"></a>
</p>

# Ronda

**AI writes your code faster than ever. It helps people break into it faster, too.**

Hey, developer. This isn't a movie plot any more. In 2025 a state-sponsored group
pointed an AI agent at about thirty organizations and let it do
[80 to 90% of the work](https://www.anthropic.com/news/disrupting-AI-espionage),
including writing the exploits. And the median time from "vulnerability published" to
"on the official list of exploited ones"
[fell from 8.5 days to 5](https://www.infosecurity-magazine.com/news/exploitation-accelerates-in-2025/).

So "we'll update dependencies next quarter" is not much of a plan. You want to know
early: which hole, how bad, and which upgrade closes it. That's all Ronda does.

<p align="center">
  <img src="assets/terminal.png" alt="Terminal: ronda check npm:next@14.2.0 npm:ip@2.0.1. Do this next: upgrade next 14.2.0 to 15.5.29, a major upgrade that fixes 4 critical, 13 high, 17 medium and 4 low vulnerabilities. No patch yet: ip 2.0.1, CVE-2024-29415, high, CVSS 8.1. Security issues: CVE-2025-29927, critical, authorization bypass in Next.js middleware, CVSS 9.1, EPSS 99%, and CVE-2026-75604, critical, unauthenticated remote code execution on windows-hosted servers." width="768">
</p>

<p align="center"><sub>A real scan, shortened to fit.</sub></p>

Ronda reads your lock files, Dockerfiles and Compose files, looks everything up in
public vulnerability databases, and tells you:

- **Which CVEs hit you**, worst first, and whether attackers already use them.
- **The upgrade that fixes them**, even when it is a major one, and any smaller step
  you can take today.
- **What has no patch yet.** You get an alert right away, and another one the moment
  the patch is out.
- **Who pulled it in**, when the bad package came through another one.
- **What's coming**: new major and minor versions, and end-of-life dates.

Every finding has a link, so you can check it yourself instead of taking our word.

In Indonesia, *ronda* is the neighbourhood night watch: people take turns walking the
block so everybody else can sleep. Same job here, just with more lock files.

## Try it in one minute

Got Docker? Build it once:

```bash
docker build -t ronda https://github.com/indev-id/ronda.git
```

Then go to any project of yours and let Ronda have a look:

```bash
docker run --rm -v "$PWD:/app:ro" ronda check /app
```

That's it. No account, no config, no API key. Your folder is mounted read-only, so
Ronda can look but not touch.

## Install it properly

**Linux and macOS**

```bash
curl -fsSL https://raw.githubusercontent.com/indev-id/ronda/main/install.sh | sh
```

> [!NOTE]
> This one needs our first release, which isn't out yet. Until then, use Docker above
> or build from source below.

It checks the download's checksum and puts `ronda` into `~/.local/bin`, no `sudo`
needed. Run it again whenever you want to update. Don't like piping strangers into
your shell? Good instinct. [Read the script](install.sh) first.

**From source**, if you have [Rust](https://rustup.rs) 1.88 or newer:

```bash
cargo install --locked --git https://github.com/indev-id/ronda
```

**Windows**: build from source for now. A ready-made program comes with the first
[release](https://github.com/indev-id/ronda/releases).

## Set it up in three steps

**1. Tell Ronda what to watch.** A folder or a git address, both work:

```bash
ronda add ../backend
```

```bash
ronda add https://github.com/owner/app
```

This writes a small `ronda.yaml`. Ronda reads the project again on every scan, so you
never have to keep a list of versions up to date.

**2. Ask what to do.**

```bash
ronda todo
```

You get what changed since last time and what to fix first, with the commands to copy.
Ronda never runs them for you. It's your code, you drive.

**3. Let it walk the rounds.** Add a channel to `ronda.yaml`:

```yaml
settings:
  schedule: "0 8 * * *"      # every day at 08:00
  timezone: Asia/Jakarta

notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
```

Set `SLACK_WEBHOOK_URL` in your environment, check that the message arrives, and leave
Ronda running:

```bash
ronda test-notify
```

```bash
ronda watch
```

You hear about each finding once per channel. Not every morning, forever. Want the
unpatched ones to wake somebody up? Give them their own channel with
`events: [unpatched]`. Slack,
Teams, Discord, Telegram, email, Mattermost, Google Chat and plain webhooks all work;
see [Notifications](docs/notifications.md). To run it on a server, see
[Deployment](docs/deployment.md).

## Give it a GitHub token (optional, but do it)

Ronda works without one. But GitHub allows only 60 requests per hour to strangers and
5,000 to people with a token, and a token also gets you release dates.

[Create one](https://github.com/settings/personal-access-tokens/new), leave every
permission off, and set it:

```bash
export GITHUB_TOKEN=your-token
```

## "Isn't that just Dependabot?"

Fair question. Dependabot is good, and if your code is on GitHub you should turn it
on. It does one thing Ronda doesn't: it opens the pull request for you. Here is where
they differ:

| | Dependabot | Ronda |
| --- | --- | --- |
| Fixing | Opens a pull request | Gives you the command, you run it |
| Where your code lives | Part of GitHub | Any git address or a plain folder |
| Software outside your repositories | No | Yes: databases, proxies, anything you list |
| Docker images | Suggests newer tags | Newer tags, plus CVEs of the product inside |
| Where CVEs come from | Advisories reviewed by GitHub | OSV, the projects' own advisories, NVD and CISA's list of exploited ones |
| No patch yet | No pull request, there is nothing to upgrade to | Its own alert, and another when the patch is out |
| End of life | Not in its documentation | Yes, with dates |
| Where you hear about it | GitHub, email, command line | Slack, Teams, Discord, Telegram, email, webhooks and more |
| What you get | An alert per vulnerability | One short list: this upgrade fixes these 38 |

Our honest advice: use both. Let Dependabot open the small pull requests, and let
Ronda tell you what's on fire across everything you run.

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

The best upgrade advice is for JavaScript, where Ronda works out which upgrade really
brings the fix. The details are in
[Repositories](docs/configuration.md#repositories) and
[How it works](docs/how-it-works.md).

## Good to know

**Private repository?** Put a read-only token into an environment variable and tell
Ronda its name, not the token:

```bash
ronda add git@gitlab.com:group/app.git --token-env APP_TOKEN
```

**Something that isn't in a repository?** That database somebody installed by hand in
2021, for example. Add it to `ronda.yaml`, and quote the version:

```yaml
stack:
  - repo: postgres/postgres        # GitHub repository
    version: "16.2"
  - package: docker:nginx          # container image
    version: "1.25.3-alpine"
```

**More than one project or team?** One file can hold them all, each with its own
channels:

```yaml
repositories:
  - path: ../shop
    project: shop

projects:
  - name: shop
    notifications:
      - type: slack
        webhook_url: ${SHOP_SLACK_WEBHOOK_URL}

  - name: blog
    stack:
      - package: docker:ghost
        version: "5.80.0"
```

**Your boss wants a report?** `ronda report` writes one as Markdown. You're welcome.

**Want CI to complain?** `ronda scan --fail-on high` fails the job.

**Prefer an AI assistant to write the config?** Point it at
[this guide](docs/ai-guide.md). Ronda itself has no AI in it, just databases and
version numbers.

## All commands

| Command | What it does |
| --- | --- |
| `ronda check .` | Look at a folder, an address or `SOURCE@VERSION`, no config needed |
| `ronda add FOLDER\|URL` | Watch one of your repositories |
| `ronda todo` | Show what changed and what to do next |
| `ronda scan` | Show everything (`--format text\|json\|markdown`, `--project NAME`) |
| `ronda scan --notify` | Scan once and send new findings; add `--dry-run` to preview |
| `ronda report` | Save the full report as Markdown |
| `ronda watch` | Keep running and notify on a schedule |
| `ronda test-notify [NAME]` | Send a test message |
| `ronda init` | Create a starter `ronda.yaml` |
| `ronda validate` | Check `ronda.yaml` without using the network |
| `ronda catalog` | List projects Ronda knows in detail |
| `ronda schema` | Print the JSON Schema of `ronda.yaml` |

Exit codes: `0` finished, `1` `--fail-on` matched, `2` the command failed, `3` finished,
but a source or a notification failed.

## Read more

- [Configuration](docs/configuration.md): every option
- [Notifications](docs/notifications.md): every channel, with setup
- [Deployment](docs/deployment.md): Docker Compose, systemd, Kubernetes, CI
- [How it works](docs/how-it-works.md): where the data comes from, and what Ronda can't see
- [Development](docs/development.md): build it, test it, break it

Found a bug, or a version Ronda got wrong?
[Tell us](https://github.com/indev-id/ronda/issues). We'd rather know.

## Made by Indev

<a href="https://indev.id/en"><img src="assets/brand/indev-mark.svg" alt="Indev" width="40"></a>

Ronda is made by [Indev](https://indev.id/en), a digital product studio in Indonesia.
From Developer to Developer.
