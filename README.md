<p align="center">
  <a href="https://github.com/indev-id/ronda"><img src="assets/brand/banner.png" alt="Ronda by Indev. Watches the open-source software you run. Tells you what to fix first. From Developer to Developer." width="100%"></a>
</p>

# Ronda

Hey, developer. Quick question: which of your dependencies has a security hole right
now? If the honest answer is "let me get back to you", Ronda is for you.

Point it at a project. It reads your lock files, Dockerfiles and Compose files, looks
everything up in public vulnerability databases, and hands you a short to-do list
instead of a wall of CVEs:

```text
$ ronda check .

━━ Do this next (3) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  1. Upgrade postgres 16.2 → 16.16  minor
     fixes 36 high, 14 medium, 4 low
     in compose.yaml

  2. Upgrade axios 1.6.0 → 1.20.0  minor
     fixes 13 high, 17 medium, 1 low
     $ npm install axios@1.20.0

  3. Upgrade express 4.18.2 → 4.22.3  minor
     fixes 4 high, 4 medium, 6 low in body-parser, path-to-regexp, qs and 3 more
     $ npm install express@4.22.3
```

Three steps, 99 fewer things to worry about. Then go get a coffee.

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

You hear about each finding once per channel. Not every morning, forever. Slack,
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

## What it tells you

- **Security issues**, worst first, and whether attackers already use them.
- **The fix**: the smallest upgrade that gets you out of trouble.
- **Who to blame**: if the bad package came in through another one, Ronda says which.
- **New versions**, major and minor.
- **End of life**: what stops getting fixes, and when.

Every finding has a link, so you can check it yourself instead of taking our word.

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
