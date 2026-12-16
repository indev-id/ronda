<p align="center">
  <a href="https://github.com/indev-id/ronda"><img src="assets/brand/banner.png" alt="Ronda by Indev. Watches the open-source software you run. Tells you what to fix first. From Developer to Developer." width="100%"></a>
</p>

# Ronda

Ronda watches the open-source software you run. You list what you use and which
version; Ronda tells you when there is

- a new **major or minor release**,
- a **security update**, and the smallest upgrade that gets you out of trouble,
- a **known vulnerability** in your version, and whether it is being exploited,
- an approaching or passed **end-of-life date**.

Every finding links to the page where you can check it.

It is a single binary (or a 20 MB container) configured with one YAML file. It
reads public databases directly. There is no account, no server and no AI model.

Point it at your repositories, by folder or by address, and it reads their lock
files, Dockerfiles and Compose files. Add what those do not mention by hand: your
database, proxy, cluster or anything else you want to keep an eye on.

```text
$ ronda check redis/redis@7.2.4

  ✗ redis 7.2.4  3 critical, 11 high, 4 medium
    https://github.com/redis/redis
    fix      → 7.2.14  patch upgrade, fixes 16 vulnerabilities
             https://github.com/redis/redis/releases/tag/7.2.14
    new      → 8.12.2  major  https://github.com/redis/redis/releases/tag/8.12.2
             → 7.4.12  minor  https://github.com/redis/redis/releases/tag/7.4.12
    support  7.2 until 2029-12-01  https://endoflife.date/redis

     CRITICAL  Lua Use-After-Free may lead to remote code execution
               CVE-2025-49844  CVSS 9.9, EPSS 81%, fixed in 7.2.11
               https://github.com/redis/redis/security/advisories/GHSA-4789-qfc9-5f9q
    …
```

## Install

**Linux and macOS**

```bash
curl -fsSL https://raw.githubusercontent.com/indev-id/ronda/main/install.sh | sh
```

This downloads the latest [release](https://github.com/indev-id/ronda/releases),
verifies its checksum and puts `ronda` into `~/.local/bin`. Run it again to update.
To choose a version or folder, or to read the [script](install.sh) first:

```bash
curl -fsSLO https://raw.githubusercontent.com/indev-id/ronda/main/install.sh
```

```bash
RONDA_VERSION=v0.1.0 RONDA_INSTALL_DIR=/usr/local/bin sh install.sh
```

**Windows**: download the program from the
[releases](https://github.com/indev-id/ronda/releases).

**Docker**

```bash
docker build -t ronda https://github.com/indev-id/ronda.git
```

```bash
docker run --rm ronda check redis/redis@7.2.4
```

**From source**, with [Rust](https://rustup.rs) 1.88 or newer:

```bash
cargo install --locked --git https://github.com/indev-id/ronda
```

## Watch your repositories

```bash
ronda add ../backend
```

```bash
ronda add https://github.com/owner/app
```

```bash
ronda scan
```

`ronda add` writes an entry to `ronda.yaml` and shows what it found. Ronda reads the
repository again at every scan, so there are no versions to maintain. For a private
repository, put a read-only token into an environment variable and name it:

```bash
ronda add git@gitlab.com:group/app.git --token-env APP_TOKEN
```

It understands npm, pnpm, Yarn, Bun, pip, Poetry, uv, PDM, Pipenv, Cargo, Go
modules, Maven, Gradle, Composer, Bundler, NuGet, Swift packages, Dockerfiles,
Compose files and version files such as `.nvmrc`. Dependencies of dependencies are
checked for vulnerabilities too. See
[Repositories](docs/configuration.md#repositories).

With Docker, mount the folder at the path that `ronda.yaml` contains.

## Know what to do

```bash
ronda todo
```

Instead of the whole report this prints what changed since the last time, and the
few steps that get rid of the security issues:

```text
Since 2026-12-09 08:00 UTC: 1 new, 3 fixed, 12 still open

  1. Update 2 indirect packages  minor
     fixes 1 critical, 2 high
     cross-spawn 7.0.6 → 7.1.2, engine.io 6.6.11 → 6.6.13
     $ pnpm update cross-spawn engine.io

  2. Upgrade mongodb 7.1.0 → 7.9.0  minor
     fixes 1 critical, 1 high, 1 medium
     $ pnpm update mongodb@7.9.0
```

If the vulnerable package is pulled in by another one, Ronda says by which, and for
npm packages it works out which upgrade really brings the fix. Ronda never runs
these commands itself. `ronda scan` and `ronda report` start with the same list. See
[Actions](docs/how-it-works.md#actions).

With Docker, add `-v ronda-data:/data` so that Ronda can remember the last scan.

## Save a report

```bash
ronda report
```

This scans and writes `ronda-report-DATE.md`: what changed since the last report and
what to do, then security issues with the most severe at the top, end of life and
upgrades. `--output FILE` chooses the file. With
Docker, print it and let your shell save it:

```bash
docker run --rm -v "$PWD/ronda.yaml:/etc/ronda/ronda.yaml:ro" ronda report --output - > report.md
```

## List software by hand

1. Create `ronda.yaml`:

   ```bash
   ronda init
   ```

2. List what you run. Always quote versions.

   ```yaml
   version: 1

   settings:
     schedule: "0 8 * * *"
     timezone: Asia/Jakarta

   stack:
     - repo: postgres/postgres        # GitHub repository
       version: "16.2"
     - package: docker:nginx          # container image
       version: "1.25.3-alpine"
     - package: npm:express           # registry package
       version: "4.18.2"

   notifications:
     - type: slack
       webhook_url: ${SLACK_WEBHOOK_URL}
   ```

3. Look at the result, then keep watching:

   ```bash
   ronda scan
   ```

   ```bash
   ronda watch
   ```

`ronda watch` scans on the schedule and sends each finding once per channel.

### Several projects

One file can hold any number of projects, each with its own stack, rules and
channels. Channels at the top level hear about all of them.

```yaml
projects:
  - name: shop
    stack:
      - repo: postgres/postgres
        version: "16.2"
    notifications:
      - type: slack
        webhook_url: ${SHOP_SLACK_WEBHOOK_URL}

  - name: blog
    stack:
      - package: docker:ghost
        version: "5.80.0"
```

`ronda scan --project shop` scans one of them. See
[Projects](docs/configuration.md#projects).

### Recommended: a GitHub token

Ronda works without any key. If you watch GitHub repositories, a token is still
worth the minute it takes: GitHub allows 60 requests per hour without one and
5,000 with one, and Ronda adds release dates and more reliable pre-release
detection. [Create a token](https://github.com/settings/personal-access-tokens/new)
without any extra permissions and set it as an environment variable:

```bash
export GITHUB_TOKEN=your-token
```

Without a token Ronda uses about one request per repository and remembers the
answers. If the limit is reached anyway, the report says what is missing and the
next scans fill it in.

## Commands

| Command | Purpose |
| --- | --- |
| `ronda init` | Create a starter configuration |
| `ronda add FOLDER\|URL` | Watch one of your repositories |
| `ronda todo` | Scan once and print only what changed and what to do next |
| `ronda report` | Scan once and save the full report as Markdown |
| `ronda scan` | Scan once and print a report (`--format text\|json\|markdown`) |
| `ronda scan --notify` | Scan once and send new findings; add `--dry-run` to preview |
| `ronda scan --project NAME` | Scan one project or repository |
| `ronda check SOURCE@VERSION…` | Check something without a configuration file; also takes a folder or URL |
| `ronda watch` | Keep running and notify on a schedule |
| `ronda validate` | Check the configuration without network access |
| `ronda test-notify [NAME]` | Send a test message |
| `ronda schema` | Print the JSON Schema of the configuration |
| `ronda catalog` | List projects Ronda knows in detail |

`ronda scan --fail-on high` makes a CI job fail. Exit codes: `0` finished, `1`
`--fail-on` matched, `2` the command failed, `3` finished but a source or a
notification failed.

## Documentation

- [Configuration](docs/configuration.md): every option
- [Notifications](docs/notifications.md): Slack, Teams, Discord, Telegram, email, Mattermost, Google Chat, webhooks
- [Deployment](docs/deployment.md): Docker Compose, systemd, Kubernetes, CI
- [How it works](docs/how-it-works.md): sources, matching and known limits
- [Configuring Ronda with an AI assistant](docs/ai-guide.md)
- [Development](docs/development.md)

## Made by Indev

<a href="https://indev.id/en"><img src="assets/brand/indev-mark.svg" alt="Indev" width="40"></a>

Ronda is made by [Indev](https://indev.id/en), a digital product studio in
Indonesia. From Developer to Developer.
