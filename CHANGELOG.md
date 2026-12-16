# Changelog

Ronda is at 0.x: it works, but commands and configuration can still change between
minor versions. Changes that need your attention are listed first.

## Unreleased

- **Private packages stay private**: packages from your own registry are recognised and
  never looked up. Name others with `settings.private_packages`.
- **Recommended versions are checked too**: a version with a new vulnerability is skipped
  if there is a better one, otherwise the advice warns you.
- Warns that versions built by a Linux distribution may already contain the fix
- Programs and images come with a signed proof of where they were built

## 0.1.0

The first public version.

- **Find what hits you**: CVEs from OSV, project advisories, NVD and CISA's list of
  exploited vulnerabilities, worst first
- **Know what to do**: one upgrade that fixes the most, with the command to run
- **No patch yet?** An alert now, and another when the patch is out
- **See it coming**: new versions and end-of-life dates
- **Reads your projects**: JavaScript, Python, JVM, Rust, Go, PHP, Ruby, .NET, Swift,
  Dockerfiles and Compose files
- **Tells you where you are**: Slack, Teams, Discord, Telegram, email, webhook, your
  desktop and more
- **Runs anywhere**: one program for Linux, macOS and Windows, or a Docker image

Known limit: opening the report by clicking a desktop notification has not been tried on
a Windows PC yet. [Tell us](https://github.com/indev-id/ronda/issues) how it goes.
