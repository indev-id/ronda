# Ronda

**Watches the open-source software you run. Tells you what to fix first.**

Ronda finds the CVEs that hit your projects, how bad they are and which upgrade fixes
them. It also tells you about new versions and end-of-life dates, in Slack, Teams,
Discord, Telegram, email and more.

## Try it

```bash
docker run --rm -v "$PWD:/app:ro" indevid/ronda check /app
```

No account, no config, no API key. Your folder is read-only.

One package is enough, too:

```bash
docker run --rm indevid/ronda check npm:next@14.2.0
```

## Keep watching

Write a `ronda.yaml`:

```yaml
version: 1
settings:
  schedule: "0 8 * * *"
stack:
  - package: docker:nginx
    version: "1.25.3-alpine"
notifications:
  - type: slack
    webhook_url: ${SLACK_WEBHOOK_URL}
```

Put `SLACK_WEBHOOK_URL=…` into `.env`, then start it:

```bash
docker run -d --name ronda --restart unless-stopped --env-file .env -v "$PWD/ronda.yaml:/etc/ronda/ronda.yaml:ro" -v ronda-data:/data indevid/ronda
```

Keep the `/data` volume. Without it, everything is sent again.

## About the image

| | |
| --- | --- |
| Tags | `0.4.0` (exact), `0.4` (with fixes), `latest` |
| Platforms | `linux/amd64`, `linux/arm64` |
| Size | About 22 MB |
| Memory | 128 MB is enough |
| Security | No shell, runs as user 65532, opens no port |

Ronda is at 0.x: commands and configuration can still change.

## Links

[Source and documentation](https://github.com/indev-id/ronda) ·
[Configuration](https://github.com/indev-id/ronda/blob/main/docs/configuration.md) ·
[Docker Compose and Kubernetes](https://github.com/indev-id/ronda/blob/main/docs/deployment.md) ·
[Report a problem](https://github.com/indev-id/ronda/issues)

Free software under the GPL-3.0-or-later. Made by [Indev](https://indev.id/en), from
Developer to Developer.
