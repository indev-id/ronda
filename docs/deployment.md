# Deployment

`ronda watch` needs outgoing HTTPS, read access to its configuration and a
writable place for its state file. It opens no port. Edits to the configuration
take effect at the next scan; an invalid edit is logged and ignored. New
environment variables need a restart.

Keep the state file. Without it every current finding is sent again. Saved answers
from GitHub and NVD are in the `cache` directory next to it, which can be deleted
at any time.

## Verify a download

From the release after 0.1.0, every program and the image on GitHub's registry have a
signed proof that they were built by this repository. Check it with the
[GitHub CLI](https://cli.github.com):

```bash
gh attestation verify ronda-x86_64-unknown-linux-musl.tar.gz --repo indev-id/ronda
```

## Docker Compose

The [docker-compose.yml](../docker-compose.yml) in this repository expects
`ronda.yaml` next to it and secrets in `.env`:

```text
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/…
# Optional, recommended
GITHUB_TOKEN=…
```

```bash
docker compose up -d
```

```bash
docker compose run --rm ronda scan
```

The container runs as user 65532 on a read-only filesystem; `/data` holds the
state and the findings of earlier scans. If you replace the named volume with a directory, make it writable for that
user. `ronda.yaml` must be readable for it as well.

To watch repositories by folder, mount them where `ronda.yaml` expects them, for
example `- ../backend:/repositories/backend:ro` with `path: /repositories/backend`.
Repositories with a `url` need no mount.

## systemd

`/etc/systemd/system/ronda.service`:

```ini
[Unit]
Description=Ronda
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/ronda watch
Environment=RONDA_CONFIG=/etc/ronda/ronda.yaml
Environment=RONDA_STATE_FILE=/var/lib/ronda/state.json
EnvironmentFile=-/etc/ronda/ronda.env
DynamicUser=yes
StateDirectory=ronda
Restart=on-failure
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

## Kubernetes

Run `ronda scan --notify` as a CronJob with the configuration in a ConfigMap at
`/etc/ronda/ronda.yaml`, secrets as environment variables and a persistent volume
at `/data`. Set `fsGroup: 65532` so the volume is writable. Use
`concurrencyPolicy: Forbid`: two processes must not share a state file.

## Cron

```text
0 8 * * * cd /etc/ronda && /usr/local/bin/ronda scan --notify >/dev/null
```

Exit code 3 means that a source or a channel failed while the rest worked.

## Continuous integration

Fail a pipeline when something you ship has a serious vulnerability:

```yaml
on:
  schedule: [{ cron: "0 6 * * *" }]
jobs:
  ronda:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ronda scan --fail-on high --format markdown --output "$GITHUB_STEP_SUMMARY"
        env:
          GITHUB_TOKEN: ${{ github.token }}
```

With `repositories: [{path: .}]` in `ronda.yaml` this checks the repository itself.

The step assumes that `ronda` is installed on the runner.
