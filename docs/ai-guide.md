# Configuring Ronda with an AI assistant

This page is written for AI assistants that create or edit `ronda.yaml`, and for
people who want to point one at it. Ronda itself does not use AI.

Prompt to start with:

> Read docs/ai-guide.md and docs/configuration.md. Find out which databases,
> servers, runtimes and frameworks this project uses and in which versions, then
> write ronda.yaml and validate it.

## Repositories first

If the software is in a git repository or a local folder, do not copy versions by
hand. Run `ronda add FOLDER` or `ronda add URL` (with `--token-env NAME` if it is
private), or write:

```yaml
repositories:
  - path: ../backend
  - url: https://github.com/example/website
    token: ${WEBSITE_TOKEN}
```

Then run `ronda scan` and look at the lines that start with "not checked". Ask the
user for those versions and add them to `stack`. The procedure below is for
software that no repository mentions.

If the repository has files that are only for developers, such as
`docker-compose.local.yml`, ask the user and list them under `local_only`. If the software
also runs on Windows or macOS, set `runs_on`.

## Acting on the findings

`ronda todo --all` lists the steps, `ronda scan --format json` has the same in
`actions` and `changes`. Show the user the commands before running them, start with
those that are not `major`, run the tests of the project, and finish with
`ronda todo` to confirm what is fixed. For vulnerabilities under "No patch yet", read the
advisory and suggest a workaround or a replacement; do not invent a fixed version. Do not add overrides without asking.

## Procedure

1. **Find components and exact versions.** Good places: `docker-compose.yml`,
   `Dockerfile`, Helm values, Terraform, CI files, `.nvmrc`, `.tool-versions`,
   `go.mod` and lock files. Take versions from lock files, not from ranges such as
   `^4.18.0` in manifests.
2. **Do not guess versions.** If a version is missing or is a moving tag like
   `latest`, `lts` or `16`, ask. Suggest a command that reveals it, e.g.
   `redis-server --version` or `docker exec db postgres --version`.
3. **Choose the source** with the table below.
4. **Write the file**, quoting every version. If the software belongs to several
   products, teams or environments, use `projects`; for a single one use `stack`.
5. **Run** `ronda validate --allow-missing-env` and fix what it reports.
6. **Run** `ronda scan` and read the notes. "Was not found among the published
   versions" means a wrong version or source. "Only partly checked" means `cpe` and
   `eol` are missing; look them up.

## Choosing the source

| Component | Write |
| --- | --- |
| Server, database, runtime or tool | `repo: owner/name` |
| Same, deployed as an image whose tag should be tracked | `package: docker:name` with the full tag as version |
| Library or framework | `package: registry:name` |
| Project on GitLab, Codeberg or another git host | `repo: https://host/path` |

Add direct dependencies that matter, not whole lock files.

`ronda catalog` lists repositories whose `cpe`, `eol` and `osv` values are built
in; do not repeat those. For other servers look up the `cpe`, because without it
only OSV and the project's own advisories are checked. Leave an option out rather
than inventing a value: an invented `cpe` finds nothing and looks like good news.

## Rules

- `version: 1` at the top is the file format, not a product version.
- Versions are quoted strings: `version: "16.2"`.
- Exactly one of `repo` and `package` per entry.
- Names are unique within a project. Two entries for the same product need different `name`s.
- Unknown keys are errors.
- Secrets are written as `${NAME}`, never as values. Tell the user which variables
  to set, and do not ask for the values.
- `GITHUB_TOKEN` is optional but recommended when the stack has GitHub repositories.
  No other key is needed or supported.
- Do not add `ignore` entries on your own; that is the user's decision.
- `updates`, `events` and `components` are lists.

## Complete example

```yaml
version: 1

settings:
  schedule: "0 8 * * 1-5"
  timezone: Asia/Jakarta
  updates: [major, minor]

stack:
  # Two versions of the same product need names.
  - name: postgres-main
    repo: postgres/postgres
    version: "16.2"
  - name: postgres-legacy
    repo: postgres/postgres
    version: "13.14"
    updates: [major]

  - package: docker:nginx
    version: "1.25.3-alpine"

  - repo: nodejs/node
    version: "20.11.0"

  - package: npm:next
    version: "14.1.0"

  # Not in the catalog, so the identifiers are given here.
  - repo: apache/airflow
    version: "2.8.0"
    cpe: apache:airflow
    eol: apache-airflow
    osv: pypi:apache-airflow

notifications:
  - type: slack
    name: security
    webhook_url: ${SLACK_WEBHOOK_URL}
    min_severity: high
    events: [vulnerability, security_update, eol]

  - type: email
    smtp_host: smtp.example.com
    username: ${SMTP_USERNAME}
    password: ${SMTP_PASSWORD}
    from: Ronda <ronda@example.com>
    to: [team@example.com]
```

For several projects start from [examples/projects.yaml](../examples/projects.yaml).
`projects` is a list of objects with `name`, `stack` and, optionally,
`notifications`, `updates`, `include_prereleases` and `min_severity`. All other
settings exist only at the top level.

## Error messages

| Message contains | Fix |
| --- | --- |
| `must be quoted` | Put the version in quotes |
| `contains no number` | Replace `latest` or similar with the real version |
| `unknown field` | Misspelled key, or a key at the wrong level |
| `environment variables are not set` | Set them, or use `--allow-missing-env` while editing |
| `was not found or is private` | Wrong address, or `token` is missing |
| `nothing was added` | The folder has no supported files; see docs/configuration.md |
| `used twice` | Add a unique `name` |
| `does not exist or is private` | Wrong repository, package or image name |
| `hourly request limit reached` | Recommend setting `GITHUB_TOKEN`; otherwise later scans fill the gap |

The machine-readable definition is in
[schema/ronda.schema.json](../schema/ronda.schema.json); `ronda schema` prints the
one that matches the installed version.
