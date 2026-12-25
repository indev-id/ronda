# Configuration

Ronda reads `ronda.yaml` from the current directory. Use `--config FILE` or the
`RONDA_CONFIG` environment variable for another location.

```yaml
version: 1          # format of this file, always 1
settings: {}        # optional, global behaviour
stack:              # the software to watch
  - repo: redis/redis
    version: "7.2.4"
projects: []        # more stacks, kept apart from each other
repositories: []    # your own repositories, read at every scan
notifications: []   # optional, where findings go
```

At least one of `stack`, `projects` and `repositories` is required. Unknown keys are
errors, so a typo never silently disables something. Check a file with
`ronda validate`.

## Stack

Every entry has a `version` and either a `repo` or a `package`.

```yaml
stack:
  - repo: nginx/nginx
    version: "1.25.3"

  - repo: https://gitlab.com/gitlab-org/gitlab-runner
    version: "16.9.0"

  - name: api-framework
    package: npm:@nestjs/core
    version: "10.3.0"
    updates: [major]
    ignore:
      - CVE-2024-00001
      - id: CVE-2024-00002
        reason: The affected module is not loaded
        until: 2027-01-31
```

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `repo` | string | | GitHub repository as `owner/name`, or the `https://` URL of a repository on any git host |
| `package` | string | | Registry package as `registry:name` |
| `version` | string | required | The version in use. A tag (`v1.2.3`, `REL_16_2`) works too |
| `name` | string | repository or package name | Display name; must be unique within its project |
| `updates` | list | `settings.updates` | Any of `major`, `minor`, `patch` |
| `include_prereleases` | boolean | `settings.include_prereleases` | Report alpha, beta and rc versions |
| `tag_prefix` | string | detected | Only use tags with this prefix, e.g. `server-v` |
| `cpe` | string or `false` | catalog | NVD product as `vendor:product` |
| `eol` | string or `false` | catalog | Product name on endoflife.date |
| `osv` | string or `false` | catalog, else the source itself | OSV package as `registry:name` |
| `ignore` | list | `[]` | Reviewed vulnerabilities that do not apply |

### Quote versions

YAML reads an unquoted `7.10` as the number 7.1. Ronda rejects unquoted decimals
instead of checking the wrong version.

### Registries

| Prefix | Example |
| --- | --- |
| `npm:` | `npm:@nestjs/core` |
| `pypi:` | `pypi:django` |
| `cargo:` | `cargo:tokio` |
| `go:` | `go:github.com/gin-gonic/gin` |
| `maven:` | `maven:org.apache.logging.log4j:log4j-core` |
| `gem:` | `gem:rails` |
| `composer:` | `composer:laravel/framework` |
| `nuget:` | `nuget:Newtonsoft.Json` |
| `docker:` | `docker:postgres`, `docker:grafana/grafana`, `docker:ghcr.io/org/app` |

Use `package` for libraries: registries have the most precise vulnerability data.
Use `repo` for servers, runtimes and tools.

Image tags are compared with tags of the same flavour and precision:
`16.2-alpine3.19` is followed by `17.0-alpine3.20`, not by `17` or `17.0`. Tags
without a number, such as `latest`, cannot be checked.

### cpe, eol and osv

These connect a component to the databases that do not know git repositories.
For projects listed by `ronda catalog` they are already set. For others:

- `cpe`: search the product on <https://nvd.nist.gov/products/cpe/search>. From
  `cpe:2.3:a:apache:airflow:…` take `apache:airflow`.
- `eol`: the last part of the product's URL on <https://endoflife.date>.
- `osv`: the package that represents a repository, e.g. `npm:next`.

```yaml
stack:
  - repo: apache/airflow
    version: "2.8.0"
    cpe: apache:airflow
    eol: apache-airflow
    osv: pypi:apache-airflow
```

Reports list repositories without these values as "only partly checked", because
vulnerabilities that only NVD knows are missed. Set any of them to `false` to turn
the lookup off; with `cpe: false` and `eol: false` the reminder goes away.

### Ignoring vulnerabilities

An entry is an identifier (CVE, GHSA or any alias), or an object with `id`,
`reason` and `until`. From the `until` date on the vulnerability is reported
again. Reports show how many vulnerabilities are ignored.

## Repositories

Ronda reads the package manager files of these repositories at every scan and
watches what they use. `ronda add FOLDER` and `ronda add URL` write the entries.

```yaml
repositories:
  - path: ../backend

  - name: website
    url: https://github.com/example/website
    branch: main

  - url: git@gitlab.com:example/billing.git
    token: ${BILLING_TOKEN}
    exclude: [examples, test/fixtures]
    ignore:
      - id: CVE-2024-00002
        reason: The affected module is not loaded
```

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `path` | string | | Folder, relative to the configuration file |
| `url` | string | | Address as used by `git clone`. Set one of `path`, `url` and `group` |
| `group` | string | | Address of a [whole organization](#a-whole-organization) instead of one repository |
| `skip` | list | `[]` | Repositories of the `group` to leave out, by name. `*` stands for anything |
| `name` | string | folder or repository name | Unique. Letters, digits, spaces, `.`, `_` and `-` |
| `branch` | string | default branch | Branch or tag to read |
| `token` | string | `settings.github_token` on github.com | Access token for a private repository |
| `provider` | `github`, `gitlab`, `gitea`, `bitbucket` | detected | Software of the git host. Set `github` for GitHub Enterprise Server |
| `project` | string | | Add the findings to this entry of `projects` |
| `dev_dependencies` | boolean | `false` | Also check packages for development and tests |
| `exclude` | list | `[]` | Files and folders to leave out |
| `local_only` | list | `[]` | Files and folders that only developers use, such as `docker-compose.local.yml`. What is in them is [less urgent](how-it-works.md#less-urgent) |
| `runs_on` | list of `linux`, `macos`, `windows` | `settings.runs_on` | Where the software runs. What only affects other systems is [less urgent](how-it-works.md#less-urgent) |
| `ignore` | list | `[]` | Reviewed vulnerabilities, as in [Ignoring vulnerabilities](#ignoring-vulnerabilities) |

A repository is reported like a project with its name: `ronda scan --project website`
scans it alone, and a channel can select it with `projects: [website]`. To give it
its own rules and channels, create a project and refer to it:

```yaml
projects:
  - name: shop
    min_severity: high
    notifications:
      - type: slack
        webhook_url: ${SHOP_SLACK_WEBHOOK_URL}

repositories:
  - path: ../shop-api
    project: shop
  - path: ../shop-web
    project: shop
```

### A whole organization

`group` watches every repository of a GitHub organization, a GitLab group, or an account.
The list is read again at every scan, so new repositories are included by themselves:

```yaml
repositories:
  - group: https://github.com/your-company
    skip: [playground, "demo-*"]

  - group: https://gitlab.com/your-company/backend
    token: ${GITLAB_TOKEN}
```

- Works with GitHub, GitLab including subgroups, Gitea, Forgejo and Codeberg, but not with
  Bitbucket.
- Forks, archived and empty repositories are left out. To watch a fork, add it with `url`.
- Each repository is reported as a project with its own name; in GitLab subgroups that is
  `subgroup-name`. To put all of them into one project, set `project`.
- The other options apply to every repository of the group. For different ones, also add the
  repository with `url`; the group then leaves it to that entry.
- If the list cannot be read, Ronda says so, and nothing counts as fixed.
- Private repositories need a token that can see them. Hosts do not say that a token sees
  only some of the repositories, so compare the names in `ronda scan` once.

### What is detected

| Ecosystem | Files |
| --- | --- |
| npm, pnpm, Yarn, Bun | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `package.json` |
| Python | `requirements*.txt`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `pyproject.toml` |
| Rust | `Cargo.lock` |
| Go | `go.mod` |
| Java, Kotlin | `pom.xml`, `gradle.lockfile`, `libs.versions.toml`, `build.gradle`, `build.gradle.kts` |
| PHP | `composer.lock` |
| Ruby | `Gemfile.lock` |
| .NET | `packages.lock.json`, project files, `Directory.Packages.props`, `packages.config` |
| Swift | `Package.resolved` |
| Containers | `Dockerfile`, `docker-compose*.yml`, `compose*.yml` |
| Runtimes | `.nvmrc`, `.node-version`, `.python-version`, `.ruby-version`, `.go-version`, `.terraform-version`, `.tool-versions`, `mise.toml` |

- Subfolders are included. `node_modules`, `vendor`, `dist`, `build`, `target` and
  similar folders are not.
- Only exact versions count. Ranges without a lock file, image tags such as
  `redis:7-alpine` and packages that are not public are listed as "not checked".
  Add them to a `stack` if you know the version.
- Direct dependencies get the full check. Dependencies of dependencies only appear
  when they have a known vulnerability.
- Not every format says which packages are for development. Those of Bundler, NuGet,
  Go and Swift are all checked.
- Nothing in the repository is executed or changed.

### Private repositories

Create a token that can only read, and keep it in an environment variable.

| Host | Token |
| --- | --- |
| GitHub | [Fine-grained token](https://github.com/settings/personal-access-tokens/new) for the repository with *Contents: read-only*. For a whole organization, choose it as *Resource owner* and *All repositories*. `GITHUB_TOKEN` is used if `token` is not set |
| GitLab | Project, group or personal access token with the scope `read_api` |
| Gitea, Forgejo, Codeberg | Access token with read access to *repository* |
| Bitbucket Cloud | Repository access token with *Repositories: Read* |

Self-managed GitLab, Gitea and Forgejo are recognized. Addresses must be reachable
over `https://`; an SSH address is converted. The token is only sent to the host of
the repository.

### Private packages

Names and versions of public packages are sent to OSV and to the public registries.
Packages that the lock file gets from your own registry are recognised and never sent;
[How it works](how-it-works.md#what-leaves-your-computer) says when that is not possible.
Name the others yourself:

```yaml
version: 1
settings:
  private_packages:
    - "@company/*"
    - "com.company.*"
    - "go:github.com/company/*"
repositories:
  - path: ../backend
```

`*` stands for anything. The part before the colon is optional. What you write into a
`stack` yourself is always looked up.

## Projects

Use projects to keep several products, teams, customers or environments in one
file. Each has its own stack, rules and channels:

```yaml
projects:
  - name: shop
    min_severity: medium
    stack:
      - repo: postgres/postgres
        version: "16.2"
    notifications:
      - type: slack
        webhook_url: ${SHOP_SLACK_WEBHOOK_URL}

  - name: internal-tools
    updates: [major]
    stack:
      - repo: postgres/postgres
        version: "13.14"
```

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `name` | string | required | Unique. Letters, digits, spaces, `.`, `_` and `-` |
| `stack` | list | required unless a repository belongs to it | Same entries as the top-level [stack](#stack) |
| `notifications` | list | `[]` | Channels that only get this project's findings |
| `updates` | list | `settings.updates` | Update levels to report |
| `include_prereleases` | boolean | `settings.include_prereleases` | Report alpha, beta and rc versions |
| `min_severity` | severity | `settings.min_severity` | Hide vulnerabilities rated lower |

- Channels under the top-level `notifications` get the findings of all projects.
  Limit one with `projects: [shop]`.
- Two projects may use the same software, also in different versions. GitHub and
  NVD are asked once for both.
- `ronda scan --project shop` scans one project. Elsewhere, `shop/postgres` means
  the component and `shop/slack` the channel of that project.
- The schedule, time zone and other settings apply to the whole file. To scan
  projects at different times, run one `ronda watch` per file.
- A top-level `stack` can be combined with projects. Moving a component into a
  project sends its current findings again.

See [examples/projects.yaml](../examples/projects.yaml).

## Settings

```yaml
settings:
  schedule: "0 8 * * 1-5"
  timezone: Asia/Jakarta
  updates: [major, minor]
  min_severity: medium
  eol_warning_days: 90
  remind_after_days: 14
```

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `schedule` | cron | `0 8 * * *` | When `ronda watch` scans: minute, hour, day, month, weekday |
| `timezone` | string | `UTC` | IANA time zone of the schedule |
| `run_on_start` | boolean | `true` | Scan when `ronda watch` starts |
| `updates` | list | `[major, minor]` | Update levels to report. Security updates are always reported |
| `include_prereleases` | boolean | `false` | Report alpha, beta and rc versions |
| `min_severity` | severity | `low` | Hide vulnerabilities rated lower |
| `eol_warning_days` | number | `90` | Warn this long before end of life |
| `remind_after_days` | number | off | Send unresolved findings again after this many days |
| `concurrency` | 1 to 64 | `8` | Components scanned at the same time |
| `state_file` | path | `.ronda/state.json` | Remembers what was sent; relative to the configuration file. Earlier findings are kept next to it in `state.history.json` |
| `cache_hours` | 0 to 168 | `6` | Reuse answers from GitHub advisories and NVD for this long; `0` always asks again |
| `runs_on` | list of `linux`, `macos`, `windows` | `linux` for repositories with Linux Dockerfiles | Where your software runs. What only affects other systems is [less urgent](how-it-works.md#less-urgent). `[]` turns that off |
| `private_packages` | list | `[]` | Packages that are never looked up, e.g. `@company/*`. See [Private packages](#private-packages) |
| `github_token` | string | `$GITHUB_TOKEN` | Optional, recommended. Raises the GitHub limit from 60 to 5,000 requests per hour |

Severities are `low`, `medium`, `high` and `critical`. Vulnerabilities without a
rating are always reported, because a missing rating says nothing about impact.

Levels compare the first two numbers. PostgreSQL 16.2 to 16.3 therefore counts
as `minor`, and so does 0.4 to 0.5.

## Notifications

See [Notifications](notifications.md).

## Environment variables

Every string can contain `${NAME}`, or `${NAME:-default}` for optional values.
Write `$$` for a literal `$`. An unset variable without a default is an error.
Values are inserted after the YAML was parsed, so special characters in a secret
need no escaping. `ronda scan` without `--notify` does not need the variables used
under `notifications`.

Variables can also be in a `.env` file next to `ronda.yaml`, one `NAME=value` per line.
Those that are set in the environment take precedence. Keep that file out of git.

Ronda itself reads:

| Variable | Meaning |
| --- | --- |
| `RONDA_CONFIG` | Configuration file |
| `RONDA_STATE_FILE` | State file; takes precedence over `settings.state_file` |
| `RONDA_LOG` | Log filter, e.g. `ronda=debug` |
| `RONDA_LOG_FORMAT` | `text` or `json` |
| `GITHUB_TOKEN` | Used when `settings.github_token` is not set. Optional, recommended |
| `HTTPS_PROXY`, `NO_PROXY` | Proxy for outgoing requests (not for SMTP) |

## Editor support

```bash
ronda schema > ronda.schema.json
```

Add this as the first line of `ronda.yaml` for completion and checks in editors
that use the YAML language server:

```text
# yaml-language-server: $schema=ronda.schema.json
```
