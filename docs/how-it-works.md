# How it works

## Sources

| Source | Used for | Applies to |
| --- | --- | --- |
| Git tags, read with the git protocol | Releases | Repositories on any host |
| GitHub releases | Pre-release flags and dates | GitHub repositories |
| Package and container registries | Releases | Packages |
| GitHub repository advisories | Vulnerabilities published by the project | GitHub repositories, images in the catalog |
| [OSV.dev](https://osv.dev) | Vulnerabilities | Packages, repositories, images in the catalog |
| [NVD](https://nvd.nist.gov) | Vulnerabilities | Components with a `cpe` |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Whether a vulnerability is exploited | Every CVE |
| [EPSS](https://www.first.org/epss/) | Probability of exploitation within 30 days | Every CVE |
| [endoflife.date](https://endoflife.date) | Support dates | Components with an `eol` |

All are public interfaces; nothing is scraped from web pages.

## What leaves your computer

Names and versions of packages, and the numbers of the CVEs found, to the services
above. Never your code, file names or project names. Reports only go to the channels
that you set up, and there is no telemetry.

Private packages are left out: nobody is asked about a package that

- comes from a registry of your own, according to the lock file,
- belongs to a scope with its own registry in `.npmrc` or `.yarnrc.yml`, or
- matches [`private_packages`](configuration.md#private-packages).

Reports list them as "private, so not looked up". Ronda cannot recognise a private
package if the files do not show where it is from: in Go, Maven, Gradle and NuGet
projects, in `requirements.txt`, and if one proxy serves public and private packages
alike. Use `private_packages` for those.

## From repositories to components

A folder is read directly. A remote repository is downloaded as an archive in one
request and unpacked in memory; only package manager files are kept. Neither git
nor disk space is needed.

Direct dependencies are checked against every source. For dependencies of
dependencies, OSV is first asked in bulk which of them have a known vulnerability;
only those are looked at in detail. If a repository or one of its lock files cannot
be read, the report says so and the exit code is 3.

## Actions

The report starts with what to do about the security issues. One action can solve
many findings, and every action says which kind of work it is:

- **Upgrade**: change a version that your project names. Packages that are released
  together, such as `nx` and `@nx/js`, are upgraded together.
- **Update** indirect packages: everything that pulls them in allows the fixed
  version already. Only the lock file changes.
- **Decide**: no release of what pulls them in allows a fixed version. Wait, replace
  that package, or force the version with the lines shown.
- **Move to a supported version**: support has ended.

An upgrade that fixes everything rated high or critical is preferred, then one
without a major version change. If there is a smaller step, it is mentioned.

For npm, pnpm, Yarn and Bun the npm registry tells which versions every package in
between allows, so Ronda can name the direct dependency that has to move and the
lowest version that helps. For other package managers it shows what pulls a package
in and suggests to update it; if the version does not change, upgrade the package
that pulls it in. `go.mod`, Gradle and Pipenv lock files do not say what pulls a
package in.

The advice is calculated, not tried. Run your tests, then scan again: a new version
can bring new packages with their own issues, or break your application. Do not deploy
it without testing.

## Less urgent

Some vulnerabilities are serious, but not for you. Ronda puts them further down and says
why:

- **Only affects Windows** (or macOS, or Linux): the title of the advisory names that
  system alone, and your software runs on another one. Dockerfiles for Linux are taken as
  a sign that it runs there. If it also runs elsewhere, set `runs_on: [linux, windows]`.
- **Only used locally**: every file that mentions it is listed under `local_only`.
- **Only from development packages**: you list a package under `devDependencies`, and it
  is installed for production only because another one can work with it. `prisma`
  next to `@prisma/client` is an example. Works with npm and pnpm.

```yaml
repositories:
  - path: ../backend
    local_only: [docker-compose.local.yml, tools]
    runs_on: [linux]
```

These are signs, not proof, so nothing is hidden. The rating stays the same, and so do
`min_severity`, `--fail-on` and what is sent to your channels. Only a desktop
notification no longer interrupts its quiet hours for them. Malicious packages are never
less urgent, as they attack the computers of developers first.

## No patch yet

A vulnerability is listed here if it certainly affects the version in use and no source
names a version that fixes it. "Confirmed by the maintainers" means that the project
published an advisory in its own GitHub repository.

Some of those advisories say neither which version was the last one affected nor which
one is patched. Ronda believes them as long as nothing newer has been released since.
Otherwise the advisory may just be out of date, and the vulnerability is marked as
unconfirmed instead. Malicious packages are not listed: remove them, do not wait for a
patch.

Databases can be slow to add the fixed version, so look at the advisory before you
decide on something drastic.

## What changed

Every scan remembers the vulnerabilities it found. `ronda scan`, `ronda todo`,
`ronda report` and `ronda watch` each compare with the last scan of their own kind,
so a weekly report covers the whole week whatever else ran in between. Scans of a
single project or component are compared separately.

- **New**: not known before, or now known to be exploited.
- **Fixed**: the affected version is not in use any more.
- **No longer reported**: the version is still in use, but the advisory was
  withdrawn or corrected, or one of your `ignore` rules applies.
- **Could not be checked again**: a source failed. This is never counted as fixed.

A vulnerability counts once per package, even if several versions of the package are
affected. The first scan of a project is not listed as news.

## Order of the report

After the actions, security issues come first: critical before high, medium, low and unrated, and
within a rating those that are known to be exploited. What is [less urgent](#less-urgent)
is sorted like a low rating. Then come components whose
support has ended or ends soon, components that could not be checked, and upgrades
from major to patch. The order applies across all projects, in every format.

## From versions to updates

Tags are parsed leniently: `v1.2.3`, `REL_16_2`, `go1.22.1`, `OpenSSL_1_1_1w` and
`33.0.0-jre` all work. In repositories that tag several projects, only tags with
the same prefix as your version count. Yanked and deprecated versions are skipped.

## From advisories to vulnerabilities

1. Candidates are collected from every source that applies.
2. Affected ranges are checked against your version again, because the databases
   match loosely. Fixes on older release lines are respected: with 7.2.11 and
   8.0.4 patched, 7.2.12 is safe and 7.4.0 is not.
3. Project advisories with ranges such as "all versions, fix to be determined" are
   settled with the range in OSV.
4. Records that share an identifier are merged. The highest rating wins, which can
   be stricter than the project's own.

A vulnerability is **confirmed** when your version is in an affected range. It is
marked with `?` (**possible**) when the range is unclear or when it only applies
together with another product. Possible vulnerabilities do not influence the
recommended upgrade, but they do count for `--fail-on`.

## Security updates

For every size of upgrade Ronda looks for the version that fixes the most. A line
appears only if it fixes more than the smaller upgrade before it, so you can take
the patch release today and plan the major one. Every recommendation is checked
against the ranges of all vulnerabilities found for your version.

The new version is then looked up as well. If it has a known vulnerability that yours
does not have, Ronda goes on to the next version without one. If there is none, or if
other packages do not allow it, the advice says "Brings new vulnerabilities". This
covers every package that the advice changes. Plain new versions, listed without a
vulnerability to fix, are not looked up; run `ronda check SOURCE@NEW_VERSION` for them.

"Not published here" means that the fixed version is not among the public
releases. Some vendors give late fixes only to paying customers.

## Saved answers

GitHub advisories and NVD data are kept for `cache_hours` (6 by default), because
GitHub limits requests and NVD asks for a pause of about six seconds between them.
A new advisory can therefore appear a few hours late if you scan more often than
that. The data is stored for all versions, so changing a version in `ronda.yaml`
takes effect at once.

## When a source fails

Transient errors are retried. For GitHub advisories and NVD, a saved answer of up
to seven days is used if renewing it fails, with a note that states its age.
Repositories that were never checked, or longest ago, go first in the next scan. If a source still fails, the component is marked as
incomplete, the exit code is 3 and a `scan_error` finding is sent. No result is
ever presented as "no vulnerabilities" after a failed check.

## Limits

- Ronda checks the versions you write down and those in your repositories. It does
  not inspect running systems.
- Lock files are read, never created. A repository without one only contributes
  dependencies with exact versions.
- It does not know your configuration. A vulnerability in a feature you do not use
  is still reported; use `ignore` for those.
- Development packages are left out by default, and what only they pull in as well.
- Container images are checked as the product they ship, not layer by layer. Use
  an image scanner such as [Trivy](https://trivy.dev) for operating-system packages.
- Distribution packages (`7.0.15-1~deb12u1`) contain backported fixes that upstream
  version numbers do not show, which leads to false alarms. Ronda says so when a
  version looks like one.
- Some projects split themselves into packages. `gem:rails` does not include
  findings for `gem:actionpack`; list the ones you care about.
- A repository shows what should run, not what does. Put versions that differ in
  production into a `stack`.
- A new vulnerability appears once a database has published it with version data.

## Compared with other scanners

Checked on 17 December 2026 with the lock file of
[OWASP NodeGoat](https://github.com/OWASP/NodeGoat), about 1,090 packages, and eight old
Python packages:

| | Vulnerable package and CVE pairs |
| --- | --- |
| Ronda | 517 |
| OSV-Scanner | 520 |
| Trivy | 523 |

- Ronda found everything that OSV-Scanner found in the files. The other 3 are in packages
  that the files do not mention; OSV-Scanner works those out itself.
- Trivy has 13 that Ronda does not: old advisories for Node.js packages without a CVE.
  Ronda has 7 that Trivy does not.

This is one test, not a benchmark: OSV-Scanner uses the same database as Ronda, so they
should agree.
