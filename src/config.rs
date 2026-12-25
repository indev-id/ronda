//! Configuration file: schema, loading, `${ENV}` expansion and validation.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::LazyLock;

use anyhow::{Context, Result, bail, ensure};
use chrono::NaiveDate;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

use crate::catalog;
use crate::event::Event;
use crate::group::Group;
use crate::model::{Severity, qualified};
use crate::package::{Package, Registry, Repo, Source};
use crate::repository::expand_home;
use crate::sources::osv::Target;
use crate::urgency::{System, Usage};
use crate::version::{Level, Version};

pub const DEFAULT_FILE: &str = "ronda.yaml";

/// A value that never appears in logs or debug output.
#[derive(Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Configuration for Ronda. Every string may reference environment variables as
/// `${NAME}` or `${NAME:-default}`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Ronda configuration")]
pub struct Config {
    /// Configuration format version. Always `1`.
    #[schemars(range(min = 1, max = 1))]
    pub version: u32,
    #[serde(default)]
    pub settings: Settings,
    /// The software to watch. Use `projects` as well or instead to keep several
    /// stacks apart.
    #[serde(default)]
    pub stack: Vec<ComponentConfig>,
    /// Separate stacks, each with its own rules and channels.
    #[serde(default)]
    pub projects: Vec<ProjectConfig>,
    /// Your own repositories. Ronda reads their package manager files and watches
    /// everything they use. Each one is reported as a project.
    #[serde(default)]
    pub repositories: Vec<RepositoryConfig>,
    /// Where new findings are sent. These channels get the findings of every
    /// project unless they set `projects`.
    #[serde(default)]
    pub notifications: Vec<Channel>,
}

/// A product, team, customer or environment with its own stack.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Unique name, shown in reports and messages.
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9 ._-]*$"))]
    pub name: String,
    /// Replaces `settings.updates` for this project.
    pub updates: Option<Vec<Level>>,
    /// Replaces `settings.include_prereleases` for this project.
    pub include_prereleases: Option<bool>,
    /// Replaces `settings.min_severity` for this project.
    pub min_severity: Option<Severity>,
    /// The software this project uses. May be left out if a repository belongs to
    /// the project.
    #[serde(default)]
    pub stack: Vec<ComponentConfig>,
    /// Channels that only get the findings of this project.
    #[serde(default)]
    pub notifications: Vec<Channel>,
}

/// A repository, or a group of them, whose dependencies are detected at every scan.
/// Set exactly one of `path`, `url` and `group`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepositoryConfig {
    /// Unique name, shown in reports and messages. Defaults to the name of the
    /// folder or repository. Repositories of a group have their own names.
    #[schemars(regex(pattern = r"^[A-Za-z0-9][A-Za-z0-9 ._-]*$"))]
    pub name: Option<String>,
    /// Folder on this machine, relative to this file.
    pub path: Option<String>,
    /// Address of the repository, as used by `git clone`.
    pub url: Option<String>,
    /// Address of a GitHub organization, a GitLab group or an account, e.g.
    /// `https://github.com/your-company`. All its repositories are watched, also
    /// new ones. Forks, archived and empty ones are left out.
    pub group: Option<String>,
    /// Repositories of the `group` to leave out, by name. `*` stands for anything.
    #[serde(default)]
    pub skip: Vec<String>,
    /// Branch or tag to read. Defaults to the default branch. Only with `url`.
    pub branch: Option<String>,
    /// Access token for a private repository, e.g. `${BACKEND_TOKEN}`. For
    /// github.com it defaults to `settings.github_token`.
    pub token: Option<Secret>,
    /// Software of the git host. Detected in most cases.
    pub provider: Option<Provider>,
    /// Add the findings to this entry of `projects`, which brings its rules and
    /// channels. Otherwise the repository is a project of its own.
    pub project: Option<String>,
    /// Also check packages that are only used for development and tests.
    #[serde(default)]
    pub dev_dependencies: bool,
    /// Files and folders to leave out, relative to the repository.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Files and folders that are only used on the computers of developers, e.g.
    /// `docker-compose.local.yml`. What is found in them is less urgent.
    #[serde(default)]
    pub local_only: Vec<String>,
    /// Replaces `settings.runs_on` for this repository.
    pub runs_on: Option<Vec<System>>,
    /// Vulnerabilities that were reviewed and do not apply.
    #[serde(default)]
    pub ignore: Vec<Ignore>,
}

/// Software that runs a git host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Github,
    Gitlab,
    /// Gitea and Forgejo.
    Gitea,
    Bitbucket,
}

impl Provider {
    pub fn of_host(host: &str) -> Option<Self> {
        Some(match host {
            "github.com" => Self::Github,
            "codeberg.org" => Self::Gitea,
            "bitbucket.org" => Self::Bitbucket,
            _ if host.starts_with("gitlab.") => Self::Gitlab,
            _ => return None,
        })
    }
}

/// Global behaviour.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// When `ronda watch` scans, as a five-field cron expression.
    pub schedule: String,
    /// IANA time zone the schedule is evaluated in, e.g. `Asia/Jakarta`.
    pub timezone: String,
    /// Scan immediately when `ronda watch` starts.
    pub run_on_start: bool,
    /// Update levels to report. Security updates are always reported.
    pub updates: Vec<Level>,
    /// Also report alpha, beta and release-candidate versions.
    pub include_prereleases: bool,
    /// Hide vulnerabilities rated below this. Unrated ones are always shown.
    pub min_severity: Severity,
    /// Warn this many days before a release line reaches end of life.
    pub eol_warning_days: u32,
    /// Send unresolved findings again after this many days. Off by default.
    #[schemars(range(min = 1))]
    pub remind_after_days: Option<u32>,
    /// Components scanned at the same time.
    #[schemars(range(min = 1, max = 64))]
    pub concurrency: usize,
    /// Where already-sent findings are remembered, relative to this file.
    /// Defaults to `.ronda/state.json`; `RONDA_STATE_FILE` takes precedence.
    pub state_file: Option<PathBuf>,
    /// Reuse answers of GitHub advisories and NVD for this many hours, also when
    /// scanning by hand. `0` always asks again.
    #[schemars(range(max = 168))]
    pub cache_hours: u32,
    /// Operating systems that your software runs on. A vulnerability that only
    /// affects others is less urgent. Repositories with Dockerfiles for Linux
    /// default to `linux`; an empty list turns that off.
    pub runs_on: Option<Vec<System>>,
    /// Packages that must not be looked up anywhere, e.g. `@company/*`. Applies to
    /// what is found in `repositories`.
    pub private_packages: Vec<String>,
    /// Recommended: a GitHub token without any scopes; raises the limit from 60 to 5,000
    /// requests per hour. Defaults to the `GITHUB_TOKEN` environment variable.
    pub github_token: Option<Secret>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schedule: "0 8 * * *".into(),
            timezone: "UTC".into(),
            run_on_start: true,
            updates: vec![Level::Major, Level::Minor],
            include_prereleases: false,
            min_severity: Severity::Low,
            eol_warning_days: 90,
            remind_after_days: None,
            concurrency: 8,
            state_file: None,
            cache_hours: 6,
            runs_on: None,
            private_packages: Vec::new(),
            github_token: None,
        }
    }
}

/// One piece of software in use. Set exactly one of `repo` and `package`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ComponentConfig {
    /// Display name. Defaults to the repository or package name.
    pub name: Option<String>,
    /// GitHub repository as `owner/name`, or the https:// URL of a repository on
    /// any other git host.
    pub repo: Option<String>,
    /// Registry package as `registry:name`. Registries: npm, pypi, cargo, go,
    /// maven, gem, composer, nuget, docker.
    pub package: Option<String>,
    /// The version in use. Quote it: YAML reads an unquoted 7.10 as 7.1.
    #[serde(deserialize_with = "version_text")]
    #[schemars(with = "String")]
    pub version: String,
    /// Update levels to report for this component, replacing `settings.updates`.
    pub updates: Option<Vec<Level>>,
    /// Replaces `settings.include_prereleases` for this component.
    pub include_prereleases: Option<bool>,
    /// Only consider tags starting with this prefix, for repositories that
    /// release several projects. Detected automatically in most cases.
    pub tag_prefix: Option<String>,
    /// NVD product as `vendor:product`, or `false` to skip NVD.
    /// Known for popular projects.
    pub cpe: Option<Override>,
    /// endoflife.date product, or `false` to skip the check. Known for popular
    /// projects.
    pub eol: Option<Override>,
    /// OSV package that represents this component as `registry:name`, or `false`
    /// to skip OSV. Known for popular projects.
    pub osv: Option<Override>,
    /// Vulnerabilities that were reviewed and do not apply.
    #[serde(default)]
    pub ignore: Vec<Ignore>,
}

/// A name, or `false` to turn the lookup off.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Override {
    Enabled(bool),
    Name(String),
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Ignore {
    Id(String),
    Detailed(IgnoreRule),
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IgnoreRule {
    /// CVE, GHSA or other advisory identifier.
    pub id: String,
    /// Why it does not apply.
    pub reason: Option<String>,
    /// Report it again from this date (YYYY-MM-DD).
    pub until: Option<NaiveDate>,
}

impl Ignore {
    pub fn id(&self) -> &str {
        match self {
            Self::Id(id) => id,
            Self::Detailed(rule) => &rule.id,
        }
    }

    pub fn is_active(&self, today: NaiveDate) -> bool {
        match self {
            Self::Id(_) => true,
            Self::Detailed(rule) => rule.until.is_none_or(|until| today < until),
        }
    }
}

/// What a notification can be about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Vulnerability,
    /// A vulnerability without a patch, and later the patch. Part of `vulnerability`.
    Unpatched,
    SecurityUpdate,
    Major,
    Minor,
    Patch,
    Eol,
    /// A data source failed, so a component could not be checked completely.
    ScanError,
}

fn enabled() -> bool {
    true
}

fn quiet_hours() -> u32 {
    24
}

/// What is worth interrupting somebody for.
const DESKTOP_EVENTS: &[EventKind] = &[
    EventKind::Vulnerability,
    EventKind::Unpatched,
    EventKind::SecurityUpdate,
];

macro_rules! channels {
    ($($(#[$meta:meta])* $name:ident { $($(#[$field_meta:meta])* $field:ident: $ty:ty,)* })*) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Deserialize, JsonSchema)]
            #[serde(deny_unknown_fields)]
            pub struct $name {
                $($(#[$field_meta])* pub $field: $ty,)*
                /// Label used in logs and by `ronda test-notify`. Must be unique.
                /// Defaults to the channel type.
                pub name: Option<String>,
                /// Set to `false` to keep the channel configured but silent.
                #[serde(default = "enabled")]
                pub enabled: bool,
                /// Only send vulnerabilities and security updates rated at least this.
                /// Defaults to all, and to `high` for `desktop`.
                pub min_severity: Option<Severity>,
                /// Only send these kinds of findings. Defaults to all of them, and to
                /// vulnerabilities and their fixes for `desktop`.
                pub events: Option<Vec<EventKind>>,
                /// Only send findings about these component names. Defaults to all.
                /// `project/name` selects a component of one project.
                pub components: Option<Vec<String>>,
                /// Only send findings of these projects. Defaults to all. Not
                /// available for channels inside a project.
                pub projects: Option<Vec<String>>,
            }
        )*
    };
}

channels! {
    /// Slack incoming webhook.
    Slack {
        webhook_url: Secret,
        /// Also send the full report as a Markdown file. Needs `bot_token` and
        /// `channel_id`, because webhooks of Slack take no files.
        #[serde(default)]
        attach_report: bool,
        /// Bot token of the Slack app (`xoxb-...`) with the scope `files:write`.
        /// Only used for the file.
        #[serde(default)]
        bot_token: Option<Secret>,
        /// Channel for the file, e.g. `C0123456789`. The app must be in it.
        #[serde(default)]
        channel_id: Option<String>,
    }
    /// Microsoft Teams webhook created with the Workflows app.
    Teams {
        webhook_url: Secret,
    }
    /// Discord channel webhook.
    Discord {
        webhook_url: Secret,
        /// Also send the full report as a Markdown file.
        #[serde(default)]
        attach_report: bool,
    }
    /// Telegram bot.
    Telegram {
        /// Token from @BotFather.
        bot_token: Secret,
        /// Chat, group or `@channel` to write to.
        chat_id: String,
        /// Topic inside a forum group.
        #[serde(default)]
        thread_id: Option<i64>,
        /// Also send the full report as a Markdown file.
        #[serde(default)]
        attach_report: bool,
    }
    /// Email through an SMTP server.
    Email {
        smtp_host: String,
        /// Defaults to 465 for `tls`, 587 for `starttls` and 25 for `none`.
        #[serde(default)]
        smtp_port: Option<u16>,
        #[serde(default)]
        encryption: Encryption,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<Secret>,
        /// Sender, e.g. `Ronda <ronda@example.com>`.
        from: String,
        #[schemars(length(min = 1))]
        to: Vec<String>,
        /// Also send the full report as a Markdown file.
        #[serde(default)]
        attach_report: bool,
    }
    /// Mattermost incoming webhook.
    Mattermost {
        webhook_url: Secret,
    }
    /// Google Chat space webhook.
    GoogleChat {
        webhook_url: Secret,
    }
    /// Notification on the computer Ronda runs on. A click opens the report.
    Desktop {
        /// Stay quiet for this long after a notification, however often Ronda scans.
        /// Only new critical or exploited vulnerabilities interrupt earlier.
        #[serde(default = "quiet_hours")]
        quiet_hours: u32,
    }
    /// JSON POST to any HTTP endpoint.
    Webhook {
        url: Secret,
        /// Extra request headers.
        #[serde(default)]
        headers: BTreeMap<String, Secret>,
        /// Signs the body with HMAC-SHA256 in the `X-Ronda-Signature-256` header.
        #[serde(default)]
        secret: Option<Secret>,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Encryption {
    #[default]
    Starttls,
    Tls,
    /// Plain text; only sensible for a relay on localhost.
    None,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Channel {
    Slack(Slack),
    Teams(Teams),
    Discord(Discord),
    Telegram(Telegram),
    Email(Email),
    Mattermost(Mattermost),
    GoogleChat(GoogleChat),
    Desktop(Desktop),
    Webhook(Webhook),
}

/// The options every channel has.
pub struct ChannelOptions<'a> {
    pub name: &'a str,
    pub enabled: bool,
    pub min_severity: Severity,
    pub events: Option<&'a [EventKind]>,
    pub components: Option<&'a [String]>,
    pub projects: Option<&'a [String]>,
}

/// A channel and the project it was defined in, if any.
#[derive(Debug)]
pub struct Route {
    pub project: Option<String>,
    pub channel: Channel,
}

impl Route {
    /// Unique in the whole configuration, e.g. `slack` or `shop/slack`.
    pub fn name(&self) -> String {
        qualified(self.project.as_deref(), self.channel.options().name)
    }

    pub fn wants(&self, event: &Event) -> bool {
        (self.project.is_none() || self.project == event.project)
            && event.wanted_by(&self.channel.options())
    }
}

impl Channel {
    pub fn options(&self) -> ChannelOptions<'_> {
        let (min_severity, events) = match self {
            Self::Desktop(_) => (Severity::High, Some(DESKTOP_EVENTS)),
            _ => (Severity::default(), None),
        };
        macro_rules! options {
            ($($variant:ident => $kind:literal),*) => {
                match self {
                    $(Self::$variant(c) => ChannelOptions {
                        name: c.name.as_deref().unwrap_or($kind),
                        enabled: c.enabled,
                        min_severity: c.min_severity.unwrap_or(min_severity),
                        events: c.events.as_deref().or(events),
                        components: c.components.as_deref(),
                        projects: c.projects.as_deref(),
                    },)*
                }
            };
        }
        options!(
            Slack => "slack", Teams => "teams", Discord => "discord", Telegram => "telegram",
            Email => "email", Mattermost => "mattermost", GoogleChat => "google_chat",
            Desktop => "desktop", Webhook => "webhook"
        )
    }

    fn validate(&self) -> Result<()> {
        let check_url = |url: &Secret| -> Result<()> {
            let parsed = reqwest::Url::parse(url.expose()).context("webhook URL is not valid")?;
            ensure!(
                matches!(parsed.scheme(), "https" | "http") && parsed.has_host(),
                "webhook URL must start with https://"
            );
            Ok(())
        };
        match self {
            Self::Slack(slack) => {
                let given = |value: Option<&str>| value.is_some_and(|v| !v.trim().is_empty());
                let token = given(slack.bot_token.as_ref().map(Secret::expose));
                ensure!(
                    !slack.attach_report || (token && given(slack.channel_id.as_deref())),
                    "`attach_report` needs `bot_token` and `channel_id`, because webhooks of \
                     Slack take no files"
                );
                check_url(&slack.webhook_url)
            }
            Self::Teams(Teams { webhook_url, .. })
            | Self::Discord(Discord { webhook_url, .. })
            | Self::Mattermost(Mattermost { webhook_url, .. })
            | Self::GoogleChat(GoogleChat { webhook_url, .. }) => check_url(webhook_url),
            Self::Desktop(_) => Ok(()),
            Self::Webhook(webhook) => {
                check_url(&webhook.url)?;
                for (name, value) in &webhook.headers {
                    reqwest::header::HeaderName::from_str(name)
                        .with_context(|| format!("invalid header name `{name}`"))?;
                    reqwest::header::HeaderValue::from_str(value.expose())
                        .with_context(|| format!("invalid value for header `{name}`"))?;
                }
                Ok(())
            }
            Self::Telegram(telegram) => {
                ensure!(
                    telegram.bot_token.expose().contains(':'),
                    "bot_token must look like `123456:ABC...`"
                );
                ensure!(!telegram.chat_id.is_empty(), "chat_id is empty");
                Ok(())
            }
            Self::Email(email) => {
                ensure!(!email.to.is_empty(), "`to` needs at least one address");
                for address in email.to.iter().chain([&email.from]) {
                    address
                        .parse::<lettre::message::Mailbox>()
                        .with_context(|| format!("invalid email address `{address}`"))?;
                }
                ensure!(
                    email.username.is_some() == email.password.is_some(),
                    "set both `username` and `password`, or neither"
                );
                Ok(())
            }
        }
    }
}

/// A validated component with catalog knowledge applied.
#[derive(Debug, Clone)]
pub struct Component {
    pub project: Option<String>,
    pub name: String,
    pub source: Source,
    pub version: Version,
    pub updates: Vec<Level>,
    pub include_prereleases: bool,
    pub min_severity: Severity,
    pub tag_prefix: Option<String>,
    pub cpe: Option<String>,
    pub eol: Option<String>,
    pub osv: OsvLookup,
    /// Repository whose advisories apply: the source itself, or for a known
    /// container image the project inside it.
    pub upstream: Option<Repo>,
    pub ignore: Vec<Ignore>,
    /// A repository that is not in the catalog and has no identifiers in the
    /// configuration, so NVD and endoflife.date cannot be asked.
    pub limited_coverage: bool,
    /// The watched repository it was found in, as an index.
    pub repository: Option<usize>,
    /// The files it was found in.
    pub files: Vec<String>,
    /// Pulled in by another dependency. Only checked for vulnerabilities.
    pub indirect: bool,
    pub usage: Usage,
}

/// Where a watched repository is read from.
#[derive(Debug, Clone)]
pub enum Location {
    Folder(PathBuf),
    Remote {
        repo: Repo,
        branch: Option<String>,
        token: Option<Secret>,
        provider: Option<Provider>,
    },
    /// Replaced by its repositories before they are read.
    Group(Group),
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Folder(path) => write!(f, "{}", path.display()),
            Self::Group(group) => group.fmt(f),
            Self::Remote { repo, branch, .. } => {
                f.write_str(&repo.url())?;
                branch.as_ref().map_or(Ok(()), |b| write!(f, " ({b})"))
            }
        }
    }
}

/// A validated repository with the rules that apply to it.
#[derive(Debug, Clone)]
pub struct Repository {
    pub name: String,
    /// The project its components are reported under.
    pub project: String,
    pub location: Location,
    /// Found in a group, not named in the configuration.
    pub in_group: bool,
    pub dev_dependencies: bool,
    pub exclude: Vec<String>,
    pub local_only: Vec<String>,
    /// Nothing if it was not configured.
    pub runs_on: Option<Vec<System>>,
    pub ignore: Vec<Ignore>,
    pub settings: Settings,
}

impl RepositoryConfig {
    /// `settings` must already contain the rules of the project.
    pub fn resolve(&self, settings: &Settings) -> Result<Repository> {
        ensure!(
            self.skip.is_empty() || self.group.is_some(),
            "`skip` is only for a `group`; use `exclude` for files and folders"
        );
        let token = self.token.clone().filter(|t| !t.expose().is_empty());
        let shared = settings.github_token.as_ref();
        let (location, default_name) = match (&self.path, &self.url, &self.group) {
            (None, None, Some(group)) => {
                ensure!(
                    self.branch.is_none(),
                    "`branch` is only for a `url`; a group is read from the default branches"
                );
                let (host, path) = Group::parse(group)?;
                let group = Group {
                    token: token.or_else(|| shared.filter(|_| host == "github.com").cloned()),
                    host,
                    path,
                    provider: self.provider,
                    skip: self.skip.clone(),
                    problem: None,
                };
                let name = group.name().to_owned();
                (Location::Group(group), Some(name))
            }
            (Some(path), None, None) => {
                ensure!(!path.is_empty(), "`path` is empty");
                ensure!(
                    self.branch.is_none() && self.token.is_none() && self.provider.is_none(),
                    "`branch`, `token` and `provider` are only for a `url`"
                );
                let path = expand_home(path);
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
                (Location::Folder(path), name)
            }
            (None, Some(url), None) => {
                let repo = Repo::from_clone_url(url)?;
                if let Some(branch) = &self.branch {
                    ensure!(
                        !branch.is_empty()
                            && !branch.contains("..")
                            && branch
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c)),
                        "`branch` contains characters that are not supported: `{branch}`"
                    );
                }
                let shared = shared.filter(|_| repo.is_github());
                let name = repo.name().to_owned();
                let location = Location::Remote {
                    token: token.or_else(|| shared.cloned()),
                    branch: self.branch.clone(),
                    provider: self.provider,
                    repo,
                };
                (location, Some(name))
            }
            (None, None, None) => bail!(
                "set `path` (a folder), `url` (a git repository) or `group` (an organization)"
            ),
            _ => bail!("set only one of `path`, `url` and `group`"),
        };
        let name = match (&self.name, default_name) {
            (Some(name), _) => name.clone(),
            (None, Some(name)) => name,
            (None, None) => bail!("set a `name`, the path does not contain one"),
        };
        check_name(&name)?;
        Ok(Repository {
            project: self.project.clone().unwrap_or_else(|| name.clone()),
            name,
            location,
            in_group: false,
            dev_dependencies: self.dev_dependencies,
            exclude: self.exclude.clone(),
            local_only: self.local_only.clone(),
            runs_on: self.runs_on.clone().or_else(|| settings.runs_on.clone()),
            ignore: self.ignore.clone(),
            settings: settings.clone(),
        })
    }
}

fn check_name(name: &str) -> Result<()> {
    let mut characters = name.chars();
    ensure!(
        characters.next().is_some_and(|c| c.is_ascii_alphanumeric())
            && characters.all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c)),
        "the name `{name}` must start with a letter or digit and contain only letters, \
         digits, spaces, `.`, `_` and `-`"
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsvLookup {
    Off,
    /// Look the component's own source up.
    Source,
    Package(Package),
}

impl ComponentConfig {
    /// A component given on the command line.
    pub fn ad_hoc(source: &Source, version: &str) -> Self {
        let text = match source {
            Source::Repo(repo) => repo.url(),
            Source::Package(package) => package.to_string(),
        };
        let (repo, package) = match source {
            Source::Repo(_) => (Some(text), None),
            Source::Package(_) => (None, Some(text)),
        };
        Self {
            name: None,
            repo,
            package,
            version: version.to_owned(),
            updates: None,
            include_prereleases: None,
            tag_prefix: None,
            cpe: None,
            eol: None,
            osv: None,
            ignore: Vec::new(),
        }
    }

    pub fn resolve(&self, settings: &Settings) -> Result<Component> {
        let source = match (&self.repo, &self.package) {
            (Some(repo), None) => Source::Repo(repo.parse()?),
            (None, Some(package)) => Source::Package(package.parse()?),
            (Some(_), Some(_)) => bail!("set either `repo` or `package`, not both"),
            (None, None) => bail!("set `repo` (owner/name) or `package` (registry:name)"),
        };
        let version = Version::parse(&self.version).with_context(|| {
            format!(
                "version `{}` contains no number; moving tags such as `latest` cannot be checked",
                self.version
            )
        })?;
        let known = catalog::find(&source);
        let lookup = |value: &Option<Override>, fallback: Option<&String>| match value {
            Some(Override::Enabled(false)) => None,
            Some(Override::Name(name)) => Some(name.clone()),
            Some(Override::Enabled(true)) | None => fallback.cloned(),
        };

        let cpe = lookup(&self.cpe, known.and_then(|k| k.cpe.as_ref()))
            .map(|cpe| normalize_cpe(&cpe))
            .transpose()?;
        let eol = lookup(&self.eol, known.and_then(|k| k.eol.as_ref()));
        if let Some(eol) = &eol {
            ensure!(
                !eol.is_empty()
                    && eol
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)),
                "`eol` must be a product name from https://endoflife.date, e.g. `postgresql`"
            );
        }
        let osv = match &self.osv {
            Some(Override::Enabled(false)) => OsvLookup::Off,
            _ => match lookup(&self.osv, known.and_then(|k| k.osv.as_ref())) {
                Some(package) => {
                    let package: Package = package.parse().context("invalid `osv` value")?;
                    ensure!(
                        package.registry.osv_ecosystem().is_some(),
                        "OSV has no data for {} images",
                        package.registry.as_str()
                    );
                    OsvLookup::Package(package)
                }
                None => OsvLookup::Source,
            },
        };

        let upstream = match &source {
            Source::Repo(repo) => Some(repo.clone()),
            Source::Package(package) if package.registry == Registry::Docker => {
                known.map(|k| k.repo.parse()).transpose()?
            }
            Source::Package(_) => None,
        };

        let limited_coverage = matches!(source, Source::Repo(_))
            && known.is_none_or(|k| k.cpe.is_none() && k.eol.is_none() && k.osv.is_none())
            && self.cpe.is_none()
            && self.eol.is_none()
            && self.osv.is_none();

        Ok(Component {
            project: None,
            repository: None,
            files: Vec::new(),
            indirect: false,
            usage: Usage {
                runs_on: settings.runs_on.clone().unwrap_or_default(),
                ..Usage::default()
            },
            limited_coverage,
            min_severity: settings.min_severity,
            name: self
                .name
                .clone()
                .unwrap_or_else(|| source.default_name().to_owned()),
            source,
            version,
            updates: self
                .updates
                .clone()
                .unwrap_or_else(|| settings.updates.clone()),
            include_prereleases: self
                .include_prereleases
                .unwrap_or(settings.include_prereleases),
            tag_prefix: self.tag_prefix.clone(),
            cpe,
            eol,
            osv,
            upstream,
            ignore: self.ignore.clone(),
        })
    }
}

impl Component {
    pub fn key(&self) -> String {
        qualified(self.project.as_deref(), &self.name)
    }

    /// Whether a user who wrote `name` or `project/name` means this one.
    pub fn is_called(&self, text: &str) -> bool {
        self.name == text || self.key() == text
    }

    /// Whether any vulnerability database covers this component.
    pub fn has_vulnerability_source(&self) -> bool {
        self.cpe.is_some()
            || self.osv_target().is_some()
            || self.upstream.as_ref().is_some_and(Repo::is_github)
    }

    /// What to ask OSV about, if anything.
    pub fn osv_target(&self) -> Option<Target<'_>> {
        match (&self.osv, &self.source, &self.upstream) {
            (OsvLookup::Off, ..) => None,
            (OsvLookup::Package(package), ..) => Some(Target::Package(package)),
            (OsvLookup::Source, _, Some(repo)) => Some(Target::Repo(repo)),
            (OsvLookup::Source, Source::Package(package), None) => package
                .registry
                .osv_ecosystem()
                .map(|_| Target::Package(package)),
            (OsvLookup::Source, Source::Repo(_), None) => None,
        }
    }
}

fn normalize_cpe(text: &str) -> Result<String> {
    let parts = text.split(':').collect::<Vec<_>>();
    let (part, vendor, product) = match parts.as_slice() {
        [vendor, product] => ("a", *vendor, *product),
        ["cpe", "2.3", part @ ("a" | "o" | "h"), vendor, product, ..] => (*part, *vendor, *product),
        _ => bail!("`cpe` must look like `vendor:product`, got `{text}`"),
    };
    ensure!(
        [vendor, product].iter().all(|p| !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-\\+!~".contains(c))),
        "`cpe` contains invalid characters: `{text}`"
    );
    Ok(format!("cpe:2.3:{part}:{vendor}:{product}"))
}

fn version_text<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    use serde::de::Error;
    match Value::deserialize(deserializer)? {
        Value::String(text) => Ok(text),
        Value::Number(number) if number.is_u64() => Ok(number.to_string()),
        Value::Number(number) => Err(D::Error::custom(format!(
            "version {number} must be quoted (version: \"{number}\"), because YAML reads 7.10 as 7.1"
        ))),
        _ => Err(D::Error::custom("version must be a quoted string")),
    }
}

/// How much of the file a command needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Full,
    /// Skips `notifications`, so scanning works without the channels' secrets.
    ScanOnly,
    /// Checks the structure and uses a placeholder for unset variables.
    AllowMissingEnv,
}

/// A configuration that passed every check.
#[derive(Debug)]
pub struct Loaded {
    pub config: Config,
    /// The components of all projects; those of one project are neighbours.
    pub components: Vec<Component>,
    /// Repositories whose components are only known after reading them.
    pub repositories: Vec<Repository>,
    /// The channels of all projects.
    pub channels: Vec<Route>,
    pub state_file: PathBuf,
    pub missing_env: Vec<String>,
}

impl Loaded {
    /// Saved answers live next to the state, which is writable in every setup.
    pub fn cache_directory(&self) -> PathBuf {
        self.state_file.with_file_name("cache")
    }

    /// The report that a click on a desktop notification opens.
    pub fn report_file(&self) -> PathBuf {
        self.state_file.with_file_name("report.md")
    }

    /// What earlier scans found.
    pub fn history_file(&self) -> PathBuf {
        self.state_file.with_extension("history.json")
    }

    /// Whether a project, or a repository that is its own project, has this name.
    pub fn has_project(&self, name: &str) -> bool {
        self.config.projects.iter().any(|p| p.name == name)
            || self.repositories.iter().any(|r| r.project == name)
    }

    /// A hint for stacks that would profit from a token.
    pub fn token_hint(&self) -> Option<&'static str> {
        let uses_github = self
            .components
            .iter()
            .any(|c| c.upstream.as_ref().is_some_and(Repo::is_github))
            || !self.repositories.is_empty();
        (uses_github && self.config.settings.github_token.is_none()).then_some(
            "recommended: set GITHUB_TOKEN (free, no permissions needed); \
             without it GitHub allows 60 requests per hour",
        )
    }
}

/// Variables from a file such as Docker Compose reads: `NAME=value` per line.
fn env_file(path: &Path) -> Result<BTreeMap<String, String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(parse_env(&text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn parse_env(text: &str) -> BTreeMap<String, String> {
    let lines = text.lines().map(str::trim).filter(|l| !l.starts_with('#'));
    lines
        .filter_map(|line| {
            let (name, value) = line.split_once('=')?;
            let name = name.strip_prefix("export ").unwrap_or(name).trim();
            let value = value.trim();
            let quoted = ['"', '\'']
                .iter()
                .find_map(|q| value.strip_prefix(*q)?.split_once(*q));
            let value = match quoted {
                Some((inside, _)) => inside,
                None => value.split(" #").next().unwrap_or_default().trim_end(),
            };
            Some((name.to_owned(), value.to_owned()))
        })
        .collect()
}

/// Variables the configuration gets from the shell only. A program started at login
/// does not have them.
pub fn shell_only(path: &Path) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(path)?;
    let base = path.parent().unwrap_or_else(|| Path::new(""));
    let saved = env_file(&base.join(".env"))?;
    let only = std::cell::RefCell::new(std::collections::BTreeSet::new());
    parse(&text, Scope::AllowMissingEnv, &|name| {
        let value = std::env::var(name).ok();
        if value.is_some() && !saved.contains_key(name) {
            only.borrow_mut().insert(name.to_owned());
        }
        value.or_else(|| saved.get(name).cloned())
    })?;
    Ok(only.into_inner().into_iter().collect())
}

pub fn load(path: &Path, scope: Scope) -> Result<Loaded> {
    let text = std::fs::read_to_string(path).with_context(|| {
        format!(
            "cannot read {}; run `ronda init` to create a starter configuration",
            path.display()
        )
    })?;
    let base = path.parent().unwrap_or_else(|| Path::new(""));
    let saved = env_file(&base.join(".env"))?;
    let env = |name: &str| {
        std::env::var(name)
            .ok()
            .or_else(|| saved.get(name).cloned())
    };
    let mut loaded = parse(&text, scope, &env)
        .with_context(|| format!("invalid configuration in {}", path.display()))?;
    for repository in &mut loaded.repositories {
        if let Location::Folder(folder) = &mut repository.location {
            *folder = base.join(&*folder);
        }
    }
    if loaded.state_file.is_relative() {
        loaded.state_file = base.join(&loaded.state_file);
    }
    if let Some(state_file) = std::env::var_os("RONDA_STATE_FILE").filter(|v| !v.is_empty()) {
        loaded.state_file = state_file.into();
    }
    Ok(loaded)
}

pub fn parse(text: &str, scope: Scope, env: &dyn Fn(&str) -> Option<String>) -> Result<Loaded> {
    let mut value: Value = serde_yaml_ng::from_str(text)?;
    if scope == Scope::ScanOnly
        && let Some(map) = value.as_mapping_mut()
    {
        map.remove("notifications");
        let projects = map.get_mut("projects").and_then(Value::as_sequence_mut);
        for project in projects.into_iter().flatten() {
            if let Some(project) = project.as_mapping_mut() {
                project.remove("notifications");
            }
        }
    }

    let mut missing = Vec::new();
    expand(&mut value, env, &mut missing);
    missing.sort();
    missing.dedup();
    if scope != Scope::AllowMissingEnv && !missing.is_empty() {
        bail!(
            "environment variables are not set: {} (use ${{NAME:-default}} to make one optional)",
            missing.join(", ")
        );
    }

    let mut config: Config = serde_path_to_error::deserialize(value).map_err(|error| {
        let path = error.path().to_string();
        let inner = error.into_inner();
        if path == "." {
            anyhow::anyhow!("{inner}")
        } else {
            anyhow::anyhow!("{path}: {inner}")
        }
    })?;
    config.settings.fill_token(env);
    let (components, repositories) = config.validate()?;
    let channels = config.take_channels(scope, &components, &repositories)?;
    let state_file = config
        .settings
        .state_file
        .clone()
        .unwrap_or_else(|| PathBuf::from(".ronda/state.json"));
    Ok(Loaded {
        config,
        components,
        repositories,
        channels,
        state_file,
        missing_env: missing,
    })
}

impl Settings {
    /// Falls back to the conventional variable and treats an empty token as unset.
    pub fn fill_token(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        self.github_token = self
            .github_token
            .take()
            .filter(|t| !t.expose().is_empty())
            .or_else(|| {
                env("GITHUB_TOKEN")
                    .filter(|v| !v.is_empty())
                    .map(Secret::new)
            });
    }

    pub fn cron(&self) -> Result<(croner::Cron, chrono_tz::Tz)> {
        let cron = croner::Cron::from_str(&self.schedule).with_context(|| {
            format!(
                "settings.schedule: invalid cron expression `{}`",
                self.schedule
            )
        })?;
        let timezone = self.timezone.parse().map_err(|_| {
            anyhow::anyhow!("settings.timezone: unknown time zone `{}`", self.timezone)
        })?;
        Ok((cron, timezone))
    }
}

impl Config {
    fn validate(&self) -> Result<(Vec<Component>, Vec<Repository>)> {
        ensure!(
            self.version == 1,
            "version: this release understands configuration version 1, not {}",
            self.version
        );
        ensure!(
            !self.stack.is_empty() || !self.projects.is_empty() || !self.repositories.is_empty(),
            "add at least one component under `stack`, one of `projects`, or one of `repositories`"
        );
        ensure!(
            self.settings
                .private_packages
                .iter()
                .all(|p| p.contains(|c: char| c.is_alphanumeric())),
            "settings.private_packages: every entry needs a name, e.g. `@company/*`"
        );
        ensure!(
            (1..=64).contains(&self.settings.concurrency),
            "settings.concurrency: must be between 1 and 64"
        );
        ensure!(
            self.settings.cache_hours <= 168,
            "settings.cache_hours: must be at most 168 (one week)"
        );
        ensure!(
            self.settings.remind_after_days != Some(0),
            "settings.remind_after_days: must be at least 1"
        );
        self.settings.cron()?;

        let mut names = HashSet::new();
        let mut components = Vec::new();
        resolve_stack(
            &self.stack,
            &self.settings,
            None,
            &mut names,
            &mut components,
        )?;
        let mut projects = HashSet::new();
        for (index, project) in self.projects.iter().enumerate() {
            let name = project.name.as_str();
            check_name(name).with_context(|| format!("projects[{index}]"))?;
            ensure!(
                projects.insert(name),
                "projects[{index}]: the name `{name}` is used twice"
            );
            ensure!(
                !project.stack.is_empty()
                    || self
                        .repositories
                        .iter()
                        .any(|r| r.project.as_deref() == Some(name)),
                "projects[{index}] ({name}): stack: add at least one component, \
                 or a repository with `project: {name}`"
            );
            resolve_stack(
                &project.stack,
                &project.settings(&self.settings),
                Some(name),
                &mut names,
                &mut components,
            )
            .with_context(|| format!("projects[{index}] ({name})"))?;
        }

        let mut repositories: Vec<Repository> = Vec::new();
        for (index, item) in self.repositories.iter().enumerate() {
            let resolve = || -> Result<Repository> {
                let project = match &item.project {
                    Some(name) => Some(
                        self.projects
                            .iter()
                            .find(|p| p.name == *name)
                            .with_context(|| format!("no project is named `{name}`"))?,
                    ),
                    None => None,
                };
                let settings = match project {
                    Some(project) => project.settings(&self.settings),
                    None => self.settings.clone(),
                };
                let repository = item.resolve(&settings)?;
                let name = &repository.name;
                ensure!(
                    !repositories.iter().any(|r| r.name == *name),
                    "the name `{name}` is used twice; set a unique `name`"
                );
                ensure!(
                    project.is_some() || !projects.contains(name.as_str()),
                    "`{name}` is also the name of a project; set `project: {name}` to add the \
                     repository to it, or a different `name`"
                );
                Ok(repository)
            };
            let repository = resolve().with_context(|| format!("repositories[{index}]"))?;
            repositories.push(repository);
        }
        Ok((components, repositories))
    }

    /// Moves the channels out and attaches them to their projects.
    fn take_channels(
        &mut self,
        scope: Scope,
        components: &[Component],
        repositories: &[Repository],
    ) -> Result<Vec<Route>> {
        let shared = std::mem::take(&mut self.notifications)
            .into_iter()
            .enumerate()
            .map(|(index, channel)| {
                let route = Route {
                    project: None,
                    channel,
                };
                (format!("notifications[{index}]"), route)
            });
        let own = self
            .projects
            .iter_mut()
            .enumerate()
            .flat_map(|(at, project)| {
                let name = &project.name;
                std::mem::take(&mut project.notifications)
                    .into_iter()
                    .enumerate()
                    .map(move |(index, channel)| {
                        let route = Route {
                            project: Some(name.clone()),
                            channel,
                        };
                        let at = format!("projects[{at}] ({name}): notifications[{index}]");
                        (at, route)
                    })
            });
        let routes = shared.chain(own).collect::<Vec<_>>();

        let mut names = HashSet::new();
        for (at, route) in &routes {
            let options = route.channel.options();
            ensure!(
                names.insert(route.name()),
                "{at}: the name `{}` is used twice; set a unique `name`",
                route.name()
            );
            for name in options.components.unwrap_or_default() {
                // What repositories contain is not known yet.
                ensure!(
                    !repositories.is_empty()
                        || components.iter().any(|c| {
                            (route.project.is_none() || route.project == c.project)
                                && c.is_called(name)
                        }),
                    "{at}: no component is named `{name}`"
                );
            }
            if let Some(projects) = options.projects {
                ensure!(
                    route.project.is_none(),
                    "{at}: `projects` is only for channels at the top level; \
                     this one always gets its own project"
                );
                for name in projects {
                    ensure!(
                        self.projects.iter().any(|p| p.name == *name)
                            // What groups contain is not known yet.
                            || repositories.iter().any(|r| {
                                r.project == *name || matches!(r.location, Location::Group(_))
                            }),
                        "{at}: no project is named `{name}`"
                    );
                }
            }
            // Placeholders would not survive format checks.
            if scope == Scope::Full {
                route.channel.validate().with_context(|| at.clone())?;
            }
        }
        Ok(routes.into_iter().map(|(_, route)| route).collect())
    }
}

impl ProjectConfig {
    /// The global settings with this project's rules applied.
    fn settings(&self, shared: &Settings) -> Settings {
        let mut settings = shared.clone();
        if let Some(updates) = &self.updates {
            settings.updates.clone_from(updates);
        }
        settings.include_prereleases = self
            .include_prereleases
            .unwrap_or(settings.include_prereleases);
        settings.min_severity = self.min_severity.unwrap_or(settings.min_severity);
        settings
    }
}

fn resolve_stack(
    stack: &[ComponentConfig],
    settings: &Settings,
    project: Option<&str>,
    names: &mut HashSet<String>,
    components: &mut Vec<Component>,
) -> Result<()> {
    for (index, item) in stack.iter().enumerate() {
        let mut component = item
            .resolve(settings)
            .with_context(|| format!("stack[{index}]"))?;
        component.project = project.map(str::to_owned);
        ensure!(
            names.insert(component.key()),
            "stack[{index}]: the name `{}` is used twice; set a unique `name`",
            component.key()
        );
        components.push(component);
    }
    Ok(())
}

static ENV_REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}").expect("static regex is valid")
});

/// Expands references after YAML parsing, so a value can never change the
/// structure of the document.
fn expand(value: &mut Value, env: &dyn Fn(&str) -> Option<String>, missing: &mut Vec<String>) {
    match value {
        Value::String(text) if text.contains('$') => {
            *text = ENV_REFERENCE
                .replace_all(text, |caps: &regex::Captures<'_>| {
                    let Some(name) = caps.get(1) else {
                        return "$".to_owned();
                    };
                    let found = env(name.as_str()).filter(|v| !v.is_empty());
                    match (found, caps.get(2)) {
                        (Some(value), _) => value,
                        (None, Some(default)) => default.as_str().to_owned(),
                        (None, None) => {
                            missing.push(name.as_str().to_owned());
                            format!("<{}>", name.as_str())
                        }
                    }
                })
                .into_owned();
        }
        Value::Sequence(items) => items.iter_mut().for_each(|v| expand(v, env, missing)),
        Value::Mapping(map) => map.iter_mut().for_each(|(_, v)| expand(v, env, missing)),
        _ => {}
    }
}

/// JSON Schema of the configuration file, for editors and AI assistants.
pub fn json_schema() -> String {
    let schema = schemars::schema_for!(Config);
    let mut text = serde_json::to_string_pretty(&schema).expect("schema serializes");
    text.push('\n');
    text
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "HOOK" => Some("https://hooks.slack.com/services/x".into()),
            "TRICKY" => Some("a\nstack: []".into()),
            "GITHUB_TOKEN" => Some("token".into()),
            _ => None,
        }
    }

    fn parse_ok(text: &str) -> Loaded {
        parse(text, Scope::Full, &env).unwrap()
    }

    fn parse_err(text: &str) -> String {
        format!("{:#}", parse(text, Scope::Full, &env).unwrap_err())
    }

    const MINIMAL: &str = "version: 1\nstack:\n  - repo: redis/redis\n    version: \"7.2.4\"\n";

    #[test]
    fn reads_env_files() {
        let text = "# no\nA=1 # yes\nexport B=\"x # y\" # z\n\nC='a=b'\nD=a#b\r\nbroken\nE=";
        let found = parse_env(text);
        let values = ["A", "B", "C", "D", "E"].map(|name| found[name].as_str());
        assert_eq!(values, ["1", "x # y", "a=b", "a#b", ""]);
        assert_eq!(found.len(), 5);
    }

    #[test]
    fn minimal_config_gets_defaults_and_catalog() {
        let loaded = parse_ok(MINIMAL);
        let redis = &loaded.components[0];
        assert_eq!(redis.name, "redis");
        assert_eq!(redis.cpe.as_deref(), Some("cpe:2.3:a:redis:redis"));
        assert_eq!(redis.eol.as_deref(), Some("redis"));
        assert_eq!(redis.updates, [Level::Major, Level::Minor]);
        assert_eq!(
            loaded.config.settings.github_token.unwrap().expose(),
            "token"
        );
    }

    #[test]
    fn lookups_can_be_turned_off_or_replaced() {
        let loaded = parse_ok(
            "version: 1\nstack:\n  - {repo: redis/redis, version: '7', cpe: false, eol: false, osv: false}\n  - {repo: a/b, version: '1', cpe: 'cpe:2.3:o:linux:linux_kernel', osv: 'npm:b'}",
        );
        let (off, on) = (&loaded.components[0], &loaded.components[1]);
        assert_eq!(
            (&off.cpe, &off.eol, &off.osv),
            (&None, &None, &OsvLookup::Off)
        );
        assert_eq!(on.cpe.as_deref(), Some("cpe:2.3:o:linux:linux_kernel"));
        assert!(matches!(on.osv, OsvLookup::Package(_)));
    }

    #[test]
    fn known_images_use_the_advisories_of_their_project() {
        let loaded = parse_ok(
            "version: 1\nstack: [{package: 'docker:nginx', version: '1.25.3-alpine'}, {package: 'docker:acme/app', version: '1'}]",
        );
        let (nginx, unknown) = (&loaded.components[0], &loaded.components[1]);
        assert!(matches!(nginx.osv_target(), Some(Target::Repo(r)) if r.path == "nginx/nginx"));
        assert!(nginx.has_vulnerability_source());
        assert!(unknown.osv_target().is_none() && !unknown.has_vulnerability_source());
    }

    #[test]
    fn unquoted_float_versions_are_rejected() {
        let error = parse_err("version: 1\nstack:\n  - repo: a/b\n    version: 7.10\n");
        assert!(
            error.contains("stack[0].version") && error.contains("quoted"),
            "{error}"
        );
        assert_eq!(
            parse_ok("version: 1\nstack:\n  - repo: a/b\n    version: 16\n").components[0]
                .version
                .as_str(),
            "16"
        );
    }

    #[test]
    fn mistakes_are_explained() {
        for (text, expected) in [
            ("version: 1\nstack: []", "at least one component"),
            (
                "version: 2\nstack: [{repo: a/b, version: '1'}]",
                "configuration version 1",
            ),
            ("version: 1\nstack: [{version: '1'}]", "set `repo`"),
            (
                "version: 1\nstack: [{repo: a/b, package: 'npm:b', version: '1'}]",
                "not both",
            ),
            (
                "version: 1\nstack: [{repo: a/b, version: latest}]",
                "contains no number",
            ),
            ("version: 1\nstack: [{repo: a/b, verison: '1'}]", "verison"),
            (
                "version: 1\nstack: [{repo: a/b, version: '1'}, {repo: c/b, version: '1'}]",
                "used twice",
            ),
            (
                "version: 1\nsettings: {schedule: nope}\nstack: [{repo: a/b, version: '1'}]",
                "cron",
            ),
            (
                "version: 1\nsettings: {timezone: Mars}\nstack: [{repo: a/b, version: '1'}]",
                "time zone",
            ),
            (
                "version: 1\nstack: [{repo: a/b, version: '1'}]\nnotifications: [{type: slack, webhook_url: 'https://x.y', min_severty: high}]",
                "min_severty",
            ),
            (
                "version: 1\nstack: [{repo: a/b, version: '1'}]\nnotifications: [{type: slack, webhook_url: 'https://x.y', components: [c]}]",
                "no component is named `c`",
            ),
            (
                "version: 1\nstack: [{repo: a/b, version: '1'}]\nnotifications: [{type: slack, webhook_url: '${NOPE}'}]",
                "NOPE",
            ),
        ] {
            let error = parse_err(text);
            assert!(
                error.contains(expected),
                "{error:?} should mention {expected:?}"
            );
        }
    }

    #[test]
    fn environment_expansion() {
        let text = format!(
            "{MINIMAL}notifications:\n  - {{type: slack, webhook_url: '${{HOOK}}', name: '${{NAME:-ops}} $$x'}}"
        );
        let loaded = parse_ok(&text);
        let Channel::Slack(slack) = &loaded.channels[0].channel else {
            panic!("expected slack");
        };
        assert_eq!(
            slack.webhook_url.expose(),
            "https://hooks.slack.com/services/x"
        );
        assert_eq!(slack.name.as_deref(), Some("ops $x"));
        assert!(!format!("{slack:?}").contains("hooks.slack.com"));
    }

    #[test]
    fn environment_values_cannot_inject_yaml() {
        let loaded = parse_ok("version: 1\nstack: [{repo: a/b, version: '1', name: '${TRICKY}'}]");
        assert_eq!(loaded.components[0].name, "a\nstack: []");
    }

    #[test]
    fn scopes_relax_missing_secrets() {
        let text = format!("{MINIMAL}notifications: [{{type: slack, webhook_url: '${{NOPE}}'}}]");
        assert!(
            parse(&text, Scope::ScanOnly, &env)
                .unwrap()
                .config
                .notifications
                .is_empty()
        );
        let loaded = parse(&text, Scope::AllowMissingEnv, &env).unwrap();
        assert_eq!(loaded.missing_env, ["NOPE"]);
    }

    #[test]
    fn ignore_rules_expire() {
        let day = |d| NaiveDate::from_ymd_opt(2026, 1, d).unwrap();
        let rule = Ignore::Detailed(IgnoreRule {
            id: "CVE-1".into(),
            reason: None,
            until: Some(day(10)),
        });
        assert!(rule.is_active(day(9)));
        assert!(!rule.is_active(day(10)));
    }

    const PROJECTS: &str = "version: 1
settings: {updates: [major], min_severity: low}
projects:
  - name: shop
    min_severity: high
    stack: [{repo: redis/redis, version: '7.2.4'}]
    notifications: [{type: slack, webhook_url: '${HOOK}'}]
  - name: blog
    updates: [patch]
    stack: [{repo: redis/redis, version: '6.2.0'}]
    notifications: [{type: slack, webhook_url: '${HOOK}'}]
notifications:
  - {type: teams, webhook_url: '${HOOK}', projects: [blog], components: [blog/redis]}
";

    #[test]
    fn projects_have_their_own_rules_and_channels() {
        let loaded = parse_ok(PROJECTS);
        let [shop, blog] = loaded.components.as_slice() else {
            panic!("expected two components");
        };
        assert_eq!(
            (shop.key().as_str(), blog.key().as_str()),
            ("shop/redis", "blog/redis")
        );
        assert_eq!(
            (shop.min_severity, blog.min_severity),
            (Severity::High, Severity::Low)
        );
        assert_eq!(
            (&shop.updates[..], &blog.updates[..]),
            (&[Level::Major][..], &[Level::Patch][..])
        );

        let names = loaded.channels.iter().map(Route::name).collect::<Vec<_>>();
        assert_eq!(names, ["teams", "shop/slack", "blog/slack"]);
        let mut event = crate::event::tests::sample("redis", EventKind::Major, "x");
        let receivers = |event: &Event| {
            let wants = loaded.channels.iter().filter(|route| route.wants(event));
            wants.map(Route::name).collect::<Vec<_>>()
        };
        assert!(receivers(&event).is_empty());
        event.project = Some("shop".into());
        assert_eq!(receivers(&event), ["shop/slack"]);
        event.project = Some("blog".into());
        assert_eq!(receivers(&event), ["teams", "blog/slack"]);
    }

    #[test]
    fn project_mistakes_are_explained() {
        for (from, to, expected) in [
            (
                "name: blog",
                "name: shop",
                "projects[1]: the name `shop` is used twice",
            ),
            (
                "name: blog",
                "name: a/b",
                "must start with a letter or digit",
            ),
            (
                "projects: [blog]",
                "projects: [nope]",
                "no project is named `nope`",
            ),
            (
                "components: [blog/redis]",
                "components: [blog/x]",
                "no component is named `blog/x`",
            ),
            (
                "version: '6.2.0'",
                "version: latest",
                "projects[1] (blog): stack[0]: version `latest`",
            ),
            (
                "stack: [{repo: redis/redis, version: '6.2.0'}]",
                "stack: []",
                "projects[1] (blog): stack",
            ),
            (
                "updates: [patch]",
                "updates: [patch]\n    unknown: 1",
                "unknown field `unknown`",
            ),
        ] {
            assert!(PROJECTS.contains(from));
            let error = parse_err(&PROJECTS.replace(from, to));
            assert!(error.contains(expected), "{error}");
        }
        let inside = PROJECTS.replacen("'${HOOK}'}", "'${HOOK}', projects: [shop]}", 1);
        assert!(parse_err(&inside).contains("only for channels at the top level"));
        assert!(parse_err("version: 1").contains("add at least one component"));
    }

    #[test]
    fn scanning_needs_no_channel_secrets_of_projects() {
        let text = PROJECTS.replace("HOOK", "UNSET");
        assert!(parse(&text, Scope::Full, &env).is_err());
        assert!(
            parse(&text, Scope::ScanOnly, &env)
                .unwrap()
                .channels
                .is_empty()
        );
    }
}
