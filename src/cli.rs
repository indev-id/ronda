//! Command-line interface.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

use crate::config::{
    self, Component, ComponentConfig, DEFAULT_FILE, Loaded, Location, Repository, Scope, Secret,
    Settings,
};
use crate::event::plural;
use crate::http::Http;
use crate::model::{Report, Severity};
use crate::notify::{self, Attachment, Digest, Markup};
use crate::package::Source;
use crate::scan::Scanner;
use crate::sources::Endpoints;
use crate::state::State;
use crate::{add, autostart, catalog, event, group, history, render, repository, watch};

const STARTER: &str = include_str!("../examples/starter.yaml");

const EXIT_CODES: &str = "\
Exit codes:
  0  finished
  1  --fail-on matched a vulnerability
  2  the command failed
  3  finished, but a source or a notification failed";

/// Watches the open-source software you run for new releases, security fixes,
/// vulnerabilities and end-of-life dates.
#[derive(Debug, Parser)]
#[command(name = "ronda", version, about, after_help = EXIT_CODES)]
pub struct Cli {
    /// Configuration file.
    #[arg(short, long, global = true, env = "RONDA_CONFIG", default_value = DEFAULT_FILE)]
    config: PathBuf,

    /// Show what is going on; repeat for more detail.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Format of log lines on standard error.
    #[arg(
        long,
        global = true,
        env = "RONDA_LOG_FORMAT",
        value_enum,
        default_value_t
    )]
    log_format: LogFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a starter configuration file.
    Init,
    /// Add a repository or a whole organization, by folder or address, to the
    /// configuration.
    Add(AddArgs),
    /// Scan the configured stack and repositories once and print a report.
    Scan(ScanArgs),
    /// Scan once and print only what changed and what to do about security issues.
    Todo(TodoArgs),
    /// Scan once and save the full report as a Markdown file.
    Report(ReportArgs),
    /// Check software, a folder or a repository without a configuration file.
    Check(CheckArgs),
    /// Keep running, scan on the configured schedule and send notifications.
    Watch,
    /// Check the configuration file without contacting any service.
    Validate {
        /// Accept environment variables that are not set.
        #[arg(long)]
        allow_missing_env: bool,
    },
    /// Send a test message to one channel, or to all enabled channels.
    TestNotify {
        /// Channel name; defaults to every enabled channel.
        channel: Option<String>,
    },
    /// Run `ronda watch` in the background whenever you are logged in.
    Autostart {
        /// Stop doing that.
        #[arg(long)]
        off: bool,
    },
    /// Print the JSON Schema of the configuration file.
    Schema,
    /// List projects whose vulnerability and support data is known by default.
    Catalog,
}

#[derive(Debug, Args)]
struct OutputArgs {
    /// Report format.
    #[arg(short, long, value_enum, default_value_t)]
    format: Format,

    /// Write the report to a file instead of standard output.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// List every vulnerability in the terminal report.
    #[arg(long)]
    all: bool,

    /// Exit with code 1 if a vulnerability is rated at least this, or unrated.
    #[arg(long, value_enum, value_name = "SEVERITY")]
    fail_on: Option<Severity>,
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum Format {
    #[default]
    Text,
    Json,
    Markdown,
}

#[derive(Debug, Args)]
struct ScanArgs {
    #[command(flatten)]
    output: OutputArgs,

    #[command(flatten)]
    selection: Selection,

    /// Send findings that were not sent before to the configured channels.
    #[arg(long)]
    notify: bool,

    /// With --notify: print the messages instead of sending them.
    #[arg(long, requires = "notify")]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct Selection {
    /// Only scan this project or repository. Can be repeated.
    #[arg(long = "project", value_name = "NAME")]
    projects: Vec<String>,

    /// Only scan the component with this name, or `project/name`. Can be repeated.
    #[arg(long = "component", value_name = "NAME")]
    components: Vec<String>,
}

#[derive(Debug, Args)]
struct TodoArgs {
    /// Show every action and every change.
    #[arg(long)]
    all: bool,

    #[command(flatten)]
    selection: Selection,
}

#[derive(Debug, Args)]
struct ReportArgs {
    /// File to write, or `-` for standard output [default: ronda-report-DATE.md]
    #[arg(short, long)]
    output: Option<PathBuf>,

    #[command(flatten)]
    selection: Selection,
}

#[derive(Debug, Args)]
struct AddArgs {
    /// Folder, address as used by `git clone`, or address of an organization, such
    /// as `https://github.com/your-company`.
    #[arg(value_name = "FOLDER|URL")]
    target: String,

    /// Name shown in reports. Defaults to the name of the folder or repository.
    #[arg(long)]
    name: Option<String>,

    /// Branch or tag to read instead of the default branch.
    #[arg(long)]
    branch: Option<String>,

    /// Environment variable with the access token of a private repository.
    #[arg(long, value_name = "VARIABLE")]
    token_env: Option<String>,

    /// Add the findings to this project of the configuration.
    #[arg(long)]
    project: Option<String>,

    /// Also check packages that are only used for development and tests.
    #[arg(long)]
    dev: bool,
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// What to check, e.g. `redis/redis@7.2.4`, `npm:lodash@4.17.15`, `./my-app`
    /// or `https://github.com/owner/name`.
    #[arg(required = true, value_name = "SOURCE@VERSION|FOLDER|URL")]
    targets: Vec<String>,

    /// Environment variable with the access token of a private repository.
    #[arg(long, value_name = "VARIABLE")]
    token_env: Option<String>,

    #[command(flatten)]
    output: OutputArgs,
}

pub async fn run() -> ExitCode {
    let cli = Cli::parse();
    init_logging(&cli);
    match dispatch(&cli).await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            anstream::eprintln!("\u{1b}[1;31merror:\u{1b}[0m {error:#}");
            ExitCode::from(2)
        }
    }
}

fn init_logging(cli: &Cli) {
    // One-off commands print failures in the report, so logs would repeat them.
    let level = match (cli.verbose, &cli.command) {
        (0, Command::Watch) | (1, _) => "ronda=info",
        (0, _) => "off",
        _ => "ronda=debug",
    };
    let filter = EnvFilter::try_from_env("RONDA_LOG").unwrap_or_else(|_| EnvFilter::new(level));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr);
    match cli.log_format {
        LogFormat::Text => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

async fn dispatch(cli: &Cli) -> Result<u8> {
    match &cli.command {
        Command::Init => init(&cli.config),
        Command::Add(args) => add_repository(&cli.config, args).await,
        Command::Scan(args) => scan(&cli.config, args).await,
        Command::Todo(args) => todo(&cli.config, args).await,
        Command::Report(args) => save_report(&cli.config, args).await,
        Command::Check(args) => check(args).await,
        Command::Watch => watch::run(&cli.config, &Http::new()?).await.map(|()| 0),
        Command::Validate { allow_missing_env } => validate(&cli.config, *allow_missing_env),
        Command::TestNotify { channel } => test_notify(&cli.config, channel.as_deref()).await,
        Command::Autostart { off } => start_with_login(&cli.config, *off),
        Command::Schema => {
            anstream::print!("{}", config::json_schema());
            Ok(0)
        }
        Command::Catalog => {
            for entry in catalog::entries() {
                anstream::println!("{}", entry.repo);
            }
            Ok(0)
        }
    }
}

fn init(path: &Path) -> Result<u8> {
    let mut file = std::fs::File::create_new(path).with_context(|| {
        format!(
            "cannot create {} (existing files are never overwritten)",
            path.display()
        )
    })?;
    file.write_all(STARTER.as_bytes())?;
    anstream::println!(
        "Created {}. Edit the stack, then run `ronda scan`.",
        path.display()
    );
    Ok(0)
}

/// The value of the variable a token is kept in.
fn token(variable: Option<&str>) -> Result<Option<Secret>> {
    let Some(name) = variable else {
        return Ok(None);
    };
    ensure!(
        name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.starts_with(|c: char| c.is_ascii_digit()),
        "--token-env takes the name of an environment variable, not the token itself"
    );
    let value = std::env::var(name).ok().filter(|v| !v.is_empty());
    let value = value.with_context(|| format!("the environment variable {name} is not set"))?;
    Ok(Some(Secret::new(value)))
}

async fn add_repository(path: &Path, args: &AddArgs) -> Result<u8> {
    let mut config = add::target(&args.target)?;
    if args.name.is_some() {
        config.name.clone_from(&args.name);
    }
    config.branch.clone_from(&args.branch);
    config.project.clone_from(&args.project);
    config.dev_dependencies = args.dev;
    config.token = token(args.token_env.as_deref())?;

    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => "version: 1\n".into(),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    let directory = path.parent().filter(|p| !p.as_os_str().is_empty());
    let directory = directory.unwrap_or_else(|| Path::new("."));
    let base = directory
        .canonicalize()
        .with_context(|| format!("cannot open {}", directory.display()))?;
    let entry = add::entry(&config, &base, args.token_env.as_deref());
    let updated = add::insert(&text, &entry)?;

    // Read it once, so mistakes show up now and not at the next scan.
    let mut settings = Settings::default();
    settings.fill_token(&|name| std::env::var(name).ok());
    let repository = config.resolve(&settings)?;
    if std::io::stderr().is_terminal() {
        anstream::eprintln!("Reading {}…", repository.location);
    }
    let (http, endpoints) = (Http::new()?, Endpoints::default());
    let is_group = matches!(repository.location, Location::Group(_));
    let repositories = group::expand(&http, &endpoints, &[repository], &[]).await;
    if is_group {
        let failed = repositories.iter().find_map(|r| match &r.location {
            Location::Group(group) => group.problem.as_ref(),
            _ => None,
        });
        if let Some(problem) = failed {
            bail!("{problem}; nothing was added");
        }
        std::fs::write(path, updated)
            .with_context(|| format!("cannot write {}", path.display()))?;
        let count = plural(repositories.len(), "repository", "repositories");
        anstream::println!("Added {} to {}: {count} now.", args.target, path.display());
        for repository in &repositories {
            anstream::println!("  {}", repository.name);
        }
        anstream::println!("New ones are watched as well. Run `ronda scan` to check them.");
        return Ok(0);
    }
    let found = repository::collect(&http, &endpoints, &repositories, &[]).await;
    let report = &found.1[0];
    if report.direct + report.indirect == 0
        && let Some(problem) = report.problems.first()
    {
        bail!("{problem}; nothing was added");
    }
    std::fs::write(path, updated).with_context(|| format!("cannot write {}", path.display()))?;
    anstream::println!(
        "Added {} to {}: {}.",
        report.name,
        path.display(),
        repository::describe(report)
    );
    for file in &report.files {
        anstream::println!("  {file}");
    }
    for problem in &report.problems {
        anstream::println!("note: {problem}");
    }
    anstream::println!(
        "Run `ronda scan --project {:?}` to check it.",
        report.project
    );
    Ok(0)
}

/// Reads the repositories and applies `--project` and `--component`.
async fn scan_selection(loaded: &mut Loaded, selection: &Selection, http: &Http) -> Result<Report> {
    let Selection {
        projects,
        components,
    } = selection;
    let scanner = Scanner::new(
        http.clone(),
        loaded.config.settings.clone(),
        Some(loaded.cache_directory()),
    );
    loaded.repositories = scanner
        .expand(&loaded.components, &loaded.repositories)
        .await;
    for name in projects {
        let unknown = loaded.repositories.iter().find_map(|r| match &r.location {
            Location::Group(group) => group.problem.as_ref(),
            _ => None,
        });
        match unknown {
            Some(problem) if !loaded.has_project(name) => {
                bail!("no project is named `{name}`; it may be in a group: {problem}")
            }
            _ => ensure!(loaded.has_project(name), "no project is named `{name}`"),
        }
    }
    if !projects.is_empty() {
        let wanted = |project: Option<&String>| project.is_some_and(|p| projects.contains(p));
        loaded.components.retain(|c| wanted(c.project.as_ref()));
        loaded.repositories.retain(|r| wanted(Some(&r.project)));
    }
    scan_with(
        &scanner,
        &loaded.components,
        &loaded.repositories,
        components,
    )
    .await
}

async fn scan_with(
    scanner: &Scanner,
    components: &[Component],
    repositories: &[Repository],
    only: &[String],
) -> Result<Report> {
    let show = std::io::stderr().is_terminal();
    if show && !repositories.is_empty() {
        let count = plural(repositories.len(), "repository", "repositories");
        anstream::eprintln!("Reading {count}…");
    }
    let (mut all, reports) = scanner.collect(components, repositories).await;
    for name in only {
        ensure!(
            all.iter().any(|c| c.is_called(name)),
            "no component is named `{name}`"
        );
    }
    if !only.is_empty() {
        all.retain(|c| only.iter().any(|name| c.is_called(name)));
    }
    if show {
        let count = plural(all.len(), "component", "components");
        anstream::eprintln!("Scanning {count}…\n");
    }
    Ok(scanner.scan_selected(&all, reports).await)
}

/// Says what changed since the last run. Not being able to remember it, as with a
/// read-only disk, is no reason to withhold the report.
fn compare(loaded: &Loaded, report: &mut Report, command: &str, selection: &Selection, save: bool) {
    let scope = history::Scope {
        command,
        projects: &selection.projects,
        components: &selection.components,
    };
    if let Err(error) = watch::compare(loaded, report, scope, save) {
        anstream::eprintln!("Changes since this scan cannot be shown next time: {error:#}");
    }
}

async fn todo(path: &Path, args: &TodoArgs) -> Result<u8> {
    let mut loaded = config::load(path, Scope::ScanOnly)?;
    let mut report = scan_selection(&mut loaded, &args.selection, &Http::new()?).await?;
    compare(&loaded, &mut report, "todo", &args.selection, true);
    print(&render::todo(&report, args.all))?;
    Ok(exit_code(&report, None, true))
}

async fn save_report(path: &Path, args: &ReportArgs) -> Result<u8> {
    let mut loaded = config::load(path, Scope::ScanOnly)?;
    let mut report = scan_selection(&mut loaded, &args.selection, &Http::new()?).await?;
    compare(&loaded, &mut report, "report", &args.selection, true);
    let text = render::markdown(&report);
    if args.output.as_deref() == Some(Path::new("-")) {
        print(&text)?;
    } else {
        let default = || format!("ronda-report-{}.md", report.generated_at.format("%Y-%m-%d"));
        let file = args.output.clone().unwrap_or_else(|| default().into());
        std::fs::write(&file, text).with_context(|| {
            format!(
                "cannot write {}; use `--output -` to print the report",
                file.display()
            )
        })?;
        anstream::println!("Saved {}: {}.", file.display(), render::summary(&report));
    }
    Ok(exit_code(&report, None, true))
}

async fn scan(path: &Path, args: &ScanArgs) -> Result<u8> {
    let scope = if args.notify {
        Scope::Full
    } else {
        Scope::ScanOnly
    };
    let mut loaded = config::load(path, scope)?;
    if args.notify && loaded.channels.is_empty() {
        bail!("--notify needs at least one entry under `notifications`");
    }

    let http = Http::new()?;
    let mut report = scan_selection(&mut loaded, &args.selection, &http).await?;
    compare(&loaded, &mut report, "scan", &args.selection, !args.dry_run);
    print_report(&report, &args.output)?;

    let mut delivered = true;
    if args.dry_run {
        let state = State::load(&loaded.state_file)?;
        let events = event::from_report(&report);
        let channels = &loaded.channels;
        let remind = loaded.config.settings.remind_after_days;
        let pending = notify::pending(&report, &events, channels, &state, remind);
        if pending.is_empty() {
            anstream::eprintln!("Nothing new to send.");
        }
        for (index, digest) in pending {
            let text = notify::chunks(&digest, Markup::Plain, usize::MAX).join("\n");
            let name = channels[index].name();
            let file = match notify::attaches_report(&channels[index].channel) {
                true => ", with the report attached",
                false => "",
            };
            anstream::eprintln!("--- would send to {name}{file}\n{text}\n");
        }
    } else if args.notify {
        let results = watch::notify_about(&loaded, &http, &report).await?;
        if results.is_empty() {
            anstream::eprintln!("Nothing new to send.");
        }
        for result in &results {
            match &result.error {
                None => anstream::eprintln!(
                    "Sent {} to {}.",
                    plural(result.sent, "finding", "findings"),
                    result.channel
                ),
                Some(error) => {
                    delivered = false;
                    anstream::eprintln!("Could not notify {}: {error}", result.channel);
                }
            }
            if let Some(error) = &result.report_error {
                delivered = false;
                anstream::eprintln!("{} did not get the report: {error}", result.channel);
            }
        }
    }
    Ok(exit_code(&report, args.output.fail_on, delivered))
}

async fn check(args: &CheckArgs) -> Result<u8> {
    let mut settings = Settings {
        // A direct question deserves the full answer.
        updates: vec![
            crate::version::Level::Major,
            crate::version::Level::Minor,
            crate::version::Level::Patch,
        ],
        ..Settings::default()
    };
    settings.fill_token(&|name| std::env::var(name).ok());
    let token = token(args.token_env.as_deref())?;
    let (software, places): (Vec<_>, Vec<_>) =
        args.targets.iter().partition(|target| is_software(target));
    let repositories = places
        .into_iter()
        .map(|target| {
            let mut config = add::target(target)?;
            if config.url.is_some() {
                config.token.clone_from(&token);
            }
            config.resolve(&settings)
        })
        .collect::<Result<Vec<_>>>()?;
    let components = software
        .into_iter()
        .map(|target| {
            let (source, version) = target
                .rsplit_once('@')
                .filter(|(source, version)| {
                    !source.is_empty() && !source.ends_with([':', '/']) && !version.is_empty()
                })
                .with_context(|| {
                    format!("`{target}` must look like `redis/redis@7.2.4` or `npm:lodash@4.17.15`")
                })?;
            ComponentConfig::ad_hoc(&Source::parse(source)?, version)
                .resolve(&settings)
                .with_context(|| format!("`{target}`"))
        })
        .collect::<Result<Vec<_>>>()?;
    let scanner = Scanner::new(Http::new()?, settings, user_cache_directory());
    let repositories = scanner.expand(&components, &repositories).await;
    let report = scan_with(&scanner, &components, &repositories, &[]).await?;
    print_report(&report, &args.output)?;
    Ok(exit_code(&report, args.output.fail_on, true))
}

/// `source@version`, as opposed to a folder or the address of a repository.
fn is_software(target: &str) -> bool {
    if repository::expand_home(target).is_dir() || target.starts_with(['.', '/', '~']) {
        return false;
    }
    if target.starts_with("https://") {
        return target.contains('@');
    }
    !target.starts_with("git@") && !target.starts_with("ssh://")
}

fn validate(path: &Path, allow_missing_env: bool) -> Result<u8> {
    let scope = if allow_missing_env {
        Scope::AllowMissingEnv
    } else {
        Scope::Full
    };
    let loaded = config::load(path, scope)?;
    let is_group = |r: &&Repository| matches!(r.location, Location::Group(_));
    let groups = loaded.repositories.iter().filter(is_group).count();
    let single = loaded.repositories.len() - groups;
    anstream::println!(
        "{} is valid: {}{}{}, {}.",
        path.display(),
        plural(loaded.components.len(), "component", "components"),
        match loaded.config.projects.len() {
            0 => String::new(),
            count => format!(" ({})", plural(count, "project", "projects")),
        },
        [
            (single, "repository", "repositories"),
            (groups, "group of repositories", "groups of repositories"),
        ]
        .into_iter()
        .filter(|(count, ..)| *count > 0)
        .map(|(count, one, many)| format!(", {}", plural(count, one, many)))
        .collect::<String>(),
        plural(
            loaded.channels.len(),
            "notification channel",
            "notification channels"
        )
    );
    for repository in &loaded.repositories {
        if let Location::Folder(folder) = &repository.location
            && !folder.is_dir()
        {
            anstream::println!(
                "note: the folder {} of {} does not exist here",
                folder.display(),
                repository.name
            );
        }
    }
    for component in &loaded.components {
        if !component.has_vulnerability_source() {
            anstream::println!(
                "note: {} has no vulnerability source; set `cpe` to enable NVD",
                component.key()
            );
        }
    }
    let limited = loaded.components.iter().filter(|c| c.limited_coverage);
    for component in limited {
        anstream::println!(
            "note: {} is not in the built-in list; set `cpe` and `eol` to check NVD and end of life",
            component.key()
        );
    }
    if let Some(hint) = loaded.token_hint() {
        anstream::println!("{hint}");
    }
    if !loaded.missing_env.is_empty() {
        anstream::println!("not set: {}", loaded.missing_env.join(", "));
    }
    Ok(0)
}

fn start_with_login(path: &Path, off: bool) -> Result<u8> {
    if off {
        anstream::println!("{}", autostart::disable()?);
        return Ok(0);
    }
    let loaded = config::load(path, Scope::Full)?;
    let shell = config::shell_only(path)?;
    let (optional, required): (Vec<_>, Vec<_>) =
        shell.into_iter().partition(|name| name == "GITHUB_TOKEN");
    let file = path.with_file_name(".env");
    ensure!(
        required.is_empty(),
        "only set in this shell, not after a login: {}; write them into {} as NAME=value",
        required.join(", "),
        file.display()
    );
    if loaded.channels.is_empty() {
        anstream::eprintln!("No notifications are configured, so you would not hear anything.");
    }
    if !optional.is_empty() {
        anstream::eprintln!(
            "GITHUB_TOKEN is only set in this shell; add it to {} to use it.",
            file.display()
        );
    }
    anstream::println!("{}", autostart::enable(path)?);
    Ok(0)
}

async fn test_notify(path: &Path, name: Option<&str>) -> Result<u8> {
    let loaded = config::load(path, Scope::Full)?;
    let channels = loaded
        .channels
        .iter()
        .filter(|route| {
            let options = route.channel.options();
            name.map_or(options.enabled, |name| {
                name == options.name || name == route.name()
            })
        })
        .collect::<Vec<_>>();
    ensure!(
        !channels.is_empty(),
        "{}",
        match name {
            Some(name) => format!("no channel is named `{name}`"),
            None => "no enabled channel under `notifications`".into(),
        }
    );
    let http = Http::new()?;
    let mut code = 0;
    let report = loaded.report_file();
    let desktop = |route: &&config::Route| matches!(route.channel, config::Channel::Desktop(_));
    if channels.iter().any(desktop) && !report.exists() {
        notify::write_report(
            &report,
            "# Ronda\n\nIt works. After a scan, your report is here.\n",
        )?;
    }
    for route in channels {
        let name = route.name();
        let file = Attachment::test(&route.channel);
        let digest = Digest::test();
        match notify::send(&http, &route.channel, &digest, &report, file.as_ref()).await {
            Ok(None) => anstream::println!("{name}: sent"),
            Ok(Some(error)) => {
                anstream::eprintln!("{name}: sent, but without the report: {error}");
                code = 3;
            }
            Err(error) => {
                anstream::eprintln!("{name}: failed: {error:#}");
                code = 3;
            }
        }
    }
    Ok(code)
}

/// Where `ronda check` keeps answers, as it has no configuration file.
fn user_cache_directory() -> Option<PathBuf> {
    let variable = |name| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if let Some(state_file) = variable("RONDA_STATE_FILE") {
        return Some(state_file.with_file_name("cache"));
    }
    variable("XDG_CACHE_HOME")
        .or_else(|| variable("LOCALAPPDATA"))
        .or_else(|| variable("HOME").map(|home| home.join(".cache")))
        .map(|base| base.join("ronda"))
}

fn print_report(report: &Report, args: &OutputArgs) -> Result<()> {
    let text = match args.format {
        Format::Text => render::terminal(report, args.all),
        Format::Json => render::json(report)?,
        Format::Markdown => render::markdown(report),
    };
    match &args.output {
        Some(path) => std::fs::write(path, anstream::adapter::strip_str(&text).to_string())
            .with_context(|| format!("cannot write {}", path.display())),
        None => print(&text),
    }
}

fn print(text: &str) -> Result<()> {
    match write!(anstream::stdout(), "{text}") {
        // `ronda scan | head` closes the pipe early, which is fine.
        Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => Err(error.into()),
        _ => Ok(()),
    }
}

fn exit_code(report: &Report, fail_on: Option<Severity>, delivered: bool) -> u8 {
    if fail_on.is_some_and(|minimum| report.has_at_least(minimum)) {
        1
    } else if report.is_complete() && delivered {
        0
    } else {
        3
    }
}
