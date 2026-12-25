//! Reads watched repositories, from a folder or straight from the git host, and
//! turns what they use into components.
//!
//! Remote repositories are streamed as an archive: only package manager files are
//! kept, in memory, so neither git nor disk space is needed.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures::StreamExt;
use serde::Deserialize;

use crate::config::{Component, ComponentConfig, Location, Provider, Repository};
use crate::detect::{self, Files, Found};
use crate::event::plural;
use crate::http::{Http, HttpError};
use crate::model::RepositoryReport;
use crate::package::Source;
use crate::sources::Endpoints;
use crate::urgency::Usage;

const MAX_FILE: u64 = 64 << 20;
/// Protects against archives that unpack to an absurd size.
const MAX_UNPACKED: u64 = 20 << 30;
/// Repositories read at the same time.
const AT_ONCE: usize = 4;
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Reads every repository. Failures end up in the returned reports, so one broken
/// repository never hides the others.
pub async fn collect(
    http: &Http,
    endpoints: &Endpoints,
    repositories: &[Repository],
    configured: &[Component],
) -> (Vec<Component>, Vec<RepositoryReport>) {
    let mut components: Vec<Component> = Vec::new();
    let mut reports = Vec::new();
    let reading = futures::stream::iter(repositories).map(|repository| {
        tracing::info!(repository = %repository.name, "reading");
        read(http, endpoints, repository)
    });
    let mut reading = std::pin::pin!(reading.buffered(AT_ONCE));
    for (index, repository) in repositories.iter().enumerate() {
        let Some(result) = reading.next().await else {
            break;
        };
        let mut report = RepositoryReport {
            project: repository.project.clone(),
            name: repository.name.clone(),
            location: repository.location.to_string(),
            is_group: matches!(repository.location, Location::Group(_)),
            ..RepositoryReport::default()
        };
        match result {
            Ok((files, problems)) => {
                report.problems = problems;
                let added = inspect(index, repository, &files, &mut report);
                for component in added {
                    merge(&mut components, component);
                }
            }
            Err(error) => report.problems.push(format!("{error:#}")),
        }
        for problem in &report.problems {
            tracing::warn!(repository = %repository.name, problem, "repository not read completely");
        }
        reports.push(report);
    }
    // What was written down by hand wins.
    components.retain(|c| {
        !configured.iter().any(|known| {
            known.project == c.project && known.source == c.source && known.version == c.version
        })
    });
    name_uniquely(&mut components, configured);
    (components, reports)
}

/// The same package in the same version from two repositories of a project.
fn merge(components: &mut Vec<Component>, new: Component) {
    let known = components.iter_mut().find(|c| {
        c.project == new.project
            && c.source == new.source
            && c.version.as_str() == new.version.as_str()
    });
    match known {
        Some(known) => {
            if !new.indirect {
                known.indirect = false;
                known.updates = new.updates;
            }
            known.files.extend(new.files);
            known.usage.or(new.usage);
        }
        None => components.push(new),
    }
}

fn inspect(
    index: usize,
    repository: &Repository,
    files: &Files,
    report: &mut RepositoryReport,
) -> Vec<Component> {
    let detection = detect::detect_with(files, &repository.settings.private_packages);
    report.problems.extend(detection.problems);
    report.skipped = detection.skipped;
    report.graphs = detection.graphs;
    // In a group there is always something like a website or notes.
    if files.is_empty() && report.problems.is_empty() && !repository.in_group {
        report
            .problems
            .push("no package manager, Docker or Compose files were found".into());
    }
    for entry in &repository.local_only {
        let entry = std::slice::from_ref(entry);
        if !repository.in_group && !files.keys().any(|path| is_covered(path, entry)) {
            tracing::warn!(repository = %repository.name, file = entry[0], "`local_only` matches nothing");
        }
    }
    let is_local = |path: &str| is_covered(path, &repository.local_only);
    let runs_on = match &repository.runs_on {
        Some(systems) => systems.clone(),
        None => detect::runs_on(files, &detection.found, is_local),
    };
    let (development, used): (Vec<Found>, Vec<Found>) = detection
        .found
        .into_iter()
        .partition(|found| found.dev && !repository.dev_dependencies);
    report.development = development.len();
    report.indirect = used.iter().filter(|f| !f.direct).count();
    report.direct = used.len() - report.indirect;
    let names = used.iter().flat_map(|f| f.files.iter().cloned());
    report.files = names.collect::<BTreeSet<_>>().into_iter().collect();

    let mut components = Vec::new();
    for found in used {
        let config = ComponentConfig::ad_hoc(&found.source, &found.version);
        match config.resolve(&repository.settings) {
            Ok(mut component) => {
                component.project = Some(repository.project.clone());
                component.ignore.clone_from(&repository.ignore);
                component.repository = Some(index);
                component.usage = Usage {
                    runs_on: runs_on.clone(),
                    local_only: found.files.iter().all(|file| is_local(file)),
                    development: found.development,
                };
                component.files = found.files;
                component.indirect = !found.direct;
                if component.indirect {
                    // Whoever depends on it decides about upgrades.
                    component.updates.clear();
                }
                component.limited_coverage |= is_image(&component.source)
                    && component.cpe.is_none()
                    && component.eol.is_none();
                components.push(component);
            }
            Err(error) => report.problems.push(format!("{}: {error:#}", found.source)),
        }
    }
    components
}

fn is_image(source: &Source) -> bool {
    matches!(source, Source::Package(p) if p.registry.osv_ecosystem().is_none())
}

/// Adds the version or the registry where the plain name is ambiguous. What the
/// project names itself keeps the plain name; indirect copies give way.
fn name_uniquely(components: &mut [Component], configured: &[Component]) {
    type Name = fn(&Component) -> String;
    let candidates: [Name; 3] = [
        |c| c.name.clone(),
        |c| format!("{}@{}", c.name, c.version),
        |c| format!("{}@{}", c.source, c.version),
    ];
    let mut taken = configured
        .iter()
        .map(|c| (c.project.clone(), c.name.clone()))
        .collect::<HashSet<_>>();
    let mut names: Vec<Option<String>> = vec![None; components.len()];
    for indirect in [false, true] {
        for candidate in candidates {
            let open = components
                .iter()
                .enumerate()
                .filter(|(index, c)| c.indirect == indirect && names[*index].is_none())
                .map(|(index, c)| (index, (c.project.clone(), candidate(c))))
                .collect::<Vec<_>>();
            let mut counts: HashMap<_, usize> = HashMap::new();
            for (_, key) in &open {
                *counts.entry(key.clone()).or_default() += 1;
            }
            for (index, key) in open {
                if counts[&key] == 1 && taken.insert(key.clone()) {
                    names[index] = Some(key.1);
                }
            }
        }
    }
    for (component, name) in components.iter_mut().zip(names) {
        component.name =
            name.unwrap_or_else(|| format!("{}@{}", component.source, component.version));
    }
}

/// The relevant files, and problems with single ones.
async fn read(
    http: &Http,
    endpoints: &Endpoints,
    repository: &Repository,
) -> Result<(Files, Vec<String>)> {
    let exclude = repository.exclude.clone();
    match &repository.location {
        Location::Folder(path) => {
            let path = path.clone();
            tokio::task::spawn_blocking(move || read_folder(&path, &exclude)).await?
        }
        Location::Remote { .. } => read_archive(http, endpoints, &repository.location, exclude)
            .await
            .map(|files| (files, Vec::new())),
        Location::Group(group) => match &group.problem {
            Some(problem) => bail!("{problem}"),
            None => bail!("the repositories of {group} are not known"),
        },
    }
}

/// Whether `path` is one of these files or in one of these folders.
fn is_covered(path: &str, entries: &[String]) -> bool {
    entries.iter().any(|entry| {
        let entry = entry.trim_start_matches("./").trim_end_matches('/');
        path.strip_prefix(entry)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn read_folder(root: &Path, exclude: &[String]) -> Result<(Files, Vec<String>)> {
    ensure!(
        root.is_dir(),
        "the folder {} does not exist; with Docker, mount it into the container",
        root.display()
    );
    let mut files = Files::new();
    let mut problems = Vec::new();
    let mut pending = vec![(root.to_owned(), String::new())];
    while let Some((directory, prefix)) = pending.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if prefix.is_empty() => {
                return Err(error).with_context(|| format!("cannot read {}", directory.display()));
            }
            Err(error) => {
                problems.push(format!("{prefix} cannot be read: {error}"));
                continue;
            }
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if is_covered(&path, exclude) {
                continue;
            }
            // Links are not followed: they can form loops or leave the repository.
            let kind = entry.file_type()?;
            if kind.is_dir() {
                if !detect::is_ignored_directory(&name) {
                    pending.push((entry.path(), path));
                }
            } else if kind.is_file() && detect::is_relevant(&path) {
                let text = std::fs::File::open(entry.path())
                    .map_err(anyhow::Error::from)
                    .and_then(read_text);
                match text {
                    Ok(text) => {
                        files.insert(path, text);
                    }
                    Err(error) => problems.push(format!("{path} cannot be read: {error:#}")),
                }
            }
        }
    }
    Ok((files, problems))
}

fn read_text(file: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_FILE, "larger than 64 MB");
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.trim_start_matches('\u{feff}').to_owned())
}

async fn read_archive(
    http: &Http,
    endpoints: &Endpoints,
    location: &Location,
    exclude: Vec<String>,
) -> Result<Files> {
    let request = archive_request(http, endpoints, location).await?;
    let mut response = http
        .send(request.timeout(ARCHIVE_TIMEOUT))
        .await
        .map_err(|error| explain(error, location))?;

    let (sender, receiver) = tokio::sync::mpsc::channel(16);
    let unpack = tokio::task::spawn_blocking(move || unpack(Chunks::new(receiver), &exclude));
    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => Ok(chunk.to_vec()),
            Ok(None) => break,
            Err(error) => Err(HttpError::from(error).to_string()),
        };
        let failed = chunk.is_err();
        // The receiver is gone once unpacking failed, which is reported below.
        if sender.send(chunk).await.is_err() || failed {
            break;
        }
    }
    drop(sender);
    unpack.await?.context("the download is not usable")
}

fn explain(error: HttpError, location: &Location) -> anyhow::Error {
    let Location::Remote { token, .. } = location else {
        return error.into();
    };
    let refused = match &error {
        HttpError::NotFound => true,
        HttpError::Status { status, .. } => matches!(status.as_u16(), 401 | 403),
        _ => false,
    };
    if !refused {
        return anyhow!("{location} could not be downloaded: {error}");
    }
    if token.is_some() {
        anyhow!("{location} was not found, or the token may not read it")
    } else {
        anyhow!("{location} was not found or is private; set `token` for a private repository")
    }
}

async fn archive_request(
    http: &Http,
    endpoints: &Endpoints,
    location: &Location,
) -> Result<reqwest::RequestBuilder> {
    let Location::Remote {
        repo,
        branch,
        token,
        provider,
    } = location
    else {
        bail!("not a remote repository");
    };
    let host = endpoints.host(&repo.host);
    let path = &repo.path;
    // Redirects to another host drop this header, so the token stays private.
    let authorize = |request: reqwest::RequestBuilder| match token {
        Some(token) => request.bearer_auth(token.expose()),
        None => request,
    };
    let provider = match provider {
        Some(provider) => *provider,
        None => guess_provider(http, &repo.host, &host).await,
    };
    let url = match provider {
        Provider::Github => {
            let api = if repo.is_github() {
                endpoints.github_api.clone()
            } else {
                format!("{host}/api/v3")
            };
            let branch = branch.as_ref().map(|b| format!("/{b}")).unwrap_or_default();
            format!("{api}/repos/{path}/tarball{branch}")
        }
        Provider::Gitlab => {
            let project = path.replace('/', "%2F");
            let branch = branch.as_ref().map(|b| format!("?sha={b}"));
            let branch = branch.unwrap_or_default();
            format!("{host}/api/v4/projects/{project}/repository/archive.tar.gz{branch}")
        }
        Provider::Gitea => {
            #[derive(Deserialize)]
            struct Info {
                default_branch: String,
            }
            let api = format!("{host}/api/v1/repos/{path}");
            let branch = match branch {
                Some(branch) => branch.clone(),
                None => {
                    let found = http.json::<Info>(authorize(http.get(&api))).await;
                    found.map_err(|e| explain(e, location))?.default_branch
                }
            };
            format!("{api}/archive/{branch}.tar.gz")
        }
        Provider::Bitbucket => {
            let branch = branch.as_deref().unwrap_or("HEAD");
            format!("{host}/{path}/get/{branch}.tar.gz")
        }
    };
    Ok(authorize(http.get(&url)))
}

/// Self-managed hosts do not show their software in the name. Gitea answers this
/// request to anyone; what does not is assumed to be GitLab.
pub async fn guess_provider(http: &Http, name: &str, base: &str) -> Provider {
    #[derive(Deserialize)]
    struct Info {
        #[allow(dead_code)]
        version: String,
    }
    if let Some(provider) = Provider::of_host(name) {
        return provider;
    }
    let request = http.get(&format!("{base}/api/v1/version"));
    match http.json::<Info>(request).await {
        Ok(_) => Provider::Gitea,
        Err(_) => Provider::Gitlab,
    }
}

type Chunk = std::result::Result<Vec<u8>, String>;

/// Lets blocking code read what an async download produces.
struct Chunks {
    receiver: tokio::sync::mpsc::Receiver<Chunk>,
    current: Vec<u8>,
    position: usize,
}

impl Chunks {
    fn new(receiver: tokio::sync::mpsc::Receiver<Chunk>) -> Self {
        Self {
            receiver,
            current: Vec::new(),
            position: 0,
        }
    }
}

impl Read for Chunks {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        while self.position == self.current.len() {
            match self.receiver.blocking_recv() {
                Some(Ok(chunk)) => {
                    self.current = chunk;
                    self.position = 0;
                }
                Some(Err(error)) => return Err(std::io::Error::other(error)),
                None => return Ok(0),
            }
        }
        let rest = &self.current[self.position..];
        let length = rest.len().min(buffer.len());
        buffer[..length].copy_from_slice(&rest[..length]);
        self.position += length;
        Ok(length)
    }
}

fn unpack(archive: impl Read, exclude: &[String]) -> Result<Files> {
    let unpacked = flate2::read::GzDecoder::new(archive).take(MAX_UNPACKED);
    let mut archive = tar::Archive::new(unpacked);
    let mut files = Files::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.to_string_lossy().into_owned();
        // Everything is inside one directory named after the commit.
        let Some((_, path)) = path.split_once('/') else {
            continue;
        };
        let path = path.to_owned();
        if detect::is_relevant(&path) && !is_covered(&path, exclude) {
            let text = read_text(&mut entry).with_context(|| path.clone())?;
            files.insert(path, text);
        }
    }
    Ok(files)
}

/// What was found, for people: `12 packages and 340 indirect ones`.
pub fn describe(report: &RepositoryReport) -> String {
    let mut text = plural(report.direct, "component", "components");
    if report.indirect > 0 {
        text.push_str(&format!(
            " and {}",
            plural(
                report.indirect,
                "indirect dependency",
                "indirect dependencies"
            )
        ));
    }
    if report.development > 0 {
        text.push_str(&format!(
            "; {} left out",
            plural(
                report.development,
                "development package",
                "development packages"
            )
        ));
    }
    text
}

/// Expands a leading `~` the way shells do.
pub fn expand_home(path: &str) -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match (path.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            PathBuf::from(home).join(rest.trim_start_matches('/'))
        }
        _ => PathBuf::from(path),
    }
}
