//! Finds the software a repository uses by reading its package manager files.
//!
//! Nothing is executed. Exact versions come from lock files; a version range in a
//! manifest does not say what is installed, so it is listed as skipped instead.

mod docker;
pub mod graph;
mod javascript;
mod jvm;
mod other;
pub mod private;
mod python;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::Result;

use self::graph::{Graph, Manager, Node};
use crate::catalog;
use crate::model::Skipped;
use crate::package::{Package, Registry, Repo, Source};
use crate::urgency::System;
use crate::version::Version;

/// Directories with installed, generated or copied software.
const IGNORED_DIRECTORIES: &[&str] = &[
    ".git",
    ".gradle",
    ".next",
    ".nuxt",
    ".nx",
    ".pnpm-store",
    ".terraform",
    ".tox",
    ".venv",
    ".yarn",
    "Pods",
    "__pycache__",
    "bower_components",
    "build",
    "dist",
    "node_modules",
    "site-packages",
    "target",
    "vendor",
    "venv",
];

/// Contents of package manager files by path, relative to the repository.
pub type Files = BTreeMap<String, String>;

/// A component in an exact version, and the files that mention it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub source: Source,
    pub version: String,
    /// Named by the project itself rather than pulled in by a dependency.
    pub direct: bool,
    /// Only used to build or test.
    pub dev: bool,
    /// Like `dev`, or installed only because a package that the project lists for
    /// development fits what another one can work with.
    pub development: bool,
    pub files: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Detection {
    pub found: Vec<Found>,
    pub skipped: Vec<Skipped>,
    /// One for every lock file that tells who depends on whom.
    pub graphs: Vec<Graph>,
    /// Files that should have been understood but were not.
    pub problems: Vec<String>,
}

/// Whether a file in this directory is part of the project's own source.
pub fn is_ignored_directory(name: &str) -> bool {
    IGNORED_DIRECTORIES.contains(&name)
}

/// Whether `path` is a file that detection can read.
pub fn is_relevant(path: &str) -> bool {
    let (directory, name) = split(path);
    if directory.split('/').any(is_ignored_directory) {
        return false;
    }
    javascript::handles(name)
        || python::handles(path)
        || jvm::handles(name)
        || docker::handles(name)
        || other::handles(name)
}

pub fn detect(files: &Files) -> Detection {
    detect_with(files, &[])
}

/// What `private` covers is listed as skipped, like what is recognised as private.
pub fn detect_with(files: &Files, private: &[String]) -> Detection {
    let mut collector = Collector::default();
    for (path, text) in files {
        let result = javascript::read(files, path, text, &mut collector)
            .and_then(|()| python::read(files, path, text, &mut collector))
            .and_then(|()| jvm::read(files, path, text, &mut collector))
            .and_then(|()| docker::read(path, text, &mut collector))
            .and_then(|()| other::read(files, path, text, &mut collector));
        if let Err(error) = result {
            collector
                .problems
                .push(format!("{path} cannot be read: {error:#}"));
        }
    }
    let rules = private.iter().cloned().chain(private::scopes(files));
    collector.finish(&rules.collect::<Vec<_>>())
}

/// Where the software runs, if its Dockerfiles leave no doubt.
pub fn runs_on(files: &Files, found: &[Found], is_local: impl Fn(&str) -> bool) -> Vec<System> {
    // Installed on the computers of users, whatever else is in the repository.
    let desktop = ["npm:electron", "npm:@tauri-apps/cli", "npm:@tauri-apps/api"];
    let desktop = found
        .iter()
        .any(|f| desktop.contains(&f.source.to_string().as_str()));
    let files = files.iter().filter(|(path, _)| !is_local(path));
    if !desktop && docker::is_linux(files) {
        vec![System::Linux]
    } else {
        Vec::new()
    }
}

/// Directory and file name; the directory is empty at the top.
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn join(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_owned()
    } else {
        format!("{directory}/{name}")
    }
}

fn is_inside(path: &str, directory: &str) -> bool {
    directory.is_empty()
        || path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a file with one of these names is in `directory` or above it.
fn exists_above(files: &Files, directory: &str, names: &[&str]) -> bool {
    let mut directory = directory;
    loop {
        if names
            .iter()
            .any(|name| files.contains_key(&join(directory, name)))
        {
            return true;
        }
        if directory.is_empty() {
            return false;
        }
        directory = split(directory).0;
    }
}

#[derive(Debug, Default)]
struct Collector {
    found: HashMap<(Source, String), Found>,
    skipped: BTreeMap<(String, String), BTreeSet<String>>,
    graphs: BTreeMap<String, Graph>,
    origins: private::Origins,
    problems: Vec<String>,
}

impl Collector {
    /// Starts recording the packages of a lock file. Call it before adding them.
    fn graph(&mut self, file: &str, manager: Manager) -> &mut Graph {
        self.graphs
            .entry(file.to_owned())
            .or_insert_with(|| Graph::new(file, manager))
    }

    fn link(&mut self, file: &str, parent: Node, child: &Node, peer: bool) {
        if let Some(graph) = self.graphs.get_mut(file) {
            graph.link(parent, child, peer);
        }
    }

    fn link_by_name(&mut self, file: &str, parent: (&str, &str), child: &str) {
        if let Some(graph) = self.graphs.get_mut(file) {
            graph.link_by_name((parent.0.to_owned(), parent.1.to_owned()), child);
        }
    }

    /// Remembers which manifest names a package, and whether under another name.
    fn declare(&mut self, file: &str, node: &Node, workspace: &str, alias: bool) {
        if let Some(graph) = self.graphs.get_mut(file) {
            graph.declare(node, workspace, alias);
        }
    }

    fn package(
        &mut self,
        file: &str,
        registry: Registry,
        name: &str,
        version: &str,
        direct: bool,
        dev: bool,
    ) {
        match format!("{}:{name}", registry.as_str()).parse::<Package>() {
            Ok(package) => {
                if let Some(graph) = self.graphs.get_mut(file) {
                    graph.add(name, version.trim(), direct, dev);
                }
                self.add(file, Source::Package(package), version, direct, dev);
            }
            Err(_) => self.skip(file, name, "unusual package name"),
        }
    }

    /// Remembers the registry that a package was installed from.
    fn origin(&mut self, file: &str, registry: Registry, name: &str, url: &str) {
        self.origins.add(file, registry, name, url);
    }

    /// Takes out what must not be looked up anywhere.
    fn hide_private(&mut self, rules: &[String]) {
        let known = self.origins.private();
        let is_private = |source: &Source| {
            let by_origin = matches!(source, Source::Package(p)
                if known.iter().any(|(registry, name)| *registry == p.registry
                    && name.eq_ignore_ascii_case(&p.name)));
            let text = source.to_string();
            by_origin || rules.iter().any(|rule| private::matches(rule, &text))
        };
        let (hidden, found) = std::mem::take(&mut self.found)
            .into_iter()
            .partition::<HashMap<_, _>, _>(|((source, _), _)| is_private(source));
        self.found = found;
        for ((source, _), package) in hidden {
            let name = source.default_name();
            for file in &package.files {
                self.skip(file, name, "private, so not looked up");
                if let Some(graph) = self.graphs.get_mut(file) {
                    let names = graph.nodes.keys().map(|(name, _)| name);
                    let same = names.filter(|n| n.eq_ignore_ascii_case(name)).cloned();
                    let same = same.collect::<Vec<_>>();
                    graph.private.extend(same);
                }
            }
        }
    }

    fn repo(&mut self, file: &str, repo: &str, version: &str) {
        match repo.parse::<Repo>() {
            Ok(repo) => self.add(file, Source::Repo(repo), version, true, false),
            Err(_) => self.skip(file, repo, "not a public git address"),
        }
    }

    fn add(&mut self, file: &str, source: Source, version: &str, direct: bool, dev: bool) {
        let version = version.trim();
        if Version::parse(version).is_none() {
            self.skip(file, source.default_name(), "no exact version");
            return;
        }
        let entry = self
            .found
            .entry((source.clone(), version.to_owned()))
            .or_insert_with(|| Found {
                source,
                version: version.to_owned(),
                direct,
                dev,
                development: false,
                files: Vec::new(),
            });
        entry.direct |= direct;
        entry.dev &= dev;
        if !entry.files.iter().any(|f| f == file) {
            entry.files.push(file.to_owned());
        }
    }

    fn skip(&mut self, file: &str, name: &str, reason: &str) {
        self.skipped
            .entry((file.to_owned(), reason.to_owned()))
            .or_default()
            .insert(name.to_owned());
    }

    fn finish(mut self, private: &[String]) -> Detection {
        self.hide_private(private);
        let mut found = self.found.into_values().collect::<Vec<_>>();
        for package in &mut found {
            let graphs = &self.graphs;
            let node = (package.source.default_name(), package.version.as_str());
            package.development = package.dev
                || package.files.iter().all(|file| {
                    let graph = graphs.get(file);
                    graph.is_some_and(|graph| graph.is_for_development(node))
                });
        }
        merge_runtimes(&mut found);
        found.sort_by_cached_key(|f| (!f.direct, f.source.to_string(), f.version.clone()));
        let skipped = self
            .skipped
            .into_iter()
            .map(|((file, reason), names)| Skipped {
                file,
                names: names.into_iter().collect(),
                reason,
            })
            .collect();
        let mut graphs = self.graphs.into_values().collect::<Vec<_>>();
        for graph in &mut graphs {
            graph.finish();
        }
        Detection {
            found,
            skipped,
            graphs,
            problems: self.problems,
        }
    }
}

/// `.nvmrc` and `FROM node:…` name the same thing; the image says more.
fn merge_runtimes(found: &mut Vec<Found>) {
    let numbers = |version: &str| {
        Version::parse(version).map(|v| (0..v.precision()).map(|i| v.part(i)).collect::<Vec<_>>())
    };
    let runtimes = found
        .iter()
        .filter(|f| matches!(f.source, Source::Repo(_)))
        .cloned()
        .collect::<Vec<_>>();
    for runtime in runtimes {
        let Source::Repo(repo) = &runtime.source else {
            continue;
        };
        let image = found.iter_mut().find(|f| {
            matches!(&f.source, Source::Package(p) if p.registry == Registry::Docker)
                && catalog::find(&f.source).is_some_and(|known| known.repo == repo.path)
                && numbers(&f.version) == numbers(&runtime.version)
        });
        if let Some(image) = image {
            image.files.extend(runtime.files.clone());
            found.retain(|f| *f != runtime);
        }
    }
}

/// Every node that can be reached from `start`.
fn reachable<'a>(
    start: impl IntoIterator<Item = String>,
    next: impl Fn(&str) -> Vec<String> + 'a,
) -> HashSet<String> {
    let mut queue = start.into_iter().collect::<VecDeque<_>>();
    let mut seen = HashSet::new();
    while let Some(node) = queue.pop_front() {
        if seen.contains(&node) {
            continue;
        }
        queue.extend(next(&node));
        seen.insert(node);
    }
    seen
}

/// `1.2.3` from `=1.2.3`, `==1.2.3` or `v1.2.3`; nothing from a range.
fn exact(text: &str) -> Option<&str> {
    let text = text.trim().trim_start_matches('=').trim();
    let digits = text.strip_prefix('v').unwrap_or(text);
    let ok = digits.starts_with(|c: char| c.is_ascii_digit())
        && digits.contains('.')
        && !digits.contains([' ', ',', '|', '*', '<', '>', '^', '~', '$'])
        && !digits.split('.').any(|part| matches!(part, "x" | "+"));
    ok.then_some(text)
}

fn toml(text: &str) -> Result<toml::Table> {
    Ok(text.parse::<toml::Table>()?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub mod tests {
    use super::*;

    pub fn files(entries: &[(&str, &str)]) -> Files {
        entries
            .iter()
            .inspect(|(path, _)| assert!(is_relevant(path), "{path} is not read"))
            .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
            .collect()
    }

    /// `name@version`, with `~` for indirect and `?` for development packages.
    pub fn summary(entries: &[(&str, &str)]) -> Vec<String> {
        let detection = detect(&files(entries));
        assert_eq!(detection.problems, Vec::<String>::new());
        let mut all = detection
            .found
            .iter()
            .map(|f| {
                format!(
                    "{}@{}{}{}",
                    f.source,
                    f.version,
                    if f.direct { "" } else { "~" },
                    if f.dev { "?" } else { "" }
                )
            })
            .collect::<Vec<_>>();
        all.sort();
        all
    }

    /// Who pulls in `name`, as `direct > parent`, for every lock file.
    pub fn chains(entries: &[(&str, &str)], name: &str) -> Vec<String> {
        let detection = detect(&files(entries));
        let mut all = Vec::new();
        for graph in &detection.graphs {
            for node in graph.nodes.keys().filter(|(n, _)| n == name) {
                all.extend(graph.chains(node).into_iter().map(|chain| {
                    let names = chain.into_iter().map(|(name, _)| name);
                    names.collect::<Vec<_>>().join(" > ")
                }));
            }
        }
        all.sort();
        all
    }

    #[test]
    fn only_reads_the_projects_own_files() {
        assert!(is_relevant("package.json"));
        assert!(is_relevant("apps/api/Dockerfile"));
        assert!(is_relevant(".ci/docker-compose.test.yml"));
        assert!(!is_relevant("node_modules/a/package.json"));
        assert!(!is_relevant("apps/api/dist/package.json"));
        assert!(!is_relevant("src/main.rs"));
        assert!(!is_relevant("header-package.json"));
    }

    #[test]
    fn broken_files_are_reported() {
        let detection = detect(&files(&[("package-lock.json", "{")]));
        assert_eq!(detection.problems.len(), 1);
        assert!(detection.problems[0].starts_with("package-lock.json cannot be read"));
    }

    #[test]
    fn a_runtime_is_listed_once() {
        let found = detect(&files(&[
            (".nvmrc", "v24.1.0\n"),
            ("Dockerfile", "FROM node:24.1.0-alpine\n"),
        ]))
        .found;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source.to_string(), "docker:node");
        assert_eq!(found[0].files, ["Dockerfile", ".nvmrc"]);
    }
}
