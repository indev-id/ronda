//! npm, pnpm, Yarn and Bun.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::graph::{Manager, Node, Override};
use super::{Collector, Files, exact, exists_above, is_inside, join, reachable, split};
use crate::package::Registry;

const LOCK_FILES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
];
/// Dependency groups of a manifest, and whether they are for development.
const GROUPS: [(&str, bool); 3] = [
    ("dependencies", false),
    ("optionalDependencies", false),
    ("devDependencies", true),
];

pub fn handles(name: &str) -> bool {
    matches!(name, "package.json" | ".npmrc" | ".yarnrc.yml") || LOCK_FILES.contains(&name)
}

pub fn read(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    match split(path).1 {
        "package.json" => manifest(files, path, text, out),
        "package-lock.json" | "npm-shrinkwrap.json" => npm(files, path, text, out),
        "pnpm-lock.yaml" => pnpm(files, path, text, out),
        "yarn.lock" => yarn(files, path, text, out),
        "bun.lock" => bun(files, path, text, out),
        "bun.lockb" => {
            out.skip(
                path,
                "all packages",
                "binary format; run `bun install --save-text-lockfile`",
            );
            Ok(())
        }
        _ => Ok(()),
    }
}

fn entries(value: &Value) -> impl Iterator<Item = (&String, &Value)> {
    value.as_object().into_iter().flatten()
}

fn object(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

/// A manifest only counts when no lock file covers it.
fn manifest(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    if exists_above(files, split(path).0, LOCK_FILES) {
        return Ok(());
    }
    let manifest: Value = serde_json::from_str(text)?;
    for (group, dev) in GROUPS {
        for (name, range) in entries(&manifest[group]) {
            let range = range.as_str().unwrap_or_default();
            match exact(range) {
                Some(version) => out.package(path, Registry::Npm, name, version, true, dev),
                None if is_local(range) => {}
                None => out.skip(path, name, "version range without a lock file"),
            }
        }
    }
    Ok(())
}

fn is_local(range: &str) -> bool {
    ["workspace:", "link:", "file:", "portal:"]
        .iter()
        .any(|prefix| range.starts_with(prefix))
}

/// `npm:other@^1.0.0` installs `other` under a different name.
fn is_alias(range: &str) -> bool {
    range
        .strip_prefix("npm:")
        .is_some_and(|rest| split_key(rest).is_some() || rest.starts_with('@'))
}

/// Versions that the project forces on its dependencies.
fn overrides(files: &Files, path: &str, lock: &Value) -> Vec<Override> {
    let manifest = files
        .get(&join(split(path).0, "package.json"))
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .unwrap_or_default();
    [
        &lock["overrides"],
        &manifest["overrides"],
        &manifest["pnpm"]["overrides"],
        &manifest["resolutions"],
    ]
    .into_iter()
    .flat_map(entries)
    .filter_map(|(selector, range)| {
        let range = range.as_str()?.to_owned();
        let selector = selector.trim_start_matches("**/");
        // `parent@1>name@2`; a `>` after `@`, a space or `|` belongs to a range.
        let arrow = selector
            .char_indices()
            .zip(selector.chars().skip(1))
            .find(|((_, before), c)| *c == '>' && !" |@".contains(*before))
            .map(|((at, before), _)| at + before.len_utf8());
        let plain = |text: &str| split_key(text).map_or(text, |(name, _)| name).to_owned();
        Some(match arrow {
            Some(at) => Override {
                parent: Some(plain(&selector[..at])),
                name: plain(&selector[at + 1..]),
                range,
            },
            None => Override {
                parent: None,
                name: plain(selector),
                range,
            },
        })
    })
    .collect()
}

fn npm(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let lock: Value = serde_json::from_str(text)?;
    out.graph(path, Manager::Npm).overrides = overrides(files, path, &Value::Null);
    let Some(packages) = object(&lock["packages"]) else {
        let manifest = files.get(&join(split(path).0, "package.json"));
        let manifest = manifest.map_or(Ok(Value::Null), |text| serde_json::from_str(text))?;
        let direct = GROUPS
            .iter()
            .flat_map(|(group, _)| entries(&manifest[*group]))
            .map(|(name, _)| name.as_str())
            .collect::<HashSet<_>>();
        npm_v1(path, &lock["dependencies"], Some(&direct), out);
        return Ok(());
    };
    let mut direct = HashSet::new();
    let mut start = HashSet::new();
    for (workspace, package) in packages.iter().filter(|(key, _)| !in_modules(key)) {
        for (group, dev) in GROUPS {
            for (name, _) in entries(&package[group]) {
                let found = npm_resolve(packages, workspace, name);
                direct.insert(found);
                start.extend(found.filter(|_| !dev).map(str::to_owned));
            }
        }
    }
    let development = only_for_development(
        start.iter().cloned().collect(),
        |key| {
            let package = &packages[key];
            let groups = [
                ("dependencies", false),
                ("optionalDependencies", false),
                ("peerDependencies", true),
            ];
            let needs = groups
                .iter()
                .flat_map(|(group, peer)| entries(&package[*group]).map(|(name, _)| (name, *peer)));
            needs
                .filter_map(|(name, peer)| {
                    Some((npm_resolve(packages, key, name)?.to_owned(), peer))
                })
                .collect()
        },
        |key| direct.contains(&Some(key)) && !start.contains(key),
    );
    for (key, package) in packages.iter().filter(|(key, _)| in_modules(key)) {
        let (Some(version), None) = (package["version"].as_str(), package["link"].as_bool()) else {
            continue;
        };
        let installed = key.rsplit("node_modules/").next().unwrap_or(key);
        let name = package["name"].as_str().unwrap_or(installed);
        if package["resolved"]
            .as_str()
            .is_some_and(|url| url.starts_with("git") || url.starts_with("file:"))
        {
            out.skip(path, name, "installed from git or a file");
            continue;
        }
        if let Some(url) = package["resolved"].as_str() {
            out.origin(path, Registry::Npm, name, url);
        }
        let dev = package["dev"].as_bool().unwrap_or(false);
        let direct = direct.contains(&Some(key.as_str()));
        out.package(path, Registry::Npm, name, version, direct, dev);
    }
    let node = |key: &str| -> Option<Node> {
        let package = &packages[key];
        let installed = key.rsplit("node_modules/").next().unwrap_or(key);
        let name = package["name"].as_str().unwrap_or(installed);
        Some((name.to_owned(), package["version"].as_str()?.to_owned()))
    };
    // The same version can be installed in several folders.
    let needed = packages.keys().filter(|key| {
        in_modules(key) && !development.contains(*key) && packages[*key]["dev"] != Value::Bool(true)
    });
    let needed = needed.filter_map(|key| node(key)).collect::<HashSet<_>>();
    let development = development.iter().filter_map(|key| node(key));
    let development = development
        .filter(|n| !needed.contains(n))
        .collect::<Vec<_>>();
    if let Some(graph) = out.graphs.get_mut(path) {
        graph.mark_development(development);
    }
    for (key, package) in packages {
        for (group, _) in GROUPS {
            for (name, range) in entries(&package[group]) {
                let Some(child) = npm_resolve(packages, key, name).and_then(node) else {
                    continue;
                };
                if !in_modules(key) {
                    let alias = range.as_str().is_some_and(is_alias);
                    out.declare(path, &child, key, alias);
                } else if group != "devDependencies"
                    && let Some(parent) = node(key)
                {
                    out.link(path, parent, &child, false);
                }
            }
        }
    }
    Ok(())
}

/// What production would do without if the project did not list some packages for
/// development. `@prisma/client` works with an installed `prisma`, for example, but
/// does not bring it.
///
/// `next` returns what a package needs, and whether it leaves the installation to
/// others. Packages that cannot be reached at all are not in the result.
fn only_for_development(
    start: Vec<String>,
    next: impl Fn(&str) -> Vec<(String, bool)>,
    is_listed: impl Fn(&str) -> bool,
) -> HashSet<String> {
    let tools = RefCell::new(Vec::new());
    let needed = reachable(start, |key| {
        let (tool, needed): (Vec<_>, Vec<_>) = next(key)
            .into_iter()
            .partition(|(child, peer)| *peer && is_listed(child));
        tools
            .borrow_mut()
            .extend(tool.into_iter().map(|(key, _)| key));
        needed.into_iter().map(|(key, _)| key).collect()
    });
    let brought = reachable(tools.take(), |key| {
        next(key).into_iter().map(|(key, _)| key).collect()
    });
    brought.difference(&needed).cloned().collect()
}

fn in_modules(key: &str) -> bool {
    key.starts_with("node_modules/") || key.contains("/node_modules/")
}

/// Looks a dependency up the way Node.js does, from the inside out.
fn npm_resolve<'a>(packages: &'a Map<String, Value>, from: &str, name: &str) -> Option<&'a str> {
    let mut directory = from;
    loop {
        let key = join(directory, &format!("node_modules/{name}"));
        if let Some((key, _)) = packages.get_key_value(&key) {
            return Some(key);
        }
        if directory.is_empty() {
            return None;
        }
        directory = split(directory).0;
    }
}

fn npm_v1(path: &str, packages: &Value, direct: Option<&HashSet<&str>>, out: &mut Collector) {
    for (name, package) in entries(packages) {
        if let Some(version) = package["version"].as_str() {
            let direct = direct.is_some_and(|d| d.contains(name.as_str()));
            let dev = package["dev"].as_bool().unwrap_or(false);
            if let Some(url) = package["resolved"].as_str() {
                out.origin(path, Registry::Npm, name, url);
            }
            match version.strip_prefix("npm:").and_then(split_key) {
                Some((name, version)) => {
                    out.package(path, Registry::Npm, name, version, direct, dev);
                }
                None if version.contains(':') => {
                    out.skip(path, name, "installed from git or a file");
                }
                None => out.package(path, Registry::Npm, name, version, direct, dev),
            }
        }
        npm_v1(path, &package["dependencies"], None, out);
    }
}

/// `@scope/name` and `1.0.0` from `@scope/name@1.0.0`.
fn split_key(key: &str) -> Option<(&str, &str)> {
    let at = key.get(1..)?.find('@')? + 1;
    Some((&key[..at], &key[at + 1..]))
}

fn pnpm(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    // Newer releases put their own tools into a first document.
    out.graph(path, Manager::Pnpm);
    for document in serde_yaml_ng::Deserializer::from_str(text) {
        let lock = Value::deserialize(document)?;
        let found = overrides(files, path, &lock);
        out.graph(path, Manager::Pnpm).overrides.extend(found);
        pnpm_document(path, &lock, out);
    }
    Ok(())
}

fn pnpm_document(path: &str, lock: &Value, out: &mut Collector) {
    let major = match &lock["lockfileVersion"] {
        Value::String(text) => text.split('.').next().and_then(|n| n.parse().ok()),
        other => other.as_f64(),
    }
    .unwrap_or(9.0);
    // `/name/1.0.0_peers`, then `/name@1.0.0(peers)`, then `name@1.0.0(peers)`.
    let node = |name: &str, version: &str| {
        // Peers of the oldest format are appended as `_name@1.0.0`.
        let alias = major >= 6.0 && version.split('(').next().is_some_and(|v| v.contains('@'));
        if version.starts_with('/') || alias {
            version.to_owned()
        } else if major < 6.0 {
            format!("/{name}/{version}")
        } else if major < 9.0 {
            format!("/{name}@{version}")
        } else {
            format!("{name}@{version}")
        }
    };
    let identity = |key: &str| -> Option<(String, String)> {
        let key = key.trim_start_matches('/');
        let (name, version) = if major < 6.0 {
            let (name, version) = key.rsplit_once('/')?;
            (name, version.split('_').next()?)
        } else {
            split_key(key.split('(').next()?)?
        };
        Some((name.to_owned(), version.to_owned()))
    };

    let root = [lock];
    let importers = match object(&lock["importers"]) {
        Some(importers) => importers.values().collect::<Vec<_>>(),
        None => root.to_vec(),
    };
    let mut direct = HashMap::new();
    for (group, dev) in GROUPS {
        for (name, dependency) in importers.iter().flat_map(|i| entries(&i[group])) {
            let version = dependency.as_str().or(dependency["version"].as_str());
            if let Some(version) = version.filter(|v| !is_local(v)) {
                *direct.entry(node(name, version)).or_insert(dev) &= dev;
            }
        }
    }
    let graph = match &lock["snapshots"] {
        Value::Null => &lock["packages"],
        snapshots => snapshots,
    };
    let start = direct.iter().filter(|(_, dev)| !**dev);
    let production = reachable(start.map(|(key, _)| key.clone()), |key| {
        ["dependencies", "optionalDependencies"]
            .iter()
            .flat_map(|group| entries(&graph[key][*group]))
            .filter_map(|(name, version)| Some(node(name, version.as_str()?)))
            .collect()
    });
    // By name, as the version text also says which peers were used.
    let listed = |wanted: bool| {
        let direct = direct.iter().filter(move |(_, dev)| **dev == wanted);
        direct.filter_map(|(key, _)| identity(key))
    };
    let mut for_development = listed(true).collect::<HashSet<_>>();
    for node in listed(false) {
        for_development.remove(&node);
    }
    let start = direct.iter().filter(|(_, dev)| !**dev);
    let development = only_for_development(
        start.map(|(key, _)| key.clone()).collect(),
        |key| {
            let described = identity(key).map(|(name, version)| format!("{name}@{version}"));
            let described = &lock["packages"][described.unwrap_or_default()];
            let own = &graph[key];
            ["dependencies", "optionalDependencies"]
                .iter()
                .flat_map(|group| entries(&own[*group]))
                .filter_map(|(name, version)| {
                    let peer = [own, described]
                        .iter()
                        .any(|p| p["peerDependencies"].get(name).is_some());
                    Some((node(name, version.as_str()?), peer))
                })
                .collect()
        },
        |key| identity(key).is_some_and(|node| for_development.contains(&node)),
    );
    // One name and version can be installed several times with different peers.
    let needed = production.difference(&development);
    let needed = needed.filter_map(|k| identity(k)).collect::<HashSet<_>>();
    let development = development.iter().filter_map(|k| identity(k));
    let development = development
        .filter(|n| !needed.contains(n))
        .collect::<Vec<_>>();
    for (key, _) in entries(graph) {
        match identity(key) {
            Some((name, version)) if !version.contains([':', '/']) => {
                // The address is only written down if it is not the usual one.
                let described = [&lock["packages"][format!("{name}@{version}")], &graph[key]];
                let url = described
                    .iter()
                    .find_map(|d| d["resolution"]["tarball"].as_str())
                    .unwrap_or("https://registry.npmjs.org");
                out.origin(path, Registry::Npm, &name, url);
                out.package(
                    path,
                    Registry::Npm,
                    &name,
                    &version,
                    direct.contains_key(key),
                    !production.contains(key),
                );
            }
            _ => out.skip(path, key, "installed from git or a file"),
        }
    }

    if let Some(graph) = out.graphs.get_mut(path) {
        graph.mark_development(development);
    }
    for (key, package) in entries(graph) {
        let Some(parent) = identity(key) else {
            continue;
        };
        let described = &lock["packages"][format!("{}@{}", parent.0, parent.1)];
        let peers = [&package["peerDependencies"], &described["peerDependencies"]];
        for group in ["dependencies", "optionalDependencies"] {
            for (name, version) in entries(&package[group]) {
                let child = version.as_str().and_then(|v| identity(&node(name, v)));
                if let Some(child) = child {
                    let peer = peers.iter().any(|p| p.get(name).is_some());
                    out.link(path, parent.clone(), &child, peer);
                }
            }
        }
    }
    let importers = match object(&lock["importers"]) {
        Some(importers) => importers.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        None => vec![(".", lock)],
    };
    for (workspace, importer) in importers {
        for (name, dependency) in GROUPS.iter().flat_map(|(g, _)| entries(&importer[*g])) {
            let version = dependency.as_str().or(dependency["version"].as_str());
            if let Some(child) = version.and_then(|v| identity(&node(name, v))) {
                let alias = child.0 != *name;
                let workspace = if workspace == "." { "" } else { workspace };
                out.declare(path, &child, workspace, alias);
            }
        }
    }
}

#[derive(Debug, Default)]
struct YarnEntry {
    name: String,
    version: String,
    /// Where it was downloaded from, if the file says so.
    url: Option<String>,
    dependencies: Vec<(String, String)>,
}

fn yarn(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let (manager, (specs, packages)) = if text.contains("__metadata:") {
        (Manager::Yarn, yarn_berry(text)?)
    } else {
        (Manager::YarnClassic, yarn_classic(text))
    };
    out.graph(path, manager).overrides = overrides(files, path, &Value::Null);
    let find = |name: &str, range: &str| {
        [
            format!("{name}@{range}"),
            format!("{name}@npm:{range}"),
            // Classic lock files do not mention where `npm:` came from.
            format!("{name}@{}", range.trim_start_matches("npm:")),
        ]
        .iter()
        .find_map(|spec| specs.get(spec).copied())
    };
    let directory = split(path).0;
    let mut direct = HashMap::new();
    let mut declared = Vec::new();
    for (file, text) in files {
        if split(file).1 != "package.json" || !is_inside(file, directory) {
            continue;
        }
        let manifest: Value =
            serde_json::from_str(text).with_context(|| format!("{file} is not valid"))?;
        for (group, dev) in GROUPS {
            for (name, range) in entries(&manifest[group]) {
                let range = range.as_str().unwrap_or_default();
                if let Some(index) = find(name, range) {
                    let workspace = split(file).0.strip_prefix(directory).unwrap_or_default();
                    let workspace = workspace.trim_start_matches('/').to_owned();
                    declared.push((index, workspace, is_alias(range)));
                    *direct.entry(index).or_insert(dev) &= dev;
                }
            }
        }
    }
    let start = direct.iter().filter(|(_, dev)| !**dev);
    let production = reachable(start.map(|(index, _)| index.to_string()), |index| {
        let package = index.parse::<usize>().ok().and_then(|i| packages.get(i));
        package
            .into_iter()
            .flat_map(|p| &p.dependencies)
            .filter_map(|(name, range)| find(name, range))
            .map(|index| index.to_string())
            .collect()
    });
    for (index, package) in packages.iter().enumerate() {
        if let Some(url) = &package.url {
            out.origin(path, Registry::Npm, &package.name, url);
        }
        out.package(
            path,
            Registry::Npm,
            &package.name,
            &package.version,
            direct.contains_key(&index),
            // Without manifests nothing is known about the purpose.
            !direct.is_empty() && !production.contains(&index.to_string()),
        );
    }
    let node = |index: usize| -> Node {
        let package = &packages[index];
        (package.name.clone(), package.version.clone())
    };
    for (index, package) in packages.iter().enumerate() {
        for (name, range) in &package.dependencies {
            if let Some(child) = find(name, range) {
                out.link(path, node(index), &node(child), false);
            }
        }
    }
    for (index, workspace, alias) in declared {
        out.declare(path, &node(index), &workspace, alias);
    }
    Ok(())
}

type Yarn = (HashMap<String, usize>, Vec<YarnEntry>);

fn yarn_classic(text: &str) -> Yarn {
    let unquote = |text: &str| text.trim().trim_matches('"').to_owned();
    let mut specs = HashMap::new();
    let mut packages: Vec<YarnEntry> = Vec::new();
    let mut in_dependencies = false;
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            let names = line.trim_end_matches(':').split(", ").map(unquote);
            let names = names.collect::<Vec<_>>();
            let first = names.first().and_then(|spec| split_key(spec));
            let name = first.map_or("", |(name, range)| {
                let alias = range.strip_prefix("npm:").and_then(split_key);
                alias.map_or(name, |(name, _)| name)
            });
            packages.push(YarnEntry {
                name: name.to_owned(),
                ..YarnEntry::default()
            });
            specs.extend(names.into_iter().map(|spec| (spec, packages.len() - 1)));
            in_dependencies = false;
            continue;
        }
        let Some(package) = packages.last_mut() else {
            continue;
        };
        if line.starts_with("    ") {
            if let (true, Some((name, range))) = (in_dependencies, line.trim().split_once(' ')) {
                package.dependencies.push((unquote(name), unquote(range)));
            }
            continue;
        }
        let line = line.trim();
        in_dependencies = matches!(line, "dependencies:" | "optionalDependencies:");
        if let Some(version) = line.strip_prefix("version ") {
            package.version = unquote(version);
        }
        if let Some(url) = line.strip_prefix("resolved ") {
            package.url = Some(unquote(url));
        }
    }
    (specs, packages)
}

fn yarn_berry(text: &str) -> Result<Yarn> {
    let lock: Value = serde_yaml_ng::from_str(text)?;
    let mut specs = HashMap::new();
    let mut packages = Vec::new();
    for (key, entry) in entries(&lock).filter(|(key, _)| *key != "__metadata") {
        // `name@npm:1.0.0`; workspaces and patches have other protocols.
        let resolution = entry["resolution"].as_str().unwrap_or_default();
        let Some((name, version)) =
            split_key(resolution).and_then(|(name, rest)| Some((name, rest.strip_prefix("npm:")?)))
        else {
            continue;
        };
        // `1.0.0::__archiveUrl=https%3A%2F%2F…` if the address is not the usual one.
        let (version, extra) = version.split_once("::").unwrap_or((version, ""));
        let url = extra.strip_prefix("__archiveUrl=");
        let url = url.map(|url| url.replace("%3A", ":").replace("%2F", "/"));
        for spec in key.split(", ") {
            specs.insert(spec.to_owned(), packages.len());
        }
        let dependencies = entries(&entry["dependencies"])
            .map(|(name, range)| (name.clone(), range.as_str().unwrap_or_default().to_owned()));
        packages.push(YarnEntry {
            name: name.to_owned(),
            version: version.to_owned(),
            url: Some(url.unwrap_or_else(|| "https://registry.npmjs.org".to_owned())),
            dependencies: dependencies.collect(),
        });
    }
    Ok((specs, packages))
}

fn bun(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    // JSON with trailing commas, which is valid YAML.
    let lock: Value = serde_yaml_ng::from_str(text)?;
    let packages = object(&lock["packages"]).context("no `packages`")?;
    out.graph(path, Manager::Bun).overrides = overrides(files, path, &Value::Null);
    // Keys are paths: `parent/name` if `parent` needs its own version of `name`.
    let resolve = |from: &str, name: &str| {
        let mut from = from;
        loop {
            let key = join(from, name);
            if packages.contains_key(&key) {
                return Some(key);
            }
            if from.is_empty() {
                return None;
            }
            from = split(from).0;
        }
    };
    let mut direct = HashMap::new();
    let mut declared = Vec::new();
    for (folder, workspace) in entries(&lock["workspaces"]) {
        let own = workspace["name"].as_str().unwrap_or_default();
        for (group, dev) in GROUPS {
            for (name, range) in entries(&workspace[group]) {
                if let Some(key) = resolve(own, name) {
                    let alias = range.as_str().is_some_and(is_alias);
                    declared.push((key.clone(), folder.clone(), alias));
                    *direct.entry(key).or_insert(dev) &= dev;
                }
            }
        }
    }
    let start = direct.iter().filter(|(_, dev)| !**dev);
    let needs = |key: &str| -> Vec<String> {
        let details = packages.get(key).and_then(Value::as_array);
        details
            .into_iter()
            .flatten()
            .filter(|part| part.is_object())
            .flat_map(|part| ["dependencies", "optionalDependencies"].map(|group| &part[group]))
            .flat_map(entries)
            .filter_map(|(name, _)| resolve(key, name))
            .collect()
    };
    let production = reachable(start.map(|(key, _)| key.clone()), needs);
    for (key, details) in packages {
        let Some((name, version)) = details[0].as_str().and_then(split_key) else {
            continue;
        };
        if version.starts_with("workspace:") {
            continue;
        }
        if version.contains([':', '/']) {
            out.skip(path, name, "installed from git or a file");
            continue;
        }
        // Empty means the usual registry.
        if let Some(url) = details[1].as_str() {
            let url = if url.is_empty() {
                "https://registry.npmjs.org"
            } else {
                url
            };
            out.origin(path, Registry::Npm, name, url);
        }
        out.package(
            path,
            Registry::Npm,
            name,
            version,
            direct.contains_key(key),
            !production.contains(key),
        );
    }
    let node = |key: &str| -> Option<Node> {
        let (name, version) = packages.get(key)?[0].as_str().and_then(split_key)?;
        Some((name.to_owned(), version.to_owned()))
    };
    for key in packages.keys() {
        for child in needs(key).iter().filter_map(|key| node(key)) {
            if let Some(parent) = node(key) {
                out.link(path, parent, &child, false);
            }
        }
    }
    for (key, folder, alias) in declared {
        if let Some(child) = node(&key) {
            out.declare(path, &child, &folder, alias);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::detect::tests::{chains, summary};

    const MANIFEST: &str =
        r#"{"dependencies": {"a": "^1.0.0"}, "devDependencies": {"t": "^3.0.0"}}"#;
    const EXPECTED: [&str; 4] = [
        "npm:@s/b@2.0.0~",
        "npm:a@1.0.1",
        "npm:t@3.1.0?",
        "npm:u@4.0.0~?",
    ];

    #[test]
    fn npm_lock() {
        let lock = r#"{"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"a": "^1.0.0"}, "workspaces": ["w"]},
            "w": {"devDependencies": {"t": "^3.0.0"}},
            "node_modules/w": {"resolved": "w", "link": true},
            "node_modules/a": {"version": "1.0.1", "dependencies": {"@s/b": "*"}},
            "node_modules/a/node_modules/@s/b": {"version": "2.0.0"},
            "node_modules/t": {"version": "3.1.0", "dev": true},
            "node_modules/u": {"version": "4.0.0", "dev": true}
        }}"#;
        assert_eq!(summary(&[("package-lock.json", lock)]), EXPECTED);
        assert_eq!(chains(&[("package-lock.json", lock)], "@s/b"), ["a"]);
        let old = r#"{"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.1", "dependencies": {"@s/b": {"version": "2.0.0"}}},
            "t": {"version": "3.1.0", "dev": true},
            "u": {"version": "4.0.0", "dev": true}
        }}"#;
        assert_eq!(
            summary(&[("package-lock.json", old), ("package.json", MANIFEST)]),
            EXPECTED
        );
    }

    /// Everything that is installed only because of a package for development.
    fn development(entries: &[(&str, &str)]) -> Vec<String> {
        let found = crate::detect::detect(&crate::detect::tests::files(entries)).found;
        let found = found.iter().filter(|f| f.development && !f.dev);
        let mut names = found
            .map(|f| f.source.default_name().to_owned())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    #[test]
    fn peers_for_development_are_told_apart() {
        // `client` works with `tool`, which the project lists for development.
        // `shared` is needed by both, and `react` is a peer that nobody lists.
        let pnpm = "lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      client: {specifier: ^1.0.0, version: 1.0.0(react@4.0.0)(tool@2.0.0)}
    devDependencies:
      tool: {specifier: ^2.0.0, version: 2.0.0}
packages:
  client@1.0.0: {peerDependencies: {tool: '*', react: '*'}}
snapshots:
  client@1.0.0(react@4.0.0)(tool@2.0.0):
    dependencies: {shared: 3.0.0, react: 4.0.0}
    optionalDependencies: {tool: 2.0.0}
  tool@2.0.0:
    dependencies: {shared: 3.0.0, spawn: 5.0.0}
  shared@3.0.0: {}
  react@4.0.0: {}
  spawn@5.0.0: {}
";
        assert_eq!(development(&[("pnpm-lock.yaml", pnpm)]), ["spawn", "tool"]);
        let npm = r#"{"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"client": "^1.0.0"}, "devDependencies": {"tool": "^2.0.0"}},
            "node_modules/client": {"version": "1.0.0", "dependencies": {"shared": "*"},
                "peerDependencies": {"tool": "*", "react": "*"}},
            "node_modules/tool": {"version": "2.0.0", "devOptional": true,
                "dependencies": {"shared": "*", "spawn": "*"}},
            "node_modules/shared": {"version": "3.0.0"},
            "node_modules/react": {"version": "4.0.0", "peer": true},
            "node_modules/spawn": {"version": "5.0.0", "devOptional": true}
        }}"#;
        assert_eq!(
            development(&[("package-lock.json", npm)]),
            ["spawn", "tool"]
        );
    }

    #[test]
    fn what_production_really_needs_is_not_for_development() {
        let lock = "lockfileVersion: '9.0'
importers:
  .:
    dependencies: {client: {specifier: ^1.0.0, version: 1.0.0}}
    devDependencies: {tool: {specifier: ^2.0.0, version: 2.0.0}}
snapshots:
  client@1.0.0: {dependencies: {tool: 2.0.0}}
  tool@2.0.0: {}
";
        assert!(development(&[("pnpm-lock.yaml", lock)]).is_empty());
    }

    #[test]
    fn pnpm_locks_of_every_generation() {
        let v9 = "lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1.0.0, version: 1.0.1(t@3.1.0)}
      local: {specifier: 'workspace:*', version: 'link:../local'}
    devDependencies:
      t: {specifier: ^3.0.0, version: 3.1.0}
packages:
  a@1.0.1: {}
snapshots:
  a@1.0.1(t@3.1.0):
    dependencies: {'@s/b': 2.0.0}
  '@s/b@2.0.0': {}
  t@3.1.0:
    dependencies: {u: 4.0.0}
  u@4.0.0: {}
";
        assert_eq!(summary(&[("pnpm-lock.yaml", v9)]), EXPECTED);
        assert_eq!(chains(&[("pnpm-lock.yaml", v9)], "@s/b"), ["a"]);
        let v6 = "lockfileVersion: '6.0'
dependencies:
  a: {specifier: ^1.0.0, version: 1.0.1}
devDependencies:
  t: {specifier: ^3.0.0, version: 3.1.0}
packages:
  /a@1.0.1:
    dependencies: {'@s/b': 2.0.0}
  /@s/b@2.0.0: {}
  /t@3.1.0:
    dependencies: {u: 4.0.0}
  /u@4.0.0: {}
";
        assert_eq!(summary(&[("pnpm-lock.yaml", v6)]), EXPECTED);
        assert_eq!(chains(&[("pnpm-lock.yaml", v6)], "@s/b"), ["a"]);
        let v5 = "lockfileVersion: 5.4
dependencies: {a: 1.0.1_t@3.1.0}
devDependencies: {t: 3.1.0}
packages:
  /a/1.0.1_t@3.1.0:
    dependencies: {'@s/b': 2.0.0}
  /@s/b/2.0.0: {}
  /t/3.1.0:
    dependencies: {u: 4.0.0}
  /u/4.0.0: {}
";
        assert_eq!(summary(&[("pnpm-lock.yaml", v5)]), EXPECTED);
        assert_eq!(chains(&[("pnpm-lock.yaml", v5)], "@s/b"), ["a"]);
    }

    #[test]
    fn yarn_classic_and_berry() {
        let classic = "# yarn lockfile v1\n\n\"@s/b@*\":\n  version \"2.0.0\"\n\na@^1.0.0, a@^1.0.1:\n  version \"1.0.1\"\n  dependencies:\n    \"@s/b\" \"*\"\n\nt@^3.0.0:\n  version \"3.1.0\"\n  dependencies:\n    u \"^4.0.0\"\n\nu@^4.0.0:\n  version \"4.0.0\"\n";
        let manifest = ("package.json", MANIFEST);
        assert_eq!(summary(&[("yarn.lock", classic), manifest]), EXPECTED);
        assert_eq!(chains(&[("yarn.lock", classic), manifest], "@s/b"), ["a"]);
        let berry = "__metadata:\n  version: 8\n\n\"@s/b@npm:*\":\n  version: 2.0.0\n  resolution: \"@s/b@npm:2.0.0\"\n\n\"a@npm:^1.0.0\":\n  version: 1.0.1\n  resolution: \"a@npm:1.0.1\"\n  dependencies:\n    \"@s/b\": \"npm:*\"\n\n\"root@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"root@workspace:.\"\n\n\"t@npm:^3.0.0\":\n  version: 3.1.0\n  resolution: \"t@npm:3.1.0\"\n  dependencies:\n    u: \"npm:^4.0.0\"\n\n\"u@npm:^4.0.0\":\n  version: 4.0.0\n  resolution: \"u@npm:4.0.0\"\n";
        assert_eq!(summary(&[("yarn.lock", berry), manifest]), EXPECTED);
        assert_eq!(chains(&[("yarn.lock", berry), manifest], "@s/b"), ["a"]);
    }

    #[test]
    fn bun_lock() {
        let lock = r#"{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "root",
      "dependencies": { "a": "^1.0.0", },
      "devDependencies": { "t": "^3.0.0", },
    },
  },
  "packages": {
    "a": ["a@1.0.1", "", { "dependencies": { "@s/b": "*" } }, "sha512-x"],
    "a/@s/b": ["@s/b@2.0.0", "", {}, "sha512-x"],
    "t": ["t@3.1.0", "", { "dependencies": { "u": "^4.0.0" } }, "sha512-x"],
    "u": ["u@4.0.0", "", {}, "sha512-x"],
    "w": ["w@workspace:packages/w"],
  }
}"#;
        assert_eq!(summary(&[("bun.lock", lock)]), EXPECTED);
        assert_eq!(chains(&[("bun.lock", lock)], "@s/b"), ["a"]);
    }

    #[test]
    fn overrides_of_every_manager() {
        let manifest = r#"{"overrides": {"a": "1", "nested": {"b": "1"}},
            "resolutions": {"**/@s/c": "2"},
            "pnpm": {"overrides": {"@s/p@^1>d@2": "3", "e@>=1 <2": "4", "f@<1>g": "5"}}}"#;
        let files = crate::detect::tests::files(&[("package.json", manifest)]);
        let found = super::overrides(&files, "yarn.lock", &serde_json::Value::Null);
        let found = found
            .iter()
            .map(|o| (o.parent.as_deref(), o.name.as_str(), o.range.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            found,
            [
                (None, "a", "1"),
                (Some("@s/p"), "d", "3"),
                (None, "e", "4"),
                (Some("f"), "g", "5"),
                (None, "@s/c", "2"),
            ]
        );
    }

    #[test]
    fn manifests_count_only_without_a_lock_file() {
        let manifest = r#"{"dependencies": {"a": "1.0.1", "b": "^2.0.0"}}"#;
        assert_eq!(summary(&[("app/package.json", manifest)]), ["npm:a@1.0.1"]);
        assert!(
            summary(&[
                ("app/package.json", manifest),
                ("yarn.lock", "# yarn lockfile v1\n")
            ])
            .is_empty()
        );
    }
}
