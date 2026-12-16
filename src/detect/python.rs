//! pip, Poetry, uv, PDM and Pipenv.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use toml::Value;

use super::graph::Manager;
use super::{Collector, Files, join, reachable, split, toml};
use crate::package::Registry;

static REQUIREMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)")
        .expect("static regex is valid")
});

pub fn handles(path: &str) -> bool {
    let name = split(path).1;
    matches!(
        name,
        "pyproject.toml" | "poetry.lock" | "uv.lock" | "pdm.lock" | "Pipfile" | "Pipfile.lock"
    ) || is_requirements(path)
}

fn is_requirements(path: &str) -> bool {
    let (directory, name) = split(path);
    name.ends_with(".txt")
        && (name.starts_with("requirements") || split(directory).1 == "requirements")
}

pub fn read(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let (directory, name) = split(path);
    match name {
        "poetry.lock" | "pdm.lock" => {
            let project = match files.get(&join(directory, "pyproject.toml")) {
                Some(text) => direct_names(&toml(text)?),
                None => HashSet::new(),
            };
            grouped_lock(path, &toml(text)?, &project, out);
        }
        "uv.lock" => uv(path, &toml(text)?, out),
        "Pipfile.lock" => {
            let direct = match files.get(&join(directory, "Pipfile")) {
                Some(text) => {
                    let file = toml(text)?;
                    let groups = ["packages", "dev-packages"].map(|g| file.get(g));
                    let tables = groups.into_iter().flatten().filter_map(Value::as_table);
                    Some(tables.flatten().map(|(n, _)| normalize(n)).collect())
                }
                None => None,
            };
            pipenv(path, text, direct, out)?;
        }
        "pyproject.toml" => {
            let locked = ["poetry.lock", "uv.lock", "pdm.lock"]
                .iter()
                .any(|lock| files.contains_key(&join(directory, lock)));
            if !locked {
                project(path, &toml(text)?, out);
            }
        }
        _ if is_requirements(path) => requirements(path, text, out),
        _ => {}
    }
    Ok(())
}

/// PyPI treats `Foo.Bar`, `foo_bar` and `foo-bar` as the same name.
fn normalize(name: &str) -> String {
    let mut result = String::new();
    for c in name.trim().to_lowercase().chars() {
        if !matches!(c, '-' | '_' | '.') {
            result.push(c);
        } else if !result.ends_with('-') {
            result.push('-');
        }
    }
    result
}

fn parts(requirement: &str) -> Option<(String, &str)> {
    let found = REQUIREMENT.captures(requirement.trim())?;
    Some((normalize(&found[1]), found.get(2)?.as_str().trim()))
}

fn pinned(range: &str) -> Option<&str> {
    let version = range.strip_prefix("===").or(range.strip_prefix("=="))?;
    let version = version.split_whitespace().next()?;
    (!version.contains([',', '*'])).then_some(version)
}

fn requirements(path: &str, text: &str, out: &mut Collector) {
    let name = path.to_lowercase();
    let dev = ["dev", "test", "lint", "docs"]
        .iter()
        .any(|word| name.contains(word));
    // Compiled files list everything and say where each package comes from.
    let compiled = text.lines().take(10).any(|line| {
        line.starts_with('#') && (line.contains("pip-compile") || line.contains("uv pip compile"))
    });
    let lines = text.lines().collect::<Vec<_>>();
    for (index, line) in lines.iter().enumerate() {
        if line.starts_with([' ', '#', '-']) || line.contains("://") {
            continue;
        }
        let Some((name, range)) = parts(line) else {
            continue;
        };
        let origin = lines[index + 1..]
            .iter()
            .take_while(|line| line.starts_with([' ', '#']))
            .chain([line])
            .any(|line| line.contains("via -r ") || line.contains("#   -r "));
        match pinned(range.trim_end_matches('\\').trim()) {
            Some(version) => {
                out.package(
                    path,
                    Registry::PyPi,
                    &name,
                    version,
                    !compiled || origin,
                    dev,
                );
            }
            None => out.skip(path, &name, "no exact version"),
        }
    }
}

fn strings(value: Option<&Value>) -> impl Iterator<Item = &str> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// Requirements of `[project]`, with development groups marked.
fn project_requirements(file: &toml::Table) -> Vec<(&str, bool)> {
    let project = file.get("project");
    let mut all = strings(project.and_then(|p| p.get("dependencies")))
        .map(|r| (r, false))
        .collect::<Vec<_>>();
    let optional = project.and_then(|p| p.get("optional-dependencies"));
    for (groups, dev) in [(optional, false), (file.get("dependency-groups"), true)] {
        for (_, group) in groups.and_then(Value::as_table).into_iter().flatten() {
            all.extend(strings(Some(group)).map(|r| (r, dev)));
        }
    }
    all
}

fn direct_names(file: &toml::Table) -> HashSet<String> {
    let mut names = project_requirements(file)
        .into_iter()
        .filter_map(|(requirement, _)| Some(parts(requirement)?.0))
        .collect::<HashSet<_>>();
    let tool = file.get("tool");
    if let Some(poetry) = tool.and_then(|t| t.get("poetry")) {
        let groups = poetry.get("group").and_then(Value::as_table);
        let tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
            .into_iter()
            .chain(
                groups
                    .into_iter()
                    .flatten()
                    .map(|(_, g)| g.get("dependencies")),
            );
        for table in tables.flatten().filter_map(Value::as_table) {
            names.extend(table.keys().map(|name| normalize(name)));
        }
    }
    let groups = tool
        .and_then(|t| t.get("pdm")?.get("dev-dependencies"))
        .and_then(Value::as_table);
    for (_, group) in groups.into_iter().flatten() {
        names.extend(strings(Some(group)).filter_map(|r| Some(parts(r)?.0)));
    }
    names
}

/// Without a lock file only `==` says what is installed.
fn project(path: &str, file: &toml::Table, out: &mut Collector) {
    let mut seen = HashSet::new();
    for (requirement, dev) in project_requirements(file) {
        let Some((name, range)) = parts(requirement) else {
            continue;
        };
        match pinned(range) {
            Some(version) => out.package(path, Registry::PyPi, &name, version, true, dev),
            None => out.skip(path, &name, "version range without a lock file"),
        }
        seen.insert(name);
    }
    for name in direct_names(file) {
        if name != "python" && !seen.contains(&name) {
            out.skip(path, &name, "version range without a lock file");
        }
    }
}

fn packages(lock: &toml::Table) -> impl Iterator<Item = &Value> {
    lock.get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn grouped_lock(path: &str, lock: &toml::Table, direct: &HashSet<String>, out: &mut Collector) {
    let manager = if split(path).1 == "pdm.lock" {
        Manager::Pdm
    } else {
        Manager::Poetry
    };
    out.graph(path, manager);
    for package in packages(lock) {
        let (Some(name), Some(version)) = (text(package, "name"), text(package, "version")) else {
            continue;
        };
        let groups = strings(package.get("groups")).collect::<Vec<_>>();
        let dev = text(package, "category") == Some("dev")
            || (!groups.is_empty() && !groups.iter().any(|g| matches!(*g, "main" | "default")));
        let name = normalize(name);
        let url = package.get("source").and_then(|s| text(s, "url"));
        // Without a manifest nothing tells them apart.
        let direct = direct.is_empty() || direct.contains(&name);
        out.origin(
            path,
            Registry::PyPi,
            &name,
            url.unwrap_or("https://pypi.org"),
        );
        out.package(path, Registry::PyPi, &name, version, direct, dev);
        // Poetry writes a table, PDM a list of requirements.
        match package.get("dependencies") {
            Some(Value::Table(table)) => {
                for child in table.keys() {
                    out.link_by_name(path, (&name, version), &normalize(child));
                }
            }
            list => {
                for (child, _) in strings(list).filter_map(parts) {
                    out.link_by_name(path, (&name, version), &child);
                }
            }
        }
    }
}

fn uv(path: &str, lock: &toml::Table, out: &mut Collector) {
    let names = |value: Option<&Value>| {
        value
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|d| text(d, "name").map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let is_local = |package: &Value| {
        let source = package.get("source").and_then(Value::as_table);
        source.is_some_and(|s| {
            ["virtual", "editable", "directory"]
                .iter()
                .any(|kind| s.contains_key(*kind))
        })
    };
    let nested = |package: &Value, key: &str| {
        let groups = package.get(key).and_then(Value::as_table);
        groups
            .into_iter()
            .flatten()
            .flat_map(|(_, group)| names(Some(group)))
            .collect::<Vec<_>>()
    };
    let mut production = HashSet::new();
    let mut development = HashSet::new();
    let mut graph: HashMap<String, Vec<String>> = HashMap::new();
    for package in packages(lock) {
        let mut needs = names(package.get("dependencies"));
        needs.extend(nested(package, "optional-dependencies"));
        if is_local(package) {
            development.extend(nested(package, "dev-dependencies"));
            production.extend(needs);
        } else if let Some(name) = text(package, "name") {
            graph.entry(name.to_owned()).or_default().extend(needs);
        }
    }
    let used = reachable(production.iter().cloned(), |name| {
        graph.get(name).cloned().unwrap_or_default()
    });
    out.graph(path, Manager::Uv);
    for package in packages(lock).filter(|p| !is_local(p)) {
        if let (Some(name), Some(version)) = (text(package, "name"), text(package, "version")) {
            let url = package.get("source").and_then(|s| text(s, "registry"));
            if let Some(url) = url {
                out.origin(path, Registry::PyPi, name, url);
            }
            let direct = production.contains(name) || development.contains(name);
            out.package(
                path,
                Registry::PyPi,
                name,
                version,
                direct,
                !used.contains(name),
            );
            for child in graph.get(name).into_iter().flatten() {
                out.link_by_name(path, (name, version), child);
            }
        }
    }
}

fn pipenv(
    path: &str,
    text: &str,
    direct: Option<HashSet<String>>,
    out: &mut Collector,
) -> Result<()> {
    let lock: serde_json::Value = serde_json::from_str(text)?;
    for (group, dev) in [("default", false), ("develop", true)] {
        for (name, package) in lock[group].as_object().into_iter().flatten() {
            let name = normalize(name);
            let is_direct = direct.as_ref().is_none_or(|names| names.contains(&name));
            match package["version"].as_str().and_then(pinned) {
                Some(version) => {
                    out.package(path, Registry::PyPi, &name, version, is_direct, dev);
                }
                None => out.skip(path, &name, "installed from git or a file"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::detect::tests::{chains, summary};

    #[test]
    fn requirements_files() {
        let plain = "# comment\nDjango[argon2]==4.2.1 ; python_version > '3'\nrequests>=2\n-r other.txt\nfoo_bar==1.0 \\\n    --hash=sha256:x\n";
        assert_eq!(
            summary(&[
                ("requirements.txt", plain),
                ("requirements-dev.txt", "pytest==8.0.0\n")
            ]),
            [
                "pypi:django@4.2.1",
                "pypi:foo-bar@1.0",
                "pypi:pytest@8.0.0?"
            ]
        );
        let compiled = "# This file is autogenerated by pip-compile\nasgiref==3.7.2\n    # via django\ndjango==4.2.1\n    # via -r requirements.in\n";
        assert_eq!(
            summary(&[("requirements.txt", compiled)]),
            ["pypi:asgiref@3.7.2~", "pypi:django@4.2.1"]
        );
    }

    #[test]
    fn poetry_and_uv() {
        let project = "[tool.poetry.dependencies]\npython = \"^3.12\"\nDjango = \"^4\"\n[tool.poetry.group.dev.dependencies]\npytest = \"*\"\n";
        let lock = "[[package]]\nname = \"django\"\nversion = \"4.2.1\"\ngroups = [\"main\"]\n[package.dependencies]\nasgiref = \">=3.6,<4\"\n[[package]]\nname = \"asgiref\"\nversion = \"3.7.2\"\ngroups = [\"main\", \"dev\"]\n[[package]]\nname = \"pytest\"\nversion = \"8.0.0\"\ngroups = [\"dev\"]\n";
        let expected = [
            "pypi:asgiref@3.7.2~",
            "pypi:django@4.2.1",
            "pypi:pytest@8.0.0?",
        ];
        assert_eq!(
            summary(&[("pyproject.toml", project), ("poetry.lock", lock)]),
            expected
        );
        let uv = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"django\" }]\n[package.dev-dependencies]\ndev = [{ name = \"pytest\" }]\n[[package]]\nname = \"django\"\nversion = \"4.2.1\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = [{ name = \"asgiref\" }]\n[[package]]\nname = \"asgiref\"\nversion = \"3.7.2\"\nsource = { registry = \"https://pypi.org/simple\" }\n[[package]]\nname = \"pytest\"\nversion = \"8.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        assert_eq!(summary(&[("uv.lock", uv)]), expected);
        assert_eq!(chains(&[("uv.lock", uv)], "asgiref"), ["django"]);
        let files = [("pyproject.toml", project), ("poetry.lock", lock)];
        assert_eq!(chains(&files, "asgiref"), ["django"]);
        let pdm = lock.replace(
            "[package.dependencies]\nasgiref = \">=3.6,<4\"",
            "dependencies = [\"asgiref<4,>=3.6\"]",
        );
        let files = [("pyproject.toml", project), ("pdm.lock", pdm.as_str())];
        assert_eq!(chains(&files, "asgiref"), ["django"]);
    }

    #[test]
    fn pipenv() {
        let lock = r#"{"default": {"django": {"version": "==4.2.1"}, "asgiref": {"version": "==3.7.2"}}, "develop": {"pytest": {"version": "==8.0.0"}}}"#;
        let file = "[packages]\ndjango = \"*\"\n[dev-packages]\npytest = \"*\"\n";
        assert_eq!(
            summary(&[("Pipfile", file), ("Pipfile.lock", lock)]),
            [
                "pypi:asgiref@3.7.2~",
                "pypi:django@4.2.1",
                "pypi:pytest@8.0.0?"
            ]
        );
    }
}
