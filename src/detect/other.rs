//! Cargo, Go, Composer, Bundler, NuGet, Swift and version files of runtimes.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use toml::Value;

use super::graph::Manager;
use super::{Collector, Files, exact, exists_above, is_inside, join, reachable, split, toml};
use crate::package::Registry;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex is valid")
}

static GEM: LazyLock<Regex> = LazyLock::new(|| re(r"^    (\S+) \(([^)]+)\)$"));
static NUGET_ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?s)<(PackageReference|PackageVersion|package)\s([^>]*?)(?:/>|>(.*?)</(?:PackageReference|PackageVersion|package)>)",
    )
});
static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| re(r#"(\w+)\s*=\s*"([^"]*)""#));
static VERSION_ELEMENT: LazyLock<Regex> =
    LazyLock::new(|| re(r"<Version>\s*([^<]+?)\s*</Version>"));

/// Lock files that were noticed but cannot be checked.
const UNSUPPORTED: &[&str] = &["mix.lock", "pubspec.lock", "Podfile.lock", "conan.lock"];

/// Files with one version, and what it is a version of.
const RUNTIME_FILES: &[(&str, &str)] = &[
    (".nvmrc", "nodejs/node"),
    (".node-version", "nodejs/node"),
    (".python-version", "python/cpython"),
    (".ruby-version", "ruby/ruby"),
    (".go-version", "golang/go"),
    (".terraform-version", "hashicorp/terraform"),
];

/// Tool names in `.tool-versions` and `mise.toml`.
const TOOLS: &[(&str, &str)] = &[
    ("nodejs", "nodejs/node"),
    ("node", "nodejs/node"),
    ("python", "python/cpython"),
    ("ruby", "ruby/ruby"),
    ("golang", "golang/go"),
    ("go", "golang/go"),
    ("rust", "rust-lang/rust"),
    ("php", "php/php-src"),
    ("deno", "denoland/deno"),
    ("bun", "oven-sh/bun"),
    ("terraform", "hashicorp/terraform"),
];

fn is_dotnet_project(name: &str) -> bool {
    [".csproj", ".fsproj", ".vbproj"]
        .iter()
        .any(|end| name.ends_with(end))
}

pub fn handles(name: &str) -> bool {
    matches!(
        name,
        "Cargo.toml"
            | "Cargo.lock"
            | "go.mod"
            | "composer.json"
            | "composer.lock"
            | "Gemfile"
            | "Gemfile.lock"
            | "packages.lock.json"
            | "packages.config"
            | "Directory.Packages.props"
            | "Package.resolved"
            | ".tool-versions"
            | "mise.toml"
            | ".mise.toml"
    ) || is_dotnet_project(name)
        || UNSUPPORTED.contains(&name)
        || RUNTIME_FILES.iter().any(|(file, _)| *file == name)
}

pub fn read(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let (directory, name) = split(path);
    match name {
        "Cargo.lock" => cargo(files, path, &toml(text)?, out)?,
        "Cargo.toml" if !exists_above(files, directory, &["Cargo.lock"]) => {
            out.skip(path, "all crates", "version ranges without a lock file");
        }
        "go.mod" => go(path, text, out),
        "composer.lock" => {
            let manifest = files.get(&join(directory, "composer.json"));
            composer(path, text, manifest, out)?;
        }
        "composer.json" if !files.contains_key(&join(directory, "composer.lock")) => {
            out.skip(path, "all packages", "version ranges without a lock file");
        }
        "Gemfile.lock" => bundler(path, text, out),
        "Gemfile" if !files.contains_key(&join(directory, "Gemfile.lock")) => {
            out.skip(path, "all gems", "version ranges without a lock file");
        }
        "packages.lock.json" => nuget_lock(path, text, out)?,
        "packages.config" | "Directory.Packages.props" => dotnet(path, text, out),
        "Package.resolved" => swift(path, text, out)?,
        ".tool-versions" => {
            for line in text.lines() {
                let mut words = line.split_whitespace();
                if let (Some(tool), Some(version)) = (words.next(), words.next()) {
                    runtime(path, tool, version, out);
                }
            }
        }
        "mise.toml" | ".mise.toml" => {
            let file = toml(text)?;
            let tools = file.get("tools").and_then(Value::as_table);
            for (tool, version) in tools.into_iter().flatten() {
                runtime(path, tool, version.as_str().unwrap_or_default(), out);
            }
        }
        _ if is_dotnet_project(name) => {
            if !files.contains_key(&join(directory, "packages.lock.json")) {
                dotnet(path, text, out);
            }
        }
        _ if UNSUPPORTED.contains(&name) => {
            out.skip(
                path,
                "all packages",
                "this package manager is not supported yet",
            );
        }
        _ => {
            if let Some((_, repo)) = RUNTIME_FILES.iter().find(|(file, _)| *file == name) {
                let version = text.lines().next().unwrap_or_default();
                exact_runtime(path, repo, version, out);
            }
        }
    }
    Ok(())
}

fn runtime(path: &str, tool: &str, version: &str, out: &mut Collector) {
    if let Some((_, repo)) = TOOLS.iter().find(|(name, _)| *name == tool) {
        exact_runtime(path, repo, version, out);
    }
}

fn exact_runtime(path: &str, repo: &str, version: &str, out: &mut Collector) {
    let version = version.trim();
    let number = version.trim_start_matches(|c: char| !c.is_ascii_digit());
    if number.split('.').count() >= 3 && exact(number).is_some() {
        out.repo(path, repo, number);
    } else {
        let name = split(repo).1;
        out.skip(path, &format!("{name} {version}"), "no exact version");
    }
}

fn cargo(files: &Files, path: &str, lock: &toml::Table, out: &mut Collector) -> Result<()> {
    let packages = lock
        .get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|package| {
            let get = |key: &str| package.get(key).and_then(Value::as_str);
            let needs = package.get("dependencies").and_then(Value::as_array);
            let needs = needs.into_iter().flatten().filter_map(Value::as_str);
            Some((
                get("name")?,
                get("version")?,
                get("source"),
                needs.collect::<Vec<_>>(),
            ))
        })
        .collect::<Vec<_>>();
    // Dependencies are `name`, or `name version` if several versions exist.
    let resolve = |text: &str| {
        let mut words = text.split(' ');
        let (name, version) = (words.next().unwrap_or_default(), words.next());
        packages
            .iter()
            .position(|(n, v, ..)| *n == name && version.is_none_or(|version| version == *v))
    };

    // The lock file does not say which dependencies are only for tests.
    let mut needed = HashSet::new();
    let mut for_tests = HashSet::new();
    let directory = split(path).0;
    for (file, text) in files {
        if split(file).1 == "Cargo.toml" && is_inside(file, directory) {
            let manifest = toml(text)?;
            cargo_names(&manifest, &mut needed, &mut for_tests);
            let targets = manifest.get("target").and_then(Value::as_table);
            for table in targets
                .into_iter()
                .flatten()
                .filter_map(|(_, t)| t.as_table())
            {
                cargo_names(table, &mut needed, &mut for_tests);
            }
        }
    }

    let mut direct = HashMap::new();
    for (_, _, _, needs) in packages.iter().filter(|(_, _, source, _)| source.is_none()) {
        for index in needs.iter().filter_map(|text| resolve(text)) {
            let name = packages[index].0;
            let dev = for_tests.contains(name) && !needed.contains(name);
            *direct.entry(index).or_insert(dev) &= dev;
        }
    }
    let start = direct.iter().filter(|(_, dev)| !**dev);
    let production = reachable(start.map(|(index, _)| index.to_string()), |index| {
        let package = index.parse::<usize>().ok().and_then(|i| packages.get(i));
        package
            .into_iter()
            .flat_map(|(_, _, _, needs)| needs)
            .filter_map(|text| resolve(text))
            .map(|index| index.to_string())
            .collect()
    });
    out.graph(path, Manager::Cargo);
    for (index, (name, version, source, _)) in packages.iter().enumerate() {
        match source {
            None => {}
            Some(source) if source.starts_with("registry+") || source.starts_with("sparse+") => {
                let dev = !production.contains(&index.to_string());
                let direct = direct.contains_key(&index);
                out.origin(path, Registry::Cargo, name, source);
                out.package(path, Registry::Cargo, name, version, direct, dev);
            }
            Some(_) => out.skip(path, name, "installed from git or a file"),
        }
    }
    let node = |index: usize| (packages[index].0.to_owned(), packages[index].1.to_owned());
    for (index, (_, _, source, needs)) in packages.iter().enumerate() {
        for child in needs.iter().filter_map(|text| resolve(text)) {
            if source.is_some() {
                out.link(path, node(index), &node(child), false);
            }
        }
    }
    Ok(())
}

fn cargo_names(table: &toml::Table, needed: &mut HashSet<String>, tests: &mut HashSet<String>) {
    for group in ["dependencies", "build-dependencies", "dev-dependencies"] {
        let names = if group == "dev-dependencies" {
            &mut *tests
        } else {
            &mut *needed
        };
        let entries = table.get(group).and_then(Value::as_table);
        for (name, details) in entries.into_iter().flatten() {
            let renamed = details.get("package").and_then(Value::as_str);
            names.insert(renamed.unwrap_or(name).to_owned());
        }
    }
}

fn go(path: &str, text: &str, out: &mut Collector) {
    let mut block = String::new();
    let mut required: Vec<(String, String, bool)> = Vec::new();
    let mut replaced: HashMap<String, Option<(String, String)>> = HashMap::new();
    let (mut language, mut toolchain) = (None, None);
    for line in text.lines() {
        let (code, comment) = line.split_once("//").unwrap_or((line, ""));
        let mut words = code.split_whitespace().collect::<Vec<_>>();
        match words.as_slice() {
            [] => continue,
            [")"] => {
                block.clear();
                continue;
            }
            [keyword, "("] => {
                block = (*keyword).to_owned();
                continue;
            }
            _ => {}
        }
        let keyword = if block.is_empty() {
            words.remove(0).to_owned()
        } else {
            block.clone()
        };
        match (keyword.as_str(), words.as_slice()) {
            ("require", [name, version]) => required.push((
                (*name).to_owned(),
                (*version).to_owned(),
                !comment.contains("indirect"),
            )),
            ("replace", [name, rest @ ..]) => {
                let target = rest.iter().position(|w| *w == "=>").map(|i| &rest[i + 1..]);
                let target = match target {
                    Some([name, version]) => Some(((*name).to_owned(), (*version).to_owned())),
                    _ => None,
                };
                replaced.insert((*name).to_owned(), target);
            }
            ("go", [version]) => language = Some((*version).to_owned()),
            ("toolchain", [version]) => {
                toolchain = Some(version.trim_start_matches("go").to_owned());
            }
            _ => {}
        }
    }
    // The file lists indirect modules, but not what needs them.
    out.graph(path, Manager::Go);
    for (name, version, direct) in required {
        match replaced.get(&name) {
            None => out.package(path, Registry::Go, &name, &version, direct, false),
            Some(Some((name, version))) => {
                out.package(path, Registry::Go, name, version, direct, false);
            }
            Some(None) => out.skip(path, &name, "replaced by a local directory"),
        }
    }
    if let Some(version) = toolchain.or(language).filter(|v| v.split('.').count() >= 3) {
        exact_runtime(path, "golang/go", &version, out);
    }
}

fn composer(path: &str, text: &str, manifest: Option<&String>, out: &mut Collector) -> Result<()> {
    let lock: serde_json::Value = serde_json::from_str(text)?;
    let manifest = match manifest {
        Some(text) => serde_json::from_str(text)?,
        None => serde_json::Value::Null,
    };
    let direct = ["require", "require-dev"]
        .iter()
        .flat_map(|group| manifest[*group].as_object().into_iter().flatten())
        .map(|(name, _)| name.to_lowercase())
        .collect::<HashSet<_>>();
    out.graph(path, Manager::Composer);
    for (group, dev) in [("packages", false), ("packages-dev", true)] {
        for package in lock[group].as_array().into_iter().flatten() {
            let (Some(name), Some(version)) =
                (package["name"].as_str(), package["version"].as_str())
            else {
                continue;
            };
            if package["dist"]["type"] == "path" || version.starts_with("dev-") {
                out.skip(path, name, "installed from git or a file");
                continue;
            }
            // Packagist wants to hear about installations; a repository does not.
            let url = package["notification-url"].as_str().unwrap_or_default();
            out.origin(path, Registry::Composer, name, url);
            let is_direct = manifest.is_null() || direct.contains(&name.to_lowercase());
            out.package(path, Registry::Composer, name, version, is_direct, dev);
            for (child, _) in package["require"].as_object().into_iter().flatten() {
                out.link_by_name(path, (name, version), child);
            }
        }
    }
    Ok(())
}

fn bundler(path: &str, text: &str, out: &mut Collector) {
    let mut section = "";
    let mut remote = "";
    let mut gems: Vec<(String, String)> = Vec::new();
    let mut needs = Vec::new();
    let mut direct = HashSet::new();
    for line in text.lines() {
        if !line.starts_with(' ') {
            section = line.trim();
        } else if let Some(url) = line.strip_prefix("  remote: ") {
            remote = url.trim();
        } else if let ("GEM", Some(found)) = (section, GEM.captures(line)) {
            // `1.15.0-x86_64-linux` is 1.15.0 for one platform.
            let version = found[2].split('-').next().unwrap_or_default().to_owned();
            out.origin(path, Registry::RubyGems, &found[1], remote);
            gems.push((found[1].to_owned(), version));
        } else if let ("GEM", true, Some(gem)) = (section, line.starts_with("      "), gems.last())
        {
            let child = line.split_whitespace().next().unwrap_or_default();
            needs.push((gem.clone(), child.to_owned()));
        } else if section == "DEPENDENCIES" {
            let name = line.split_whitespace().next().unwrap_or_default();
            direct.insert(name.trim_end_matches('!').to_owned());
        }
    }
    out.graph(path, Manager::Bundler);
    for ((name, version), child) in needs {
        out.link_by_name(path, (&name, &version), &child);
    }
    for (name, version) in gems {
        let is_direct = direct.contains(&name);
        out.package(path, Registry::RubyGems, &name, &version, is_direct, false);
    }
}

fn nuget_lock(path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let lock: serde_json::Value = serde_json::from_str(text)?;
    out.graph(path, Manager::NuGet);
    for (_, framework) in lock["dependencies"].as_object().into_iter().flatten() {
        for (name, package) in framework.as_object().into_iter().flatten() {
            if let Some(version) = package["resolved"].as_str() {
                let direct = package["type"] == "Direct";
                out.package(path, Registry::NuGet, name, version, direct, false);
                for (child, _) in package["dependencies"].as_object().into_iter().flatten() {
                    out.link_by_name(path, (name, version), child);
                }
            }
        }
    }
    Ok(())
}

fn dotnet(path: &str, text: &str, out: &mut Collector) {
    for element in NUGET_ELEMENT.captures_iter(text) {
        let attributes = ATTRIBUTE
            .captures_iter(&element[2])
            .map(|a| (a[1].to_lowercase(), a[2].to_owned()))
            .collect::<HashMap<_, _>>();
        let Some(name) = attributes.get("include").or(attributes.get("id")) else {
            continue;
        };
        let inner = element
            .get(3)
            .and_then(|body| VERSION_ELEMENT.captures(body.as_str()));
        let version = attributes
            .get("version")
            .cloned()
            .or_else(|| Some(inner?[1].to_owned()));
        match version.as_deref().map(|v| v.trim_matches(['[', ']'])) {
            Some(version) if exact(version).is_some() => {
                out.package(path, Registry::NuGet, name, version, true, false);
            }
            Some(_) => out.skip(path, name, "no exact version"),
            // Central package management: Directory.Packages.props has it.
            None => {}
        }
    }
}

fn swift(path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let file: serde_json::Value = serde_json::from_str(text)?;
    let pins = file["pins"]
        .as_array()
        .or(file["object"]["pins"].as_array());
    for pin in pins.into_iter().flatten() {
        let location = pin["location"].as_str().or(pin["repositoryURL"].as_str());
        let location = location.unwrap_or_default();
        match pin["state"]["version"].as_str() {
            Some(version) => out.repo(path, location, version),
            None => out.skip(path, location, "installed from a branch or commit"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::detect::tests::{chains, summary};

    #[test]
    fn cargo() {
        let manifest = "[dependencies]\na = \"1\"\n[dev-dependencies]\nt = \"3\"\n";
        let lock = "version = 4\n[[package]]\nname = \"me\"\nversion = \"0.1.0\"\ndependencies = [\"a\", \"t\"]\n[[package]]\nname = \"a\"\nversion = \"1.0.1\"\nsource = \"registry+https://x\"\ndependencies = [\"b 2.0.0\"]\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"registry+https://x\"\n[[package]]\nname = \"b\"\nversion = \"2.0.0\"\nsource = \"registry+https://x\"\n[[package]]\nname = \"t\"\nversion = \"3.1.0\"\nsource = \"registry+https://x\"\ndependencies = [\"b 1.0.0\"]\n";
        assert_eq!(
            summary(&[("Cargo.toml", manifest), ("Cargo.lock", lock)]),
            [
                "cargo:a@1.0.1",
                "cargo:b@1.0.0~?",
                "cargo:b@2.0.0~",
                "cargo:t@3.1.0?"
            ]
        );
        let files = [("Cargo.toml", manifest), ("Cargo.lock", lock)];
        assert_eq!(chains(&files, "b"), ["a", "t"]);
    }

    #[test]
    fn go_modules() {
        let text = "module me\n\ngo 1.22\ntoolchain go1.22.1\n\nrequire github.com/a/b v1.2.3\nrequire (\n\tgolang.org/x/net v0.17.0 // indirect\n\tgithub.com/c/local v1.0.0\n\tgithub.com/c/fork v1.0.0\n)\nreplace github.com/c/local => ../local\nreplace github.com/c/fork v1.0.0 => github.com/me/fork v1.0.1\n";
        assert_eq!(
            summary(&[("go.mod", text)]),
            [
                "github.com/golang/go@1.22.1",
                "go:github.com/a/b@v1.2.3",
                "go:github.com/me/fork@v1.0.1",
                "go:golang.org/x/net@v0.17.0~"
            ]
        );
    }

    #[test]
    fn composer_and_bundler() {
        let lock = r#"{"packages": [{"name": "a/b", "version": "v1.2.3", "require": {"php": "^8", "C/d": "^2"}}, {"name": "c/d", "version": "2.0.0"}], "packages-dev": [{"name": "t/t", "version": "3.0.0"}]}"#;
        let manifest = r#"{"require": {"php": "^8", "a/b": "^1"}, "require-dev": {"t/t": "^3"}}"#;
        assert_eq!(
            summary(&[("composer.json", manifest), ("composer.lock", lock)]),
            [
                "composer:a/b@v1.2.3",
                "composer:c/d@2.0.0~",
                "composer:t/t@3.0.0?"
            ]
        );
        let files = [("composer.json", manifest), ("composer.lock", lock)];
        assert_eq!(chains(&files, "c/d"), ["a/b"]);
        let gems = "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.15.0-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.7.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  nokogiri (~> 1.15)\n";
        assert_eq!(
            summary(&[("Gemfile.lock", gems)]),
            ["gem:nokogiri@1.15.0", "gem:racc@1.7.1~"]
        );
        assert_eq!(chains(&[("Gemfile.lock", gems)], "racc"), ["nokogiri"]);
    }

    #[test]
    fn dotnet() {
        let project = "<Project><ItemGroup><PackageReference Include=\"A\" Version=\"1.2.3\" /><PackageReference Include=\"B\"><Version>2.0.0</Version></PackageReference><PackageReference Include=\"C\" /><PackageReference Include=\"D\" Version=\"1.*\" /></ItemGroup></Project>";
        assert_eq!(
            summary(&[("src/App.csproj", project)]),
            ["nuget:A@1.2.3", "nuget:B@2.0.0"]
        );
        let lock = r#"{"dependencies": {"net8.0": {"A": {"type": "Direct", "resolved": "1.2.3", "dependencies": {"Z": "9.0.0"}}, "Z": {"type": "Transitive", "resolved": "9.0.0"}}}}"#;
        assert_eq!(
            summary(&[
                ("src/App.csproj", project),
                ("src/packages.lock.json", lock)
            ]),
            ["nuget:A@1.2.3", "nuget:Z@9.0.0~"]
        );
        assert_eq!(chains(&[("packages.lock.json", lock)], "Z"), ["A"]);
    }

    #[test]
    fn swift_and_runtimes() {
        let pins = r#"{"version": 2, "pins": [{"location": "https://github.com/a/b.git", "state": {"version": "1.2.3"}}, {"location": "https://github.com/a/c", "state": {"branch": "main"}}]}"#;
        assert_eq!(
            summary(&[("Package.resolved", pins)]),
            ["github.com/a/b@1.2.3"]
        );
        assert_eq!(
            summary(&[
                (
                    ".tool-versions",
                    "nodejs 22.1.0\npython 3.12\nunknown 1.0.0\n"
                ),
                (".ruby-version", "ruby-3.3.0\n")
            ]),
            [
                "github.com/nodejs/node@22.1.0",
                "github.com/ruby/ruby@3.3.0"
            ]
        );
    }
}
