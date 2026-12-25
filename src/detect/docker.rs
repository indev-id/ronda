//! Container images in Dockerfiles and Compose files.

use std::collections::HashMap;
use std::sync::LazyLock;

use anyhow::Result;
use regex::{Captures, Regex};
use serde_yaml_ng::Value;

use super::{Collector, split};
use crate::package::Registry;
use crate::version::Version;

/// Projects whose releases have two numbers; elsewhere `1.2` is a moving tag.
const TWO_PART_VERSIONS: &[&str] = &["postgres", "pgvector/pgvector", "postgis/postgis"];

static VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$(?:\{([A-Za-z_]\w*)(?::?-([^}]*))?\}|([A-Za-z_]\w*))")
        .expect("static regex is valid")
});

fn is_compose(name: &str) -> bool {
    (name.starts_with("docker-compose") || name.starts_with("compose"))
        && (name.ends_with(".yml") || name.ends_with(".yaml"))
}

fn is_dockerfile(name: &str) -> bool {
    matches!(name, "Dockerfile" | "Containerfile")
        || name.starts_with("Dockerfile.")
        || name.ends_with(".Dockerfile")
        || name.ends_with(".dockerfile")
}

pub fn handles(name: &str) -> bool {
    is_compose(name) || (is_dockerfile(name) && !name.ends_with(".dockerignore"))
}

pub fn read(path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let name = split(path).1;
    if is_compose(name) {
        compose(path, text, out)?;
    } else if handles(name) {
        dockerfile(path, text, out);
    }
    Ok(())
}

/// Whether every Dockerfile that looks like it is for production uses Linux.
pub fn is_linux<'a>(files: impl Iterator<Item = (&'a String, &'a String)>) -> bool {
    let mut found = false;
    for (path, text) in files {
        let mut words = path.split(|c: char| !c.is_alphanumeric());
        let other_purpose = words.any(|word| {
            let word = word.to_ascii_lowercase();
            matches!(
                word.as_str(),
                "ci" | "dev"
                    | "devcontainer"
                    | "e2e"
                    | "example"
                    | "examples"
                    | "local"
                    | "test"
                    | "tests"
            )
        });
        if !is_dockerfile(split(path).1) || other_purpose {
            continue;
        }
        let images = text.lines().filter_map(|line| {
            let line = line.trim().to_ascii_lowercase();
            line.strip_prefix("from ").map(str::to_owned)
        });
        for image in images {
            if ["windows", "nanoserver", "servercore"]
                .iter()
                .any(|w| image.contains(w))
            {
                return false;
            }
            found = true;
        }
    }
    found
}

/// `None` if a variable without a default remains.
fn substitute(text: &str, variables: &HashMap<String, String>) -> Option<String> {
    let mut complete = true;
    let text = VARIABLE.replace_all(text, |caps: &Captures<'_>| {
        let name = caps.get(1).or(caps.get(3)).map_or("", |m| m.as_str());
        let default = caps.get(2).map(|m| m.as_str().to_owned());
        let value = variables.get(name).cloned().or(default);
        complete &= value.is_some();
        value.unwrap_or_default()
    });
    let text = text.into_owned();
    complete.then_some(text)
}

fn dockerfile(path: &str, text: &str, out: &mut Collector) {
    let mut arguments = HashMap::new();
    let mut stages: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let Some(instruction) = words.next().map(str::to_ascii_uppercase) else {
            continue;
        };
        if instruction == "ARG" {
            for (name, value) in words.filter_map(|word| word.split_once('=')) {
                let value = value.trim_matches(['"', '\'']);
                if let Some(value) = substitute(value, &arguments) {
                    arguments.insert(name.to_owned(), value);
                }
            }
        } else if instruction == "FROM" {
            let mut words = words.filter(|word| !word.starts_with("--"));
            let Some(written) = words.next() else {
                continue;
            };
            let written = written.trim_matches(['"', '\'']);
            match substitute(written, &arguments) {
                Some(name) if name == "scratch" || stages.contains(&name.to_lowercase()) => {}
                Some(name) => image(path, &name, out),
                None => out.skip(path, written, "version set by a variable"),
            }
            if words.next().is_some_and(|w| w.eq_ignore_ascii_case("as")) {
                stages.extend(words.next().map(str::to_lowercase));
            }
        }
    }
}

fn compose(path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let mut document: Value = serde_yaml_ng::from_str(text)?;
    document.apply_merge()?;
    let services = document.get("services").and_then(Value::as_mapping);
    for (_, service) in services.into_iter().flatten() {
        // With `build`, `image` only names the result.
        if service.get("build").is_some() {
            continue;
        }
        let Some(written) = service.get("image").and_then(Value::as_str) else {
            continue;
        };
        match substitute(written, &HashMap::new()) {
            Some(name) => image(path, &name, out),
            None => out.skip(path, written, "version set by a variable"),
        }
    }
    Ok(())
}

fn image(path: &str, text: &str, out: &mut Collector) {
    let reference = text.split('@').next().unwrap_or(text);
    // A colon before the last slash belongs to the registry's port.
    let (name, tag) = match reference.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => (name, tag),
        _ => (reference, "latest"),
    };
    let name = name.strip_prefix("docker.io/").unwrap_or(name);
    let name = name.strip_prefix("library/").unwrap_or(name);
    if name.starts_with("localhost") {
        out.skip(path, &format!("{name}:{tag}"), "image of a local registry");
        return;
    }
    let needed = if TWO_PART_VERSIONS.contains(&name) {
        2
    } else {
        3
    };
    if Version::parse(tag).is_some_and(|version| version.precision() >= needed) {
        out.package(path, Registry::Docker, name, tag, true, false);
    } else {
        out.skip(
            path,
            &format!("{name}:{tag}"),
            "tag without an exact version",
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::detect::tests::{files, summary};

    #[test]
    fn dockerfiles() {
        let text = "ARG NODE=24.1.0\nFROM --platform=linux/amd64 node:${NODE}-alpine AS base\n\
                    FROM base AS builder\nFROM docker.io/library/nginx:1.25.3\nFROM scratch\n\
                    FROM $UNKNOWN\nFROM redis:7-alpine\nFROM localhost:5000/app:1.0.0@sha256:abc\n";
        assert_eq!(
            summary(&[("Dockerfile", text)]),
            ["docker:nginx@1.25.3", "docker:node@24.1.0-alpine"]
        );
        let skipped = crate::detect::detect(&files(&[("Dockerfile", text)])).skipped;
        assert_eq!(skipped.len(), 3, "{skipped:?}");
    }

    #[test]
    fn dockerfiles_tell_the_system() {
        let is_linux = |entries: &[(&str, &str)]| super::is_linux(files(entries).iter());
        let linux = "FROM node:24-alpine AS base\nFROM base\n";
        assert!(is_linux(&[("apps/api/Dockerfile", linux)]));
        assert!(!is_linux(&[("docker-compose.yml", "services: {}")]));
        assert!(!is_linux(&[(".devcontainer/Dockerfile", linux)]));
        assert!(!is_linux(&[("Dockerfile.test", linux)]));
        let windows = "FROM mcr.microsoft.com/dotnet/aspnet:8.0-nanoserver-ltsc2022\n";
        assert!(!is_linux(&[
            ("a/Dockerfile", linux),
            ("b/Dockerfile", windows)
        ]));
    }

    #[test]
    fn compose_files() {
        let text = "x-base: &base {image: 'kong:2.8.1'}
services:
  kong: {<<: *base}
  db: {image: 'postgres:${PG:-16.2}'}
  app: {image: 'me/app:1.0.0', build: .}
  proxy: {image: 'traefik:v3.0'}
  web: {image: 'web:${TAG}'}
";
        assert_eq!(
            summary(&[("docker-compose.dev.yml", text)]),
            ["docker:kong@2.8.1", "docker:postgres@16.2"]
        );
    }
}
