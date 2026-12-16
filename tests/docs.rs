//! Keeps documentation, examples and the published schema in line with the code.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use ronda::config::{self, Scope};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn files(directory: &str, extension: &str) -> Vec<PathBuf> {
    let mut files = std::fs::read_dir(root().join(directory))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == extension))
        .collect::<Vec<_>>();
    files.sort();
    files
}

fn assert_valid(origin: &str, yaml: &str) {
    if let Err(error) = config::parse(yaml, Scope::AllowMissingEnv, &|_| None) {
        panic!("{origin}: {error:#}\n{yaml}");
    }
}

fn read(path: &Path) -> String {
    // Git may check files out with CRLF on Windows.
    std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

/// Blocks inside lists are indented as a whole.
fn dedent(block: &str) -> String {
    let first = block.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let indent = &first[..first.len() - first.trim_start().len()];
    block
        .lines()
        .map(|line| line.strip_prefix(indent).unwrap_or(line.trim_start()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn examples_are_valid() {
    let examples = files("examples", "yaml");
    assert!(!examples.is_empty());
    for path in examples {
        assert_valid(&path.display().to_string(), &read(&path));
    }
}

/// Complete files are checked as they are; fragments get the missing parts added.
#[test]
fn yaml_in_documentation_is_valid() {
    let mut checked = 0;
    let mut pages = files("docs", "md");
    pages.push(root().join("README.md"));
    for page in pages {
        for block in read(&page).split("```yaml\n").skip(1) {
            let block = dedent(block.split("```").next().unwrap());
            let has = |key: &str| block.lines().any(|line| line.starts_with(key));
            if has("services:") || has("on:") {
                continue; // Docker Compose and CI files
            }
            let mut yaml = block.clone();
            if !has("version:") {
                yaml.push_str("\nversion: 1\n");
            }
            if !has("stack:") {
                yaml.push_str("\nstack: [{name: redis, repo: redis/redis, version: '7.2.4'}]\n");
            }
            assert_valid(&page.display().to_string(), &yaml);
            checked += 1;
        }
    }
    assert!(checked > 5, "only {checked} blocks found");
}

#[test]
fn published_schema_is_current() {
    assert!(
        read(&root().join("schema/ronda.schema.json")) == config::json_schema(),
        "run: cargo run -- schema > schema/ronda.schema.json"
    );
}
