//! `ronda add`: puts a repository into the configuration without touching the rest.

use std::path::Path;

use anyhow::{Context, Result, bail, ensure};

use crate::config::{self, RepositoryConfig, Scope};
use crate::group::Group;
use crate::repository::expand_home;

/// Understands a folder or an address the way it was typed.
pub fn target(text: &str) -> Result<RepositoryConfig> {
    let folder = expand_home(text);
    if folder.is_dir() {
        let folder = folder
            .canonicalize()
            .with_context(|| format!("cannot open {}", folder.display()))?;
        let name = folder.file_name().map(|n| suitable(&n.to_string_lossy()));
        return Ok(RepositoryConfig {
            name: Some(
                name.filter(|n| !n.is_empty())
                    .unwrap_or("repository".into()),
            ),
            path: Some(folder.to_string_lossy().into_owned()),
            ..RepositoryConfig::default()
        });
    }
    if !text.contains(':') {
        bail!("`{text}` is neither a folder nor an address like https://github.com/owner/name");
    }
    // One part is never a repository, but an organization, a group or an account.
    let rest = text
        .strip_prefix("https://")
        .map(|r| r.trim_end_matches('/'));
    let is_group = |rest: &str| {
        let mut parts = rest.split('/').skip(1);
        match parts.next() {
            Some("orgs" | "groups") => parts.next().is_some(),
            Some(_) => parts.next().is_none(),
            None => false,
        }
    };
    if rest.is_some_and(is_group) {
        let (host, path) = Group::parse(text)?;
        return Ok(RepositoryConfig {
            group: Some(format!("https://{host}/{path}")),
            ..RepositoryConfig::default()
        });
    }
    let repo = crate::package::Repo::from_clone_url(text)?;
    Ok(RepositoryConfig {
        name: Some(suitable(repo.name())),
        url: Some(repo.url()),
        ..RepositoryConfig::default()
    })
}

/// Folder names can contain anything, names in reports cannot.
pub fn suitable(name: &str) -> String {
    let name = name.replace(
        |c: char| !c.is_ascii_alphanumeric() && !" ._-".contains(c),
        "-",
    );
    name.trim_start_matches([' ', '.', '_', '-']).to_owned()
}

/// The YAML list item, without indentation.
pub fn entry(config: &RepositoryConfig, base: &Path, token_env: Option<&str>) -> String {
    // JSON strings are valid YAML and survive every special character. `$$` keeps
    // a dollar sign from being read as a variable.
    let quote = |text: &str| serde_json::Value::from(text.replace('$', "$$")).to_string();
    let mut lines = Vec::new();
    let mut add = |key: &str, value: Option<String>| {
        lines.extend(value.map(|value| format!("{key}: {value}")));
    };
    add("name", config.name.as_deref().map(quote));
    add(
        "path",
        config.path.as_deref().map(|path| {
            let inside = Path::new(path).strip_prefix(base).ok();
            match inside.map(|p| p.to_string_lossy()) {
                Some(relative) if relative.is_empty() => quote("."),
                Some(relative) => quote(&relative),
                None => quote(path),
            }
        }),
    );
    add("url", config.url.as_deref().map(quote));
    add("group", config.group.as_deref().map(quote));
    add("branch", config.branch.as_deref().map(quote));
    add("token", token_env.map(|name| format!("${{{name}}}")));
    add("project", config.project.as_deref().map(quote));
    add(
        "dev_dependencies",
        config.dev_dependencies.then(|| "true".into()),
    );
    format!("- {}\n", lines.join("\n  "))
}

/// Inserts `entry` at the end of `repositories`, keeping comments and layout.
pub fn insert(text: &str, entry: &str) -> Result<String> {
    let mut lines = text.lines().map(str::to_owned).collect::<Vec<_>>();
    let indent = |by: &str| {
        entry
            .lines()
            .map(|l| format!("{by}{l}"))
            .collect::<Vec<_>>()
    };
    let key = lines.iter().position(|l| l.starts_with("repositories:"));
    if let Some(key) = key {
        let value = lines[key]["repositories:".len()..]
            .split(" #")
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        if value == "[]" {
            lines[key] = "repositories:".into();
        } else {
            ensure!(
                value.is_empty() || value.starts_with('#'),
                "`repositories` is written on one line; add this by hand:\n{entry}"
            );
        }
        let belongs = |line: &String| line.is_empty() || line.starts_with([' ', '-', '#']);
        let block = lines[key + 1..].iter().take_while(|l| belongs(l));
        let length = block
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#'))
            .last()
            .map_or(0, |(index, _)| index + 1);
        let by = lines[key + 1..key + 1 + length]
            .iter()
            .find(|l| l.trim_start().starts_with('-'))
            .map_or("  ", |l| &l[..l.len() - l.trim_start().len()])
            .to_owned();
        let at = key + 1 + length;
        lines.splice(at..at, indent(&by));
    } else {
        if lines.last().is_some_and(|l| !l.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push("repositories:".into());
        lines.extend(indent("  "));
    }
    let result = lines.join("\n") + "\n";
    // Never write a file that cannot be read again.
    config::parse(&result, Scope::AllowMissingEnv, &|name| {
        std::env::var(name).ok()
    })
    .context("the repository cannot be added")?;
    Ok(result)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample(name: &str) -> String {
        let config = RepositoryConfig {
            name: Some(name.into()),
            url: Some("https://github.com/me/app".into()),
            ..RepositoryConfig::default()
        };
        entry(&config, Path::new("/etc"), Some("APP_TOKEN"))
    }

    #[test]
    fn recognises_groups() {
        for (text, group) in [
            ("https://github.com/acme/", Some("https://github.com/acme")),
            (
                "https://gitlab.com/groups/a/b",
                Some("https://gitlab.com/a/b"),
            ),
            ("https://github.com/acme/app", None),
            ("git@github.com:acme/app.git", None),
        ] {
            let config = target(text).unwrap();
            assert_eq!(config.group.as_deref(), group, "{text}");
            assert_eq!(config.url.is_none(), group.is_some());
        }
        let config = target("https://github.com/acme").unwrap();
        let text = insert("version: 1\n", &entry(&config, Path::new("/etc"), None)).unwrap();
        assert!(text.ends_with("repositories:\n  - group: \"https://github.com/acme\"\n"));
    }

    #[test]
    fn inserts_and_keeps_everything_else() {
        let first = insert("version: 1\n", &sample("one")).unwrap();
        assert_eq!(
            first,
            "version: 1\n\nrepositories:\n  - name: \"one\"\n    url: \"https://github.com/me/app\"\n    token: ${APP_TOKEN}\n"
        );
        let text = "version: 1\nrepositories: # mine\n- name: a\n  path: a\n\n# Where findings go\nnotifications: []\n";
        let second = insert(text, &sample("two")).unwrap();
        assert!(
            second.contains("  path: a\n- name: \"two\"\n  url:"),
            "{second}"
        );
        assert!(
            second.contains("\n\n# Where findings go\nnotifications: []\n"),
            "{second}"
        );
        assert!(insert(&second, &sample("two")).is_err(), "used twice");
        assert!(insert("version: 1\nrepositories: []\n", &sample("x")).is_ok());
        assert!(insert("version: 1\nrepositories: [{path: a}]\n", &sample("x")).is_err());
    }

    #[test]
    fn paths_are_relative_to_the_configuration() {
        let text = |path: &str| {
            let config = RepositoryConfig {
                path: Some(path.into()),
                ..RepositoryConfig::default()
            };
            entry(&config, Path::new("/work"), None)
        };
        assert_eq!(text("/work"), "- path: \".\"\n");
        assert_eq!(text("/work/app"), "- path: \"app\"\n");
        assert_eq!(text("/other/$x"), "- path: \"/other/$$x\"\n");
    }
}
