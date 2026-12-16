//! How every package manager is told to change a version.

use std::collections::BTreeSet;

use crate::detect::graph::Manager;
use crate::model::Change;
use crate::package::Registry;
use crate::version::{Level, Version};

pub fn registry(manager: Manager) -> Registry {
    match manager {
        Manager::Npm | Manager::Pnpm | Manager::YarnClassic | Manager::Yarn | Manager::Bun => {
            Registry::Npm
        }
        Manager::Poetry | Manager::Uv | Manager::Pdm => Registry::PyPi,
        Manager::Cargo => Registry::Cargo,
        Manager::Go => Registry::Go,
        Manager::Composer => Registry::Composer,
        Manager::Bundler => Registry::RubyGems,
        Manager::NuGet => Registry::NuGet,
    }
}

/// Names and versions come from files and servers that others control, and people
/// paste commands into their shell. Anything unusual means no command.
fn is_safe(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@/._-+".contains(c))
}

fn all_safe(changes: &[Change]) -> bool {
    !changes.is_empty()
        && changes
            .iter()
            .all(|c| is_safe(&c.name) && is_safe(&c.from) && is_safe(&c.to))
}

/// One word for every change, without repetitions.
fn words(changes: &[Change], word: impl Fn(&Change) -> String) -> String {
    let mut words: Vec<String> = Vec::new();
    for word in changes.iter().map(word) {
        if !words.contains(&word) {
            words.push(word);
        }
    }
    words.join(" ")
}

/// The command that changes what a manifest asks for, and the folder of the
/// manifest relative to the lock file if the command has to run there.
pub fn upgrade(
    manager: Manager,
    changes: &[Change],
    workspaces: &BTreeSet<String>,
) -> (Option<String>, String) {
    if !all_safe(changes) || !workspaces.iter().all(|w| w.is_empty() || is_safe(w)) {
        return (None, String::new());
    }
    let exact = words(changes, |c| format!("{}@{}", c.name, c.to));
    let caret = words(changes, |c| format!("'{}@^{}'", c.name, c.to));
    let names = words(changes, |c| c.name.clone());
    let nested = workspaces.iter().any(|w| !w.is_empty());
    let breaking = changes.iter().any(|c| {
        let versions = Version::parse(&c.from).zip(Version::parse(&c.to));
        versions.is_none_or(|(from, to)| super::is_breaking(&from, &to))
    });
    let mut folder = String::new();
    let command = match manager {
        Manager::Npm => {
            let mut command = format!("npm install {exact}");
            for workspace in workspaces.iter().filter(|w| !w.is_empty()) {
                command = format!("{command} -w {workspace}");
            }
            if nested && workspaces.contains("") {
                command += " --include-workspace-root";
            }
            command
        }
        Manager::Pnpm if nested => format!("pnpm -r update {exact}"),
        Manager::Pnpm => format!("pnpm update {exact}"),
        Manager::Yarn => format!("yarn up {caret}"),
        Manager::YarnClassic | Manager::Bun => {
            // These work on one manifest at a time.
            if workspaces.len() > 1 {
                return (None, String::new());
            }
            folder = workspaces.first().cloned().unwrap_or_default();
            if manager == Manager::Bun {
                format!("bun add {caret}")
            } else {
                format!("yarn upgrade {caret}")
            }
        }
        Manager::Poetry => {
            format!(
                "poetry add {}",
                words(changes, |c| format!("'{}@^{}'", c.name, c.to))
            )
        }
        Manager::Uv => format!(
            "uv add {}",
            words(changes, |c| format!("'{}>={}'", c.name, c.to))
        ),
        Manager::Pdm => {
            format!(
                "pdm add {}",
                words(changes, |c| format!("'{}>={}'", c.name, c.to))
            )
        }
        Manager::Cargo if breaking => format!("cargo add {exact}"),
        Manager::Cargo => return (refresh(manager, changes), folder),
        // The next major version of a Go module has another name.
        Manager::Go if super::level(changes) == Level::Major => return (None, folder),
        Manager::Go => return (refresh(manager, changes), folder),
        Manager::Composer => format!(
            "composer require {} -W",
            words(changes, |c| format!(
                "'{}:^{}'",
                c.name,
                c.to.trim_start_matches('v')
            ))
        ),
        Manager::Bundler => format!("bundle update {names} --conservative"),
        Manager::NuGet => return (refresh(manager, changes), folder),
    };
    (Some(command), folder)
}

/// The command that updates indirect packages in the lock file.
pub fn refresh(manager: Manager, changes: &[Change]) -> Option<String> {
    if !all_safe(changes) {
        return None;
    }
    let names = words(changes, |c| c.name.clone());
    let each = |command: &str, word: &dyn Fn(&Change) -> String| {
        let commands = changes.iter().map(|c| format!("{command} {}", word(c)));
        commands.collect::<Vec<_>>().join(" && ")
    };
    Some(match manager {
        Manager::Npm => format!("npm update {names}"),
        Manager::Pnpm => format!("pnpm update {names}"),
        Manager::Yarn => format!("yarn up -R {names}"),
        Manager::Bun => format!("bun update {names}"),
        Manager::YarnClassic => return None,
        Manager::Poetry => format!("poetry update {names}"),
        Manager::Uv => {
            format!(
                "uv lock {}",
                words(changes, |c| format!("--upgrade-package {}", c.name))
            )
        }
        Manager::Pdm => format!("pdm update {names}"),
        Manager::Cargo => each("cargo update", &|c| {
            format!("{}@{} --precise {}", c.name, c.from, c.to)
        }),
        Manager::Go => {
            let modules = words(changes, |c| {
                format!("{}@v{}", c.name, c.to.trim_start_matches('v'))
            });
            format!("go get {modules} && go mod tidy")
        }
        Manager::Composer => format!("composer update {names} -W"),
        Manager::Bundler => format!("bundle update {names} --conservative"),
        Manager::NuGet => each("dotnet add package", &|c| {
            format!("{} --version {}", c.name, c.to)
        }),
    })
}

pub fn upgrade_note(manager: Manager) -> Option<String> {
    (manager == Manager::Bundler)
        .then(|| "If the Gemfile fixes the old version, change it there first".to_owned())
}

pub fn refresh_note(manager: Manager) -> Option<String> {
    (manager == Manager::YarnClassic).then(|| {
        "Yarn 1 cannot update indirect packages: delete their entries from yarn.lock, then \
         run `yarn install`"
            .to_owned()
    })
}

/// The versions that are compatible with `version`, as a range: `9` or `0.10`.
fn line(version: &str) -> String {
    Version::parse(version).map_or(version.to_owned(), |v| match v.part(0) {
        0 => format!("0.{}", v.part(1)),
        major => major.to_string(),
    })
}

/// The lines that force a version, and where they belong.
pub fn overrides(manager: Manager, changes: &[Change]) -> Option<String> {
    if !manager.is_javascript() || !all_safe(changes) {
        return None;
    }
    let scoped = matches!(manager, Manager::Npm | Manager::Pnpm);
    let lines = changes
        .iter()
        .map(|c| {
            // Other copies of the package stay as they are where that is possible.
            let condition = if scoped {
                format!("@{}", line(&c.from))
            } else {
                String::new()
            };
            format!("\"{}{condition}\": \"^{}\"", c.name, c.to)
        })
        .collect::<BTreeSet<_>>();
    let place = match manager {
        Manager::Pnpm => "`overrides` of pnpm",
        Manager::Yarn | Manager::YarnClassic => "`resolutions` in package.json",
        _ => "`overrides` in package.json",
    };
    let lines = lines.into_iter().collect::<Vec<_>>().join(", ");
    Some(format!("Add to {place}: {lines}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(name: &str, from: &str, to: &str) -> Change {
        Change {
            name: name.into(),
            from: from.into(),
            to: to.into(),
        }
    }

    #[test]
    fn commands_never_carry_shell_syntax() {
        let root = BTreeSet::from([String::new()]);
        for bad in [
            "a;rm -rf ~",
            "$(id)",
            "a b",
            "`id`",
            "--registry=x",
            "a'b",
            "",
        ] {
            assert_eq!(
                refresh(Manager::Npm, &[change(bad, "1.0.0", "1.0.1")]),
                None
            );
            assert_eq!(refresh(Manager::Npm, &[change("a", "1.0.0", bad)]), None);
            let changes = [change("a", "1.0.0", "1.0.1")];
            if !bad.is_empty() {
                let folders = BTreeSet::from([bad.to_owned()]);
                assert_eq!(upgrade(Manager::Npm, &changes, &folders).0, None);
            }
            assert_eq!(
                upgrade(Manager::Pnpm, &[change(bad, "1.0.0", "2.0.0")], &root).0,
                None
            );
        }
    }

    #[test]
    fn workspaces_are_addressed() {
        let changes = [change("@s/a", "1.0.0", "1.2.0")];
        let both = BTreeSet::from([String::new(), "apps/api".to_owned()]);
        let one = BTreeSet::from(["apps/api".to_owned()]);
        assert_eq!(
            upgrade(Manager::Npm, &changes, &both).0.as_deref(),
            Some("npm install @s/a@1.2.0 -w apps/api --include-workspace-root")
        );
        assert_eq!(
            upgrade(Manager::Pnpm, &changes, &one).0.as_deref(),
            Some("pnpm -r update @s/a@1.2.0")
        );
        assert_eq!(
            upgrade(Manager::Bun, &changes, &one),
            (Some("bun add '@s/a@^1.2.0'".into()), "apps/api".into())
        );
        assert_eq!(upgrade(Manager::Bun, &changes, &both).0, None);
    }
}
