//! Identifies where a component comes from: a git repository or a registry package.

use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail, ensure};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Registry {
    Npm,
    PyPi,
    Cargo,
    Go,
    Maven,
    RubyGems,
    Composer,
    NuGet,
    Docker,
}

impl Registry {
    const ALL: [(Self, &'static str, &'static [&'static str]); 9] = [
        (Self::Npm, "npm", &[]),
        (Self::PyPi, "pypi", &["pip"]),
        (Self::Cargo, "cargo", &["crates", "crates.io"]),
        (Self::Go, "go", &["golang"]),
        (Self::Maven, "maven", &[]),
        (Self::RubyGems, "gem", &["rubygems"]),
        (Self::Composer, "composer", &["packagist"]),
        (Self::NuGet, "nuget", &[]),
        (Self::Docker, "docker", &["oci"]),
    ];

    pub fn as_str(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(registry, ..)| *registry == self)
            .map_or("unknown", |(_, name, _)| name)
    }

    /// Ecosystem name on OSV, or `None` where OSV has no version data.
    pub fn osv_ecosystem(self) -> Option<&'static str> {
        Some(match self {
            Self::Npm => "npm",
            Self::PyPi => "PyPI",
            Self::Cargo => "crates.io",
            Self::Go => "Go",
            Self::Maven => "Maven",
            Self::RubyGems => "RubyGems",
            Self::Composer => "Packagist",
            Self::NuGet => "NuGet",
            Self::Docker => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Package {
    pub registry: Registry,
    pub name: String,
}

impl FromStr for Package {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let supported = || Registry::ALL.map(|(_, name, _)| name).join(", ");
        let Some((registry, name)) = text.trim().split_once(':') else {
            bail!(
                "`{text}` must look like `registry:name`, e.g. `npm:lodash` (registries: {})",
                supported()
            );
        };
        let Some((registry, ..)) = Registry::ALL
            .iter()
            .find(|(_, id, aliases)| *id == registry || aliases.contains(&registry))
        else {
            bail!(
                "unknown registry `{registry}`, expected one of: {}",
                supported()
            );
        };
        let valid = !name.is_empty()
            && name
                .split(['/', ':'])
                .all(|part| !part.is_empty() && part != "." && part != "..")
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "@/:._-~".contains(c));
        ensure!(valid, "`{name}` is not a valid package name");
        match registry {
            Registry::Maven => ensure!(
                name.split(':').count() == 2,
                "Maven packages must look like `maven:group:artifact`"
            ),
            Registry::Composer => ensure!(
                name.split('/').count() == 2,
                "Composer packages must look like `composer:vendor/package`"
            ),
            _ => {}
        }
        Ok(Self {
            registry: *registry,
            name: name.to_owned(),
        })
    }
}

impl Package {
    /// The package's page on its registry.
    pub fn url(&self) -> String {
        let name = &self.name;
        match self.registry {
            Registry::Npm => format!("https://www.npmjs.com/package/{name}"),
            Registry::PyPi => format!("https://pypi.org/project/{name}/"),
            Registry::Cargo => format!("https://crates.io/crates/{name}"),
            Registry::Go => format!("https://pkg.go.dev/{name}"),
            Registry::Maven => format!(
                "https://central.sonatype.com/artifact/{}",
                name.replace(':', "/")
            ),
            Registry::RubyGems => format!("https://rubygems.org/gems/{name}"),
            Registry::Composer => format!("https://packagist.org/packages/{name}"),
            Registry::NuGet => format!("https://www.nuget.org/packages/{name}"),
            Registry::Docker => crate::sources::oci::page(name),
        }
    }
}

impl fmt::Display for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.registry.as_str(), self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Repo {
    pub host: String,
    pub path: String,
}

impl Repo {
    pub fn is_github(&self) -> bool {
        self.host == "github.com"
    }

    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    pub fn url(&self) -> String {
        format!("https://{}/{}", self.host, self.path)
    }

    /// Accepts every address that `git clone` takes, for example
    /// `git@gitlab.com:group/app.git`.
    pub fn from_clone_url(text: &str) -> Result<Self> {
        let text = text.trim();
        let rest = text.strip_prefix("https://");
        ensure!(
            !rest.is_some_and(|rest| rest.split('/').next().unwrap_or("").contains('@')),
            "do not put credentials into the address; use `token`"
        );
        let ssh = match text.strip_prefix("ssh://") {
            Some(rest) => rest.split_once('/').map(|(host, path)| {
                let host = host.rsplit('@').next().unwrap_or(host);
                // The SSH port says nothing about the web address.
                (host.split(':').next().unwrap_or(host), path)
            }),
            None if rest.is_none() => text
                .split_once(':')
                .filter(|(host, path)| host.contains('@') && !path.starts_with("//"))
                .map(|(host, path)| (host.rsplit('@').next().unwrap_or(host), path)),
            None => None,
        };
        match ssh {
            Some((host, path)) => format!("https://{host}/{path}").parse(),
            None => {
                ensure!(
                    rest.is_some(),
                    "`{text}` must be the address of a git repository, \
                     e.g. `https://github.com/owner/name`"
                );
                text.parse()
            }
        }
    }

    /// The page about one tag, or the repository where the layout is unknown.
    pub fn tag_url(&self, tag: &str) -> String {
        let url = self.url();
        // The only characters git allows in tags that change a URL's meaning.
        let tag = tag.replace('%', "%25").replace('#', "%23");
        if self.is_github() {
            format!("{url}/releases/tag/{tag}")
        } else if self.host.starts_with("gitlab.") {
            format!("{url}/-/tags/{tag}")
        } else if self.host == "codeberg.org" {
            format!("{url}/src/tag/{tag}")
        } else {
            url
        }
    }
}

impl FromStr for Repo {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        ensure!(!text.starts_with("http://"), "`{text}` must use https://");
        let (host, path) = match text.strip_prefix("https://") {
            Some(rest) => rest
                .split_once('/')
                .ok_or_else(|| anyhow::anyhow!("`{text}` has no repository path"))?,
            None => ("github.com", text),
        };
        let path = path.trim_end_matches('/').trim_end_matches(".git");
        let host_ok = host.contains('.') || host.contains(':') || host == "localhost";
        let path_ok = path.split('/').count() >= 2
            && path
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
            && path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-~".contains(c));
        ensure!(
            host_ok
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))
                && path_ok,
            "`{text}` must be `owner/name` on GitHub or a full https:// repository URL"
        );
        let host = host.to_ascii_lowercase();
        if host == "github.com" {
            ensure!(
                path.split('/').count() == 2,
                "`{text}` must be `owner/name`, without extra path parts"
            );
        }
        Ok(Self {
            host,
            path: path.to_owned(),
        })
    }
}

impl fmt::Display for Repo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.host, self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Source {
    Repo(Repo),
    Package(Package),
}

impl Source {
    /// Accepts `npm:lodash`, `owner/name` or a repository URL.
    pub fn parse(text: &str) -> Result<Self> {
        if text.contains("://") || !text.contains(':') {
            text.parse().map(Self::Repo)
        } else {
            text.parse().map(Self::Package)
        }
    }

    /// Where people can read about it.
    pub fn url(&self) -> String {
        match self {
            Self::Repo(repo) => repo.url(),
            Self::Package(package) => package.url(),
        }
    }

    pub fn default_name(&self) -> &str {
        match self {
            Self::Repo(repo) => repo.name(),
            Self::Package(package) => &package.name,
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Repo(repo) => repo.fmt(f),
            Self::Package(package) => package.fmt(f),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_sources() {
        for (input, expected) in [
            ("redis/redis", "github.com/redis/redis"),
            (
                "https://github.com/redis/redis.git",
                "github.com/redis/redis",
            ),
            ("https://gitlab.com/a/b/c", "gitlab.com/a/b/c"),
            ("npm:@nestjs/core", "npm:@nestjs/core"),
            ("crates:serde", "cargo:serde"),
            ("maven:org.slf4j:slf4j-api", "maven:org.slf4j:slf4j-api"),
            ("docker:ghcr.io/org/app", "docker:ghcr.io/org/app"),
        ] {
            assert_eq!(Source::parse(input).unwrap().to_string(), expected);
        }
    }

    #[test]
    fn rejects_bad_sources() {
        for input in [
            "redis",
            "a/b/c",
            "http://github.com/a/b",
            "foo:bar",
            "npm:",
            "npm:../../etc",
            "maven:onlygroup",
            "composer:nope",
            "https://github.com/a/b?x=1",
            "npm:a b",
        ] {
            assert!(Source::parse(input).is_err(), "{input}");
        }
    }

    #[test]
    fn reads_clone_addresses() {
        for (input, expected) in [
            ("https://github.com/a/b.git", "github.com/a/b"),
            (
                "git@gitlab.com:group/sub/app.git",
                "gitlab.com/group/sub/app",
            ),
            (
                "ssh://git@git.example.com:2222/a/b.git",
                "git.example.com/a/b",
            ),
        ] {
            assert_eq!(Repo::from_clone_url(input).unwrap().to_string(), expected);
        }
        for input in ["a/b", "http://github.com/a/b", "file:///a/b", "./folder"] {
            assert!(Repo::from_clone_url(input).is_err(), "{input}");
        }
        let error = Repo::from_clone_url("https://me:secret@github.com/a/b").unwrap_err();
        assert!(!error.to_string().contains("secret"));
    }

    #[test]
    fn links_to_pages() {
        for (input, expected) in [
            (
                "npm:@nestjs/core",
                "https://www.npmjs.com/package/@nestjs/core",
            ),
            (
                "maven:org.x:core",
                "https://central.sonatype.com/artifact/org.x/core",
            ),
            ("docker:nginx", "https://hub.docker.com/_/nginx/tags"),
            ("docker:ghcr.io/org/app", "https://ghcr.io/org/app"),
            ("redis/redis", "https://github.com/redis/redis"),
        ] {
            assert_eq!(Source::parse(input).unwrap().url(), expected);
        }
        let tag = |repo: &str, tag: &str| repo.parse::<Repo>().unwrap().tag_url(tag);
        assert_eq!(
            tag("a/b", "v1#2"),
            "https://github.com/a/b/releases/tag/v1%232"
        );
        assert_eq!(
            tag("https://gitlab.com/a/b", "v1"),
            "https://gitlab.com/a/b/-/tags/v1"
        );
        assert_eq!(
            tag("https://git.example.com/a/b", "v1"),
            "https://git.example.com/a/b"
        );
    }
}
