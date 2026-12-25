//! All repositories of an organization, a group or an account, asked for anew at
//! every scan so that new ones are watched without touching the configuration.

use std::collections::HashSet;
use std::fmt;

use anyhow::{Result, anyhow, bail, ensure};
use reqwest::RequestBuilder;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::add::suitable;
use crate::config::{Location, Provider, Repository, Secret};
use crate::detect::private::covers;
use crate::http::{Http, HttpError};
use crate::package::Repo;
use crate::repository::guess_provider;
use crate::sources::Endpoints;

/// Protects against hosts that answer every page with something.
const MAX_PAGES: usize = 200;

#[derive(Debug, Clone)]
pub struct Group {
    pub host: String,
    /// On GitLab this can have several parts.
    pub path: String,
    pub token: Option<Secret>,
    pub provider: Option<Provider>,
    /// Names of repositories to leave out.
    pub skip: Vec<String>,
    /// Why the repositories are not known.
    pub problem: Option<String>,
}

impl Group {
    pub fn parse(text: &str) -> Result<(String, String)> {
        let example = "must be an address like `https://github.com/your-company`";
        let rest = text.trim().strip_prefix("https://");
        let Some((host, path)) = rest.and_then(|rest| rest.split_once('/')) else {
            bail!("`{text}` {example}");
        };
        ensure!(
            !host.contains('@'),
            "do not put credentials into the address; use `token`"
        );
        let host = host.to_ascii_lowercase();
        let path = path.trim_end_matches('/');
        // The addresses that browsers show for GitHub and GitLab.
        let path = path
            .strip_prefix("orgs/")
            .or_else(|| path.strip_prefix("groups/"))
            .unwrap_or(path);
        let part_ok = |part: &str| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        };
        let host_ok = host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c));
        ensure!(
            host_ok && !host.is_empty() && path.split('/').all(part_ok),
            "`{text}` {example}"
        );
        if matches!(
            Provider::of_host(&host),
            Some(Provider::Github | Provider::Gitea)
        ) {
            ensure!(
                !path.contains('/'),
                "`{text}` is a single repository; use `url` for it"
            );
        }
        ensure!(
            Provider::of_host(&host) != Some(Provider::Bitbucket),
            "groups are not supported on Bitbucket; add each repository with `url`"
        );
        Ok((host, path.to_owned()))
    }

    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

impl fmt::Display for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}/{}", self.host, self.path)
    }
}

/// Replaces groups by their repositories. A group that cannot be listed stays, with
/// the problem. `taken` are names that something else already has.
pub async fn expand(
    http: &Http,
    endpoints: &Endpoints,
    repositories: &[Repository],
    taken: &[&str],
) -> Vec<Repository> {
    let key = |repo: &Repo| (repo.host.clone(), repo.path.to_ascii_lowercase());
    // What is listed by itself has its own rules.
    let mut known = repositories
        .iter()
        .filter_map(|r| match &r.location {
            Location::Remote { repo, .. } => Some(key(repo)),
            _ => None,
        })
        .collect::<HashSet<_>>();
    let mut names = repositories
        .iter()
        .filter(|r| !matches!(r.location, Location::Group(_)))
        .map(|r| r.name.clone())
        .chain(taken.iter().map(|&name| name.to_owned()))
        .collect::<HashSet<_>>();
    let mut out = Vec::new();
    for repository in repositories {
        let Location::Group(group) = &repository.location else {
            out.push(repository.clone());
            continue;
        };
        if group.problem.is_some() {
            out.push(repository.clone());
            continue;
        }
        tracing::info!(group = %group, "listing repositories");
        let (provider, found) = match list(http, endpoints, group).await {
            Ok(found) => found,
            Err(error) => {
                let mut failed = repository.clone();
                failed.location = Location::Group(Group {
                    problem: Some(format!("{error:#}")),
                    ..group.clone()
                });
                out.push(failed);
                continue;
            }
        };
        for repo in found {
            if !known.insert(key(&repo)) {
                continue;
            }
            // Subgroups can use the same name, so theirs is part of it.
            let inside = repo.path.get(group.path.len() + 1..).unwrap_or(repo.name());
            let short = suitable(&inside.replace('/', "-"));
            let long = suitable(&repo.path.replace('/', "-"));
            let numbered = (2..).map(|n| format!("{long}-{n}"));
            let name = [short, long.clone()]
                .into_iter()
                .chain(numbered)
                .find(|name| !name.is_empty() && !names.contains(name));
            let Some(name) = name else { continue };
            names.insert(name.clone());
            out.push(Repository {
                project: match repository.project == repository.name {
                    true => name.clone(),
                    false => repository.project.clone(),
                },
                name,
                location: Location::Remote {
                    repo,
                    branch: None,
                    token: group.token.clone(),
                    provider: Some(provider),
                },
                in_group: true,
                ..repository.clone()
            });
        }
    }
    out
}

/// One repository as the host describes it. Forks, archived and empty ones are not
/// what somebody works on.
struct Entry {
    path: String,
    wanted: bool,
}

async fn list(http: &Http, endpoints: &Endpoints, group: &Group) -> Result<(Provider, Vec<Repo>)> {
    let base = endpoints.host(&group.host);
    let provider = match group.provider {
        Some(provider) => provider,
        None => guess_provider(http, &group.host, &base).await,
    };
    let source = Source {
        http,
        token: group.token.as_ref(),
    };
    let entries = match provider {
        Provider::Github => {
            let api = match group.host.as_str() {
                "github.com" => endpoints.github_api.clone(),
                _ => format!("{base}/api/v3"),
            };
            github(&source, &api, &group.path).await
        }
        Provider::Gitlab => gitlab(&source, &base, &group.path).await,
        Provider::Gitea => gitea(&source, &base, &group.path).await,
        Provider::Bitbucket => bail!("groups are not supported on Bitbucket"),
    };
    let entries = entries.map_err(|error| explain(&error, group))?;
    let prefix = format!("{}/", group.path.to_ascii_lowercase());
    let mut found = Vec::new();
    for entry in entries {
        // Whatever the host answers, the token stays with this group.
        if !entry.path.to_ascii_lowercase().starts_with(&prefix) {
            continue;
        }
        let repo = format!("https://{}/{}", group.host, entry.path).parse::<Repo>()?;
        let inside = &entry.path[prefix.len()..];
        let skipped = |pattern: &String| {
            let pattern = pattern.trim().to_lowercase();
            [repo.name(), inside]
                .iter()
                .any(|name| covers(&pattern, &name.to_lowercase()))
        };
        if entry.wanted && !group.skip.iter().any(skipped) {
            found.push(repo);
        }
    }
    ensure!(
        !found.is_empty(),
        "{group} has no repositories to watch{}",
        match group.token {
            Some(_) => ", or the token may not read them",
            None => " that are public; set `token` for private ones",
        }
    );
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found.dedup();
    Ok((provider, found))
}

fn explain(error: &HttpError, group: &Group) -> anyhow::Error {
    let refused = match error {
        HttpError::NotFound => true,
        HttpError::Status { status, .. } => matches!(status.as_u16(), 401 | 403),
        _ => false,
    };
    match (refused, &group.token) {
        (false, _) => anyhow!("the repositories of {group} could not be listed: {error}"),
        (true, Some(_)) => anyhow!("{group} was not found, or the token may not read it"),
        (true, None) => {
            anyhow!("{group} was not found or is private; set `token` for a private group")
        }
    }
}

struct Source<'a> {
    http: &'a Http,
    token: Option<&'a Secret>,
}

impl Source<'_> {
    fn get(&self, url: &str) -> RequestBuilder {
        let request = self.http.get(url);
        match self.token {
            Some(token) => request.bearer_auth(token.expose()),
            None => request,
        }
    }

    /// Hosts may return less than they were asked for, so only an empty page ends it.
    async fn pages<T: DeserializeOwned>(&self, url: &str) -> Result<Vec<T>, HttpError> {
        let mut all = Vec::new();
        for page in 1..=MAX_PAGES {
            let found: Vec<T> = self
                .http
                .json(self.get(&format!("{url}&page={page}")))
                .await?;
            if found.is_empty() {
                return Ok(all);
            }
            all.extend(found);
        }
        Err(HttpError::Decode(
            "the list of repositories does not end".into(),
        ))
    }

    /// The first list, or the second if there is no such organization or group.
    async fn either<T: DeserializeOwned>(&self, one: &str, two: &str) -> Result<Vec<T>, HttpError> {
        match self.pages(one).await {
            Err(HttpError::NotFound) => self.pages(two).await,
            result => result,
        }
    }
}

async fn github(source: &Source<'_>, api: &str, name: &str) -> Result<Vec<Entry>, HttpError> {
    #[derive(Deserialize)]
    struct Item {
        full_name: String,
        #[serde(default)]
        archived: bool,
        #[serde(default)]
        disabled: bool,
        #[serde(default)]
        fork: bool,
        size: Option<u64>,
    }
    #[derive(Deserialize)]
    struct User {
        login: String,
    }
    let organization = format!("{api}/orgs/{name}/repos?per_page=100");
    let items: Vec<Item> = match source.pages(&organization).await {
        Err(HttpError::NotFound) => {
            // Only the owner of an account gets to see its private repositories.
            let own = match source.token {
                Some(_) => {
                    source
                        .http
                        .json::<User>(source.get(&format!("{api}/user")))
                        .await
                }
                None => Err(HttpError::NotFound),
            };
            let url = match own {
                Ok(user) if user.login.eq_ignore_ascii_case(name) => {
                    format!("{api}/user/repos?affiliation=owner&per_page=100")
                }
                _ => format!("{api}/users/{name}/repos?per_page=100"),
            };
            source.pages(&url).await?
        }
        result => result?,
    };
    let items = items.into_iter().map(|i| Entry {
        wanted: !i.archived && !i.disabled && !i.fork && i.size != Some(0),
        path: i.full_name,
    });
    Ok(items.collect())
}

async fn gitlab(source: &Source<'_>, base: &str, path: &str) -> Result<Vec<Entry>, HttpError> {
    #[derive(Deserialize)]
    struct Item {
        path_with_namespace: String,
        #[serde(default)]
        archived: bool,
        #[serde(default)]
        empty_repo: bool,
        repository_access_level: Option<String>,
        forked_from_project: Option<serde::de::IgnoredAny>,
    }
    let id = path.replace('/', "%2F");
    let group = format!(
        "{base}/api/v4/groups/{id}/projects?include_subgroups=true&with_shared=false\
         &archived=false&per_page=100"
    );
    let user = format!("{base}/api/v4/users/{id}/projects?archived=false&per_page=100");
    let items: Vec<Item> = source.either(&group, &user).await?;
    let items = items.into_iter().map(|i| Entry {
        wanted: !i.archived
            && !i.empty_repo
            && i.forked_from_project.is_none()
            && i.repository_access_level.as_deref() != Some("disabled"),
        path: i.path_with_namespace,
    });
    Ok(items.collect())
}

async fn gitea(source: &Source<'_>, base: &str, name: &str) -> Result<Vec<Entry>, HttpError> {
    #[derive(Deserialize)]
    struct Item {
        full_name: String,
        #[serde(default)]
        archived: bool,
        #[serde(default)]
        empty: bool,
        #[serde(default)]
        fork: bool,
    }
    let organization = format!("{base}/api/v1/orgs/{name}/repos?limit=50");
    let user = format!("{base}/api/v1/users/{name}/repos?limit=50");
    let items: Vec<Item> = source.either(&organization, &user).await?;
    let items = items.into_iter().map(|i| Entry {
        wanted: !i.archived && !i.empty && !i.fork,
        path: i.full_name,
    });
    Ok(items.collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn understands_addresses_of_groups() {
        for (input, host, path) in [
            ("https://github.com/acme", "github.com", "acme"),
            ("https://github.com/orgs/acme/", "github.com", "acme"),
            ("https://gitlab.com/groups/a/b", "gitlab.com", "a/b"),
            ("https://git.example.com/a", "git.example.com", "a"),
        ] {
            assert_eq!(Group::parse(input).unwrap(), (host.into(), path.into()));
        }
        for input in [
            "acme",
            "http://github.com/acme",
            "https://github.com",
            "https://github.com/",
            "https://github.com/a/b",
            "https://gitlab.com/../x",
            "https://gitlab.com/a?b=c",
            "https://bitbucket.org/acme",
        ] {
            assert!(Group::parse(input).is_err(), "{input}");
        }
        let error = Group::parse("https://me:secret@github.com/a").unwrap_err();
        assert!(!error.to_string().contains("secret"));
    }
}
