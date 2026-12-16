//! Image tags from any OCI registry (Docker Hub, GHCR, Quay, ...).

use regex::Regex;
use reqwest::StatusCode;
use reqwest::header::{LINK, WWW_AUTHENTICATE};
use serde::Deserialize;

use super::Endpoints;
use super::github::next_page;
use crate::http::{Http, HttpError, Result};
use crate::model::Release;
use crate::version::Version;

const MAX_PAGES: usize = 50;

#[derive(Debug, PartialEq, Eq)]
struct Image {
    host: String,
    path: String,
    page: String,
}

impl Image {
    fn parse(name: &str) -> Self {
        let (host, path) = match name.split_once('/') {
            Some((host, path)) if host.contains(['.', ':']) => (host, path),
            _ => ("docker.io", name),
        };
        if host != "docker.io" {
            return Self {
                host: host.to_owned(),
                path: path.to_owned(),
                page: format!("https://{host}/{path}"),
            };
        }
        let path = if path.contains('/') {
            path.to_owned()
        } else {
            format!("library/{path}")
        };
        let page = match path.strip_prefix("library/") {
            Some(official) => format!("https://hub.docker.com/_/{official}/tags"),
            None => format!("https://hub.docker.com/r/{path}/tags"),
        };
        Self {
            host: "registry-1.docker.io".to_owned(),
            path,
            page,
        }
    }
}

/// The page that lists an image's tags.
pub fn page(name: &str) -> String {
    Image::parse(name).page
}

#[derive(Debug, Deserialize)]
struct TagList {
    tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct Token {
    token: Option<String>,
    access_token: Option<String>,
}

pub async fn tags(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    let image = Image::parse(name);
    let base = endpoints.host(&image.host);
    let mut token: Option<String> = None;
    let mut url = Some(format!("{base}/v2/{}/tags/list?n=1000", image.path));
    let mut releases = Vec::new();

    for _ in 0..MAX_PAGES {
        let Some(current) = url.take() else { break };
        let get = |token: &Option<String>| {
            let request = http.get(&current);
            match token {
                Some(token) => request.bearer_auth(token),
                None => request,
            }
        };
        if token.is_none() {
            let response = http.send_raw(get(&token)).await?;
            if response.status() == StatusCode::UNAUTHORIZED {
                let challenge = response
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                token = Some(anonymous_token(http, challenge).await?);
            }
        }
        let response = match http.send(get(&token)).await {
            // Registries hide whether a private or missing image exists.
            Err(HttpError::Status { status, .. }) if matches!(status.as_u16(), 401 | 403) => {
                return Err(HttpError::NotFound);
            }
            other => other?,
        };
        url = response
            .headers()
            .get(LINK)
            .and_then(|link| next_page(link.to_str().ok()?))
            // Links are relative; absolute ones must stay on the same registry.
            .and_then(|next| match next.starts_with('/') {
                true => Some(format!("{base}{next}")),
                false => next.starts_with(&format!("{base}/")).then_some(next),
            });
        let page: TagList = response.json().await?;
        releases.extend(
            page.tags
                .unwrap_or_default()
                .iter()
                .filter_map(|tag| Version::parse(tag))
                // `sha-3f2a…` and `bookworm-20240101` are not versions.
                .filter(|version| version.prefix().is_empty())
                .map(|version| Release {
                    url: Some(if image.page.starts_with("https://hub.docker.com/") {
                        format!("{}?name={version}", image.page)
                    } else {
                        image.page.clone()
                    }),
                    ..Release::new(version)
                }),
        );
    }
    Ok(releases)
}

async fn anonymous_token(http: &Http, challenge: &str) -> Result<String> {
    let parameter = |name: &str| {
        let pattern = Regex::new(&format!(r#"{name}="([^"]*)""#)).expect("static regex is valid");
        Some(pattern.captures(challenge)?[1].to_owned())
    };
    let realm = parameter("realm")
        .filter(|realm| realm.starts_with("https://"))
        .ok_or_else(|| HttpError::Decode("registry requires an unsupported login".into()))?;
    let query = ["service", "scope"]
        .into_iter()
        .filter_map(|name| Some((name, parameter(name)?)))
        .collect::<Vec<_>>();
    let token: Token = match http.json(http.get(&realm).query(&query)).await {
        Err(HttpError::Status { status, .. }) if matches!(status.as_u16(), 401 | 403) => {
            return Err(HttpError::NotFound);
        }
        other => other?,
    };
    token
        .token
        .or(token.access_token)
        .ok_or_else(|| HttpError::Decode("registry sent no token".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_image_names() {
        for (name, host, path) in [
            ("postgres", "registry-1.docker.io", "library/postgres"),
            ("grafana/grafana", "registry-1.docker.io", "grafana/grafana"),
            (
                "docker.io/library/redis",
                "registry-1.docker.io",
                "library/redis",
            ),
            ("ghcr.io/org/app", "ghcr.io", "org/app"),
        ] {
            let image = Image::parse(name);
            assert_eq!((image.host.as_str(), image.path.as_str()), (host, path));
        }
    }
}
