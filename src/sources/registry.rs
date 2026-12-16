//! Published versions from language package registries.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use regex::Regex;
use reqwest::RequestBuilder;
use serde::Deserialize;
use serde_json::Value;

use super::{Endpoints, oci};
use crate::http::{Http, HttpError, Result};
use crate::model::Release;
use crate::package::{Package, Registry};
use crate::version::Version;

pub async fn releases(
    http: &Http,
    endpoints: &Endpoints,
    package: &Package,
    current: &Version,
) -> Result<Vec<Release>> {
    let name = package.name.as_str();
    let mut releases = match package.registry {
        Registry::Npm => npm(http, endpoints, name).await?,
        Registry::PyPi => pypi(http, endpoints, name).await?,
        Registry::Cargo => cargo(http, endpoints, name).await?,
        Registry::Go => go(http, endpoints, name).await?,
        Registry::Maven => maven(http, endpoints, name).await?,
        Registry::RubyGems => rubygems(http, endpoints, name).await?,
        Registry::Composer => composer(http, endpoints, name).await?,
        Registry::NuGet => nuget(http, endpoints, name).await?,
        Registry::Docker => oci::tags(http, endpoints, name).await?,
    };
    if package.registry == Registry::Docker {
        // `17` is a moving alias, not the successor of `16.2`.
        releases.retain(|r| r.version.precision() == current.precision());
    }
    Ok(releases)
}

fn release(version: &str, url: String) -> Option<Release> {
    Some(Release {
        url: Some(url),
        ..Release::new(Version::parse(version)?)
    })
}

async fn npm(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    #[derive(Deserialize)]
    struct Packument {
        versions: HashMap<String, Info>,
    }
    #[derive(Deserialize)]
    struct Info {
        deprecated: Option<Value>,
    }
    let packument: Packument = http.json(npm_request(http, endpoints, name)).await?;
    Ok(packument
        .versions
        .into_iter()
        .filter_map(|(v, info)| {
            Some(Release {
                withdrawn: is_deprecated(info.deprecated.as_ref()),
                ..release(&v, format!("https://www.npmjs.com/package/{name}/v/{v}"))?
            })
        })
        .collect())
}

/// A published version of an npm package and what it asks for.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub version: Version,
    pub needs: BTreeMap<String, String>,
    /// Stable and not deprecated.
    pub recommended: bool,
}

/// Every published version.
pub async fn npm_manifests(
    http: &Http,
    endpoints: &Endpoints,
    name: &str,
) -> Result<Vec<Manifest>> {
    #[derive(Deserialize)]
    struct Packument {
        versions: HashMap<String, Info>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Info {
        deprecated: Option<Value>,
        #[serde(default)]
        dependencies: BTreeMap<String, String>,
        #[serde(default)]
        optional_dependencies: BTreeMap<String, String>,
    }
    let packument: Packument = http.json(npm_request(http, endpoints, name)).await?;
    Ok(packument
        .versions
        .into_iter()
        .filter_map(|(version, info)| {
            let mut needs = info.dependencies;
            needs.extend(info.optional_dependencies);
            let version = Version::parse(&version)?;
            Some(Manifest {
                recommended: !version.is_prerelease() && !is_deprecated(info.deprecated.as_ref()),
                version,
                needs,
            })
        })
        .collect())
}

fn npm_request(http: &Http, endpoints: &Endpoints, name: &str) -> RequestBuilder {
    http.get(&format!("{}/{}", endpoints.npm, name.replace('/', "%2F")))
        .header("accept", "application/vnd.npm.install-v1+json")
}

/// Usually a message, but some packages publish a boolean.
fn is_deprecated(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(message)) => !message.is_empty(),
        other => other == Some(&Value::Bool(true)),
    }
}

async fn pypi(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    #[derive(Deserialize)]
    struct Project {
        releases: HashMap<String, Vec<File>>,
    }
    #[derive(Deserialize)]
    struct File {
        #[serde(default)]
        yanked: bool,
        upload_time_iso_8601: Option<DateTime<Utc>>,
    }
    let url = format!("{}/pypi/{name}/json", endpoints.pypi);
    let project: Project = http.json(http.get(&url)).await?;
    Ok(project
        .releases
        .into_iter()
        .filter(|(_, files)| files.iter().any(|f| !f.yanked))
        .filter_map(|(v, files)| {
            let mut release = release(&v, format!("https://pypi.org/project/{name}/{v}/"))?;
            release.published = files.iter().filter_map(|f| f.upload_time_iso_8601).min();
            Some(release)
        })
        .collect())
}

async fn cargo(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    #[derive(Deserialize)]
    struct Line {
        vers: String,
        #[serde(default)]
        yanked: bool,
    }
    let lower = name.to_ascii_lowercase();
    if !lower.is_ascii() {
        return Err(HttpError::NotFound);
    }
    let directory = match lower.len() {
        1 => "1".to_owned(),
        2 => "2".to_owned(),
        3 => format!("3/{}", &lower[..1]),
        _ => format!("{}/{}", &lower[..2], &lower[2..4]),
    };
    let url = format!("{}/{directory}/{lower}", endpoints.cargo);
    let index = http.text(http.get(&url)).await?;
    Ok(index
        .lines()
        .filter_map(|line| serde_json::from_str::<Line>(line).ok())
        .filter(|line| !line.yanked)
        .filter_map(|line| {
            release(
                &line.vers,
                format!("https://crates.io/crates/{name}/{}", line.vers),
            )
        })
        .collect())
}

async fn go(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    let mut releases = go_module(http, endpoints, name).await?;
    // Every major version from v2 on is a module of its own: example.com/mod/v2.
    let (base, major) = match name.rsplit_once("/v") {
        Some((base, major)) if major.parse::<u64>().is_ok() => (base, major.parse().unwrap_or(1)),
        _ => (name, 1),
    };
    if !name.starts_with("gopkg.in/") {
        for next in major + 1..major + 30 {
            match go_module(http, endpoints, &format!("{base}/v{next}")).await {
                Ok(newer) if !newer.is_empty() => releases.extend(newer),
                Ok(_) | Err(HttpError::NotFound) => break,
                Err(error) => return Err(error),
            }
        }
    }
    Ok(releases)
}

async fn go_module(http: &Http, endpoints: &Endpoints, module: &str) -> Result<Vec<Release>> {
    // The proxy protocol writes uppercase letters as `!` plus lowercase.
    let escaped = module.chars().fold(String::new(), |mut out, c| {
        if c.is_ascii_uppercase() {
            out.push('!');
        }
        out.push(c.to_ascii_lowercase());
        out
    });
    let url = format!("{}/{escaped}/@v/list", endpoints.go);
    let list = http.text(http.get(&url)).await?;
    Ok(list
        .lines()
        .filter_map(|v| release(v, format!("https://pkg.go.dev/{module}@{v}")))
        .collect())
}

async fn maven(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    let (group, artifact) = name.split_once(':').ok_or(HttpError::NotFound)?;
    let url = format!(
        "{}/{}/{artifact}/maven-metadata.xml",
        endpoints.maven,
        group.replace('.', "/")
    );
    let xml = http.text(http.get(&url)).await?;
    let pattern = Regex::new(r"<version>\s*([^<\s]+)\s*</version>").expect("static regex is valid");
    Ok(pattern
        .captures_iter(&xml)
        .filter_map(|caps| {
            let v = &caps[1];
            release(
                v,
                format!("https://central.sonatype.com/artifact/{group}/{artifact}/{v}"),
            )
        })
        .collect())
}

async fn rubygems(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    #[derive(Deserialize)]
    struct Gem {
        number: String,
        #[serde(default)]
        prerelease: bool,
        created_at: Option<DateTime<Utc>>,
    }
    let url = format!("{}/api/v1/versions/{name}.json", endpoints.rubygems);
    let gems: Vec<Gem> = http.json(http.get(&url)).await?;
    Ok(gems
        .into_iter()
        .filter_map(|gem| {
            let mut release = release(
                &gem.number,
                format!("https://rubygems.org/gems/{name}/versions/{}", gem.number),
            )?;
            release.prerelease |= gem.prerelease;
            release.published = gem.created_at;
            Some(release)
        })
        .collect())
}

async fn composer(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    #[derive(Deserialize)]
    struct Response {
        packages: HashMap<String, Vec<Entry>>,
    }
    #[derive(Deserialize)]
    struct Entry {
        version: String,
        time: Option<DateTime<Utc>>,
    }
    let lower = name.to_ascii_lowercase();
    let url = format!("{}/p2/{lower}.json", endpoints.packagist);
    let response: Response = http.json(http.get(&url)).await?;
    Ok(response
        .packages
        .into_values()
        .flatten()
        .filter_map(|entry| {
            let mut release = release(
                &entry.version,
                format!("https://packagist.org/packages/{lower}#{}", entry.version),
            )?;
            release.published = entry.time;
            Some(release)
        })
        .collect())
}

async fn nuget(http: &Http, endpoints: &Endpoints, name: &str) -> Result<Vec<Release>> {
    #[derive(Deserialize)]
    struct Index {
        versions: Vec<String>,
    }
    let url = format!(
        "{}/v3-flatcontainer/{}/index.json",
        endpoints.nuget,
        name.to_ascii_lowercase()
    );
    let index: Index = http.json(http.get(&url)).await?;
    Ok(index
        .versions
        .iter()
        .filter_map(|v| release(v, format!("https://www.nuget.org/packages/{name}/{v}")))
        .collect())
}
