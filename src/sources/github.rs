//! GitHub release metadata and repository security advisories.

use chrono::{DateTime, Utc};
use reqwest::RequestBuilder;
use reqwest::header::LINK;
use serde::{Deserialize, Serialize};

use super::Endpoints;
use crate::config::Secret;
use crate::http::{Http, Result};
use crate::model::{Confidence, Severity, Vulnerability};
use crate::package::Repo;
use crate::version::{Version, VersionRange, apply_patched, parse_ranges};

const MAX_PAGES: usize = 10;

#[derive(Debug, Deserialize)]
pub struct GithubRelease {
    pub tag_name: String,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub draft: bool,
    pub published_at: Option<DateTime<Utc>>,
}

fn request(http: &Http, token: Option<&Secret>, url: &str) -> RequestBuilder {
    let request = http
        .get(url)
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28");
    match token {
        Some(token) => request.bearer_auth(token.expose()),
        None => request,
    }
}

/// The latest releases, used to spot pre-releases and add dates.
pub async fn releases(
    http: &Http,
    endpoints: &Endpoints,
    token: Option<&Secret>,
    repo: &Repo,
) -> Result<Vec<GithubRelease>> {
    let url = format!(
        "{}/repos/{}/releases?per_page=100",
        endpoints.github_api, repo.path
    );
    http.json(request(http, token, &url)).await
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Advisory {
    ghsa_id: String,
    cve_id: Option<String>,
    html_url: String,
    summary: Option<String>,
    severity: Option<String>,
    withdrawn_at: Option<String>,
    published_at: Option<DateTime<Utc>>,
    cvss: Option<Cvss>,
    cvss_severities: Option<CvssSeverities>,
    #[serde(default)]
    vulnerabilities: Option<Vec<Affected>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Cvss {
    score: Option<f64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CvssSeverities {
    cvss_v3: Option<Cvss>,
    cvss_v4: Option<Cvss>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Affected {
    package: Option<AffectedPackage>,
    vulnerable_version_range: Option<String>,
    patched_versions: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct AffectedPackage {
    name: Option<String>,
}

/// Every advisory the project published, whatever the version.
pub async fn fetch_advisories(
    http: &Http,
    endpoints: &Endpoints,
    token: Option<&Secret>,
    repo: &Repo,
) -> Result<Vec<Advisory>> {
    let mut url = Some(format!(
        "{}/repos/{}/security-advisories?state=published&per_page=100",
        endpoints.github_api, repo.path
    ));
    let mut found = Vec::new();
    for _ in 0..MAX_PAGES {
        let Some(current) = url.take() else { break };
        let response = http.send(request(http, token, &current)).await?;
        url = response
            .headers()
            .get(LINK)
            .and_then(|link| next_page(link.to_str().ok()?))
            // Never send the token to a host other than the API.
            .filter(|next| next.starts_with(&endpoints.github_api));
        found.extend(response.json::<Vec<Advisory>>().await?);
    }
    Ok(found)
}

pub fn affecting(advisories: Vec<Advisory>, repo: &Repo, version: &Version) -> Vec<Vulnerability> {
    advisories
        .into_iter()
        .filter_map(|advisory| evaluate(advisory, repo, version))
        .collect()
}

pub fn next_page(link: &str) -> Option<String> {
    link.split(',').find_map(|part| {
        let (url, rel) = part.split_once(';')?;
        rel.contains("rel=\"next\"")
            .then(|| url.trim().trim_matches(['<', '>']).to_owned())
    })
}

fn evaluate(advisory: Advisory, repo: &Repo, version: &Version) -> Option<Vulnerability> {
    if advisory.withdrawn_at.is_some() {
        return None;
    }
    let mut ranges = Vec::new();
    let mut ambiguous = false;
    let mut open_ended = false;
    let affected = advisory.vulnerabilities.unwrap_or_default();
    ambiguous |= affected.is_empty();
    for entry in &affected {
        let patched = patched_versions(entry.patched_versions.as_deref());
        let Some(stated) = entry
            .vulnerable_version_range
            .as_deref()
            .and_then(parse_ranges)
        else {
            ambiguous = true;
            continue;
        };
        let other_package = entry
            .package
            .as_ref()
            .and_then(|p| p.name.as_deref())
            .is_some_and(|name| !same_project(name, repo));
        for range in apply_patched(&stated, &patched) {
            if range.contains(version) {
                // Open-ended ranges are often left over from before the fix was
                // released, and monorepos number their packages independently.
                open_ended |= range.upper.is_none() && patched.is_empty();
                ambiguous |= (range.upper.is_none() && !patched.is_empty()) || other_package;
                ranges.push(range);
            }
        }
    }
    if ranges.is_empty() && !ambiguous {
        return None;
    }

    let score = advisory
        .cvss_severities
        .and_then(|s| {
            let score = |c: Option<Cvss>| c.and_then(|c| c.score);
            score(s.cvss_v4).or(score(s.cvss_v3))
        })
        .or(advisory.cvss.and_then(|c| c.score))
        .filter(|s| *s > 0.0);
    let severity = advisory
        .severity
        .as_deref()
        .map(Severity::from_label)
        .filter(|s| *s != Severity::Unknown)
        .or(score.map(Severity::from_score))
        .unwrap_or_default();
    let bounded = ranges.iter().any(|r: &VersionRange| r.upper.is_some());
    let certain = bounded && !ambiguous && !open_ended;
    Some(Vulnerability {
        id: advisory.ghsa_id,
        aliases: advisory.cve_id.into_iter().collect(),
        summary: advisory.summary.unwrap_or_default(),
        severity,
        cvss_score: score,
        confidence: if certain {
            Confidence::Confirmed
        } else {
            Confidence::Possible
        },
        fixed_in: None,
        known_exploited: false,
        epss: None,
        url: advisory.html_url,
        sources: vec!["github"],
        confirmed_by_maintainers: true,
        published: advisory.published_at,
        less_urgent: None,
        open_ended: open_ended && !ambiguous,
        ranges,
    })
}

fn patched_versions(text: Option<&str>) -> Vec<Version> {
    text.unwrap_or_default()
        .split([',', ' ', ';', '|', '/'])
        .map(|part| part.trim().trim_start_matches(['>', '=', '^', '~']))
        .filter(|part| part.contains(|c: char| c.is_ascii_digit()))
        .filter_map(Version::parse)
        .filter(|version| version.precision() > 1)
        .collect()
}

/// `redis-server` belongs to `redis/redis`, `@angular/ssr` not to `angular/angular-cli`.
fn same_project(package: &str, repo: &Repo) -> bool {
    let clean = |text: &str| {
        text.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let package = clean(package.rsplit(['/', ':']).next().unwrap_or(package));
    let name = clean(repo.name());
    package.is_empty() || package.contains(&name) || name.contains(&package)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check(range: &str, patched: &str, package: &str, version: &str) -> Option<Confidence> {
        let advisory = serde_json::from_value(json!({
            "ghsa_id": "GHSA-x", "cve_id": "CVE-1", "html_url": "https://x", "summary": "s",
            "severity": "high", "withdrawn_at": null,
            "vulnerabilities": [{
                "package": {"ecosystem": "", "name": package},
                "vulnerable_version_range": range, "patched_versions": patched
            }]
        }))
        .unwrap();
        evaluate(
            advisory,
            &"redis/redis".parse().unwrap(),
            &Version::parse(version).unwrap(),
        )
        .map(|v| v.confidence)
    }

    #[test]
    fn evaluates_ranges() {
        use Confidence::{Confirmed, Possible};
        let patched = "6.2.20, 7.2.11, 8.2.2";
        assert_eq!(
            check("All", patched, "redis-server", "7.2.4"),
            Some(Confirmed)
        );
        assert_eq!(check("All", patched, "redis-server", "7.2.11"), None);
        assert_eq!(check("< 7.2.5", "7.2.5", "redis", "7.2.4"), Some(Confirmed));
        assert_eq!(check(">= 8.0", "TBD", "redis", "7.2.4"), None);
        // Cannot be decided from the advisory alone.
        assert_eq!(check("All", "TBD", "redis-server", "9.0.0"), Some(Possible));
        assert_eq!(check("some builds", "", "redis", "7.2.4"), Some(Possible));
        assert_eq!(
            check("< 7.2.5", "7.2.5", "hiredis-py", "7.2.4"),
            Some(Confirmed)
        );
        assert_eq!(
            check("< 9.2.5", "9.2.5", "@other/thing", "7.2.4"),
            Some(Possible)
        );
    }

    #[test]
    fn finds_next_page() {
        let link = r#"<https://api.github.com/a?after=x>; rel="next", <https://b>; rel="last""#;
        assert_eq!(next_page(link).unwrap(), "https://api.github.com/a?after=x");
        assert!(next_page(r#"<https://b>; rel="prev""#).is_none());
    }
}
