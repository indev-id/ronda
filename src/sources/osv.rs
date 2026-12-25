//! OSV.dev: vulnerabilities for registry packages and git repositories.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::Endpoints;
use crate::http::{Http, HttpError, Result};
use crate::model::{Confidence, Severity, Vulnerability};
use crate::package::{Package, Repo};
use crate::version::{Bound, Version, VersionRange};

const MAX_PAGES: usize = 20;

#[derive(Debug, Clone, Copy)]
pub enum Target<'a> {
    Package(&'a Package),
    Repo(&'a Repo),
}

#[derive(Debug, Default, Deserialize)]
struct QueryResponse {
    #[serde(default)]
    vulns: Vec<Record>,
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Record {
    id: String,
    summary: Option<String>,
    details: Option<String>,
    withdrawn: Option<String>,
    published: Option<DateTime<Utc>>,
    #[serde(default)]
    references: Vec<Reference>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<Rating>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Debug, Deserialize)]
struct Reference {
    url: String,
}

#[derive(Debug, Deserialize)]
struct Rating {
    score: String,
}

#[derive(Debug, Deserialize)]
struct Affected {
    package: Option<AffectedPackage>,
    #[serde(default)]
    severity: Vec<Rating>,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AffectedPackage {
    ecosystem: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    repo: Option<String>,
    #[serde(default)]
    events: Vec<Event>,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Debug, Default, Clone, Deserialize)]
struct Event {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

pub async fn query(
    http: &Http,
    endpoints: &Endpoints,
    target: Target<'_>,
    version: &Version,
) -> Result<Vec<Vulnerability>> {
    let package = match target {
        Target::Package(package) => json!({
            "name": package.name,
            "ecosystem": package.registry.osv_ecosystem(),
        }),
        Target::Repo(repo) => json!({ "name": repo.url(), "ecosystem": "GIT" }),
    };
    let url = format!("{}/v1/query", endpoints.osv);
    let mut body = json!({ "version": version.bare(), "package": package });
    let mut found = Vec::new();
    for _ in 0..MAX_PAGES {
        let page: QueryResponse = http.json(http.client().post(&url).json(&body)).await?;
        found.extend(
            page.vulns
                .into_iter()
                .filter(|record| record.withdrawn.is_none())
                // Git answers are fuzzy matches on tag names, so check them again.
                // Packages are evaluated with the ecosystem's own version rules.
                .filter(|record| {
                    matches!(target, Target::Package(_))
                        || is_affected(record, target, version) != Some(false)
                })
                .map(|record| convert(record, target, version)),
        );
        match page.next_page_token {
            Some(token) => body["page_token"] = token.into(),
            None => break,
        }
    }
    Ok(found)
}

/// Which of these packages have any known vulnerability. Cheap enough for
/// thousands of packages, as the answer contains no details.
pub async fn affected(
    http: &Http,
    endpoints: &Endpoints,
    packages: &[(&Package, &Version)],
) -> Result<Vec<bool>> {
    #[derive(Deserialize)]
    struct Response {
        results: Vec<Found>,
    }
    #[derive(Deserialize)]
    struct Found {
        #[serde(default)]
        vulns: Vec<Value>,
    }
    let url = format!("{}/v1/querybatch", endpoints.osv);
    let mut all = Vec::new();
    for batch in packages.chunks(1000) {
        let queries = batch
            .iter()
            .map(|(package, version)| {
                json!({
                    "version": version.bare(),
                    "package": {
                        "name": package.name,
                        "ecosystem": package.registry.osv_ecosystem(),
                    },
                })
            })
            .collect::<Vec<_>>();
        let request = http
            .client()
            .post(&url)
            .json(&json!({ "queries": queries }));
        let response: Response = http.json(request).await?;
        if response.results.len() != batch.len() {
            return Err(HttpError::Decode("OSV left out answers".into()));
        }
        all.extend(response.results.iter().map(|found| !found.vulns.is_empty()));
    }
    Ok(all)
}

#[derive(Debug)]
pub enum Verdict {
    Affected(Box<Vulnerability>),
    NotAffected,
    Unknown,
}

/// Settles an advisory whose own range is too vague to act on.
pub async fn verify(
    http: &Http,
    endpoints: &Endpoints,
    id: &str,
    target: Target<'_>,
    version: &Version,
) -> Result<Verdict> {
    let request = http.get(&format!("{}/v1/vulns/{id}", endpoints.osv));
    let record: Record = match http.json(request).await {
        Ok(record) => record,
        Err(HttpError::NotFound) => return Ok(Verdict::Unknown),
        Err(error) => return Err(error),
    };
    if record.withdrawn.is_some() {
        return Ok(Verdict::NotAffected);
    }
    Ok(match is_affected(&record, target, version) {
        Some(true) => Verdict::Affected(Box::new(convert(record, target, version))),
        Some(false) => Verdict::NotAffected,
        None => Verdict::Unknown,
    })
}

/// `None` when the record has no usable version data for the target.
fn is_affected(record: &Record, target: Target<'_>, version: &Version) -> Option<bool> {
    let mut ranges = Vec::new();
    let mut complete = true;
    for found in relevant(record, target).map(spans) {
        ranges.extend(found.ranges);
        complete &= found.complete;
    }
    if ranges.iter().any(|r| r.contains(version)) {
        return Some(true);
    }
    // Stated ranges outrank the version list: for git repositories OSV derives
    // the list from commits and gets it wrong when release tags share history.
    if complete && !ranges.is_empty() {
        return Some(false);
    }
    let mut listed = relevant(record, target)
        .flat_map(|a| &a.versions)
        .filter_map(|v| Version::parse(v))
        .peekable();
    listed.peek()?;
    Some(listed.any(|v| v == *version))
}

fn relevant<'a>(
    record: &'a Record,
    target: Target<'a>,
) -> impl Iterator<Item = &'a Affected> + use<'a> {
    let matches = move |affected: &Affected| match target {
        Target::Package(package) => affected.package.as_ref().is_some_and(|p| {
            // Ecosystems can carry a suffix, e.g. `Maven:https://repo…`.
            let ecosystem = p.ecosystem.split(':').next().unwrap_or_default();
            Some(ecosystem) == package.registry.osv_ecosystem()
                && p.name.eq_ignore_ascii_case(&package.name)
        }),
        Target::Repo(repo) => affected.ranges.iter().any(|range| {
            range.repo.as_deref().is_some_and(|url| {
                let url = url.trim_end_matches('/').trim_end_matches(".git");
                url.eq_ignore_ascii_case(&repo.url())
            })
        }),
    };
    record.affected.iter().filter(move |a| matches(a))
}

fn convert(record: Record, target: Target<'_>, version: &Version) -> Vulnerability {
    let affected_ranges = relevant(&record, target)
        .flat_map(|a| spans(a).ranges)
        .collect::<Vec<_>>();
    let confirmed = match target {
        Target::Package(_) => true,
        Target::Repo(_) => is_affected(&record, target, version) == Some(true),
    };

    let score = record
        .severity
        .iter()
        .chain(relevant(&record, target).flat_map(|a| &a.severity))
        .filter_map(|rating| rating.score.parse::<cvss::Cvss>().ok())
        .map(|cvss| cvss.score())
        .filter(|score| *score > 0.0)
        .max_by(f64::total_cmp);
    let label = record.database_specific["severity"]
        .as_str()
        .map(Severity::from_label)
        .filter(|s| *s != Severity::Unknown);
    let severity = if record.id.starts_with("MAL-") {
        Severity::Critical
    } else {
        label
            .or(score.map(Severity::from_score))
            .unwrap_or_default()
    };
    let summary = record
        .summary
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let details = record.details?;
            let line = details.lines().find(|l| !l.trim().is_empty())?;
            Some(line.trim_start_matches(['#', ' ']).to_owned())
        })
        .unwrap_or_default();
    // Only the maintainers of a repository can publish an advisory in it.
    let confirmed_by_maintainers = record.references.iter().any(|reference| {
        reference.url.starts_with("https://github.com/")
            && reference.url.contains("/security/advisories/GHSA-")
    });
    Vulnerability {
        url: format!("https://osv.dev/vulnerability/{}", record.id),
        id: record.id,
        aliases: record.aliases,
        summary,
        severity,
        cvss_score: score,
        confidence: if confirmed {
            Confidence::Confirmed
        } else {
            Confidence::Possible
        },
        fixed_in: None,
        known_exploited: false,
        epss: None,
        sources: vec!["osv"],
        confirmed_by_maintainers,
        published: record.published,
        less_urgent: None,
        open_ended: false,
        ranges: affected_ranges,
    }
}

#[derive(Debug, Default)]
struct Spans {
    ranges: Vec<VersionRange>,
    /// False when an event could not be read as a version, e.g. a commit hash.
    complete: bool,
}

fn spans(affected: &Affected) -> Spans {
    let mut all = Spans {
        ranges: Vec::new(),
        complete: true,
    };
    let mut add = |events: &[Event]| {
        let found = from_events(events);
        all.ranges.extend(found.ranges);
        all.complete &= found.complete;
    };
    for range in &affected.ranges {
        if range.kind != "GIT" {
            add(&range.events);
            continue;
        }
        // Events are commits; the versions they came from sit next to them.
        let groups = &range.database_specific["extracted_events"];
        for group in groups.as_array().into_iter().flatten() {
            let events = match group.get("range") {
                Some(events) => events.clone(),
                None => json!([group]),
            };
            add(&serde_json::from_value::<Vec<Event>>(events).unwrap_or_default());
        }
    }
    all
}

fn from_events(events: &[Event]) -> Spans {
    let mut spans = Spans {
        ranges: Vec::new(),
        complete: true,
    };
    let mut open: Option<Option<Bound>> = None;
    for event in events {
        if let Some(text) = &event.introduced {
            if let Some(lower) = open.take() {
                spans.ranges.push(VersionRange { lower, upper: None });
            }
            open = match (text.as_str(), Version::parse(text)) {
                ("0", _) => Some(None),
                (_, Some(version)) => Some(Some(Bound {
                    version,
                    inclusive: true,
                })),
                (_, None) => {
                    spans.complete = false;
                    None
                }
            };
        }
        let (text, inclusive) = match (&event.fixed, &event.last_affected) {
            (Some(text), _) => (text, false),
            (None, Some(text)) => (text, true),
            (None, None) => continue,
        };
        match Version::parse(text) {
            Some(version) => spans.ranges.push(VersionRange {
                lower: open.take().flatten(),
                upper: Some(Bound { version, inclusive }),
            }),
            // The range does end, we just cannot tell where.
            None if open.take().is_some() => spans.complete = false,
            None => {}
        }
    }
    if let Some(lower) = open {
        spans.ranges.push(VersionRange { lower, upper: None });
    }
    spans
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn events(value: Value) -> Vec<VersionRange> {
        from_events(&serde_json::from_value::<Vec<Event>>(value).unwrap()).ranges
    }

    #[test]
    fn events_become_ranges() {
        let ranges = events(json!([
            {"introduced": "0"}, {"fixed": "1.21.8"}, {"introduced": "1.22.0-0"}, {"fixed": "1.22.1"}
        ]));
        assert_eq!(ranges.len(), 2);
        assert!(ranges[0].contains(&v("1.20.0")));
        assert!(ranges[1].contains(&v("1.22.0")));
        assert!(!ranges.iter().any(|r| r.contains(&v("1.21.9"))));
        assert_eq!(ranges[1].fixed().unwrap().as_str(), "1.22.1");

        let ranges = events(json!([{"introduced": "1.0"}, {"last_affected": "1.5"}]));
        assert!(ranges[0].contains(&v("1.5")) && ranges[0].fixed().is_none());
        assert!(events(json!([{"introduced": "2.0"}]))[0].contains(&v("9")));
        assert!(events(json!([{"fixed": "9317bf64659b33166a943ec03d5d9b954e86afb0"}])).is_empty());
    }

    #[test]
    fn commits_never_make_a_range_endless() {
        let hash = "9317bf64659b33166a943ec03d5d9b954e86afb0";
        let events: Vec<Event> =
            serde_json::from_value(json!([{"introduced": "1.1.1"}, {"fixed": hash}])).unwrap();
        let spans = from_events(&events);
        assert!(spans.ranges.is_empty() && !spans.complete);
    }

    #[test]
    fn stated_ranges_outrank_listed_versions() {
        // Shape of CVE-2019-1543, where OSV lists 1.1.1w by mistake.
        let record = |range: Value| -> Record {
            serde_json::from_value(json!({
                "id": "CVE-2019-1543",
                "affected": [{
                    "versions": ["OpenSSL_1_1_1w"],
                    "ranges": [{
                        "type": "GIT", "repo": "https://github.com/openssl/openssl",
                        "database_specific": {"extracted_events": [{"range": range}]}
                    }]
                }]
            }))
            .unwrap()
        };
        let repo: Repo = "openssl/openssl".parse().unwrap();
        let affected =
            |range, version| is_affected(&record(range), Target::Repo(&repo), &v(version));
        let range = json!([{"introduced": "1.1.1"}, {"last_affected": "1.1.1b"}]);
        assert_eq!(affected(range.clone(), "1.1.1w"), Some(false));
        assert_eq!(affected(range, "1.1.1a"), Some(true));
        // Without a readable range the list is the best evidence there is.
        assert_eq!(affected(json!([]), "1.1.1w"), Some(true));
        assert_eq!(affected(json!([]), "1.1.1v"), Some(false));
    }

    #[test]
    fn git_records_use_extracted_versions() {
        let record: Record = serde_json::from_value(json!({
            "id": "CVE-2024-31228",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"}],
            "affected": [{"ranges": [{
                "type": "GIT", "repo": "https://github.com/redis/redis",
                "events": [{"introduced": "19b55f8ebc5692a744e3484b0e2f6a722330dffe"}],
                "database_specific": {"extracted_events": [
                    {"range": [{"introduced": "2.2.5"}, {"fixed": "6.2.16"}]},
                    {"range": [{"introduced": "7.2.0"}, {"fixed": "7.2.6"}]}
                ]}
            }]}]
        }))
        .unwrap();
        let repo: Repo = "redis/redis".parse().unwrap();
        let vulnerability = convert(record, Target::Repo(&repo), &v("7.2.4"));
        assert_eq!(vulnerability.confidence, Confidence::Confirmed);
        assert_eq!(vulnerability.severity, Severity::Medium);
        assert_eq!(vulnerability.ranges.len(), 2);
    }
}
