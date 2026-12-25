//! NIST National Vulnerability Database, searched by product (CPE).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::Endpoints;
use crate::http::{Http, Result, Throttle};
use crate::model::{Confidence, Severity, Vulnerability};
use crate::version::{Bound, Version, VersionRange};

const PAGE_SIZE: usize = 2000;

/// NVD asks anonymous clients to stay below 5 requests per 30 seconds.
pub fn throttle() -> Throttle {
    Throttle::new(Duration::from_millis(6200))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    total_results: usize,
    #[serde(default)]
    vulnerabilities: Vec<Item>,
}

#[derive(Debug, Deserialize)]
struct Item {
    cve: Cve,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cve {
    id: String,
    #[serde(default)]
    vuln_status: String,
    #[serde(default)]
    descriptions: Vec<Description>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    configurations: Vec<Configuration>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Description {
    lang: String,
    value: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Metrics {
    #[serde(rename = "cvssMetricV40")]
    v40: Vec<Metric>,
    #[serde(rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(rename = "cvssMetricV30")]
    v30: Vec<Metric>,
    #[serde(rename = "cvssMetricV2")]
    v2: Vec<Metric>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(rename = "type", default)]
    kind: String,
    cvss_data: CvssData,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    base_score: f64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Configuration {
    operator: Option<String>,
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    #[serde(default)]
    cpe_match: Vec<CpeMatch>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    vulnerable: bool,
    criteria: String,
    version_start_including: Option<String>,
    version_start_excluding: Option<String>,
    version_end_including: Option<String>,
    version_end_excluding: Option<String>,
}

/// Everything NVD has about a product, whatever the version.
pub async fn fetch(
    http: &Http,
    endpoints: &Endpoints,
    throttle: &Throttle,
    cpe: &str,
) -> Result<Vec<Cve>> {
    let url = format!("{}/rest/json/cves/2.0", endpoints.nvd);
    let page_size = PAGE_SIZE.to_string();
    let mut found = Vec::new();
    loop {
        throttle.wait().await;
        let start_index = found.len().to_string();
        let request = http.get(&url).timeout(Duration::from_secs(120)).query(&[
            ("virtualMatchString", cpe),
            ("resultsPerPage", &page_size),
            ("startIndex", &start_index),
        ]);
        let page: Page = http.json(request).await?;
        let received = page.vulnerabilities.len();
        found.extend(page.vulnerabilities.into_iter().map(|item| item.cve));
        if received == 0 || found.len() >= page.total_results {
            return Ok(found);
        }
    }
}

pub fn affecting(cves: Vec<Cve>, cpe: &str, version: &Version) -> Vec<Vulnerability> {
    cves.into_iter()
        .filter_map(|cve| evaluate(cve, cpe, version))
        .collect()
}

/// NVD's own filter matches loosely, so every range is checked here.
fn evaluate(cve: Cve, cpe: &str, version: &Version) -> Option<Vulnerability> {
    if cve.vuln_status.eq_ignore_ascii_case("rejected") {
        return None;
    }
    let product = format!("{cpe}:");
    let mut ranges = Vec::new();
    let mut confirmed = false;
    let mut unclear = false;
    for configuration in &cve.configurations {
        // "AND" means: only together with another product or platform.
        let conditional = configuration.operator.as_deref() == Some("AND");
        for matched in configuration.nodes.iter().flat_map(|n| &n.cpe_match) {
            if !matched.vulnerable || !matched.criteria.starts_with(&product) {
                continue;
            }
            match affected(matched, &product) {
                Affected::Range(range) => {
                    confirmed |= !conditional && range.contains(version);
                    ranges.push(range);
                }
                Affected::Unclear => unclear = true,
                Affected::NotApplicable => {}
            }
        }
    }
    let matched = ranges.iter().any(|r| r.contains(version));
    if !matched && !unclear {
        return None;
    }

    let score = [
        &cve.metrics.v40,
        &cve.metrics.v31,
        &cve.metrics.v30,
        &cve.metrics.v2,
    ]
    .into_iter()
    .find_map(|metrics| {
        metrics
            .iter()
            .find(|m| m.kind == "Primary")
            .or_else(|| metrics.first())
    })
    .map(|m| m.cvss_data.base_score);
    let summary = cve
        .descriptions
        .into_iter()
        .find(|d| d.lang == "en")
        .map(|d| d.value)
        .unwrap_or_default();
    Some(Vulnerability {
        url: format!("https://nvd.nist.gov/vuln/detail/{}", cve.id),
        id: cve.id,
        aliases: Vec::new(),
        summary,
        severity: score.map(Severity::from_score).unwrap_or_default(),
        cvss_score: score,
        confidence: if confirmed {
            Confidence::Confirmed
        } else {
            Confidence::Possible
        },
        fixed_in: None,
        known_exploited: false,
        epss: None,
        sources: vec!["nvd"],
        confirmed_by_maintainers: false,
        published: None,
        less_urgent: None,
        open_ended: false,
        ranges,
    })
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // short-lived, never stored
enum Affected {
    Range(VersionRange),
    /// Every version, or a limit that is not a version number.
    Unclear,
    /// `-`: the product has no version there, e.g. a distribution package.
    NotApplicable,
}

fn affected(matched: &CpeMatch, product: &str) -> Affected {
    let bound = |including: &Option<String>, excluding: &Option<String>| {
        let (text, inclusive) = match (including, excluding) {
            (Some(text), _) => (text, true),
            (None, Some(text)) => (text, false),
            (None, None) => return Ok(None),
        };
        match Version::parse(text) {
            Some(version) => Ok(Some(Bound { version, inclusive })),
            None => Err(()),
        }
    };
    let lower = bound(
        &matched.version_start_including,
        &matched.version_start_excluding,
    );
    let upper = bound(
        &matched.version_end_including,
        &matched.version_end_excluding,
    );
    let (Ok(lower), Ok(upper)) = (lower, upper) else {
        return Affected::Unclear;
    };
    if lower.is_some() || upper.is_some() {
        return Affected::Range(VersionRange { lower, upper });
    }
    let mut fields = matched
        .criteria
        .strip_prefix(product)
        .unwrap_or_default()
        .split(':');
    let version = fields.next().unwrap_or_default();
    let text = match (version, fields.next().unwrap_or("*")) {
        ("-", _) => return Affected::NotApplicable,
        ("*", _) => return Affected::Unclear,
        (version, "*" | "-") => version.to_owned(),
        (version, update) => format!("{version}-{update}"),
    };
    match Version::parse(&text) {
        Some(version) => Affected::Range(VersionRange::exactly(version)),
        None => Affected::Unclear,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const CPE: &str = "cpe:2.3:a:redis:redis";

    fn check(configurations: Value, version: &str) -> Option<Confidence> {
        let cve = serde_json::from_value(json!({
            "id": "CVE-1", "vulnStatus": "Analyzed", "configurations": configurations,
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8}}]}
        }))
        .unwrap();
        evaluate(cve, CPE, &Version::parse(version).unwrap()).map(|v| {
            assert_eq!(v.severity, Severity::Critical);
            v.confidence
        })
    }

    fn entry(criteria: &str, extra: Value) -> Value {
        let mut entry = json!({"vulnerable": true, "criteria": criteria});
        for (key, value) in extra.as_object().unwrap() {
            entry[key] = value.clone();
        }
        entry
    }

    #[test]
    fn rechecks_ranges() {
        let wildcard = format!("{CPE}:*:*:*:*:*:*:*:*");
        let config = json!([{"nodes": [{"cpeMatch": [
            entry(&wildcard, json!({"versionEndExcluding": "6.2.7"})),
            entry(&format!("{CPE}:7.0:rc1:*:*:*:*:*:*"), json!({})),
        ]}]}]);
        assert_eq!(check(config.clone(), "6.2.6"), Some(Confidence::Confirmed));
        assert_eq!(
            check(config.clone(), "7.0-rc1"),
            Some(Confidence::Confirmed)
        );
        assert_eq!(check(config, "7.2.4"), None);
    }

    #[test]
    fn unclear_matches_are_only_possible() {
        let one = |operator: &str, version: &str, extra: Value| {
            json!([{"operator": operator, "nodes": [{"cpeMatch": [
                entry(&format!("{CPE}:{version}:*:*:*:*:*:*:*"), extra),
            ]}]}])
        };
        let possible = Some(Confidence::Possible);
        assert_eq!(check(one("OR", "*", json!({})), "7.2.4"), possible);
        // Only on a certain platform.
        assert_eq!(check(one("AND", "7.2.4", json!({})), "7.2.4"), possible);
        let commit = json!({"versionEndExcluding": "76f83f0db23846e254d940ec7c2b4c0a1b9d3e55"});
        assert_eq!(check(one("OR", "*", commit), "7.2.4"), possible);
        assert_eq!(check(one("OR", "-", json!({})), "7.2.4"), None);
    }

    #[test]
    fn other_products_are_skipped() {
        let other = json!([{"nodes": [{"cpeMatch": [
            entry("cpe:2.3:a:redis:redis_enterprise:7.2.4:*:*:*:*:*:*:*", json!({})),
        ]}]}]);
        assert_eq!(check(other, "7.2.4"), None);
    }
}
