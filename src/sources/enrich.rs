//! Exploitation signals: the CISA KEV catalog and FIRST.org EPSS scores.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use super::Endpoints;
use crate::http::{Http, Result};

#[derive(Debug, Deserialize)]
struct Kev {
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
}

/// CVEs known to be used in attacks, from the mirror CISA maintains on GitHub
/// because cisa.gov turns away automated clients.
pub async fn known_exploited(http: &Http, endpoints: &Endpoints) -> Result<HashSet<String>> {
    let url = format!("{}/known_exploited_vulnerabilities.json", endpoints.kev);
    let kev: Kev = http.json(http.get(&url)).await?;
    Ok(kev.vulnerabilities.into_iter().map(|v| v.cve_id).collect())
}

#[derive(Debug, Deserialize)]
struct Epss {
    data: Vec<EpssEntry>,
}

#[derive(Debug, Deserialize)]
struct EpssEntry {
    cve: String,
    epss: String,
}

pub async fn epss(
    http: &Http,
    endpoints: &Endpoints,
    cves: &[String],
) -> Result<HashMap<String, f64>> {
    let url = format!("{}/data/v1/epss", endpoints.epss);
    let mut scores = HashMap::new();
    for batch in cves.chunks(100) {
        let request = http.get(&url).query(&[("cve", batch.join(","))]);
        let page: Epss = http.json(request).await?;
        scores.extend(
            page.data
                .into_iter()
                .filter_map(|entry| Some((entry.cve, entry.epss.parse().ok()?))),
        );
    }
    Ok(scores)
}
