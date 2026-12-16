//! Support windows from endoflife.date.

use chrono::{Days, NaiveDate};
use serde::Deserialize;

use super::Endpoints;
use crate::http::{Http, Result};
use crate::model::{Eol, EolStatus};
use crate::version::Version;

#[derive(Debug, Deserialize)]
struct Response {
    result: Product,
}

#[derive(Debug, Deserialize)]
struct Product {
    releases: Vec<Cycle>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cycle {
    name: String,
    #[serde(default)]
    is_eol: bool,
    eol_from: Option<NaiveDate>,
}

pub async fn lookup(
    http: &Http,
    endpoints: &Endpoints,
    product: &str,
    version: &Version,
    today: NaiveDate,
    warning_days: u32,
) -> Result<Option<Eol>> {
    let url = format!("{}/api/v1/products/{product}", endpoints.eol);
    let response: Response = http.json(http.get(&url)).await?;
    Ok(
        evaluate(&response.result.releases, version, today, warning_days).map(
            |(cycle, status, date)| Eol {
                cycle,
                status,
                date,
                url: format!("https://endoflife.date/{product}"),
            },
        ),
    )
}

fn evaluate(
    cycles: &[Cycle],
    version: &Version,
    today: NaiveDate,
    warning_days: u32,
) -> Option<(String, EolStatus, Option<NaiveDate>)> {
    let (_, cycle) = cycles
        .iter()
        .filter_map(|cycle| Some((Version::parse(&cycle.name)?, cycle)))
        .filter(|(line, _)| line.is_line_of(version))
        .max_by_key(|(line, _)| line.precision())?;
    let ended = cycle.is_eol || cycle.eol_from.is_some_and(|date| date <= today);
    let status = if ended {
        EolStatus::EndOfLife
    } else if cycle
        .eol_from
        .and_then(|date| date.checked_sub_days(Days::new(warning_days.into())))
        .is_some_and(|warn_from| warn_from <= today)
    {
        EolStatus::EndingSoon
    } else {
        EolStatus::Supported
    };
    Some((cycle.name.clone(), status, cycle.eol_from))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_matching_release_line() {
        let day = |y, m, d| NaiveDate::from_ymd_opt(y, m, d).unwrap();
        let cycle = |name: &str, is_eol, eol_from| Cycle {
            name: name.into(),
            is_eol,
            eol_from,
        };
        let cycles = [
            cycle("8.1", false, None),
            cycle("8", false, Some(day(2027, 1, 1))),
            cycle("7.2", false, Some(day(2026, 3, 1))),
            cycle("7.0", true, None),
        ];
        let status = |version: &str| {
            evaluate(
                &cycles,
                &Version::parse(version).unwrap(),
                day(2026, 1, 1),
                90,
            )
            .map(|(name, status, _)| (name, status))
        };
        assert_eq!(status("7.2.4"), Some(("7.2".into(), EolStatus::EndingSoon)));
        assert_eq!(status("7.0.1"), Some(("7.0".into(), EolStatus::EndOfLife)));
        assert_eq!(status("8.1.3"), Some(("8.1".into(), EolStatus::Supported)));
        assert_eq!(status("8.4.0"), Some(("8".into(), EolStatus::Supported)));
        assert_eq!(status("6.0"), None);
    }
}
