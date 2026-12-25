//! Pure decisions: which updates matter, which advisories are the same
//! vulnerability, and which version gets rid of them.

use std::collections::HashMap;

use chrono::NaiveDate;

use crate::config::Ignore;
use crate::model::{
    ComponentReport, Confidence, EolStatus, Release, SecurityUpdate, Severity, Update,
    Vulnerability, clean_text,
};
use crate::version::{Level, Version, VersionRange, normalize_prefix};

/// Keeps the tags that belong to the same project as the version in use.
///
/// Repositories mix tags like `v1.2.0`, `helm-chart-4.5.6` and `@scope/b@2.0.0`.
pub fn select_project_tags(
    releases: Vec<Release>,
    current: &Version,
    repo_name: &str,
    configured: Option<&str>,
) -> Vec<Release> {
    let prefix = match configured {
        Some(prefix) => normalize_prefix(prefix),
        None => {
            let mut counts: HashMap<&str, (bool, usize)> = HashMap::new();
            for release in &releases {
                let entry = counts.entry(release.version.prefix()).or_default();
                entry.0 |= release.version == *current;
                entry.1 += 1;
            }
            let name = repo_name.to_ascii_lowercase();
            counts
                .into_iter()
                .max_by_key(|(prefix, (has_current, count))| {
                    (
                        !current.prefix().is_empty() && *prefix == current.prefix(),
                        *has_current,
                        prefix.is_empty(),
                        *prefix == name,
                        *count,
                        // Only here to make ties deterministic.
                        std::cmp::Reverse(*prefix),
                    )
                })
                .map(|(prefix, _)| prefix.to_owned())
                .unwrap_or_default()
        }
    };
    releases
        .into_iter()
        .filter(|r| r.version.prefix() == prefix && is_plausible(&r.version, current))
        .collect()
}

/// Rejects build numbers and timestamps that were pushed as tags, like `54011`
/// next to `24.3.1`.
fn is_plausible(version: &Version, current: &Version) -> bool {
    version.precision() > 1 || current.precision() == 1 || version.part(0) <= current.part(0) + 100
}

/// The newest version overall and the newest one per requested level.
pub fn updates(
    current: &Version,
    releases: &[Release],
    levels: &[Level],
    include_prereleases: bool,
) -> (Option<Version>, Vec<Update>) {
    let eligible = || {
        releases.iter().filter(|r| {
            (include_prereleases || !(r.prerelease || r.version.is_prerelease()))
                && r.version.variant() == current.variant()
        })
    };
    let latest = eligible().map(|r| &r.version).max().cloned();
    let updates = [Level::Major, Level::Minor, Level::Patch]
        .into_iter()
        .filter(|level| levels.contains(level))
        .filter_map(|level| {
            eligible()
                .filter(|r| r.version > *current && Level::between(current, &r.version) == level)
                .max_by(|a, b| a.version.cmp(&b.version))
                .map(|r| Update {
                    level,
                    version: r.version.clone(),
                    url: r.url.clone(),
                    published: r.published,
                })
        })
        .collect();
    (latest, updates)
}

/// Combines reports of the same vulnerability from several databases.
pub fn merge(found: Vec<Vulnerability>) -> Vec<Vulnerability> {
    let mut merged: Vec<Vulnerability> = Vec::new();
    for mut item in found {
        // One record can connect two that looked unrelated so far.
        let mut index = 0;
        while index < merged.len() {
            let same = merged[index]
                .all_ids()
                .any(|id| item.all_ids().any(|other| other.eq_ignore_ascii_case(id)));
            if same {
                item = combine(merged.remove(index), item);
            } else {
                index += 1;
            }
        }
        merged.push(item);
    }
    for item in &mut merged {
        prefer_well_known_id(item);
        item.summary = clean_text(&item.summary);
    }
    merged
}

fn combine(mut a: Vulnerability, b: Vulnerability) -> Vulnerability {
    for id in std::iter::once(b.id).chain(b.aliases) {
        if !a.all_ids().any(|known| known.eq_ignore_ascii_case(&id)) {
            a.aliases.push(id);
        }
    }
    if a.summary.is_empty() {
        a.summary = b.summary;
    }
    a.severity = a.severity.max(b.severity);
    a.cvss_score = match (a.cvss_score, b.cvss_score) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, y) => x.or(y),
    };
    a.confidence = a.confidence.max(b.confidence);
    for source in b.sources {
        if !a.sources.contains(&source) {
            a.sources.push(source);
        }
    }
    a.confirmed_by_maintainers |= b.confirmed_by_maintainers;
    a.open_ended |= b.open_ended;
    a.published = match (a.published, b.published) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    };
    a.ranges.extend(b.ranges);
    a
}

fn prefer_well_known_id(item: &mut Vulnerability) {
    let rank = |id: &str| match id {
        id if id.starts_with("CVE-") => 0,
        id if id.starts_with("GHSA-") => 1,
        _ => 2,
    };
    let mut ids = item.all_ids().map(str::to_owned).collect::<Vec<_>>();
    ids.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.cmp(b)));
    ids.dedup();
    item.id = ids.remove(0);
    item.aliases = ids;
}

/// Splits off vulnerabilities the user has reviewed; returns how many.
pub fn apply_ignores(
    found: Vec<Vulnerability>,
    rules: &[Ignore],
    today: NaiveDate,
) -> (Vec<Vulnerability>, usize) {
    let total = found.len();
    let kept = found
        .into_iter()
        .filter(|v| {
            !rules.iter().any(|rule| {
                rule.is_active(today) && v.all_ids().any(|id| id.eq_ignore_ascii_case(rule.id()))
            })
        })
        .collect::<Vec<_>>();
    let ignored = total - kept.len();
    (kept, ignored)
}

/// Smallest version at or above `from` that no range with a known end contains.
///
/// Returns `None` if `from` itself is affected and no fix is known.
pub fn first_safe(
    ranges: &[VersionRange],
    from: &Version,
    releases: &[Release],
) -> Option<Version> {
    let mut version = from.clone();
    let mut moved = false;
    // Every step leaves at least one range behind, so this always terminates.
    for _ in 0..=ranges.len() {
        let next = ranges
            .iter()
            .filter(|range| range.contains(&version))
            .filter_map(|range| {
                range.fixed().cloned().or_else(|| {
                    // "Up to and including X" is fixed by the first release after X.
                    let last_affected = &range.upper.as_ref()?.version;
                    releases
                        .iter()
                        .filter(|r| !r.prerelease && !r.version.is_prerelease())
                        .map(|r| &r.version)
                        .filter(|v| *v > last_affected && v.variant() == from.variant())
                        .min()
                        .cloned()
                })
            })
            .min();
        match next {
            Some(next) => {
                version = next;
                moved = true;
            }
            None => break,
        }
    }
    moved.then_some(version)
}

/// Believes the maintainers that there is no patch, unless something was released
/// since: then the advisory may just not have been updated.
pub fn confirm_open_ended(
    current: &Version,
    vulnerabilities: &mut [Vulnerability],
    releases: &[Release],
) {
    if releases.is_empty() {
        return;
    }
    for vulnerability in vulnerabilities.iter_mut().filter(|v| v.open_ended) {
        let Some(advised) = vulnerability.published else {
            continue;
        };
        let mut newer = releases.iter().filter(|r| r.version > *current);
        if newer.all(|r| r.published.is_some_and(|released| released < advised)) {
            vulnerability.confidence = Confidence::Confirmed;
        }
    }
}

/// Fills in `fixed_in` and lists upgrades from least to most disruptive.
///
/// Each entry fixes more than the one before, or as much without bringing something
/// new, so a patch release that removes
/// most vulnerabilities is offered even when the rest needs a major upgrade.
/// `later` are vulnerabilities that only newer versions have, to be stepped over.
pub fn resolve_fixes(
    current: &Version,
    vulnerabilities: &mut [Vulnerability],
    later: &[Vulnerability],
    releases: &[Release],
) -> Vec<SecurityUpdate> {
    for vulnerability in vulnerabilities.iter_mut() {
        vulnerability.fixed_in = first_safe(&vulnerability.ranges, current, releases);
    }
    let fixable = vulnerabilities
        .iter()
        .filter(|v| v.confidence == Confidence::Confirmed && v.fixed_in.is_some())
        .collect::<Vec<_>>();

    let mut updates: Vec<SecurityUpdate> = Vec::new();
    for level in [Level::Patch, Level::Minor, Level::Major] {
        let within = |version: &Version| Level::between(current, version) <= level;
        let highest = |versions: &mut dyn Iterator<Item = Version>| versions.filter(within).max();
        let Some(mut target) = highest(&mut fixable.iter().filter_map(|v| v.fixed_in.clone()))
        else {
            continue;
        };
        // A fix on one release line can land inside the affected range of another
        // vulnerability, so keep climbing until nothing changes.
        for _ in 0..50 {
            let next = highest(
                &mut fixable
                    .iter()
                    .copied()
                    .chain(later)
                    .filter_map(|v| first_safe(&v.ranges, &target, releases)),
            );
            match next {
                Some(next) if next > target => target = next,
                _ => break,
            }
        }
        let fixed_by = |version: &Version| {
            fixable
                .iter()
                .filter(|v| first_safe(&v.ranges, version, releases).is_none())
                .collect::<Vec<_>>()
        };
        let mut published = releases.is_empty() || releases.iter().any(|r| r.version == target);
        if !published {
            // Prefer the nearest release that can be downloaded and fixes as much.
            let wanted = fixed_by(&target).len();
            let nearest = releases
                .iter()
                .filter(|r| !r.prerelease && !r.version.is_prerelease())
                .map(|r| &r.version)
                .filter(|v| **v > target && within(v) && v.variant() == current.variant())
                .filter(|v| fixed_by(v).len() >= wanted)
                .min();
            if let Some(nearest) = nearest {
                target = nearest.clone();
                published = true;
            }
        }
        let fixed = fixed_by(&target);
        // An upgrade nobody can download must not hide the next one.
        let best = updates
            .iter()
            .filter(|u| u.published)
            .map(|u| u.fixes.len())
            .max()
            .unwrap_or(0);
        let is_clean = |version: &Version| {
            !later
                .iter()
                .any(|v| v.ranges.iter().any(|range| range.contains(version)))
        };
        let cleaner = fixed.len() == best
            && is_clean(&target)
            && !updates.iter().any(|u| u.published && is_clean(&u.version));
        if (fixed.len() <= best && !cleaner) || updates.iter().any(|u| u.version == target) {
            continue;
        }
        let url = releases
            .iter()
            .find(|r| r.version == target)
            .and_then(|r| r.url.clone())
            .or_else(|| {
                let worst = fixed.iter().max_by_key(|v| v.severity)?;
                Some(worst.url.clone()).filter(|url| !url.is_empty())
            });
        updates.push(SecurityUpdate {
            level: Level::between(current, &target),
            published,
            version: target,
            severity: fixed
                .iter()
                .map(|v| v.severity)
                .max()
                .unwrap_or(Severity::Unknown),
            fixes: fixed.iter().map(|v| v.id.clone()).collect(),
            introduces: Vec::new(),
            unchecked: false,
            url,
        });
    }
    updates
}

/// Most urgent first: exploited, then severity, then likelihood of exploitation.
pub fn sort_by_urgency(vulnerabilities: &mut [Vulnerability]) {
    vulnerabilities.sort_by(|a, b| {
        b.urgency()
            .cmp(&a.urgency())
            .then_with(|| b.known_exploited.cmp(&a.known_exploited))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| b.epss.unwrap_or(0.0).total_cmp(&a.epss.unwrap_or(0.0)))
            .then_with(|| b.id.cmp(&a.id))
    });
}

/// Security first, by urgency, then end of life, then upgrades from major to
/// patch. Components that are equally urgent keep the order of the configuration.
pub fn sort_components(components: &mut [ComponentReport]) {
    components.sort_by(|a, b| {
        let exploited = |c: &ComponentReport| {
            c.vulnerabilities
                .iter()
                .filter(|v| v.known_exploited && v.less_urgent.is_none())
                .count()
        };
        let worst = |c: &ComponentReport| {
            let urgency = c.max_urgency();
            c.vulnerabilities
                .iter()
                .filter(|v| Some(v.urgency()) == urgency)
                .count()
        };
        let ended = |c: &ComponentReport| {
            c.eol
                .as_ref()
                .is_some_and(|eol| eol.status == EolStatus::EndOfLife)
        };
        let level = |c: &ComponentReport| c.updates.iter().map(|u| u.level).max();
        a.section()
            .cmp(&b.section())
            .then_with(|| b.max_urgency().cmp(&a.max_urgency()))
            .then_with(|| (exploited(b) > 0).cmp(&(exploited(a) > 0)))
            .then_with(|| worst(b).cmp(&worst(a)))
            .then_with(|| b.max_severity().cmp(&a.max_severity()))
            .then_with(|| ended(b).cmp(&ended(a)))
            .then_with(|| level(b).cmp(&level(a)))
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::version::parse_ranges;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn releases(tags: &[&str]) -> Vec<Release> {
        tags.iter().map(|t| Release::new(v(t))).collect()
    }

    fn vulnerability(id: &str, aliases: &[&str], ranges: &str) -> Vulnerability {
        Vulnerability {
            id: id.into(),
            aliases: aliases.iter().map(ToString::to_string).collect(),
            summary: String::new(),
            severity: Severity::High,
            cvss_score: None,
            confidence: Confidence::Confirmed,
            fixed_in: None,
            known_exploited: false,
            epss: None,
            url: String::new(),
            sources: vec!["osv"],
            confirmed_by_maintainers: false,
            published: None,
            less_urgent: None,
            open_ended: false,
            ranges: parse_ranges(ranges).unwrap_or_default(),
        }
    }

    fn selected(tags: &[&str], current: &str, repo: &str, prefix: Option<&str>) -> Vec<String> {
        select_project_tags(releases(tags), &v(current), repo, prefix)
            .into_iter()
            .map(|r| r.version.as_str().to_owned())
            .collect()
    }

    #[test]
    fn open_ended_advisories_count_until_something_is_released() {
        let day = |d: u32| {
            let date = NaiveDate::from_ymd_opt(2026, 1, d).unwrap();
            Some(date.and_time(chrono::NaiveTime::MIN).and_utc())
        };
        let release = |version: &str, d| Release {
            published: d,
            ..Release::new(Version::parse(version).unwrap())
        };
        let current = Version::parse("1.0.0").unwrap();
        let confidence = |releases: &[Release]| {
            let mut found = [Vulnerability {
                confidence: Confidence::Possible,
                less_urgent: None,
                open_ended: true,
                published: day(10),
                ..vulnerability("GHSA-1", &[], ">= 0.1")
            }];
            confirm_open_ended(&current, &mut found, releases);
            found[0].confidence
        };
        let own = release("1.0.0", None);
        let before = release("1.1.0", day(5));
        assert_eq!(
            confidence(std::slice::from_ref(&own)),
            Confidence::Confirmed
        );
        assert_eq!(
            confidence(&[own.clone(), before.clone()]),
            Confidence::Confirmed
        );
        let after = release("1.2.0", day(15));
        assert_eq!(
            confidence(&[own.clone(), before, after]),
            Confidence::Possible
        );
        // Nothing is known about the date or the releases.
        assert_eq!(
            confidence(&[own, release("1.1.0", None)]),
            Confidence::Possible
        );
        assert_eq!(confidence(&[]), Confidence::Possible);
    }

    #[test]
    fn tags_of_other_projects_are_dropped() {
        let tags = ["v1.0.0", "v1.1.0", "chart-4.0.0", "chart-5.0.0"];
        assert_eq!(selected(&tags, "1.0.0", "app", None), ["v1.0.0", "v1.1.0"]);
        assert_eq!(
            selected(&tags, "4.0.0", "app", None),
            ["chart-4.0.0", "chart-5.0.0"]
        );
        assert_eq!(selected(&tags, "1.0.0", "app", Some("chart-")).len(), 2);
        assert_eq!(
            selected(&["24.3.1", "54011"], "24.3.1", "app", None),
            ["24.3.1"]
        );
        // An unknown version falls back to the main tags.
        assert_eq!(selected(&tags, "1.0.5", "app", None), ["v1.0.0", "v1.1.0"]);
        assert_eq!(
            selected(&["curl-8_5_0", "tiny-curl-8_4_0"], "8.4.1", "curl", None),
            ["curl-8_5_0"]
        );
    }

    #[test]
    fn newest_version_per_level() {
        let all = releases(&[
            "7.2.4",
            "7.2.9",
            "7.4.1",
            "8.0.0",
            "8.2.0",
            "9.0.0-rc1",
            "6.2.1",
        ]);
        let (latest, found) = updates(&v("7.2.4"), &all, &[Level::Major, Level::Minor], false);
        assert_eq!(latest.unwrap().as_str(), "8.2.0");
        let found = found.iter().map(|u| u.version.as_str()).collect::<Vec<_>>();
        assert_eq!(found, ["8.2.0", "7.4.1"]);
        let (_, found) = updates(&v("7.2.4"), &all, &[Level::Major], true);
        assert_eq!(found[0].version.as_str(), "9.0.0-rc1");
        assert!(
            updates(&v("8.2.0"), &all, &[Level::Major, Level::Minor], false)
                .1
                .is_empty()
        );
    }

    #[test]
    fn variants_do_not_mix() {
        let all = releases(&["16.2", "17.1", "16.4-alpine3.20", "17.0-alpine3.20"]);
        let (latest, _) = updates(&v("16.2-alpine3.19"), &all, &[Level::Major], false);
        assert_eq!(latest.unwrap().as_str(), "17.0-alpine3.20");
    }

    #[test]
    fn merges_transitively_and_prefers_cve() {
        let merged = merge(vec![
            vulnerability("GHSA-1", &[], ""),
            vulnerability("CVE-2", &[], ""),
            vulnerability("GO-3", &["GHSA-1", "CVE-2"], ""),
            vulnerability("CVE-9", &[], ""),
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].id, "CVE-2");
        assert_eq!(merged[0].aliases, ["GHSA-1", "GO-3"]);
    }

    #[test]
    fn recommends_a_version_free_of_every_vulnerability() {
        let mut found = [
            vulnerability("CVE-1", &[], "< 7.0.12, >= 7.2.0, < 7.2.3"),
            vulnerability("CVE-2", &[], "< 7.2.1"),
            vulnerability("CVE-3", &[], ">= 7.0"),
        ];
        let updates = resolve_fixes(&v("7.0.5"), &mut found, &[], &[]);
        assert_eq!(found[0].fixed_in.as_ref().unwrap().as_str(), "7.0.12");
        assert_eq!(found[1].fixed_in.as_ref().unwrap().as_str(), "7.2.1");
        assert!(found[2].fixed_in.is_none());
        // The patch release fixes only CVE-1. 7.2.1 would fix CVE-2 but bring
        // CVE-1 back, so the minor upgrade has to go to 7.2.3.
        let updates = updates
            .iter()
            .map(|u| (u.level, u.version.as_str(), u.fixes.len()))
            .collect::<Vec<_>>();
        assert_eq!(
            updates,
            [(Level::Patch, "7.0.12", 1), (Level::Minor, "7.2.3", 2)]
        );
    }

    #[test]
    fn inclusive_ranges_use_the_next_release() {
        let mut found = [vulnerability("CVE-1", &[], "<= 1.4")];
        let all = releases(&["1.4", "1.5.0-rc1", "1.5", "1.6"]);
        let updates = resolve_fixes(&v("1.2"), &mut found, &[], &all);
        assert_eq!(updates[0].version.as_str(), "1.5");
        assert!(resolve_fixes(&v("1.2"), &mut found, &[], &[]).is_empty());
    }

    #[test]
    fn unpublished_fixes_do_not_hide_public_ones() {
        let mut found = [vulnerability("CVE-1", &[], "< 1.1.1zj, >= 3.0, < 3.0.2")];
        let all = releases(&["1.1.1w", "3.0.2"]);
        let updates = resolve_fixes(&v("1.1.1w"), &mut found, &[], &all);
        assert_eq!(updates[0].version.as_str(), "1.1.1zj");
        assert!(!updates[0].published);
        assert_eq!(updates[1].version.as_str(), "3.0.2");
        assert!(updates[1].published);

        let mut found = [
            vulnerability("CVE-1", &[], "< 1.1.1zj"),
            vulnerability("CVE-2", &[], "< 3.0.2"),
        ];
        let updates = resolve_fixes(&v("1.1.1w"), &mut found, &[], &all);
        assert_eq!(updates.len(), 2);
        assert!(updates[1].published && updates[1].fixes.len() == 2);

        // 3.0.2 was never published, 3.1.0 was.
        let all = releases(&["1.1.1w", "3.0.1", "3.1.0", "3.2.0"]);
        let updates = resolve_fixes(&v("1.1.1w"), &mut found, &[], &all);
        assert_eq!(updates[1].version.as_str(), "3.1.0");
        assert!(updates[1].published);
    }

    #[test]
    fn ignores_match_aliases() {
        let rules = [Ignore::Id("cve-2".into())];
        let today = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        let found = vec![
            vulnerability("GHSA-1", &["CVE-2"], ""),
            vulnerability("CVE-3", &[], ""),
        ];
        let (kept, ignored) = apply_ignores(found, &rules, today);
        assert_eq!((kept.len(), ignored), (1, 1));
    }
}
