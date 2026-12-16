//! Version ranges as npm packages write them: `^1.2.3`, `~1.2`, `1.x || >=2 <3`.

use crate::version::{Bound, Version, VersionRange};

/// Whether `range` allows the release `version`. `None` if the range is not about
/// versions, like a tag, an address or a folder.
pub fn allows(range: &str, version: &Version) -> Option<bool> {
    Some(parse(range)?.iter().any(|range| range.contains(version)))
}

fn parse(range: &str) -> Option<Vec<VersionRange>> {
    let mut range = range.trim();
    if let Some(alias) = range.strip_prefix("npm:") {
        // `npm:name@range`, or only `npm:range` in newer Yarn files.
        range = match alias.get(1..).and_then(|rest| rest.find('@')) {
            Some(at) => &alias[at + 2..],
            None if alias.starts_with('@') => "*",
            None => alias,
        };
    }
    range.split("||").map(alternative).collect()
}

/// The parts of `1.2.3-rc.1`; missing and wildcard parts end the list.
fn numbers(text: &str) -> Option<(Vec<u64>, Option<&str>)> {
    let text = text.trim_start_matches(['=', 'v']);
    let text = text.split('+').next()?;
    let (core, pre) = match text.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (text, None),
    };
    let mut numbers = Vec::new();
    for part in core.split('.').take(3) {
        if matches!(part, "" | "x" | "X" | "*") {
            break;
        }
        numbers.push(part.parse().ok()?);
    }
    Some((numbers, pre))
}

fn bound(numbers: &[u64], pre: Option<&str>, inclusive: bool) -> Option<Bound> {
    let part = |index: usize| numbers.get(index).copied().unwrap_or(0);
    let mut text = format!("{}.{}.{}", part(0), part(1), part(2));
    if let Some(pre) = pre {
        text = format!("{text}-{pre}");
    }
    let version = Version::parse(&text)?;
    Some(Bound { version, inclusive })
}

/// The first version after everything that starts with `numbers`.
fn after(numbers: &[u64]) -> Option<Bound> {
    let mut next = numbers.to_vec();
    *next.last_mut()? += 1;
    bound(&next, None, false)
}

fn alternative(text: &str) -> Option<VersionRange> {
    if let Some((from, to)) = text.split_once(" - ") {
        let (from, pre) = numbers(from.trim())?;
        let mut range = VersionRange {
            lower: bound(&from, pre, true),
            upper: None,
        };
        let (to, pre) = numbers(to.trim())?;
        range.upper = if to.len() == 3 {
            bound(&to, pre, true)
        } else {
            after(&to)
        };
        return Some(range);
    }
    let mut range = VersionRange::default();
    let mut operator = "";
    for word in text.split_whitespace() {
        let start = word.find(|c: char| !"<>=^~".contains(c));
        let (found, version) = word.split_at(start.unwrap_or(word.len()));
        if !found.is_empty() {
            operator = found;
        }
        if version.is_empty() {
            // `>= 1.2` is the same as `>=1.2`.
            continue;
        }
        range = range.intersect(&comparator(operator, version)?);
        operator = "";
    }
    Some(range)
}

fn comparator(operator: &str, version: &str) -> Option<VersionRange> {
    let (parts, pre) = numbers(version)?;
    let at = bound(&parts, pre, true);
    let full = parts.len() == 3;
    let (lower, upper) = match operator {
        _ if parts.is_empty() => (None, None),
        "^" => {
            // The first part that is not zero must stay the same.
            let fixed = parts.iter().position(|n| *n > 0).unwrap_or(parts.len() - 1);
            (at, after(&parts[..=fixed]))
        }
        "~" | "~>" => (at, after(&parts[..parts.len().min(2)])),
        ">=" => (at, None),
        ">" if full => (bound(&parts, pre, false), None),
        ">" => (
            after(&parts).map(|b| Bound {
                inclusive: true,
                ..b
            }),
            None,
        ),
        "<" => (None, bound(&parts, pre, false)),
        "<=" if full => (None, at),
        "<=" => (None, after(&parts)),
        "" | "=" if full => (at.clone(), at),
        "" | "=" => (at, after(&parts)),
        _ => return None,
    };
    Some(VersionRange { lower, upper })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        for (range, yes, no) in [
            ("^1.2.3", "1.2.3 1.9.0", "1.2.2 2.0.0"),
            ("^0.2.3", "0.2.3 0.2.9", "0.3.0 1.0.0"),
            ("^0.0.3", "0.0.3", "0.0.4"),
            ("^0.0", "0.0.9", "0.1.0"),
            ("^0", "0.9.0", "1.0.0"),
            ("^1", "1.0.0 1.9.0", "0.9.0 2.0.0"),
            ("~1.2.3", "1.2.9", "1.3.0 1.2.2"),
            ("~1", "1.9.0", "2.0.0"),
            ("1.2.3", "1.2.3", "1.2.4"),
            ("=v1.2.3", "1.2.3", "1.2.4"),
            ("1.x", "1.0.0 1.9.9", "2.0.0"),
            ("1.2.*", "1.2.9", "1.3.0"),
            ("*", "0.0.1 99.0.0", ""),
            ("", "0.0.1 99.0.0", ""),
            (">=1.2 <3", "1.2.0 2.9.9", "1.1.9 3.0.0"),
            (">= 1.2.0 < 2", "1.2.0", "2.0.0"),
            (">1.2", "1.3.0", "1.2.9"),
            (">1.2.3", "1.2.4", "1.2.3"),
            ("<=1.2", "1.2.9", "1.3.0"),
            ("<=1.2.3", "1.2.3", "1.2.4"),
            ("^1.0.0 || ^3.0.0", "1.5.0 3.5.0", "2.0.0 4.0.0"),
            ("1.2.3 - 2.3", "1.2.3 2.3.9", "1.2.2 2.4.0"),
            ("1.2.3 - 2.3.4", "2.3.4", "2.3.5"),
            ("^1.0.0-rc.1", "1.0.0", "2.0.0"),
            ("npm:sass@^1.77.8", "1.80.0", "2.0.0"),
            ("npm:@s/x@^1.77.8", "1.80.0", "2.0.0"),
            ("npm:^1.2.0", "1.3.0", "2.0.0"),
        ] {
            let check = |versions: &str, expected| {
                for version in versions.split_whitespace() {
                    let allowed = allows(range, &Version::parse(version).unwrap());
                    assert_eq!(allowed, Some(expected), "{range} {version}");
                }
            };
            check(yes, true);
            check(no, false);
        }
        let version = Version::parse("1.0.0").unwrap();
        for other in ["latest", "workspace:*", "github:a/b", "file:../x"] {
            assert_eq!(allows(other, &version), None, "{other}");
        }
    }
}
