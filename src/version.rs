//! Lenient version parsing, ordering and range matching.
//!
//! Projects do not agree on what a version looks like. `v1.2.3`, `REL_16_2`,
//! `go1.22.1`, `OpenSSL_1_1_1w`, `33.0.0-jre` and `RELEASE.2024-01-16T16-07-38Z`
//! all have to be compared against their own kind, so this module parses tags
//! into comparable parts instead of insisting on strict semver.

use std::cmp::Ordering;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex is valid")
}

static DATE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(\d{4})-(\d{2})-(\d{2})(?:T(\d{2})-(\d{2})-(\d{2})Z)?"));
static DOTTED: LazyLock<Regex> = LazyLock::new(|| re(r"\d+(?:[._]\d+)+"));
static SINGLE: LazyLock<Regex> = LazyLock::new(|| re(r"\d+"));
static PRERELEASE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^[-._+~]?(alpha|beta|preview|pre|rc|cr|dev|snapshot|milestone|nightly|canary|next|insiders?|experimental|unstable|testing|test|ea|a|b|c|m)(?:[-._]?(\d.*))?$",
    )
});
static PRERELEASE_WORD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(?:^|[-._+~\d])(alpha|beta|preview|pre|rc|dev|snapshot|milestone|nightly|canary|insiders?|experimental|unstable)(?:[-._\d]|$)",
    )
});
static STABLE_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^[-._]?(?:final|release|ga|stable|lts|na)$"));
static POST_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^(?:[-._]?(?:post|patch|p|r|sp)[-._]?|-)(\d+)$"));
static NUMBER_OR_WORD: LazyLock<Regex> = LazyLock::new(|| re(r"\d+|[A-Za-z]+"));

/// Pre-release marker, ordered `dev < alpha < beta < milestone < rc`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Pre {
    rank: u8,
    numbers: Vec<u64>,
}

/// A parsed version that remembers the text it came from.
#[derive(Debug, Clone)]
pub struct Version {
    raw: String,
    /// Normalized text in front of the number, e.g. `openssl` for `OpenSSL_1_1_1w`.
    prefix: String,
    numbers: Vec<u64>,
    /// Ordering of post-releases: `1.1.1w`, `3.2.1-p31`, `1.0.post2`.
    post: u64,
    pre: Option<Pre>,
    /// Build flavour such as `alpine` or `jre`; only like flavours are comparable.
    variant: String,
}

impl Version {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty() || raw.len() > 200 || is_commit_hash(raw) {
            return None;
        }

        let (start, end, numbers) = if let Some(caps) = DATE.captures(raw) {
            let all = caps.get(0)?;
            let numbers = (1..=6)
                .filter_map(|i| caps.get(i))
                .map(|m| m.as_str().parse().ok())
                .collect::<Option<Vec<u64>>>()?;
            (all.start(), all.end(), numbers)
        } else {
            let found = DOTTED.find(raw).or_else(|| SINGLE.find(raw))?;
            let numbers = found
                .as_str()
                .split(['.', '_'])
                .map(|n| n.parse().ok())
                .collect::<Option<Vec<u64>>>()?;
            (found.start(), found.end(), numbers)
        };

        let prefix = normalize_prefix(&raw[..start]);
        // Semver build metadata carries no ordering.
        let suffix = raw[end..].split('+').next().unwrap_or_default();
        let mut version = Self {
            raw: raw.to_owned(),
            prefix,
            numbers,
            post: 0,
            pre: None,
            variant: String::new(),
        };
        version.apply_suffix(suffix);
        Some(version)
    }

    fn apply_suffix(&mut self, suffix: &str) {
        if suffix.is_empty() || STABLE_SUFFIX.is_match(suffix) {
            return;
        }
        let mut chars = suffix.chars();
        if let (Some(letter), None) = (chars.next(), chars.next())
            && letter.is_ascii_lowercase()
        {
            self.post = u64::from(letter as u8 - b'a') + 1;
            return;
        }
        // OpenSSL continues after `1.1.1z` with `1.1.1za`.
        if let [b'z', letter @ b'a'..=b'z'] = suffix.as_bytes() {
            self.post = 26 + u64::from(letter - b'a') + 1;
            return;
        }
        if let Some(caps) = POST_SUFFIX.captures(suffix) {
            self.post = caps[1].parse().unwrap_or(0);
            return;
        }
        if let Some(caps) = PRERELEASE.captures(suffix) {
            let rest = caps.get(2).map_or("", |m| m.as_str());
            self.pre = Some(Pre {
                rank: pre_rank(&caps[1]),
                numbers: digits(rest),
            });
            return;
        }
        if let Some(caps) = PRERELEASE_WORD.captures(suffix) {
            self.pre = Some(Pre {
                rank: pre_rank(&caps[1]),
                numbers: digits(suffix),
            });
            return;
        }
        // `-0` style semver pre-release floor used by OSV, e.g. `1.22.0-0`, is
        // consumed by POST_SUFFIX; anything left is a flavour. Digits are dropped
        // so `alpine3.19` and `alpine3.20` count as the same flavour.
        self.variant = suffix
            .chars()
            .filter(char::is_ascii_alphabetic)
            .map(|c| c.to_ascii_lowercase())
            .collect();
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn variant(&self) -> &str {
        &self.variant
    }

    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some()
    }

    /// How many numeric parts were written: 2 for `16.2`.
    pub fn precision(&self) -> usize {
        self.numbers.len()
    }

    pub fn part(&self, index: usize) -> u64 {
        self.numbers.get(index).copied().unwrap_or(0)
    }

    /// The version without project prefix or leading `v`, as registries expect it.
    pub fn bare(&self) -> String {
        let start = self.raw.find(|c: char| c.is_ascii_digit()).unwrap_or(0);
        let tail = &self.raw[start..];
        match DOTTED.find(&self.raw) {
            Some(found) => self.raw[found.start()..].replace('_', "."),
            None => tail.to_owned(),
        }
    }

    /// True when `self` (e.g. the release line `7.2`) contains `other` (e.g. `7.2.4`).
    pub fn is_line_of(&self, other: &Self) -> bool {
        self.numbers
            .iter()
            .enumerate()
            .all(|(i, n)| other.part(i) == *n)
    }

    fn next_minor(&self) -> Self {
        Self::from_numbers(vec![self.part(0), self.part(1) + 1])
    }

    fn from_numbers(numbers: Vec<u64>) -> Self {
        let raw = numbers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(".");
        Self {
            raw,
            prefix: String::new(),
            numbers,
            post: 0,
            pre: None,
            variant: String::new(),
        }
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let len = self.numbers.len().max(other.numbers.len());
        (0..len)
            .map(|i| self.part(i).cmp(&other.part(i)))
            .find(|o| o.is_ne())
            .unwrap_or(Ordering::Equal)
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => a.cmp(b),
            })
            .then_with(|| self.post.cmp(&other.post))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Version {}

/// Shows `16.2` for `REL_16_2`; use [`Version::as_str`] for the original tag.
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.bare())
    }
}

impl Serialize for Version {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// `OpenSSL_` and `openssl-` are the same prefix, and so are `v` and nothing.
pub fn normalize_prefix(prefix: &str) -> String {
    let lower = prefix.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(['-', '_', '.', '/', '@', ' ']);
    let trimmed = match trimmed.strip_suffix('v') {
        Some(rest) if rest.is_empty() || rest.ends_with(['-', '_', '.', '/', '@']) => rest,
        _ => trimmed,
    };
    trimmed
        .trim_end_matches(['-', '_', '.', '/', '@'])
        .to_owned()
}

/// Advisories sometimes name a commit where a version belongs.
fn is_commit_hash(text: &str) -> bool {
    text.len() >= 12
        && text.chars().all(|c| c.is_ascii_hexdigit())
        && text.contains(|c: char| c.is_ascii_alphabetic())
}

fn digits(text: &str) -> Vec<u64> {
    NUMBER_OR_WORD
        .find_iter(text)
        .filter_map(|m| m.as_str().parse().ok())
        .collect()
}

fn pre_rank(word: &str) -> u8 {
    match word.to_ascii_lowercase().as_str() {
        "alpha" | "a" => 1,
        "beta" | "b" | "preview" | "pre" | "ea" => 2,
        "milestone" | "m" => 3,
        "rc" | "cr" | "c" => 4,
        _ => 0,
    }
}

/// How far apart two versions are.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Patch,
    Minor,
    Major,
}

impl Level {
    pub fn between(current: &Version, newer: &Version) -> Self {
        if current.part(0) != newer.part(0) {
            Self::Major
        } else if current.part(1) != newer.part(1) {
            Self::Minor
        } else {
            Self::Patch
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    pub version: Version,
    pub inclusive: bool,
}

/// A contiguous span of affected versions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionRange {
    pub lower: Option<Bound>,
    pub upper: Option<Bound>,
}

impl VersionRange {
    pub fn contains(&self, version: &Version) -> bool {
        let above = self
            .lower
            .as_ref()
            .is_none_or(|b| version > &b.version || (b.inclusive && version == &b.version));
        let below = self
            .upper
            .as_ref()
            .is_none_or(|b| version < &b.version || (b.inclusive && version == &b.version));
        above && below
    }

    /// An exclusive upper bound is by definition the first fixed version.
    pub fn fixed(&self) -> Option<&Version> {
        self.upper
            .as_ref()
            .filter(|b| !b.inclusive)
            .map(|b| &b.version)
    }

    pub fn exactly(version: Version) -> Self {
        let bound = Bound {
            version,
            inclusive: true,
        };
        Self {
            lower: Some(bound.clone()),
            upper: Some(bound),
        }
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let pick = |a: &Option<Bound>, b: &Option<Bound>, want: Ordering| match (a, b) {
            (Some(a), Some(b)) => Some(match a.version.cmp(&b.version) {
                Ordering::Equal if a.inclusive => b.clone(),
                Ordering::Equal => a.clone(),
                o if o == want => a.clone(),
                _ => b.clone(),
            }),
            (a, b) => a.clone().or_else(|| b.clone()),
        };
        Self {
            lower: pick(&self.lower, &other.lower, Ordering::Greater),
            upper: pick(&self.upper, &other.upper, Ordering::Less),
        }
    }
}

/// Parses the hand-written ranges found in GitHub repository advisories.
///
/// `None` means the text could not be understood and must not be read as
/// "not affected".
pub fn parse_ranges(text: &str) -> Option<Vec<VersionRange>> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if text == "*" || text.eq_ignore_ascii_case("all") || text.eq_ignore_ascii_case("all versions")
    {
        return Some(vec![VersionRange::default()]);
    }

    let mut ranges = Vec::new();
    let mut current = VersionRange::default();
    for token in text
        .split([',', '|', ';'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let split = token.find(|c: char| !"<>=≤≥ ".contains(c))?;
        let (operator, value) = token.split_at(split);
        // A leftover operator or space means prose such as "1.0 and up".
        if value.contains([' ', '<', '>', '=', '*']) || value.to_ascii_lowercase().ends_with(".x") {
            return None;
        }
        let version = Version::parse(value)?;
        let bound = |inclusive| {
            Some(Bound {
                version: version.clone(),
                inclusive,
            })
        };
        let (is_lower, bound) = match operator.replace(' ', "").as_str() {
            ">=" | "=>" | "≥" => (true, bound(true)),
            ">" => (true, bound(false)),
            "<=" | "=<" | "≤" => (false, bound(true)),
            "<" => (false, bound(false)),
            "=" | "==" | "" => {
                if current != VersionRange::default() {
                    ranges.push(std::mem::take(&mut current));
                }
                ranges.push(VersionRange::exactly(version));
                continue;
            }
            _ => return None,
        };
        // A bound that cannot extend the open range starts the next one, so
        // `>= 7.0, < 7.2.5, >= 8.0, < 8.1` reads as two ranges.
        if is_lower {
            if current.lower.is_some() || current.upper.is_some() {
                ranges.push(std::mem::take(&mut current));
            }
            current.lower = bound;
        } else {
            if current.upper.is_some() {
                ranges.push(std::mem::take(&mut current));
            }
            current.upper = bound;
        }
    }
    if current != VersionRange::default() {
        ranges.push(current);
    }
    (!ranges.is_empty()).then_some(ranges)
}

/// Narrows ranges using a list of patched releases on several release lines.
///
/// With `all` affected and `6.2.20, 7.2.11` patched, version 6.2.21 is safe while
/// 7.0.5 is not, because no 7.0 release carries the fix.
pub fn apply_patched(ranges: &[VersionRange], patched: &[Version]) -> Vec<VersionRange> {
    if patched.is_empty() {
        return ranges.to_vec();
    }
    let mut patched = patched.to_vec();
    patched.sort();
    let mut lower = None;
    let mut spans = Vec::new();
    for version in patched {
        spans.push(VersionRange {
            lower: lower.take(),
            upper: Some(Bound {
                version: version.clone(),
                inclusive: false,
            }),
        });
        lower = Some(Bound {
            version: version.next_minor(),
            inclusive: true,
        });
    }
    ranges
        .iter()
        .flat_map(|range| spans.iter().map(|span| range.intersect(span)))
        .filter(|r| match (&r.lower, &r.upper) {
            (Some(l), Some(u)) => {
                l.version < u.version || (l.version == u.version && l.inclusive && u.inclusive)
            }
            _ => true,
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn parses_real_world_tags() {
        let cases = [
            ("v1.2.3", "", vec![1, 2, 3]),
            ("release-1.25.3", "release", vec![1, 25, 3]),
            ("REL_16_2", "rel", vec![16, 2]),
            ("REL9_6_24", "rel", vec![9, 6, 24]),
            ("go1.22.1", "go", vec![1, 22, 1]),
            ("curl-8_5_0", "curl", vec![8, 5, 0]),
            ("rel/log4j-2.17.1", "rel/log4j", vec![2, 17, 1]),
            ("@scope/pkg@2.0.1", "@scope/pkg", vec![2, 0, 1]),
            ("docker-v29.1.0", "docker", vec![29, 1, 0]),
            (
                "RELEASE.2024-01-16T16-07-38Z",
                "release",
                vec![2024, 1, 16, 16, 7, 38],
            ),
        ];
        for (raw, prefix, numbers) in cases {
            let version = v(raw);
            assert_eq!(version.prefix, prefix, "{raw}");
            assert_eq!(version.numbers, numbers, "{raw}");
            assert!(!version.is_prerelease(), "{raw}");
        }
        assert!(Version::parse("latest").is_none());
        assert!(Version::parse("").is_none());
        assert!(Version::parse("76f83f0db23846e254d940ec7c2b4c0a1b9d3e55").is_none());
        assert!(Version::parse("99999999999999999999999999").is_none());
    }

    #[test]
    fn prefixes_survive_project_renames() {
        assert_eq!(v("OpenSSL_1_1_1w").prefix, v("openssl-3.2.0").prefix);
        assert_eq!(v("1.0.0").prefix, v("v1.0.0").prefix);
    }

    #[test]
    fn orders_versions() {
        let ascending = [
            "1.0.0-dev.1",
            "1.0.0-alpha.1",
            "1.0.0a2",
            "1.0.0-beta.2",
            "1.0.0b11",
            "1.0.0-rc.1",
            "1.0.0rc2",
            "1.0.0",
            "1.0.0.post1",
            "1.0.1",
            "1.1.1",
            "1.1.1a",
            "1.1.1w",
            "1.1.1z",
            "1.1.1za",
            "1.1.1zd",
            "1.2",
            "1.10",
            "2",
        ];
        for pair in ascending.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("1.2"), v("1.2.0"));
        assert_eq!(v("5.3.0.Final"), v("5.3.0"));
        assert_eq!(v("1.2.3+build5"), v("1.2.3"));
        assert_eq!(v("REL_16_2"), v("16.2"));
    }

    #[test]
    fn recognises_prereleases_and_variants() {
        for raw in [
            "go1.22rc1",
            "REL_17_BETA1",
            "3.13.0a1",
            "8.0-rc1",
            "15.0.0-canary.12",
            "1.0.0-SNAPSHOT",
            "6.0.0-M3",
            "19.0.0-rc-66855b96-20241106",
            "2.0.0-next.4",
        ] {
            assert!(v(raw).is_prerelease(), "{raw}");
        }
        assert_eq!(v("16.2-alpine3.19").variant(), "alpine");
        assert_eq!(v("33.0.0-jre").variant(), "jre");
        assert_ne!(v("33.0.0-jre").variant(), v("33.0.0-android").variant());
        assert_eq!(v("3.2.1-p31").variant(), "");
    }

    #[test]
    fn bare_versions_for_registries() {
        assert_eq!(v("v4.17.15").bare(), "4.17.15");
        assert_eq!(v("go1.22.1").bare(), "1.22.1");
        assert_eq!(v("REL_16_2").bare(), "16.2");
        assert_eq!(v("v18.3.0-rc.1").bare(), "18.3.0-rc.1");
        assert_eq!(v("16").bare(), "16");
    }

    #[test]
    fn classifies_levels() {
        assert_eq!(Level::between(&v("7.2.4"), &v("8.0.0")), Level::Major);
        assert_eq!(Level::between(&v("7.2.4"), &v("7.4.0")), Level::Minor);
        assert_eq!(Level::between(&v("7.2.4"), &v("7.2.5")), Level::Patch);
    }

    #[test]
    fn release_lines() {
        assert!(v("7.2").is_line_of(&v("7.2.4")));
        assert!(!v("7.2").is_line_of(&v("7.20.1")));
        assert!(v("16").is_line_of(&v("16.2")));
    }

    fn affected(range: &str, patched: &[&str], version: &str) -> bool {
        let patched = patched.iter().map(|p| v(p)).collect::<Vec<_>>();
        apply_patched(&parse_ranges(range).unwrap(), &patched)
            .iter()
            .any(|r| r.contains(&v(version)))
    }

    #[test]
    fn parses_advisory_ranges() {
        assert!(affected(">= 7.0.0, < 7.2.5", &[], "7.2.4"));
        assert!(!affected(">= 7.0.0, < 7.2.5", &[], "7.2.5"));
        assert!(affected("<= 7.2.4", &[], "7.2.4"));
        assert!(affected(">= 7.0, < 7.2.5, >= 8.0, < 8.1", &[], "8.0.3"));
        assert!(!affected(">= 7.0, < 7.2.5, >= 8.0, < 8.1", &[], "7.4.0"));
        assert!(affected("= 1.0.1, = 1.0.3", &[], "1.0.3"));
        assert!(!affected("= 1.0.1, = 1.0.3", &[], "1.0.2"));
        for junk in ["", "7.0.x", "1.0 and up", "TBD", "unknown"] {
            assert!(parse_ranges(junk).is_none(), "{junk:?}");
        }
    }

    #[test]
    fn patched_release_lines_are_safe() {
        let patched = ["6.2.20", "7.2.11", "7.4.6", "8.0.4", "8.2.2"];
        for safe in [
            "6.2.20", "6.2.21", "7.2.11", "7.4.9", "8.2.2", "8.4.0", "9.0.0",
        ] {
            assert!(!affected("All", &patched, safe), "{safe}");
        }
        for vulnerable in ["5.0.0", "6.2.19", "7.0.5", "7.2.4", "8.0.3", "8.1.0"] {
            assert!(affected("All", &patched, vulnerable), "{vulnerable}");
        }
        assert!(!affected(">= 8.0.0", &patched, "7.2.4"));
    }
}
