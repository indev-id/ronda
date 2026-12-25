//! Collects facts about every component and assembles the report.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, NaiveDate, Utc};
use futures::StreamExt;
use futures::future::OptionFuture;

use crate::analysis;
use crate::cache::{Cache, Cached};
use crate::config::{Component, Repository, Settings};
use crate::event::plural;
use crate::group;
use crate::http::{Http, HttpError, Throttle};
use crate::model::{
    ComponentReport, Confidence, Eol, Introduced, Release, Report, RepositoryReport,
    SecurityUpdate, Skipped, SourceError, Vulnerability, with_version,
};
use crate::package::{Repo, Source};
use crate::plan::{self, Planner};
use crate::repository;
use crate::sources::osv::{Target, Verdict};
use crate::sources::{Endpoints, enrich, eol, git, github, nvd, osv, registry};
use crate::version::Version;

/// More than this many versions in a row with new problems are not worth the wait.
const MAX_TARGET_ROUNDS: usize = 5;

pub struct Scanner {
    http: Http,
    endpoints: Endpoints,
    settings: Settings,
    cache: Cache,
    nvd_throttle: Throttle,
    /// Set once GitHub refuses, to stop asking for the rest of the scan.
    github_exhausted: AtomicBool,
}

impl Scanner {
    /// Without a cache directory every scan asks all services again.
    pub fn new(http: Http, settings: Settings, cache_directory: Option<PathBuf>) -> Self {
        Self::with_endpoints(http, settings, cache_directory, Endpoints::default())
    }

    pub fn with_endpoints(
        http: Http,
        settings: Settings,
        cache_directory: Option<PathBuf>,
        endpoints: Endpoints,
    ) -> Self {
        Self {
            cache: Cache::new(cache_directory, settings.cache_hours),
            nvd_throttle: nvd::throttle(),
            github_exhausted: AtomicBool::new(false),
            http,
            endpoints,
            settings,
        }
    }

    /// Reads the repositories, then scans what they contain and `components`.
    pub async fn scan_all(&self, components: &[Component], repositories: &[Repository]) -> Report {
        let repositories = self.expand(components, repositories).await;
        let (all, reports) = self.collect(components, &repositories).await;
        self.scan_selected(&all, reports).await
    }

    /// The repositories with those of groups instead of the groups.
    pub async fn expand(
        &self,
        components: &[Component],
        repositories: &[Repository],
    ) -> Vec<Repository> {
        let own = repositories.iter().map(|r| r.project.as_str());
        let taken = components.iter().filter_map(|c| c.project.as_deref());
        // Projects that only consist of repositories.
        let taken = taken.chain(
            own.zip(repositories)
                .filter_map(|(project, r)| (project != r.name).then_some(project)),
        );
        let taken = taken.collect::<Vec<_>>();
        group::expand(&self.http, &self.endpoints, repositories, &taken).await
    }

    /// `components` and everything found in the repositories, see [`Self::expand`].
    pub async fn collect(
        &self,
        components: &[Component],
        repositories: &[Repository],
    ) -> (Vec<Component>, Vec<RepositoryReport>) {
        let (found, reports) =
            repository::collect(&self.http, &self.endpoints, repositories, components).await;
        let all = components.iter().cloned().chain(found).collect();
        (all, reports)
    }

    pub async fn scan(&self, components: &[Component]) -> Report {
        self.scan_selected(components, Vec::new()).await
    }

    /// Scans components that include those found in `repositories`.
    pub async fn scan_selected(
        &self,
        components: &[Component],
        mut repositories: Vec<RepositoryReport>,
    ) -> Report {
        let now = Utc::now();
        let (relevant, batch_error) = self.relevant(components).await;
        // When GitHub's quota is too small for the stack, every scan starts with
        // what has waited longest, so the gaps fill up instead of staying.
        let mut queue = components
            .iter()
            .enumerate()
            .filter(|(index, _)| relevant.contains(index))
            .collect::<Vec<_>>();
        queue.sort_by_cached_key(|(_, component)| {
            let repo = component.upstream.as_ref().filter(|r| r.is_github());
            repo.and_then(|repo| self.cache.last_saved(&advisories_key(repo)))
        });
        let mut reports =
            futures::stream::iter(queue)
                .map(|(index, component)| async move {
                    (index, self.scan_component(component, now).await)
                })
                .buffer_unordered(self.settings.concurrency)
                .collect::<Vec<_>>()
                .await;
        reports.sort_by_key(|(index, _)| *index);
        let mut private: BTreeMap<(usize, String), Vec<String>> = BTreeMap::new();
        let mut reports = reports
            .into_iter()
            .filter_map(|(index, report)| {
                let component = &components[index];
                let clean = report.vulnerabilities.is_empty() && report.errors.is_empty();
                if let (true, true, Some(repository)) =
                    (clean, report.not_public, component.repository)
                {
                    let file = component.files.first().cloned().unwrap_or_default();
                    private
                        .entry((repository, file))
                        .or_default()
                        .push(with_version(&report.name, report.current.as_str()));
                    return None;
                }
                // All its vulnerabilities may be ignored or below the limit.
                (!clean || !component.indirect).then_some(report)
            })
            .collect::<Vec<_>>();
        for ((repository, file), names) in private {
            repositories[repository].skipped.push(Skipped {
                file,
                names,
                reason: "not in the public registry".into(),
            });
        }
        let mut errors = self.enrich(&mut reports).await;
        errors.extend(batch_error);
        for report in &mut reports {
            analysis::sort_by_urgency(&mut report.vulnerabilities);
        }
        analysis::sort_components(&mut reports);
        plan::trace(&mut reports, &repositories);
        let actions = Planner::new(
            &self.http,
            &self.endpoints,
            self.settings.concurrency,
            &repositories,
        )
        .plan(&reports, &repositories)
        .await;
        Report {
            ronda_version: env!("CARGO_PKG_VERSION"),
            generated_at: now,
            changes: None,
            actions,
            components: reports,
            errors,
            repositories,
            inventory: components
                .iter()
                .map(|c| {
                    let version = c.version.as_str().to_owned();
                    (c.project.clone(), c.source.to_string(), version)
                })
                .collect(),
        }
    }

    /// Everything named by the user, and those indirect dependencies that have a
    /// known vulnerability. Asking for details about the rest would be thousands
    /// of requests without a finding.
    async fn relevant(&self, components: &[Component]) -> (HashSet<usize>, Option<SourceError>) {
        let mut relevant = HashSet::new();
        let mut indirect = Vec::new();
        for (index, component) in components.iter().enumerate() {
            match &component.source {
                Source::Package(package) if component.indirect => {
                    indirect.push((index, (package, &component.version)));
                }
                _ => {
                    relevant.insert(index);
                }
            }
        }
        if indirect.is_empty() {
            return (relevant, None);
        }
        let queries = indirect.iter().map(|(_, query)| *query).collect::<Vec<_>>();
        match osv::affected(&self.http, &self.endpoints, &queries).await {
            Ok(affected) => {
                let found = indirect
                    .iter()
                    .zip(affected)
                    .filter(|(_, affected)| *affected);
                relevant.extend(found.map(|((index, _), _)| *index));
                (relevant, None)
            }
            Err(error) => {
                let error = SourceError {
                    source: "osv",
                    message: format!(
                        "{} could not be checked: {error}",
                        plural(
                            indirect.len(),
                            "indirect dependency",
                            "indirect dependencies"
                        )
                    ),
                    url: None,
                };
                tracing::warn!(message = error.message, "source failed");
                (relevant, Some(error))
            }
        }
    }

    async fn scan_component(&self, component: &Component, now: DateTime<Utc>) -> ComponentReport {
        tracing::info!(component = %component.name, "scanning");
        let today = now.date_naive();
        let (releases, vulnerabilities, eol) = tokio::join!(
            self.releases(component),
            self.vulnerabilities(component),
            self.eol(component, today),
        );
        // A private package is no mistake when a repository uses it.
        let not_public = releases.missing && component.repository.is_some();
        let mut errors = releases.errors;
        if not_public {
            errors.clear();
        }
        errors.extend(vulnerabilities.errors);
        errors.extend(eol.errors);
        errors.dedup_by(|a, b| a.source == b.source && a.message == b.message);
        for error in &mut errors {
            error.url = Some(manual_check_url(component, error.source));
        }

        let current = &component.version;
        let mut releases = releases.value;
        let withdrawn = releases
            .iter()
            .any(|r| r.withdrawn && r.version == *current);
        releases.retain(|r| !r.withdrawn);
        let (latest, updates) = analysis::updates(
            current,
            &releases,
            &component.updates,
            component.include_prereleases,
        );
        let (mut found, ignored) = analysis::apply_ignores(
            analysis::merge(vulnerabilities.value),
            &component.ignore,
            today,
        );
        found.retain(|v| v.severity.passes(component.min_severity));
        for vulnerability in &mut found {
            vulnerability.less_urgent = component.usage.judge(vulnerability);
        }
        analysis::confirm_open_ended(current, &mut found, &releases);
        let security_updates = self
            .security_updates(component, &mut found, &releases, &errors, today)
            .await;

        let mut notes = vulnerabilities.notes;
        // Lock files have no typos; such versions are deprecated or withdrawn.
        if withdrawn && component.repository.is_none() {
            notes.push(format!("version {current} is deprecated by its publisher"));
        } else if component.repository.is_none()
            && !releases.is_empty()
            && !releases.iter().any(|r| r.version == *current)
        {
            notes.push(format!(
                "version {current} was not found among the published versions; check it for typos"
            ));
        }
        if !found.is_empty() && is_distribution_build(current.as_str()) {
            notes.push(
                "this looks like a build of a Linux distribution, which often fixes vulnerabilities \
                 without a new version number; check its security tracker"
                    .into(),
            );
        }
        if !component.has_vulnerability_source() && !component.limited_coverage {
            notes.push(
                "no vulnerability database covers this component; set `cpe` to enable NVD".into(),
            );
        }
        ComponentReport {
            project: component.project.clone(),
            name: component.name.clone(),
            source: component.source.to_string(),
            url: component.source.url(),
            current: current.clone(),
            latest,
            updates,
            security_updates,
            vulnerabilities: found,
            ignored_vulnerabilities: ignored,
            eol: eol.value,
            limited_coverage: component.limited_coverage,
            errors,
            notes,
            files: component.files.clone(),
            indirect: component.indirect,
            pulled_in_by: Vec::new(),
            not_public,
        }
    }

    /// Upgrades that fix what was found, and what is wrong with those versions.
    ///
    /// A version that brings something new is replaced by the next one without it, if
    /// there is one, and that version is then looked at in turn.
    async fn security_updates(
        &self,
        component: &Component,
        found: &mut [Vulnerability],
        releases: &[Release],
        errors: &[SourceError],
        today: NaiveDate,
    ) -> Vec<SecurityUpdate> {
        // What just failed is not worth the same wait for every version.
        let failed = |source| errors.iter().any(|e| e.source == source);
        let (no_github, no_nvd) = (failed("github"), failed("nvd"));
        let current = &component.version;
        let mut later: Vec<Vulnerability> = Vec::new();
        let mut checked: HashMap<String, (Vec<Introduced>, bool)> = HashMap::new();
        let mut updates = analysis::resolve_fixes(current, found, &later, releases);
        for _ in 0..MAX_TARGET_ROUNDS {
            let mut learned = false;
            for update in &updates {
                if checked.contains_key(update.version.as_str()) {
                    continue;
                }
                let mut candidate = component.clone();
                candidate.version = update.version.clone();
                if no_github {
                    candidate.upstream = None;
                }
                if no_nvd {
                    candidate.cpe = None;
                }
                let outcome = self.vulnerabilities(&candidate).await;
                let (mut new, _) = analysis::apply_ignores(
                    analysis::merge(outcome.value),
                    &component.ignore,
                    today,
                );
                new.retain(|v| {
                    v.confidence == Confidence::Confirmed
                        && v.severity.passes(component.min_severity)
                        && !v.is_one_of(found)
                });
                analysis::sort_by_urgency(&mut new);
                let introduces = new.iter().map(|v| Introduced {
                    id: v.id.clone(),
                    severity: v.severity,
                    url: v.url.clone(),
                });
                let unchecked = no_github || no_nvd || !outcome.errors.is_empty();
                let result = (introduces.collect(), unchecked);
                checked.insert(update.version.as_str().to_owned(), result);
                new.retain(|v| !v.is_one_of(&later));
                learned |= !new.is_empty();
                later.extend(new);
            }
            if !learned {
                break;
            }
            updates = analysis::resolve_fixes(current, found, &later, releases);
        }
        for update in &mut updates {
            match checked.remove(update.version.as_str()) {
                Some((introduces, unchecked)) => {
                    update.introduces = introduces;
                    update.unchecked = unchecked;
                }
                None => update.unchecked = true,
            }
        }
        updates
    }

    async fn releases(&self, component: &Component) -> Outcome<Vec<Release>> {
        let mut outcome = Outcome::default();
        match &component.source {
            Source::Package(package) => {
                let found =
                    registry::releases(&self.http, &self.endpoints, package, &component.version)
                        .await;
                outcome.value = outcome
                    .take(package.registry.as_str(), &package.to_string(), found)
                    .unwrap_or_default();
            }
            Source::Repo(repo) => {
                // Tags are enough to find versions. Dates and pre-release flags are
                // only worth a request when a token makes requests plentiful.
                let token = self.settings.github_token.as_ref();
                let metadata = OptionFuture::from(token.filter(|_| repo.is_github()).map(|_| {
                    self.github(github::releases(&self.http, &self.endpoints, token, repo))
                }));
                let (tags, metadata) =
                    tokio::join!(git::tags(&self.http, &self.endpoints, repo), metadata);
                let tags = outcome
                    .take("git", &repo.to_string(), tags)
                    .unwrap_or_default();
                let metadata = match metadata {
                    None | Some(Err(HttpError::NotFound)) => Vec::new(),
                    Some(result) => outcome
                        .take("github", &repo.path, result)
                        .unwrap_or_default(),
                };
                outcome.value = repo_releases(component, repo, &tags, metadata);
            }
        }
        outcome
    }

    async fn vulnerabilities(&self, component: &Component) -> Outcome<Vec<Vulnerability>> {
        let version = &component.version;
        let repo = component.upstream.as_ref();
        let osv_target = component.osv_target();
        let token = self.settings.github_token.as_ref();

        let from_github =
            OptionFuture::from(repo.filter(|r| r.is_github()).map(|repo| async move {
                let fetch = github::fetch_advisories(&self.http, &self.endpoints, token, repo);
                let found = self
                    .cache
                    .get_or_fetch(&advisories_key(repo), self.github(fetch))
                    .await?;
                Ok(Cached {
                    value: github::affecting(found.value, repo, version),
                    stale: found.stale,
                })
            }));
        let from_osv = OptionFuture::from(
            osv_target.map(|target| osv::query(&self.http, &self.endpoints, target, version)),
        );
        let from_nvd = OptionFuture::from(component.cpe.as_deref().map(|cpe| async move {
            let fetch = nvd::fetch(&self.http, &self.endpoints, &self.nvd_throttle, cpe);
            let found = self
                .cache
                .get_or_fetch(&format!("nvd|{cpe}"), fetch)
                .await?;
            Ok(Cached {
                value: nvd::affecting(found.value, cpe, version),
                stale: found.stale,
            })
        }));
        let (from_github, from_osv, from_nvd) = tokio::join!(from_github, from_osv, from_nvd);

        let mut outcome: Outcome<Vec<Vulnerability>> = Outcome::default();
        // Earlier sources win when texts differ: project, then OSV, then NVD.
        match from_github {
            None | Some(Err(HttpError::NotFound)) => {}
            Some(result) => {
                let found = outcome
                    .take_cached("github", &component.name, result)
                    .unwrap_or_default();
                let settled = self.settle(found, osv_target, version).await;
                outcome.value.extend(settled);
            }
        }
        if let Some(result) = from_osv {
            let found = outcome.take("osv", &component.name, result);
            outcome.value.extend(found.unwrap_or_default());
        }
        if let Some(result) = from_nvd {
            let found = outcome.take_cached("nvd", &component.name, result);
            outcome.value.extend(found.unwrap_or_default());
        }
        outcome
    }

    /// Runs a GitHub API request unless the quota is known to be used up.
    async fn github<T>(
        &self,
        request: impl Future<Output = Result<T, HttpError>>,
    ) -> Result<T, HttpError> {
        if self.github_exhausted.load(Ordering::Relaxed) {
            return Err(HttpError::RateLimited);
        }
        let result = request.await;
        if matches!(result, Err(HttpError::RateLimited)) {
            self.github_exhausted.store(true, Ordering::Relaxed);
        }
        result
    }

    /// Asks OSV about project advisories that do not say clearly what is affected.
    async fn settle(
        &self,
        found: Vec<Vulnerability>,
        target: Option<Target<'_>>,
        version: &Version,
    ) -> Vec<Vulnerability> {
        let Some(target) = target else { return found };
        futures::stream::iter(found)
            .map(|vulnerability| async move {
                if vulnerability.confidence == Confidence::Confirmed {
                    return Some(vulnerability);
                }
                // Package data is filed under the GHSA id, repository data under the CVE.
                let ids = match target {
                    Target::Package(_) => [Some(vulnerability.id.as_str()), vulnerability.cve()],
                    Target::Repo(_) => [vulnerability.cve(), Some(vulnerability.id.as_str())],
                };
                for id in ids.into_iter().flatten() {
                    match osv::verify(&self.http, &self.endpoints, id, target, version).await {
                        Ok(Verdict::Affected(mut confirmed)) => {
                            confirmed.aliases.push(vulnerability.id.clone());
                            confirmed.severity = confirmed.severity.max(vulnerability.severity);
                            confirmed.cvss_score =
                                confirmed.cvss_score.or(vulnerability.cvss_score);
                            confirmed.url.clone_from(&vulnerability.url);
                            confirmed.sources.insert(0, "github");
                            return Some(*confirmed);
                        }
                        Ok(Verdict::NotAffected) => return None,
                        Ok(Verdict::Unknown) => {}
                        Err(error) => {
                            tracing::debug!(id, %error, "could not verify advisory");
                        }
                    }
                }
                Some(vulnerability)
            })
            .buffered(8)
            .filter_map(|item| async { item })
            .collect()
            .await
    }

    async fn eol(&self, component: &Component, today: NaiveDate) -> Outcome<Option<Eol>> {
        let mut outcome = Outcome::default();
        if let Some(product) = &component.eol {
            let found = eol::lookup(
                &self.http,
                &self.endpoints,
                product,
                &component.version,
                today,
                self.settings.eol_warning_days,
            )
            .await;
            outcome.value = outcome
                .take("endoflife.date", product, found)
                .unwrap_or_default();
        }
        outcome
    }

    /// Adds exploitation data with one request for the whole stack.
    async fn enrich(&self, reports: &mut [ComponentReport]) -> Vec<SourceError> {
        let mut cves = reports
            .iter()
            .flat_map(|r| &r.vulnerabilities)
            .filter_map(|v| v.cve().map(str::to_owned))
            .collect::<Vec<_>>();
        if cves.is_empty() {
            return Vec::new();
        }
        cves.sort();
        cves.dedup();
        let (exploited, scores) = tokio::join!(
            enrich::known_exploited(&self.http, &self.endpoints),
            enrich::epss(&self.http, &self.endpoints, &cves),
        );
        let mut outcome: Outcome<()> = Outcome::default();
        let exploited = outcome
            .take("cisa-kev", "KEV catalog", exploited)
            .unwrap_or_default();
        let scores: HashMap<_, _> = outcome
            .take("epss", "EPSS scores", scores)
            .unwrap_or_default();
        for vulnerability in reports.iter_mut().flat_map(|r| &mut r.vulnerabilities) {
            if let Some(cve) = vulnerability.cve().map(str::to_owned) {
                vulnerability.known_exploited = exploited.contains(&cve);
                vulnerability.epss = scores.get(&cve).copied();
            }
        }
        outcome.errors
    }
}

/// Where to look when `source` could not be asked.
fn manual_check_url(component: &Component, source: &str) -> String {
    match (source, &component.upstream, &component.eol) {
        ("github", Some(repo), _) => format!("{}/security/advisories", repo.url()),
        ("endoflife.date", _, Some(product)) => format!("https://endoflife.date/{product}"),
        ("nvd", ..) => "https://nvd.nist.gov/vuln/search".into(),
        ("osv", ..) => "https://osv.dev/list".into(),
        _ => component.source.url(),
    }
}

/// Versions such as `7.0.15-1~deb12u1`, `1.1.1k-7.el8_6` and `3.0.2-0ubuntu1.10`.
fn is_distribution_build(version: &str) -> bool {
    let version = version.to_ascii_lowercase();
    ["~deb", "+deb", "ubuntu", ".el", ".fc", ".amzn"]
        .iter()
        .any(|mark| {
            let rest = version.split_once(mark).map(|(_, rest)| rest);
            rest.is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
}

fn advisories_key(repo: &Repo) -> String {
    format!("github-advisories|{}", repo.path.to_ascii_lowercase())
}

fn repo_releases(
    component: &Component,
    repo: &Repo,
    tags: &[String],
    metadata: Vec<github::GithubRelease>,
) -> Vec<Release> {
    let metadata = metadata
        .into_iter()
        .map(|release| (release.tag_name.clone(), release))
        .collect::<HashMap<_, _>>();
    let releases = tags
        .iter()
        .filter_map(|tag| {
            let mut release = Release::new(Version::parse(tag)?);
            release.url = Some(repo.tag_url(tag));
            if let Some(extra) = metadata.get(tag) {
                release.prerelease |= extra.prerelease || extra.draft;
                release.published = extra.published_at;
            }
            Some(release)
        })
        .collect();
    analysis::select_project_tags(
        releases,
        &component.version,
        repo.name(),
        component.tag_prefix.as_deref(),
    )
}

/// A value plus everything that went wrong while getting it.
#[derive(Debug, Default)]
struct Outcome<T> {
    value: T,
    errors: Vec<SourceError>,
    notes: Vec<String>,
    /// The subject does not exist, or only for people who are signed in.
    missing: bool,
}

impl<T> Outcome<T> {
    /// Like [`Self::take`], and mentions when the answer is an old one.
    fn take_cached<V>(
        &mut self,
        source: &'static str,
        subject: &str,
        result: Result<Cached<V>, HttpError>,
    ) -> Option<V> {
        let cached = self.take(source, subject, result)?;
        if let Some(stale) = cached.stale {
            let hours = (Utc::now() - stale.saved).num_hours();
            let age = match hours {
                0 => "less than an hour".to_owned(),
                1..=47 => plural(usize::try_from(hours).unwrap_or(0), "hour", "hours"),
                _ => format!("{} days", hours / 24),
            };
            self.notes.push(format!(
                "{source} data is {age} old; renewing it failed: {}",
                stale.reason
            ));
        }
        Some(cached.value)
    }

    fn take<V>(
        &mut self,
        source: &'static str,
        subject: &str,
        result: Result<V, HttpError>,
    ) -> Option<V> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.missing |= matches!(error, HttpError::NotFound);
                let message = match &error {
                    HttpError::NotFound => format!("{subject} does not exist or is private"),
                    HttpError::RateLimited if source == "github" => {
                        "hourly request limit reached; set GITHUB_TOKEN (recommended), \
                         or let a later scan fill this in"
                            .into()
                    }
                    other => other.to_string(),
                };
                tracing::warn!(source, subject, message, "source failed");
                self.errors.push(SourceError {
                    source,
                    message,
                    url: None,
                });
                None
            }
        }
    }
}
