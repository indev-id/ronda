//! Runs complete scans against a local server that plays every data source.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::time::Duration;

use ronda::config::{self, EventKind, Scope};
use ronda::history::{History, Scope as HistoryScope};
use ronda::http::Http;
use ronda::model::{Confidence, EolStatus, Report, Severity};
use ronda::scan::Scanner;
use ronda::sources::Endpoints;
use ronda::state::State;
use ronda::{event, notify, render};
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn scan(server: &MockServer, yaml: &str) -> Report {
    scan_with(server, yaml, Some("test-token"), None).await
}

async fn scan_with(
    server: &MockServer,
    yaml: &str,
    token: Option<&str>,
    cache: Option<&Path>,
) -> Report {
    let env = |name: &str| token.filter(|_| name == "GITHUB_TOKEN").map(str::to_owned);
    let loaded = config::parse(yaml, Scope::Full, &env).unwrap();
    let http = Http::with_backoff(Duration::from_millis(1)).unwrap();
    Scanner::with_endpoints(
        http,
        loaded.config.settings.clone(),
        cache.map(Path::to_owned),
        Endpoints::all_at(&server.uri()),
    )
    .scan_all(&loaded.components, &loaded.repositories)
    .await
}

async fn get(server: &MockServer, route: &str, body: Value) {
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

async fn get_text(server: &MockServer, route: &str, body: &str) {
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(server)
        .await;
}

fn git_tags(tags: &[&str]) -> String {
    let mut body = String::new();
    for tag in tags {
        let line = format!("{} refs/tags/{tag}\n", "a".repeat(40));
        body.push_str(&format!("{:04x}{line}", line.len() + 4));
    }
    body + "0000"
}

async fn redis(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/redis/redis.git/git-upload-pack"))
        .and(header("git-protocol", "version=2"))
        .respond_with(ResponseTemplate::new(200).set_body_string(git_tags(&[
            "7.2.4", "7.2.5", "7.2.11", "7.4.0", "8.0.0", "9.0.0",
        ])))
        .mount(server)
        .await;
    Mock::given(path("/repos/redis/redis/releases"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"tag_name": "9.0.0", "prerelease": true, "published_at": null},
            {"tag_name": "8.0.0", "prerelease": false, "published_at": "2025-05-02T10:00:00Z"}
        ])))
        .mount(server)
        .await;
    let advisory = |ghsa: &str, cve: &str, patched: &str| {
        json!({
            "ghsa_id": ghsa, "cve_id": cve, "html_url": format!("https://github.com/{ghsa}"),
            "summary": format!("Problem {cve}"), "severity": "high", "withdrawn_at": null,
            "vulnerabilities": [{
                "package": {"ecosystem": "", "name": "redis-server"},
                "vulnerable_version_range": "All", "patched_versions": patched
            }]
        })
    };
    get(
        server,
        "/repos/redis/redis/security-advisories",
        json!([
            advisory("GHSA-aaaa", "CVE-2025-0001", "6.2.20, 7.2.11, 8.0.4"),
            // Vague advisories: OSV knows that the first was fixed long ago.
            advisory("GHSA-bbbb", "CVE-2020-0002", "TBD"),
            advisory("GHSA-cccc", "CVE-2020-0003", "TBD"),
        ]),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/v1/query"))
        .and(body_partial_json(json!({"version": "7.2.4"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(server)
        .await;
    get(
        server,
        "/v1/vulns/CVE-2020-0002",
        json!({
            "id": "CVE-2020-0002",
            "affected": [{"ranges": [{
                "type": "GIT", "repo": "https://github.com/redis/redis",
                "database_specific": {"extracted_events": [
                    {"range": [{"introduced": "0"}, {"fixed": "6.0.1"}]}
                ]}
            }]}]
        }),
    )
    .await;
    get(
        server,
        "/rest/json/cves/2.0",
        json!({"totalResults": 1, "vulnerabilities": [{"cve": {
            "id": "CVE-2025-0001", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "long text"}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.9}}]},
            "configurations": [{"nodes": [{"cpeMatch": [{
                "vulnerable": true, "criteria": "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "7.2.0", "versionEndExcluding": "7.2.11"
            }]}]}]
        }}]}),
    )
    .await;
    get(
        server,
        "/api/v1/products/redis",
        json!({"result": {"releases": [{"name": "7.2", "isEol": true, "eolFrom": "2025-01-01"}]}}),
    )
    .await;
    get(
        server,
        "/known_exploited_vulnerabilities.json",
        json!({"vulnerabilities": [{"cveID": "CVE-2025-0001"}]}),
    )
    .await;
    get(
        server,
        "/data/v1/epss",
        json!({"data": [{"cve": "CVE-2025-0001", "epss": "0.81"}]}),
    )
    .await;
}

const REDIS: &str = "version: 1\nstack: [{repo: redis/redis, version: '7.2.4'}]";

#[tokio::test]
async fn combines_all_sources() {
    let server = MockServer::start().await;
    redis(&server).await;
    let report = scan(&server, REDIS).await;
    assert!(report.is_complete(), "{:?}", report.components[0].errors);
    let component = &report.components[0];

    let updates = component
        .updates
        .iter()
        .map(|u| u.version.to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        updates,
        ["8.0.0", "7.4.0"],
        "9.0.0 is flagged as a pre-release"
    );
    assert!(component.updates[0].published.is_some());

    assert_eq!(component.vulnerabilities.len(), 2);
    let confirmed = &component.vulnerabilities[0];
    assert_eq!(confirmed.id, "CVE-2025-0001");
    assert_eq!(confirmed.confidence, Confidence::Confirmed);
    assert_eq!(confirmed.severity, Severity::Critical);
    assert_eq!(confirmed.sources, ["github", "nvd"]);
    assert_eq!(confirmed.epss, Some(0.81));
    assert!(confirmed.known_exploited);
    assert_eq!(confirmed.fixed_in.as_ref().unwrap().to_string(), "7.2.11");

    let vague = &component.vulnerabilities[1];
    assert_eq!(vague.id, "CVE-2020-0003");
    assert_eq!(vague.confidence, Confidence::Possible);

    assert_eq!(component.security_updates.len(), 1);
    assert_eq!(component.security_updates[0].version.to_string(), "7.2.11");
    assert_eq!(component.eol.as_ref().unwrap().status, EolStatus::EndOfLife);
}

#[tokio::test]
async fn a_failing_source_is_reported_not_hidden() {
    let server = MockServer::start().await;
    Mock::given(path("/rest/json/cves/2.0"))
        .respond_with(ResponseTemplate::new(503))
        .expect(4)
        .with_priority(1)
        .mount(&server)
        .await;
    redis(&server).await;
    let report = scan(&server, REDIS).await;
    assert!(!report.is_complete());
    let component = &report.components[0];
    assert_eq!(component.errors.len(), 1);
    assert_eq!(component.errors[0].source, "nvd");
    assert!(
        !component.vulnerabilities.is_empty(),
        "other sources still count"
    );
}

#[tokio::test]
async fn exhausted_github_quota_does_not_hang() {
    let server = MockServer::start().await;
    let reset = chrono::Utc::now().timestamp() + 3000;
    for route in ["releases", "security-advisories"] {
        Mock::given(path(format!("/repos/redis/redis/{route}")))
            .respond_with(
                ResponseTemplate::new(403)
                    .insert_header("x-ratelimit-remaining", "0")
                    .insert_header("x-ratelimit-reset", reset.to_string()),
            )
            .with_priority(1)
            .mount(&server)
            .await;
    }
    redis(&server).await;
    let report = scan(&server, REDIS).await;
    let errors = &report.components[0].errors;
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].message.contains("GITHUB_TOKEN"));
    assert!(
        !report.components[0].updates.is_empty(),
        "tags need no API quota"
    );
}

#[tokio::test]
async fn reads_every_registry() {
    let server = MockServer::start().await;
    get(
        &server,
        "/@acme%2Fui",
        json!({"versions": {
            "1.0.0": {}, "2.0.0": {}, "3.0.0": {"deprecated": "broken"}, "2.1.0-rc.1": {}
        }}),
    )
    .await;
    get(
        &server,
        "/pypi/flask/json",
        json!({"releases": {
            "1.0": [{"yanked": false}], "2.0": [{"yanked": false}], "3.0": [{"yanked": true}], "4.0": []
        }}),
    )
    .await;
    get_text(
        &server,
        "/se/rd/serde",
        "{\"vers\":\"1.0.0\"}\n{\"vers\":\"2.0.0\"}\n{\"vers\":\"3.0.0\",\"yanked\":true}\n",
    )
    .await;
    get_text(&server, "/github.com/!burnt!sushi/toml/@v/list", "v1.0.0\n").await;
    get_text(
        &server,
        "/github.com/!burnt!sushi/toml/v2/@v/list",
        "v2.0.0\n",
    )
    .await;
    get_text(
        &server,
        "/org/acme/lib/maven-metadata.xml",
        "<metadata><versioning><latest>9</latest><versions><version>1.0.0</version><version>2.0.0</version></versions></versioning></metadata>",
    )
    .await;
    get(
        &server,
        "/api/v1/versions/rack.json",
        json!([{"number": "1.0.0"}, {"number": "2.0.0"}, {"number": "3.0.0", "prerelease": true}]),
    )
    .await;
    get(
        &server,
        "/p2/acme/lib.json",
        json!({"packages": {"acme/lib": [{"version": "v2.0.0"}, {"version": "v1.0.0"}]}}),
    )
    .await;
    get(
        &server,
        "/v3-flatcontainer/acme.lib/index.json",
        json!({"versions": ["1.0.0", "2.0.0", "3.0.0-beta1"]}),
    )
    .await;
    get(
        &server,
        "/v2/library/app/tags/list",
        json!({"tags": ["latest", "1.0.0-alpine3.19", "2.0.0-alpine3.20", "3.0.0", "4-alpine"]}),
    )
    .await;

    for (package, version, expected) in [
        ("npm:@acme/ui", "1.0.0", "2.0.0"),
        ("pypi:flask", "1.0", "2.0"),
        ("cargo:serde", "1.0.0", "2.0.0"),
        ("go:github.com/BurntSushi/toml", "1.0.0", "2.0.0"),
        ("maven:org.acme:lib", "1.0.0", "2.0.0"),
        ("gem:rack", "1.0.0", "2.0.0"),
        ("composer:acme/lib", "1.0.0", "2.0.0"),
        ("nuget:Acme.Lib", "1.0.0", "2.0.0"),
        ("docker:app", "1.0.0-alpine3.19", "2.0.0-alpine3.20"),
    ] {
        let yaml = format!(
            "version: 1\nstack: [{{package: '{package}', version: '{version}', osv: false}}]"
        );
        let report = scan(&server, &yaml).await;
        let component = &report.components[0];
        assert!(
            component.errors.is_empty(),
            "{package}: {:?}",
            component.errors
        );
        assert_eq!(
            component.updates.len(),
            1,
            "{package}: {:?}",
            component.updates
        );
        assert_eq!(
            component.updates[0].version.to_string(),
            expected,
            "{package}"
        );
    }
}

async fn requests_to(server: &MockServer, part: &str) -> usize {
    let requests = server.received_requests().await.unwrap();
    requests
        .iter()
        .filter(|r| r.url.path().contains(part))
        .count()
}

#[tokio::test]
async fn without_a_token_one_github_request_is_enough() {
    let server = MockServer::start().await;
    redis(&server).await;
    let report = scan_with(&server, REDIS, None, None).await;
    assert!(report.is_complete(), "{:?}", report.components[0].errors);
    assert!(!report.components[0].updates.is_empty());
    assert_eq!(requests_to(&server, "/repos/").await, 1);
}

#[tokio::test]
async fn saved_answers_serve_every_version() {
    let server = MockServer::start().await;
    redis(&server).await;
    let cache = tempfile::tempdir().unwrap();
    let stack = "version: 1
stack:
  - {name: a, repo: redis/redis, version: '7.2.4', osv: false}
  - {name: b, repo: redis/redis, version: '7.2.11', osv: false}";
    for _ in 0..2 {
        let report = scan_with(&server, stack, None, Some(cache.path())).await;
        let has = |index: usize| {
            let found = &report.components[index].vulnerabilities;
            found.iter().any(|v| v.id == "CVE-2025-0001")
        };
        assert_eq!(report.components[0].name, "a");
        assert!(has(0) && !has(1));
    }
    assert_eq!(requests_to(&server, "/repos/").await, 1);
    assert_eq!(requests_to(&server, "/cves/").await, 1);
}

#[tokio::test]
async fn old_answers_replace_failed_requests_and_say_so() {
    let cache = tempfile::tempdir().unwrap();
    let stack = format!("{REDIS}\nsettings: {{cache_hours: 0}}");
    let server = MockServer::start().await;
    redis(&server).await;
    let before = scan_with(&server, &stack, None, Some(cache.path())).await;

    let limited = MockServer::start().await;
    Mock::given(path("/repos/redis/redis/security-advisories"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("x-ratelimit-remaining", "0")
                .insert_header("retry-after", "3000"),
        )
        .with_priority(1)
        .mount(&limited)
        .await;
    redis(&limited).await;
    let after = scan_with(&limited, &stack, None, Some(cache.path())).await;
    assert!(after.is_complete(), "{:?}", after.components[0].errors);
    assert_eq!(
        before.components[0].vulnerabilities.len(),
        after.components[0].vulnerabilities.len()
    );
    let notes = &after.components[0].notes;
    assert!(
        notes[0].contains("github data is less than an hour old"),
        "{notes:?}"
    );
}

#[tokio::test]
async fn a_small_quota_covers_a_large_stack_over_several_scans() {
    let cache = tempfile::tempdir().unwrap();
    let stack = "version: 1
settings: {cache_hours: 0, concurrency: 1}
stack:
  - {repo: x/a, version: '1.0', osv: false}
  - {repo: x/b, version: '1.0', osv: false}
  - {repo: x/c, version: '1.0', osv: false}";
    for expected_gaps in [2, 1, 0] {
        // One successful advisory request per "hour".
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(git_tags(&["1.0"])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(403)
                    .insert_header("x-ratelimit-remaining", "0")
                    .insert_header("retry-after", "3000"),
            )
            .mount(&server)
            .await;
        let report = scan_with(&server, stack, None, Some(cache.path())).await;
        let gaps = report.components.iter().filter(|c| !c.errors.is_empty());
        assert_eq!(gaps.count(), expected_gaps);
        assert!(
            requests_to(&server, "/repos/").await <= 2,
            "stops asking once refused"
        );
    }
}

const TWO_PROJECTS: &str = "version: 1
settings: {cache_hours: 0}
projects:
  - name: shop
    stack: [{repo: redis/redis, version: '7.2.4', osv: false}]
  - name: blog
    stack: [{repo: redis/redis, version: '7.2.11', osv: false}]";

#[tokio::test]
async fn projects_are_reported_separately_and_share_requests() {
    let server = MockServer::start().await;
    redis(&server).await;
    let cache = tempfile::tempdir().unwrap();
    let report = scan_with(&server, TWO_PROJECTS, None, Some(cache.path())).await;
    let keys = report
        .components
        .iter()
        .map(|c| c.key())
        .collect::<Vec<_>>();
    assert_eq!(keys, ["shop/redis", "blog/redis"]);
    assert_eq!(requests_to(&server, "/repos/").await, 1);
    assert_eq!(requests_to(&server, "/cves/").await, 1);

    let mut fingerprints = event::from_report(&report)
        .into_iter()
        .map(|e| e.fingerprint)
        .collect::<Vec<_>>();
    let total = fingerprints.len();
    fingerprints.sort();
    fingerprints.dedup();
    assert_eq!(
        fingerprints.len(),
        total,
        "projects must not hide each other's findings"
    );

    let text = anstream::adapter::strip_str(&render::terminal(&report, true)).to_string();
    assert!(
        text.contains("  [shop]") && text.contains("in 2 projects"),
        "{text}"
    );
    let markdown = render::markdown(&report);
    assert!(
        markdown.contains("| shop | [redis]") && markdown.contains("\n### redis 7.2.4 (shop)\n"),
        "{markdown}"
    );
}

#[tokio::test]
async fn every_finding_has_a_link() {
    let server = MockServer::start().await;
    redis(&server).await;
    let complete = scan(&server, REDIS).await;
    // Nothing answers here, so every source fails.
    let broken = scan(&MockServer::start().await, REDIS).await;
    let mut kinds = Vec::new();
    for report in [&complete, &broken] {
        let text = render::terminal(report, true);
        for event in event::from_report(report) {
            let url = event.url.unwrap_or_default();
            assert!(url.starts_with("https://"), "{}: no link", event.title);
            assert!(text.contains(&url), "{url} is missing in the report");
            kinds.push(event.kind);
        }
    }
    for kind in [
        EventKind::Vulnerability,
        EventKind::SecurityUpdate,
        EventKind::Major,
        EventKind::Eol,
        EventKind::ScanError,
    ] {
        assert!(kinds.contains(&kind), "{kind:?} was not covered");
    }
}

#[tokio::test]
async fn says_what_was_only_partly_checked() {
    let server = MockServer::start().await;
    Mock::given(path("/v1/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(git_tags(&["1.0"])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    let stack = "version: 1
stack:
  - {repo: x/unknown, version: '1.0'}
  - {repo: x/decided, version: '1.0', cpe: false, eol: false}";
    let report = scan(&server, stack).await;
    let text = anstream::adapter::strip_str(&render::terminal(&report, false)).to_string();
    assert!(text.contains("Only partly checked: unknown\n"), "{text}");
    assert!(text.contains("Nothing to do (2)"), "{text}");
    assert!(render::markdown(&report).contains("**Only partly checked:** unknown."));
}

/// Answers for the packages of `MANIFEST` and `LOCK`.
async fn npm_packages(server: &MockServer) {
    for (name, newest) in [("direct", "2.0.0"), ("calm", "1.1.0"), ("deep", "1.0.1")] {
        let body = json!({"versions": {"1.0.0": {}, newest: {}}});
        get(server, &format!("/{name}"), body).await;
    }
    Mock::given(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{"vulns": [{"id": "GHSA-deep"}]}, {}]
        })))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(path("/v1/query"))
        .and(body_partial_json(json!({"package": {"name": "deep"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vulns": [{
            "id": "GHSA-deep", "summary": "Bad", "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"ecosystem": "npm", "name": "deep"}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}
            ]}]
        }]})))
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(path("/v1/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(server)
        .await;
}

const LOCK: &str = r#"{"lockfileVersion": 3, "packages": {
    "": {"dependencies": {"calm": "1", "direct": "1", "secret": "1"}, "devDependencies": {"t": "1"}},
    "node_modules/calm": {"version": "1.0.0"},
    "node_modules/direct": {"version": "1.0.0"},
    "node_modules/secret": {"version": "1.0.0"},
    "node_modules/deep": {"version": "1.0.0"},
    "node_modules/fine": {"version": "1.0.0"},
    "node_modules/t": {"version": "1.0.0", "dev": true}
}}"#;

fn check_repository(report: &Report) {
    let names = report
        .components
        .iter()
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>();
    // Security first, then major, then minor upgrades.
    assert_eq!(names, ["deep", "direct", "calm"]);
    assert!(report.components[0].indirect);
    assert_eq!(
        report.components[0].security_updates[0].version.to_string(),
        "1.0.1"
    );
    let repository = &report.repositories[0];
    assert_eq!(repository.problems, Vec::<String>::new());
    assert_eq!((repository.direct, repository.indirect), (3, 2));
    assert_eq!(repository.development, 1);
    assert_eq!(repository.skipped[0].names, ["secret 1.0.0"]);
    assert!(report.is_complete());

    let text = anstream::adapter::strip_str(&render::terminal(report, false)).to_string();
    let markdown = render::markdown(report);
    for text in [&text, &markdown] {
        let security = text.find("Security issues (1)").unwrap();
        assert!(security < text.find("Upgrades (2)").unwrap(), "{text}");
        assert!(text.contains("secret 1.0.0"), "{text}");
        assert!(text.contains("package-lock.json"), "{text}");
    }
}

#[tokio::test]
async fn watches_a_folder() {
    let server = MockServer::start().await;
    npm_packages(&server).await;
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("package-lock.json"), LOCK).unwrap();
    let installed = folder.path().join("node_modules/x");
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::write(installed.join("package-lock.json"), "{").unwrap();
    let path = serde_json::to_string(folder.path()).unwrap();
    let yaml = format!("version: 1\nrepositories: [{{name: app, path: {path}}}]");
    check_repository(&scan(&server, &yaml).await);
}

fn archive() -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut archive = tar::Builder::new(encoder);
    for (name, text) in [
        ("app-1a2b/README.md", "x"),
        ("app-1a2b/package-lock.json", LOCK),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, name, text.as_bytes())
            .unwrap();
    }
    archive.into_inner().unwrap().finish().unwrap()
}

#[tokio::test]
async fn watches_private_repositories_on_every_host() {
    for (url, options, route) in [
        ("https://github.com/me/app", "", "/repos/me/app/tarball"),
        (
            "git@gitlab.com:group/sub/app.git",
            ", branch: main",
            "/api/v4/projects/group%2Fsub%2Fapp/repository/archive.tar.gz",
        ),
        (
            "https://codeberg.org/me/app",
            "",
            "/api/v1/repos/me/app/archive/trunk.tar.gz",
        ),
        (
            "https://bitbucket.org/me/app",
            "",
            "/me/app/get/HEAD.tar.gz",
        ),
        // Unknown host: it does not answer like Gitea, so it must be GitLab.
        (
            "https://git.example.com/me/app",
            "",
            "/api/v4/projects/me%2Fapp/repository/archive.tar.gz",
        ),
    ] {
        let server = MockServer::start().await;
        npm_packages(&server).await;
        let allowed = || header("authorization", "Bearer repo-token");
        Mock::given(path(route))
            .and(allowed())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/api/v1/repos/me/app"))
            .and(allowed())
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"default_branch": "trunk"})),
            )
            .mount(&server)
            .await;
        let yaml =
            format!("version: 1\nrepositories: [{{url: '{url}', token: repo-token{options}}}]");
        check_repository(&scan(&server, &yaml).await);

        let refused = format!("version: 1\nrepositories: [{{url: '{url}'}}]");
        let report = scan_with(&server, &refused, None, None).await;
        assert!(!report.is_complete());
        let problem = &report.repositories[0].problems[0];
        assert!(problem.contains("set `token`"), "{problem}");
        let events = event::from_report(&report);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::ScanError);
    }
}

/// One page of repositories; every other page is empty.
async fn page(server: &MockServer, route: &str, number: &str, items: Value) {
    Mock::given(path(route))
        .and(query_param("page", number))
        .and(header("authorization", "Bearer group-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(items))
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(path(route))
        .and(header("authorization", "Bearer group-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(server)
        .await;
}

async fn download(server: &MockServer, route: &str, token: &str) {
    Mock::given(path(route))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive()))
        .expect(1)
        .mount(server)
        .await;
}

fn projects(report: &Report) -> Vec<&str> {
    let repositories = report.repositories.iter();
    repositories.map(|r| r.project.as_str()).collect()
}

#[tokio::test]
async fn watches_a_whole_organization() {
    let server = MockServer::start().await;
    npm_packages(&server).await;
    let list = "/orgs/acme/repos";
    let first = json!([
        {"full_name": "acme/web", "size": 5}, {"full_name": "acme/own", "size": 5},
        {"full_name": "acme/old", "size": 5, "archived": true},
        {"full_name": "acme/copy", "size": 5, "fork": true},
        {"full_name": "acme/empty", "size": 0}, {"full_name": "acme/demo-1", "size": 5},
        {"full_name": "other/secret", "size": 5}
    ]);
    page(&server, list, "1", first).await;
    let second = json!([{"full_name": "acme/api", "size": 5}]);
    page(&server, list, "2", second).await;
    download(&server, "/repos/acme/web/tarball", "group-token").await;
    download(&server, "/repos/acme/api/tarball", "group-token").await;
    download(&server, "/repos/acme/own/tarball", "own-token").await;
    let yaml = "version: 1
repositories:
  - {group: 'https://github.com/acme', token: group-token, skip: ['Demo-*']}
  - {url: 'https://github.com/acme/own', token: own-token, name: mine}
notifications: [{type: slack, webhook_url: 'https://example.com', projects: [web]}]";
    let report = scan(&server, yaml).await;
    let problems = report.repositories.iter().flat_map(|r| &r.problems);
    assert_eq!(problems.collect::<Vec<_>>(), Vec::<&String>::new());
    assert_eq!(projects(&report), ["api", "web", "mine"]);
    let components = report.components.iter().map(|c| c.key());
    assert!(components.into_iter().any(|key| key.starts_with("api/")));
}

#[tokio::test]
async fn watches_groups_on_gitlab_and_own_accounts() {
    let server = MockServer::start().await;
    npm_packages(&server).await;
    // Subgroups can use the same name.
    let items = json!([
        {"path_with_namespace": "acme/shop/api"}, {"path_with_namespace": "acme/blog/api"},
        {"path_with_namespace": "acme/copy", "forked_from_project": {"id": 1}},
        {"path_with_namespace": "acme/wiki", "repository_access_level": "disabled"}
    ]);
    page(&server, "/api/v4/groups/acme/projects", "1", items).await;
    for name in ["shop", "blog"] {
        let route = format!("/api/v4/projects/acme%2F{name}%2Fapi/repository/archive.tar.gz");
        download(&server, &route, "group-token").await;
    }
    let yaml = "version: 1
projects: [{name: all}]
repositories: [{group: 'https://gitlab.com/acme', token: group-token}]";
    let error = config::parse(yaml, Scope::Full, &|_| None).unwrap_err();
    assert!(error.to_string().contains("all"));
    let yaml = yaml.replace("projects: [{name: all}]\n", "");
    let report = scan(&server, &yaml).await;
    assert_eq!(projects(&report), ["blog-api", "shop-api"]);

    // Private repositories of an account are only listed for its owner.
    let server = MockServer::start().await;
    npm_packages(&server).await;
    get(&server, "/user", json!({"login": "Me"})).await;
    page(
        &server,
        "/user/repos",
        "1",
        json!([{"full_name": "Me/app", "size": 1}]),
    )
    .await;
    download(&server, "/repos/Me/app/tarball", "group-token").await;
    let yaml = "version: 1
projects: [{name: all, updates: [major]}]
repositories: [{group: 'https://github.com/me', token: group-token, project: all}]";
    let report = scan(&server, yaml).await;
    assert_eq!(projects(&report), ["all"]);
    assert_eq!(report.repositories[0].name, "app");
}

#[tokio::test]
async fn a_group_that_cannot_be_listed_is_a_problem() {
    let server = MockServer::start().await;
    npm_packages(&server).await;
    page(
        &server,
        "/orgs/acme/repos",
        "1",
        json!([{"full_name": "acme/web", "size": 5}]),
    )
    .await;
    Mock::given(path("/repos/acme/web/tarball"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive()))
        .mount(&server)
        .await;
    let yaml = |token: &str| {
        format!("version: 1\nrepositories: [{{group: 'https://github.com/acme'{token}}}]")
    };
    let mut history = History::default();
    let all = HistoryScope {
        command: "scan",
        projects: &[],
        components: &[],
    };
    let good = scan(&server, &yaml(", token: group-token")).await;
    assert!(
        good.components
            .iter()
            .any(|c| !c.vulnerabilities.is_empty())
    );
    history.record(&good, all);
    let bad = scan_with(&server, &yaml(", token: other"), None, None).await;
    assert!(!bad.is_complete());
    let events = event::from_report(&bad);
    assert_eq!(events.len(), 1);
    assert!(
        events[0].detail.contains("token may not read it"),
        "{}",
        events[0].detail
    );
    // What was open before is not fixed just because nobody could look.
    let changes = history.record(&bad, all);
    assert!(changes.fixed.is_empty());

    let public = scan_with(&server, &yaml(""), None, None).await;
    let problem = &public.repositories[0].problems[0];
    assert!(problem.contains("set `token`"), "{problem}");
}

#[tokio::test]
async fn an_interrupted_download_is_not_a_clean_result() {
    let server = MockServer::start().await;
    let mut cut = archive();
    cut.truncate(cut.len() / 2);
    Mock::given(path("/repos/me/app/tarball"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(cut))
        .mount(&server)
        .await;
    let yaml = "version: 1\nrepositories: [{url: 'https://github.com/me/app'}]";
    let report = scan(&server, yaml).await;
    assert!(!report.is_complete());
    let text = render::terminal(&report, false);
    assert!(text.contains("not usable"), "{text}");
}

#[tokio::test]
async fn repositories_follow_the_rules_of_their_project() {
    let server = MockServer::start().await;
    npm_packages(&server).await;
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("package-lock.json"), LOCK).unwrap();
    let path = serde_json::to_string(folder.path()).unwrap();
    let yaml = format!(
        "version: 1
projects:
  - {{name: shop, updates: [major], stack: [{{package: 'npm:calm', version: '1.0.0'}}]}}
repositories:
  - {{path: {path}, name: app, project: shop, ignore: [GHSA-deep]}}"
    );
    let report = scan(&server, &yaml).await;
    let found = report
        .components
        .iter()
        .map(|c| (c.key(), c.updates.len()))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        [("shop/direct".to_owned(), 1), ("shop/calm".to_owned(), 0)]
    );
}

/// A project that uses `root` 1.0.0, which needs `middle` 1.0.0, which needs `deep`
/// 1.0.0. Only `deep` is vulnerable, up to 1.0.1. `manifests` says what the published
/// versions of the packages ask for.
async fn advice(manifests: &[(&str, Value)], manifest_extra: &str) -> Report {
    let server = MockServer::start().await;
    for (name, versions) in manifests {
        get(&server, &format!("/{name}"), json!({"versions": versions})).await;
    }
    let result = json!({"results": [{"vulns": [{"id": "GHSA-deep"}]}, {}]});
    Mock::given(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(result))
        .mount(&server)
        .await;
    Mock::given(path("/v1/query"))
        .and(body_partial_json(json!({"package": {"name": "deep"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vulns": [{
            "id": "GHSA-deep", "summary": "Bad", "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"ecosystem": "npm", "name": "deep"}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}
            ]}]
        }]})))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(path("/v1/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let folder = tempfile::tempdir().unwrap();
    let lock = r#"{"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"root": "^1.0.0"}},
        "node_modules/root": {"version": "1.0.0", "dependencies": {"middle": "^1.0.0"}},
        "node_modules/middle": {"version": "1.0.0", "dependencies": {"deep": "1.0.0"}},
        "node_modules/deep": {"version": "1.0.0"}
    }}"#;
    std::fs::write(folder.path().join("package-lock.json"), lock).unwrap();
    let manifest = format!("{{\"dependencies\": {{\"root\": \"^1.0.0\"}}{manifest_extra}}}");
    std::fs::write(folder.path().join("package.json"), manifest).unwrap();
    let path = serde_json::to_string(folder.path()).unwrap();
    let yaml = format!("version: 1\nrepositories: [{{name: app, path: {path}}}]");
    scan(&server, &yaml).await
}

fn commands(report: &Report) -> Vec<&str> {
    let actions = report.actions.iter();
    actions.filter_map(|a| a.command.as_deref()).collect()
}

#[tokio::test]
async fn advises_the_smallest_step_that_works() {
    let deep = || ("deep", json!({"1.0.0": {}, "1.0.1": {}, "1.1.0-rc.1": {}}));
    let needs = |name: &str, range: &str| json!({"dependencies": {name: range}});

    // Everybody allows the fix already.
    let report = advice(
        &[
            deep(),
            ("middle", json!({"1.0.0": needs("deep", "^1.0.0")})),
            ("root", json!({"1.0.0": needs("middle", "^1.0.0")})),
        ],
        "",
    )
    .await;
    assert_eq!(commands(&report), ["npm update deep"]);
    assert_eq!(
        report.components[0].pulled_in_by,
        [["root 1.0.0", "middle 1.0.0"]]
    );
    let text = anstream::adapter::strip_str(&render::todo(&report, false)).to_string();
    assert!(text.contains("1. Update deep 1.0.0 → 1.0.1"), "{text}");
    let text = anstream::adapter::strip_str(&render::terminal(&report, false)).to_string();
    assert!(
        text.contains("pulled in by root 1.0.0 → middle 1.0.0"),
        "{text}"
    );
    let markdown = render::markdown(&report);
    assert!(!markdown.contains('\u{1b}'), "{markdown}");
    assert!(
        markdown.contains("```bash\nnpm update deep\n```"),
        "{markdown}"
    );

    // A newer `middle` allows it, and `root` allows the newer `middle`. A deprecated
    // release is no way out.
    let mut deprecated = needs("deep", "^1.0.1");
    deprecated["deprecated"] = json!("broken");
    let middle = json!({
        "1.0.0": needs("deep", "1.0.0"),
        "1.0.5": deprecated,
        "1.1.0": needs("deep", "^1.0.1"),
    });
    let root = json!({"1.0.0": needs("middle", "^1.0.0")});
    let report = advice(&[deep(), ("middle", middle.clone()), ("root", root)], "").await;
    assert_eq!(commands(&report), ["npm update middle"]);

    // `root` has to move, but no further than necessary.
    let root = json!({
        "1.0.0": needs("middle", "1.0.0"),
        "1.1.0": needs("middle", "1.0.0"),
        "1.2.0": needs("middle", "^1.1.0"),
        "2.0.0": {},
    });
    let report = advice(&[deep(), ("middle", middle.clone()), ("root", root)], "").await;
    assert_eq!(commands(&report), ["npm install root@1.2.0"]);
    assert_eq!(report.actions[0].fixes[0].component, "deep");

    // Nobody has picked up the fix.
    let root = json!({"1.0.0": needs("middle", "1.0.0"), "2.0.0": needs("middle", "1.0.0")});
    let report = advice(&[deep(), ("middle", middle.clone()), ("root", root)], "").await;
    assert!(commands(&report).is_empty());
    let notes = report.actions[0].notes.join("\n");
    assert!(
        notes.contains("deep 1.0.0 is held back by root 1.0.0"),
        "{notes}"
    );
    assert!(notes.contains("\"deep@1\": \"^1.0.1\""), "{notes}");

    // The project itself is in the way.
    let root = json!({"1.0.0": needs("middle", "^1.0.0")});
    let report = advice(
        &[deep(), ("middle", middle), ("root", root)],
        ", \"overrides\": {\"deep\": \"1.0.0\"}",
    )
    .await;
    let notes = report.actions[0].notes.join("\n");
    assert!(notes.contains("held back by an override"), "{notes}");
}

#[tokio::test]
async fn admits_when_the_registry_cannot_tell() {
    let deep = ("deep", json!({"1.0.0": {}, "1.0.1": {}}));
    let report = advice(&[deep], "").await;
    assert_eq!(commands(&report), ["npm update deep"]);
    let notes = report.actions[0].notes.join("\n");
    assert!(notes.contains("If deep stays at 1.0.0"), "{notes}");
    assert!(notes.contains("root"), "{notes}");
}

/// What a channel hears about one package, first without and then with a patch.
#[tokio::test]
async fn unpatched_vulnerabilities_are_followed_up() {
    let scan_with_fix = async |events: Value| {
        let server = MockServer::start().await;
        let versions = json!({"1.0.0": {"deprecated": "old"}, "1.0.1": {}});
        get(&server, "/lib", json!({"versions": versions})).await;
        let record = json!({"vulns": [{
            "id": "GHSA-lib", "aliases": ["CVE-2026-1"], "summary": "Bad",
            "published": "2026-01-01T00:00:00Z",
            "references": [{"url": "https://github.com/a/lib/security/advisories/GHSA-lib"}],
            "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"ecosystem": "npm", "name": "lib"},
                "ranges": [{"type": "SEMVER", "events": events}]}]
        }]});
        Mock::given(path("/v1/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(record))
            .mount(&server)
            .await;
        scan(
            &server,
            "version: 1\nstack: [{package: npm:lib, version: '1.0.0'}]",
        )
        .await
    };
    let open = scan_with_fix(json!([{"introduced": "0"}])).await;
    let fixed = scan_with_fix(json!([{"introduced": "0"}, {"fixed": "1.0.1"}])).await;

    let text = anstream::adapter::strip_str(&render::todo(&open, false)).to_string();
    assert!(text.contains("No patch yet (1)"), "{text}");
    assert!(
        text.contains("no patch yet, confirmed by the maintainers"),
        "{text}"
    );
    assert!(render::markdown(&open).contains("## No patch yet (1)"));
    assert!(!render::todo(&fixed, false).contains("No patch yet"));
    // A deprecated version exists, so it is no typo.
    assert!(open.components[0].notes[0].contains("deprecated"));

    let server = MockServer::start().await;
    Mock::given(path("/hook"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let yaml = format!(
        "version: 1\nstack: [{{package: npm:lib, version: '1.0.0'}}]\nnotifications:\n  \
         - {{type: webhook, url: {}/hook, events: [unpatched]}}",
        server.uri()
    );
    let loaded = config::parse(&yaml, ronda::config::Scope::Full, &|_| None).unwrap();
    let http = Http::new().unwrap();
    let mut state = ronda::state::State::default();
    let told = async |report: &Report, state: &mut ronda::state::State| {
        let events = ronda::event::from_report(report);
        let pending = ronda::notify::pending(report, &events, &loaded.channels, state, None);
        let titles = pending
            .iter()
            .flat_map(|(_, digest)| &digest.findings)
            .map(|event| event.title.clone())
            .collect::<Vec<_>>();
        ronda::notify::deliver(
            &http,
            report,
            &events,
            &loaded.channels,
            state,
            None,
            Path::new("unused"),
        )
        .await;
        titles
    };
    // Without the first alert, the patch is no news for this channel.
    let mut other = ronda::state::State::default();
    assert!(told(&fixed, &mut other).await.is_empty());

    assert_eq!(told(&open, &mut state).await, ["CVE-2026-1: Bad"]);
    assert!(told(&open, &mut state).await.is_empty());
    assert_eq!(
        told(&fixed, &mut state).await,
        ["Patch released for CVE-2026-1: upgrade to 1.0.1"]
    );
    assert!(told(&fixed, &mut state).await.is_empty());
}

/// Answers like OSV: `affected` says which versions of which package have what.
async fn osv(server: &MockServer, affected: &'static [(&str, &str, &str, &str)]) {
    let find = move |query: &Value| {
        let name = query["package"]["name"].as_str().unwrap_or_default();
        let version = query["version"].as_str().unwrap_or_default();
        affected
            .iter()
            .filter(|(package, _, introduced, fixed)| {
                // Single digits only, so text order is good enough.
                *package == name && *introduced <= version && version < *fixed
            })
            .map(|(package, id, introduced, fixed)| {
                json!({"id": id, "summary": "Bad", "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"ecosystem": "npm", "name": package}, "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": introduced}, {"fixed": fixed}]}
                ]}]})
            })
            .collect::<Vec<_>>()
    };
    Mock::given(path("/v1/query"))
        .respond_with(move |request: &wiremock::Request| {
            let query = request.body_json::<Value>().unwrap();
            ResponseTemplate::new(200).set_body_json(json!({"vulns": find(&query)}))
        })
        .mount(server)
        .await;
    Mock::given(path("/v1/querybatch"))
        .respond_with(move |request: &wiremock::Request| {
            let body = request.body_json::<Value>().unwrap();
            let queries = body["queries"].as_array().unwrap();
            let results = queries.iter().map(|q| json!({"vulns": find(q)}));
            let results = results.collect::<Vec<_>>();
            ResponseTemplate::new(200).set_body_json(json!({"results": results}))
        })
        .mount(server)
        .await;
}

#[tokio::test]
async fn recommended_versions_are_checked_too() {
    let server = MockServer::start().await;
    let versions = json!({"versions":
        {"1.0.0": {}, "1.1.0": {}, "1.2.0": {}, "1.3.0": {}, "2.0.0": {}}});
    get(&server, "/lib", versions).await;
    osv(
        &server,
        &[
            ("lib", "GHSA-old", "1.0.0", "1.1.0"),
            // The first fixed version has a problem of its own, and so has the next.
            ("lib", "GHSA-new", "1.1.0", "1.2.0"),
            ("lib", "GHSA-newer", "1.2.0", "1.3.0"),
        ],
    )
    .await;
    let yaml = "version: 1\nstack: [{package: npm:lib, version: 1.0.0}]";
    let report = scan(&server, yaml).await;
    let update = &report.components[0].security_updates[0];
    assert_eq!(update.version.to_string(), "1.3.0");
    assert!(update.introduces.is_empty() && !update.unchecked);
    // What is wrong with other versions is no finding about this one.
    assert_eq!(report.components[0].vulnerabilities.len(), 1);
    assert!(report.actions[0].new_vulnerabilities.is_empty());
}

#[tokio::test]
async fn a_bigger_step_without_new_problems_is_better() {
    let server = MockServer::start().await;
    let versions = json!({"versions": {"1.0.0": {}, "1.0.1": {}, "1.1.0": {}}});
    get(&server, "/lib", versions).await;
    osv(
        &server,
        &[
            ("lib", "GHSA-old", "1.0.0", "1.0.1"),
            ("lib", "GHSA-new", "1.0.1", "1.1.0"),
        ],
    )
    .await;
    let yaml = "version: 1\nstack: [{package: npm:lib, version: 1.0.0}]";
    let report = scan(&server, yaml).await;
    let updates = &report.components[0].security_updates;
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[0].introduces[0].id, "GHSA-new");
    assert!(updates[1].introduces.is_empty());
    assert_eq!(report.actions[0].title, "Upgrade lib 1.0.0 → 1.1.0");
    assert!(report.actions[0].notes.is_empty());
}

#[tokio::test]
async fn says_when_every_fix_brings_something_new() {
    let server = MockServer::start().await;
    let versions = json!({"versions": {"1.0.0": {}, "1.1.0": {}}});
    get(&server, "/lib", versions).await;
    osv(
        &server,
        &[
            ("lib", "GHSA-old", "1.0.0", "1.1.0"),
            ("lib", "GHSA-new", "1.1.0", "9.0.0"),
        ],
    )
    .await;
    let yaml = "version: 1\nstack: [{package: npm:lib, version: 1.0.0}]";
    let report = scan(&server, yaml).await;
    let text = anstream::adapter::strip_str(&render::terminal(&report, false)).to_string();
    let action = &report.actions[0];
    assert!(
        !action.new_vulnerabilities.is_empty() || !text.contains("GHSA-new"),
        "{text}"
    );
    let update = &report.components[0].security_updates[0];
    if update.version.to_string() == "1.1.0" {
        assert_eq!(update.introduces[0].id, "GHSA-new");
        assert!(action.notes[0].contains("GHSA-new in lib (high)"), "{text}");
        assert!(
            text.contains("brings new vulnerabilities: GHSA-new"),
            "{text}"
        );
    } else {
        panic!("{} is not published", update.version);
    }
}

#[tokio::test]
async fn private_names_stay_here() {
    let server = MockServer::start().await;
    let needs = |name: &str| json!({"dependencies": {name: "^1.0.0"}});
    let top = json!({"versions": {"1.0.0": {}, "1.1.0": {}}});
    get(&server, "/deep", top).await;
    get(
        &server,
        "/top",
        json!({"versions": {"1.0.0": needs("deep"), "2.0.0": {}}}),
    )
    .await;
    osv(
        &server,
        &[
            ("deep", "GHSA-deep", "1.0.0", "1.1.0"),
            ("@company/ui", "GHSA-leak", "0.0.0", "9.0.0"),
            ("billing-internal", "GHSA-leak", "0.0.0", "9.0.0"),
        ],
    )
    .await;
    let folder = tempfile::tempdir().unwrap();
    let lock = r#"{"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"@company/ui": "1", "billing-internal": "1", "top": "1"}},
        "node_modules/top": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/top.tgz"},
        "node_modules/@company/ui": {"version": "1.0.0", "resolved": "https://npm.company.test/ui.tgz",
            "dependencies": {"deep": "^1.0.0"}},
        "node_modules/billing-internal": {"version": "1.0.0", "dependencies": {"deep": "^1.0.0"}},
        "node_modules/deep": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/deep.tgz"}
    }}"#;
    std::fs::write(folder.path().join("package-lock.json"), lock).unwrap();
    let path = serde_json::to_string(folder.path()).unwrap();
    let yaml = format!(
        "version: 1\nsettings: {{private_packages: ['*-internal']}}\nrepositories: [{{name: app, path: {path}}}]"
    );
    let report = scan(&server, &yaml).await;
    for request in server.received_requests().await.unwrap() {
        let sent = format!("{} {}", request.url, String::from_utf8_lossy(&request.body));
        assert!(
            !sent.contains("company") && !sent.contains("internal"),
            "{sent}"
        );
    }
    // They are listed, and public packages that they pull in are still checked.
    let skipped = &report.repositories[0].skipped[0];
    assert_eq!(skipped.names, ["@company/ui", "billing-internal"]);
    assert_eq!(report.components[0].name, "deep");
    assert_eq!(report.actions[0].fixes[0].id, "GHSA-deep");
}

#[tokio::test]
async fn what_cannot_reach_you_comes_last() {
    let server = MockServer::start().await;
    let titles = [
        ("web", "MODERATE", "Crash of the server"),
        ("spawn", "CRITICAL", "Command injection on Windows"),
        ("local", "HIGH", "Path traversal"),
    ];
    for (name, severity, title) in titles {
        get(
            &server,
            &format!("/{name}"),
            json!({"versions": {"1.0.0": {}, "1.1.0": {}}}),
        )
        .await;
        let query = json!({"version": "1.0.0", "package": {"name": name}});
        Mock::given(path("/v1/query"))
            .and(body_partial_json(query))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"vulns": [{
                "id": format!("GHSA-{name}"), "summary": title,
                "database_specific": {"severity": severity},
                "affected": [{"package": {"ecosystem": "npm", "name": name}, "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.1.0"}]}
                ]}]
            }]})))
            .with_priority(1)
            .mount(&server)
            .await;
    }
    Mock::given(path("/v1/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let folder = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| std::fs::write(folder.path().join(name), text).unwrap();
    std::fs::create_dir(folder.path().join("tools")).unwrap();
    write("Dockerfile", "FROM scratch\n");
    write(
        "package.json",
        r#"{"dependencies": {"web": "1.0.0", "spawn": "1.0.0"}}"#,
    );
    write(
        "tools/package.json",
        r#"{"dependencies": {"local": "1.0.0"}}"#,
    );
    let path = serde_json::to_string(folder.path()).unwrap();
    let scan_as = async |extra: &str| {
        let yaml =
            format!("version: 1\nrepositories: [{{name: app, path: {path}, exclude: [x]{extra}}}]");
        scan(&server, &yaml).await
    };
    let order = |report: &Report| {
        let components = report.components.iter().map(|c| c.name.clone());
        let components = components.collect::<Vec<_>>();
        let actions = report.actions.iter().map(|a| a.changes[0].name.clone());
        assert_eq!(components, actions.collect::<Vec<_>>());
        components
    };

    let report = scan_as(", local_only: [tools]").await;
    assert_eq!(order(&report), ["web", "spawn", "local"]);
    // The rating stays, so filters and `--fail-on` do as well.
    assert_eq!(report.actions[1].severity(), Some(Severity::Critical));
    assert_eq!(
        report.actions[1].notes[0],
        "Less urgent: only affects Windows"
    );
    assert_eq!(report.actions[2].notes[0], "Less urgent: only used locally");
    let text = render::json(&report).unwrap();
    assert!(text.contains(r#""less_urgent": "only_windows""#));
    assert!(render::markdown(&report).contains("less urgent: only used locally"));

    // A quiet desktop is only disturbed by what is urgent, and so is the title.
    let yaml = "version: 1\nstack: [{package: npm:x, version: 1.0.0}]\n\
                notifications: [{type: desktop}]";
    let channels = config::parse(yaml, Scope::Full, &|_| None)
        .unwrap()
        .channels;
    let title = |report: &Report| {
        let events = event::from_report(report);
        let mut state = State::default();
        let mut earlier = events[0].clone();
        earlier.fingerprint = "earlier".into();
        state.mark_sent("desktop", &[earlier], report.generated_at);
        let due = notify::pending(report, &events, &channels, &state, None);
        let all = notify::Digest::new(events, &report.actions, report.generated_at);
        (due.len(), all.title)
    };
    let (interruptions, text) = title(&report);
    assert_eq!(interruptions, 0);
    assert!(text.starts_with("Ronda: 3 vulnerabilities"), "{text}");

    let report = scan_as(", runs_on: [linux, windows]").await;
    assert_eq!(order(&report), ["spawn", "local", "web"]);
    assert!(report.actions.iter().all(|a| a.less_urgent().is_none()));
    let (interruptions, text) = title(&report);
    assert_eq!(interruptions, 1);
    assert!(
        text.starts_with("Ronda: 1 critical vulnerability"),
        "{text}"
    );
}
