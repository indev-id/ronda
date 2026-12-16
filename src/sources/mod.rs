//! Clients for the public services Ronda gets its facts from.

pub mod enrich;
pub mod eol;
pub mod git;
pub mod github;
pub mod nvd;
pub mod oci;
pub mod osv;
pub mod registry;

/// Base URLs, replaceable so tests can run against a local server.
#[derive(Debug, Clone)]
pub struct Endpoints {
    pub github_api: String,
    pub osv: String,
    pub nvd: String,
    pub eol: String,
    pub kev: String,
    pub epss: String,
    pub npm: String,
    pub pypi: String,
    pub cargo: String,
    pub go: String,
    pub maven: String,
    pub rubygems: String,
    pub packagist: String,
    pub nuget: String,
    /// Replaces `https://<host>` of git remotes and container registries.
    pub host_override: Option<String>,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            github_api: "https://api.github.com".into(),
            osv: "https://api.osv.dev".into(),
            nvd: "https://services.nvd.nist.gov".into(),
            eol: "https://endoflife.date".into(),
            kev: "https://raw.githubusercontent.com/cisagov/kev-data/develop".into(),
            epss: "https://api.first.org".into(),
            npm: "https://registry.npmjs.org".into(),
            pypi: "https://pypi.org".into(),
            cargo: "https://index.crates.io".into(),
            go: "https://proxy.golang.org".into(),
            maven: "https://repo1.maven.org/maven2".into(),
            rubygems: "https://rubygems.org".into(),
            packagist: "https://repo.packagist.org".into(),
            nuget: "https://api.nuget.org".into(),
            host_override: None,
        }
    }
}

impl Endpoints {
    /// Sends every request to one server.
    pub fn all_at(base: &str) -> Self {
        let base = || base.to_owned();
        Self {
            github_api: base(),
            osv: base(),
            nvd: base(),
            eol: base(),
            kev: base(),
            epss: base(),
            npm: base(),
            pypi: base(),
            cargo: base(),
            go: base(),
            maven: base(),
            rubygems: base(),
            packagist: base(),
            nuget: base(),
            host_override: Some(base()),
        }
    }

    pub fn host(&self, host: &str) -> String {
        self.host_override
            .clone()
            .unwrap_or_else(|| format!("https://{host}"))
    }
}
