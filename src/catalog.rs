//! Built-in mapping from popular projects to their NVD, endoflife.date and OSV names.

use std::sync::LazyLock;

use serde::Deserialize;

use crate::package::{Registry, Source};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub repo: String,
    #[serde(default)]
    pub docker: Vec<String>,
    pub cpe: Option<String>,
    pub eol: Option<String>,
    pub osv: Option<String>,
}

static CATALOG: LazyLock<Vec<Entry>> = LazyLock::new(|| {
    serde_yaml_ng::from_str(include_str!("../catalog/catalog.yaml"))
        .expect("embedded catalog is valid")
});

pub fn entries() -> &'static [Entry] {
    &CATALOG
}

pub fn find(source: &Source) -> Option<&'static Entry> {
    match source {
        Source::Repo(repo) if repo.is_github() => CATALOG
            .iter()
            .find(|e| e.repo.eq_ignore_ascii_case(&repo.path)),
        Source::Package(package) if package.registry == Registry::Docker => {
            let name = package
                .name
                .trim_start_matches("docker.io/")
                .trim_start_matches("library/");
            CATALOG
                .iter()
                .find(|e| e.docker.iter().any(|image| image == name))
        }
        // `npm:next` is `vercel/next.js`, so it shares the same support dates.
        Source::Package(_) => {
            let name = source.to_string();
            CATALOG.iter().find(|e| e.osv.as_ref() == Some(&name))
        }
        Source::Repo(_) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::package::{Package, Repo};

    #[test]
    fn catalog_is_well_formed() {
        for entry in entries() {
            entry.repo.parse::<Repo>().unwrap();
            if let Some(cpe) = &entry.cpe {
                assert_eq!(cpe.split(':').count(), 2, "{cpe}");
            }
            if let Some(osv) = &entry.osv {
                osv.parse::<Package>().unwrap();
            }
        }
    }

    #[test]
    fn finds_repositories_and_images() {
        for source in ["Redis/redis", "docker:redis", "docker:library/redis"] {
            let entry = find(&Source::parse(source).unwrap()).unwrap();
            assert_eq!(entry.repo, "redis/redis");
        }
        let next = find(&Source::parse("npm:next").unwrap()).unwrap();
        assert_eq!(next.repo, "vercel/next.js");
        assert!(find(&Source::parse("npm:redis").unwrap()).is_none());
        assert!(find(&Source::parse("https://gitlab.com/redis/redis").unwrap()).is_none());
    }
}
