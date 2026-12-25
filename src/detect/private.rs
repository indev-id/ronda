//! Recognises packages that are not public, so their names never leave this machine.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::{Files, split};
use crate::package::Registry;

/// Addresses that only serve what everybody may see.
const PUBLIC: &[(Registry, &[&str])] = &[
    (
        Registry::Npm,
        &[
            "registry.npmjs.org",
            "registry.yarnpkg.com",
            "registry.npmmirror.com",
            "npm.jsr.io",
        ],
    ),
    (
        Registry::PyPi,
        &[
            "pypi.org",
            "pypi.python.org",
            "files.pythonhosted.org",
            "download.pytorch.org",
        ],
    ),
    (
        Registry::Composer,
        &[
            "packagist.org",
            "packages.drupal.org",
            "asset-packagist.org",
            "wpackagist.org",
        ],
    ),
    (Registry::RubyGems, &["rubygems.org"]),
];

fn is_public(registry: Registry, url: &str) -> bool {
    if registry == Registry::Cargo {
        return url.contains("github.com/rust-lang/crates.io-index")
            || url.contains("index.crates.io");
    }
    let host = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = host.split(['/', '?']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    PUBLIC
        .iter()
        .filter(|(known, _)| *known == registry)
        .flat_map(|(_, hosts)| *hosts)
        .any(|known| host.eq_ignore_ascii_case(known))
}

/// Where the packages of every file come from, as far as it says so.
#[derive(Debug, Default)]
pub struct Origins(BTreeMap<String, Vec<(Registry, String, bool)>>);

impl Origins {
    pub fn add(&mut self, file: &str, registry: Registry, name: &str, url: &str) {
        let entry = (registry, name.to_owned(), is_public(registry, url));
        self.0.entry(file.to_owned()).or_default().push(entry);
    }

    /// Packages from another registry than the public one. If nothing in a file is
    /// from there, everything went through a proxy and the address says nothing.
    pub fn private(&self) -> HashSet<(Registry, String)> {
        self.0
            .values()
            .filter(|all| all.iter().any(|(.., public)| *public))
            .flatten()
            .filter(|(.., public)| !public)
            .map(|(registry, name, _)| (*registry, name.clone()))
            .collect()
    }
}

/// Scopes that the project gets from its own registry, as patterns.
pub fn scopes(files: &Files) -> BTreeSet<String> {
    let mut scopes = BTreeSet::new();
    for (path, text) in files {
        match split(path).1 {
            // `@company:registry=https://npm.example.com`
            ".npmrc" => scopes.extend(text.lines().filter_map(|line| {
                let (key, url) = line.split_once('=')?;
                let scope = key.trim().strip_suffix(":registry")?;
                let private = scope.starts_with('@') && !is_public(Registry::Npm, url.trim());
                private.then(|| format!("npm:{scope}/*"))
            })),
            ".yarnrc.yml" => {
                let file = serde_yaml_ng::from_str::<serde_json::Value>(text).unwrap_or_default();
                for (scope, rules) in file["npmScopes"].as_object().into_iter().flatten() {
                    let url = rules["npmRegistryServer"].as_str();
                    if url.is_some_and(|url| !is_public(Registry::Npm, url)) {
                        scopes.insert(format!("npm:@{scope}/*"));
                    }
                }
            }
            _ => {}
        }
    }
    scopes
}

/// Whether `pattern` covers `source`, such as `npm:@company/ui`. `*` stands for
/// anything, and the part before the colon may be left out.
pub fn matches(pattern: &str, source: &str) -> bool {
    let pattern = pattern.trim().to_lowercase();
    let source = source.to_lowercase();
    let name = source.split_once(':').map_or("", |(_, name)| name);
    covers(&pattern, &source) || covers(&pattern, name)
}

/// `*` in `pattern` stands for anything; both must be in lower case.
pub fn covers(pattern: &str, text: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(mut text) = text.strip_prefix(start) else {
        return false;
    };
    let mut parts = rest.split('*').collect::<Vec<_>>();
    let end = parts.pop().unwrap_or_default();
    for part in parts {
        match text.find(part) {
            Some(at) => text = &text[at + part.len()..],
            None => return false,
        }
    }
    text.ends_with(end)
}

#[cfg(test)]
mod tests {
    use super::super::{detect_with, tests::files};
    use super::*;

    fn private(entries: &[(&str, &str)], patterns: &[&str]) -> Vec<String> {
        let patterns = patterns.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
        let detection = detect_with(&files(entries), &patterns);
        assert_eq!(detection.problems, Vec::<String>::new());
        let hidden = detection
            .skipped
            .into_iter()
            .filter(|s| s.reason.starts_with("private"))
            .flat_map(|s| s.names)
            .collect::<Vec<_>>();
        for found in &detection.found {
            assert!(!hidden.contains(&found.source.default_name().to_owned()));
        }
        for graph in &detection.graphs {
            for name in graph.nodes.keys().map(|(name, _)| name) {
                assert_eq!(graph.private.contains(name), hidden.contains(name));
            }
        }
        hidden
    }

    #[test]
    fn patterns() {
        assert!(matches("@company/*", "npm:@company/ui"));
        assert!(matches("npm:@company/*", "npm:@Company/ui"));
        assert!(matches("*-internal", "pypi:billing-internal"));
        assert!(matches("com.company.*", "maven:com.company.app:core"));
        assert!(matches("github.com/company/*", "go:github.com/company/a/b"));
        assert!(matches("a*b*c", "npm:a-b-b-c"));
        assert!(!matches("@company/*", "npm:@companyother/ui"));
        assert!(!matches("pypi:utils", "npm:utils"));
        assert!(!matches("a*b*c", "npm:ac"));
        assert!(!matches("ab*ba", "npm:aba"));
    }

    #[test]
    fn npm_registries() {
        let lock = |own: &str, other: &str| {
            format!(
                r#"{{"lockfileVersion": 3, "packages": {{
                "": {{"dependencies": {{"@c/ui": "1", "left": "1"}}}},
                "node_modules/@c/ui": {{"version": "1.0.0", "resolved": "{own}/@c/ui.tgz"}},
                "node_modules/left": {{"version": "1.0.0", "resolved": "{other}/left.tgz"}}}}}}"#
            )
        };
        let public = "https://registry.npmjs.org";
        let own = "https://npm.company.test";
        let mixed = lock(own, public);
        assert_eq!(private(&[("package-lock.json", &mixed)], &[]), ["@c/ui"]);
        let clean = lock(public, public);
        assert!(private(&[("package-lock.json", &clean)], &[]).is_empty());
        // A proxy for everything hides where a package is from.
        let proxy = lock(own, own);
        assert!(private(&[("package-lock.json", &proxy)], &[]).is_empty());
        let npmrc = "//npm.company.test/:_authToken=x\n@c:registry=https://npm.company.test/\n";
        let files = [("package-lock.json", proxy.as_str()), (".npmrc", npmrc)];
        assert_eq!(private(&files, &[]), ["@c/ui"]);
        let files = [("package-lock.json", proxy.as_str())];
        assert_eq!(private(&files, &["left"]), ["left"]);
    }

    #[test]
    fn other_javascript_lock_files() {
        let pnpm = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      '@c/ui': {specifier: '1', version: 1.0.0}\n      left: {specifier: '1', version: 1.0.0}\npackages:\n  '@c/ui@1.0.0':\n    resolution: {integrity: x, tarball: https://npm.company.test/ui.tgz}\n  left@1.0.0:\n    resolution: {integrity: x}\nsnapshots:\n  '@c/ui@1.0.0': {}\n  left@1.0.0: {}\n";
        assert_eq!(private(&[("pnpm-lock.yaml", pnpm)], &[]), ["@c/ui"]);
        let yarn = "\"@c/ui@1\":\n  version \"1.0.0\"\n  resolved \"https://npm.company.test/ui.tgz#a\"\n\nleft@1:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/left.tgz#a\"\n";
        assert_eq!(private(&[("yarn.lock", yarn)], &[]), ["@c/ui"]);
        let berry = "__metadata:\n  version: 8\n\"@c/ui@npm:1\":\n  version: 1.0.0\n  resolution: \"@c/ui@npm:1.0.0\"\n";
        let rc = "npmScopes:\n  c:\n    npmRegistryServer: \"https://npm.company.test\"\n";
        let files = [("yarn.lock", berry), (".yarnrc.yml", rc)];
        assert_eq!(private(&files, &[]), ["@c/ui"]);
        let bun = r#"{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"@c/ui": "1", "left": "1"}}},
            "packages": {"@c/ui": ["@c/ui@1.0.0", "https://npm.company.test/ui.tgz", {}, "x"],
            "left": ["left@1.0.0", "", {}, "x"]}}"#;
        assert_eq!(private(&[("bun.lock", bun)], &[]), ["@c/ui"]);
    }

    #[test]
    fn other_package_managers() {
        let cargo = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"own\", \"serde\"]\n[[package]]\nname = \"own\"\nversion = \"1.0.0\"\nsource = \"sparse+https://cargo.company.test/\"\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(private(&[("Cargo.lock", cargo)], &[]), ["own"]);
        let uv = "[[package]]\nname = \"own\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.company.test/simple\" }\n[[package]]\nname = \"django\"\nversion = \"4.2.1\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        assert_eq!(private(&[("uv.lock", uv)], &[]), ["own"]);
        let poetry = "[[package]]\nname = \"own\"\nversion = \"1.0.0\"\n[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.company.test/simple\"\n[[package]]\nname = \"django\"\nversion = \"4.2.1\"\n";
        assert_eq!(private(&[("poetry.lock", poetry)], &[]), ["own"]);
        let composer = r#"{"packages": [
            {"name": "company/own", "version": "1.0.0"},
            {"name": "monolog/monolog", "version": "3.0.0", "notification-url": "https://packagist.org/downloads/"}]}"#;
        assert_eq!(
            private(&[("composer.lock", composer)], &[]),
            ["company/own"]
        );
        let gems = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nGEM\n  remote: https://gems.company.test/\n  specs:\n    own (1.0.0)\n\nDEPENDENCIES\n  own!\n  rack\n";
        assert_eq!(private(&[("Gemfile.lock", gems)], &[]), ["own"]);
        let go = "module x\nrequire (\n  github.com/company/own v1.0.0\n  github.com/gin-gonic/gin v1.9.0\n)\n";
        let rules = ["github.com/company/*"];
        assert_eq!(
            private(&[("go.mod", go)], &rules),
            ["github.com/company/own"]
        );
    }
}
