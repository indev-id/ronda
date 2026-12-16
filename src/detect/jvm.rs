//! Maven and Gradle.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use toml::Value;

use super::{Collector, Files, exact, exists_above, is_inside, split, toml};
use crate::package::Registry;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex is valid")
}

static COMMENT: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?s)<!--.*?-->|<exclusions>.*?</exclusions>"));
static DEPENDENCY: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?s)<(dependency|parent)>(.*?)</(?:dependency|parent)>"));
static PROPERTIES: LazyLock<Regex> = LazyLock::new(|| re(r"(?s)<properties>(.*?)</properties>"));
static PROPERTY: LazyLock<Regex> = LazyLock::new(|| re(r"<([A-Za-z0-9._-]+)>\s*([^<]*?)\s*</"));
static REFERENCE: LazyLock<Regex> = LazyLock::new(|| re(r"^\$\{([^}]+)\}$"));
static COORDINATES: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(\w*)[\s(]*(?:platform\()?["']([\w.-]+):([\w.-]+)(?::([^"':@]+))?[^"']*["']"#)
});

pub fn handles(name: &str) -> bool {
    matches!(name, "pom.xml" | "gradle.lockfile" | "libs.versions.toml") || is_build_file(name)
}

fn is_build_file(name: &str) -> bool {
    matches!(name, "build.gradle" | "build.gradle.kts")
}

pub fn read(files: &Files, path: &str, text: &str, out: &mut Collector) -> Result<()> {
    let (directory, name) = split(path);
    match name {
        "pom.xml" => maven(files, path, text, out),
        "gradle.lockfile" => gradle_lock(files, path, text, out),
        "libs.versions.toml" => {
            // `gradle/libs.versions.toml` belongs to the directory above.
            if !exists_above(files, split(directory).0, &["gradle.lockfile"]) {
                version_catalog(path, &toml(text)?, out);
            }
        }
        _ if is_build_file(name) && !exists_above(files, directory, &["gradle.lockfile"]) => {
            build_file(path, text, out);
        }
        _ => {}
    }
    Ok(())
}

fn tag<'a>(block: &'a str, name: &str) -> Option<&'a str> {
    let start = block.find(&format!("<{name}>"))? + name.len() + 2;
    let end = block[start..].find("</")? + start;
    Some(block[start..end].trim())
}

fn maven(files: &Files, path: &str, text: &str, out: &mut Collector) {
    let text = COMMENT.replace_all(text, "");
    // Properties are inherited from the parent, which is usually a directory up.
    let mut properties = HashMap::new();
    let above = files.iter().filter(|(file, _)| {
        split(file).1 == "pom.xml" && *file != path && is_inside(path, split(file).0)
    });
    for source in above.map(|(_, text)| text.as_str()).chain([text.as_ref()]) {
        for block in PROPERTIES.captures_iter(source) {
            for property in PROPERTY.captures_iter(&block[1]) {
                properties.insert(property[1].to_owned(), property[2].to_owned());
            }
        }
    }
    let resolve = |value: &str| {
        let mut value = value.to_owned();
        for _ in 0..5 {
            match REFERENCE
                .captures(&value)
                .and_then(|r| properties.get(&r[1]))
            {
                Some(next) => value.clone_from(next),
                None => break,
            }
        }
        value
    };
    let own = files
        .iter()
        .filter(|(file, _)| split(file).1 == "pom.xml")
        .filter_map(|(_, text)| {
            let text = COMMENT.replace_all(text, "");
            let text = DEPENDENCY.replace_all(&text, "");
            Some(tag(&text, "artifactId")?.to_owned())
        })
        .collect::<HashSet<_>>();
    for block in DEPENDENCY.captures_iter(&text) {
        let (Some(group), Some(artifact)) =
            (tag(&block[2], "groupId"), tag(&block[2], "artifactId"))
        else {
            continue;
        };
        if own.contains(artifact) {
            continue;
        }
        let name = format!("{}:{}", resolve(group), resolve(artifact));
        let dev = tag(&block[2], "scope") == Some("test");
        match tag(&block[2], "version").map(resolve) {
            Some(version) if exact(&version).is_some() => {
                out.package(path, Registry::Maven, &name, &version, true, dev);
            }
            Some(_) => out.skip(path, &name, "no exact version"),
            None => out.skip(path, &name, "version set by the parent or a BOM"),
        }
    }
}

fn gradle_lock(files: &Files, path: &str, text: &str, out: &mut Collector) {
    let directory = split(path).0;
    // Build files and version catalogs name the direct dependencies.
    let mut direct = HashSet::new();
    for (file, text) in files.iter().filter(|(file, _)| is_inside(file, directory)) {
        if handles(split(file).1) && split(file).1 != "gradle.lockfile" {
            for found in COORDINATES.captures_iter(text) {
                direct.insert(format!("{}:{}", &found[2], &found[3]));
            }
        }
    }
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let Some((coordinates, configurations)) = line.split_once('=') else {
            continue;
        };
        if let Some((name, version)) = coordinates.rsplit_once(':') {
            let dev = configurations
                .split(',')
                .all(|c| c.to_lowercase().contains("test"));
            let is_direct = direct.is_empty() || direct.contains(name);
            out.package(path, Registry::Maven, name, version, is_direct, dev);
        }
    }
}

fn version_catalog(path: &str, file: &toml::Table, out: &mut Collector) {
    let versions = file.get("versions");
    let libraries = file.get("libraries").and_then(Value::as_table);
    for (alias, library) in libraries.into_iter().flatten() {
        if let Some(text) = library.as_str() {
            if let Some((name, version)) = text.rsplit_once(':') {
                out.package(path, Registry::Maven, name, version, true, false);
            }
            continue;
        }
        let get = |key: &str| library.get(key).and_then(Value::as_str);
        let name = match (get("module"), get("group"), get("name")) {
            (Some(module), ..) => module.to_owned(),
            (None, Some(group), Some(name)) => format!("{group}:{name}"),
            _ => continue,
        };
        let version = get("version").or_else(|| {
            let reference = library.get("version")?.get("ref")?.as_str()?;
            versions?.get(reference)?.as_str()
        });
        match version.and_then(exact) {
            Some(version) => out.package(path, Registry::Maven, &name, version, true, false),
            None => out.skip(path, alias, "no exact version"),
        }
    }
}

fn build_file(path: &str, text: &str, out: &mut Collector) {
    for found in COORDINATES.captures_iter(text) {
        let configuration = found[1].to_lowercase();
        let is_dependency = [
            "implementation",
            "api",
            "only",
            "platform",
            "classpath",
            "processor",
        ]
        .iter()
        .any(|word| configuration.ends_with(word));
        if !is_dependency {
            continue;
        }
        let name = format!("{}:{}", &found[2], &found[3]);
        let dev = configuration.contains("test");
        match found.get(4).and_then(|version| exact(version.as_str())) {
            Some(version) => out.package(path, Registry::Maven, &name, version, true, dev),
            None => out.skip(path, &name, "no exact version"),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::detect::tests::summary;

    #[test]
    fn maven_projects() {
        let parent = "<project><artifactId>root</artifactId><properties><jackson>2.15.0</jackson></properties></project>";
        let child = "<project><parent><groupId>com.me</groupId><artifactId>root</artifactId><version>1.0</version></parent>
          <artifactId>api</artifactId><dependencies>
          <!-- <dependency><groupId>x</groupId><artifactId>y</artifactId><version>1.0</version></dependency> -->
          <dependency><groupId>com.fasterxml</groupId><artifactId>jackson</artifactId><version>${jackson}</version></dependency>
          <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency>
          <dependency><groupId>org.x</groupId><artifactId>managed</artifactId></dependency>
        </dependencies></project>";
        assert_eq!(
            summary(&[("pom.xml", parent), ("api/pom.xml", child)]),
            [
                "maven:com.fasterxml:jackson@2.15.0",
                "maven:junit:junit@4.13.2?"
            ]
        );
    }

    #[test]
    fn gradle_projects() {
        let build = "plugins { id 'java' }\ndependencies {\n  implementation 'org.a:b:1.2.3'\n  testImplementation(\"junit:junit:4.13.2\")\n  implementation \"org.a:range:1.+\"\n}\n";
        assert_eq!(
            summary(&[("build.gradle", build)]),
            ["maven:junit:junit@4.13.2?", "maven:org.a:b@1.2.3"]
        );
        let lock = "# comment\norg.a:b:1.2.4=compileClasspath,testCompileClasspath\norg.a:c:2.0.0=runtimeClasspath\nempty=annotationProcessor\n";
        assert_eq!(
            summary(&[("build.gradle", build), ("gradle.lockfile", lock)]),
            ["maven:org.a:b@1.2.4", "maven:org.a:c@2.0.0~"]
        );
        let catalog = "[versions]\nb = \"1.2.3\"\n[libraries]\nb = { module = \"org.a:b\", version.ref = \"b\" }\nc = \"org.a:c:2.0.0\"\n";
        assert_eq!(
            summary(&[("gradle/libs.versions.toml", catalog)]),
            ["maven:org.a:b@1.2.3", "maven:org.a:c@2.0.0"]
        );
    }
}
