//! Who depends on whom, according to a lock file.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// The tool that writes a lock file, and therefore has to change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Manager {
    Npm,
    Pnpm,
    YarnClassic,
    Yarn,
    Bun,
    Poetry,
    Uv,
    Pdm,
    Cargo,
    Go,
    Composer,
    Bundler,
    NuGet,
}

impl Manager {
    /// Whether packages come from the npm registry.
    pub fn is_javascript(self) -> bool {
        matches!(
            self,
            Self::Npm | Self::Pnpm | Self::YarnClassic | Self::Yarn | Self::Bun
        )
    }
}

/// Name and exact version.
pub type Node = (String, String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parent {
    pub node: Node,
    /// The parent only expects somebody else to install it.
    pub peer: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Details {
    pub direct: bool,
    pub dev: bool,
    /// See `Found::development`.
    pub development: bool,
    /// Installed under another name, so commands with its own name do not work.
    pub alias: bool,
    /// Folders of the manifests that name it, relative to the lock file.
    pub workspaces: BTreeSet<String>,
    pub parents: Vec<Parent>,
}

/// A rule of the project that replaces the version a package asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Override {
    pub parent: Option<String>,
    pub name: String,
    pub range: String,
}

#[derive(Debug, Clone)]
pub struct Graph {
    pub file: String,
    pub manager: Manager,
    pub nodes: BTreeMap<Node, Details>,
    pub overrides: Vec<Override>,
    /// Names that nobody outside may learn.
    pub private: BTreeSet<String>,
    /// Dependencies that the lock file names without a version.
    by_name: Vec<(Node, String)>,
}

impl Graph {
    pub fn new(file: &str, manager: Manager) -> Self {
        Self {
            file: file.to_owned(),
            manager,
            nodes: BTreeMap::new(),
            overrides: Vec::new(),
            private: BTreeSet::new(),
            by_name: Vec::new(),
        }
    }

    pub fn add(&mut self, name: &str, version: &str, direct: bool, dev: bool) {
        let node = (name.to_owned(), version.to_owned());
        let details = self.nodes.entry(node).or_insert_with(|| Details {
            dev,
            ..Details::default()
        });
        details.direct |= direct;
        details.dev &= dev;
    }

    /// Ignored if `child` is not part of the graph, as for local packages.
    pub fn link(&mut self, parent: Node, child: &Node, peer: bool) {
        if parent == *child {
            return;
        }
        if let Some(details) = self.nodes.get_mut(child) {
            match details.parents.iter_mut().find(|p| p.node == parent) {
                Some(known) => known.peer &= peer,
                None => details.parents.push(Parent { node: parent, peer }),
            }
        }
    }

    pub fn link_by_name(&mut self, parent: Node, child: &str) {
        self.by_name.push((parent, child.to_owned()));
    }

    pub fn declare(&mut self, node: &Node, workspace: &str, alias: bool) {
        if let Some(details) = self.nodes.get_mut(node) {
            details.workspaces.insert(workspace.to_owned());
            details.alias |= alias;
        }
    }

    /// Marks packages that only come with something for development.
    pub fn mark_development(&mut self, nodes: impl IntoIterator<Item = Node>) {
        for node in nodes {
            if let Some(details) = self.nodes.get_mut(&node) {
                details.development = true;
            }
        }
    }

    pub fn is_for_development(&self, (name, version): (&str, &str)) -> bool {
        let details = self.nodes.get(&(name.to_owned(), version.to_owned()));
        details.is_some_and(|d| d.dev || d.development)
    }

    pub fn finish(&mut self) {
        let mut versions: HashMap<String, Vec<Node>> = HashMap::new();
        for node in self.nodes.keys() {
            let name = node.0.to_lowercase();
            versions.entry(name).or_default().push(node.clone());
        }
        for (parent, child) in std::mem::take(&mut self.by_name) {
            for node in versions.get(&child.to_lowercase()).into_iter().flatten() {
                self.link(parent.clone(), node, false);
            }
        }
    }

    /// What pulls `node` in. Development packages do not count for a package that
    /// is used in production, and neither do mere expectations if the project or
    /// something else really brings it.
    pub fn parents(&self, node: &Node) -> Vec<&Node> {
        let Some(details) = self.nodes.get(node) else {
            return Vec::new();
        };
        let used =
            |parent: &&Parent| details.dev || self.nodes.get(&parent.node).is_none_or(|p| !p.dev);
        let parents = details.parents.iter().filter(used).collect::<Vec<_>>();
        let real = details.direct || parents.iter().any(|p| !p.peer);
        parents
            .into_iter()
            .filter(|p| !(real && p.peer))
            .map(|p| &p.node)
            .collect()
    }

    /// The shortest way from every direct dependency that leads to `node`.
    /// Starts with the direct dependency and ends with the parent of `node`.
    pub fn chains(&self, node: &Node) -> Vec<Vec<Node>> {
        let mut chains = Vec::new();
        let mut seen = HashSet::from([node]);
        let mut queue = VecDeque::from([vec![node]]);
        while let Some(way) = queue.pop_front() {
            let Some(last) = way.last() else { continue };
            for parent in self.parents(last) {
                if !seen.insert(parent) {
                    continue;
                }
                let mut longer = way.clone();
                longer.push(parent);
                if self.nodes.get(parent).is_some_and(|p| p.direct) {
                    chains.push(longer.iter().skip(1).rev().map(|n| (*n).clone()).collect());
                }
                queue.push_back(longer);
            }
        }
        chains
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str) -> Node {
        (name.into(), "1.0.0".into())
    }

    #[test]
    fn finds_the_shortest_way_from_every_direct_dependency() {
        let mut graph = Graph::new("x", Manager::Npm);
        for (name, direct, dev) in [
            ("a", true, false),
            ("b", true, false),
            ("tool", true, true),
            ("m", false, false),
            ("deep", false, false),
        ] {
            graph.add(name, "1.0.0", direct, dev);
        }
        for (parent, child, peer) in [
            ("a", "m", false),
            ("m", "deep", false),
            ("b", "deep", false),
            ("a", "deep", true),
            ("tool", "deep", false),
            // Circles exist.
            ("deep", "m", false),
        ] {
            graph.link(node(parent), &node(child), peer);
        }
        assert_eq!(
            graph.chains(&node("deep")),
            [vec![node("b")], vec![node("a"), node("m")]]
        );
    }

    #[test]
    fn names_without_versions_are_resolved() {
        let mut graph = Graph::new("x", Manager::NuGet);
        graph.add("Parent", "1.0.0", true, false);
        graph.add("Child", "2.0.0", false, false);
        graph.link_by_name(node("Parent"), "child");
        graph.finish();
        let child = ("Child".into(), "2.0.0".into());
        assert_eq!(graph.chains(&child), [[node("Parent")]]);
    }
}
