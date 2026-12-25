//! Turns findings into the few things that have to be done about them.
//!
//! A vulnerable package is often not named by the project but pulled in by another
//! one, so "upgrade it" is no advice. For npm packages the registry says which
//! versions every package allows, which is enough to tell whether updating the lock
//! file will do, which direct dependency has to move, or that nobody upstream has
//! picked up the fix yet.

mod commands;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use futures::StreamExt;
use tokio::sync::{Mutex, OnceCell};

use crate::analysis::merge;
use crate::detect::graph::{Graph, Node};
use crate::event::plural;
use crate::http::Http;
use crate::model::{
    Action, ActionKind, Change, ComponentReport, EolStatus, Fixed, RepositoryReport,
    SecurityUpdate, Severity, with_version,
};
use crate::npm_range;
use crate::sources::Endpoints;
use crate::sources::osv::{self, Target};
use crate::sources::registry::{self, Manifest};
use crate::version::{Level, Version};

/// Deeper or wider searches do not lead to advice that anybody can follow.
const MAX_STEPS: usize = 300;

/// Lock files of the component's project that contain it, as indexes.
fn graphs_with<'a>(
    component: &'a ComponentReport,
    repositories: &'a [RepositoryReport],
) -> impl Iterator<Item = (usize, usize, &'a Graph, Node)> {
    let (registry, name) = component.source.split_once(':').unwrap_or_default();
    let node = (name.to_owned(), component.current.as_str().to_owned());
    repositories
        .iter()
        .enumerate()
        .filter(|(_, r)| component.project.as_ref() == Some(&r.project))
        .flat_map(|(index, r)| r.graphs.iter().enumerate().map(move |(g, x)| (index, g, x)))
        .filter(|(_, _, graph)| commands::registry(graph.manager).as_str() == registry)
        .filter(|(_, _, graph)| graph.nodes.contains_key(&node))
        .map(|(r, g, graph)| (r, g, graph, node.clone()))
        .collect::<Vec<_>>()
        .into_iter()
}

/// Fills in which direct dependencies lead to the indirect ones.
pub fn trace(components: &mut [ComponentReport], repositories: &[RepositoryReport]) {
    for component in components.iter_mut().filter(|c| c.indirect) {
        let mut chains = graphs_with(component, repositories)
            .flat_map(|(_, _, graph, node)| graph.chains(&node))
            .map(|chain| {
                let names = chain
                    .iter()
                    .map(|(name, version)| with_version(name, version));
                names.collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        chains.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        chains.dedup();
        component.pulled_in_by = chains;
    }
}

#[derive(Debug, Clone)]
enum Step {
    /// The project names the package and can ask for any of these versions.
    Upgrade { node: Node, options: Vec<Version> },
    /// Every parent allows the new version already.
    Refresh { node: Node, to: String },
    /// Probably like `Refresh`, but the registry could not tell.
    Try {
        node: Node,
        to: String,
        roots: Vec<String>,
    },
    /// No release of `holder` allows a fixed version.
    Force {
        node: Node,
        to: String,
        holder: Option<String>,
    },
}

impl Step {
    /// How much trouble it is, from a new lock file to forcing a version.
    fn cost(&self) -> u8 {
        let by_level = |from: &str, to: Option<Version>| match (Version::parse(from), to) {
            (Some(from), Some(to)) if is_breaking(&from, &to) => 2,
            _ => 1,
        };
        match self {
            Self::Refresh { .. } => 0,
            Self::Upgrade { node, options } => by_level(&node.1, options.first().cloned()),
            Self::Try { node, to, .. } => by_level(&node.1, Version::parse(to)),
            Self::Force { .. } => 3,
        }
    }
}

/// Before 1.0 a new minor version may break things as well.
fn is_breaking(from: &Version, to: &Version) -> bool {
    match Level::between(from, to) {
        Level::Major => true,
        Level::Minor => from.part(0) == 0,
        Level::Patch => false,
    }
}

/// How good an upgrade is, what it is, and what it takes.
type Choice<'a> = ((bool, i64, bool, i64), &'a SecurityUpdate, Vec<Step>);

/// What has to be done in one lock file, or in no lock file, for one component.
struct Proposal {
    place: Option<(usize, usize)>,
    component: usize,
    steps: Vec<Step>,
    fixes: Vec<Fixed>,
    exploited: bool,
    notes: Vec<String>,
}

type Manifests = Option<Arc<Vec<Manifest>>>;

pub struct Planner<'a> {
    http: &'a Http,
    endpoints: &'a Endpoints,
    concurrency: usize,
    /// Asked once per package; nothing if the registry does not answer.
    manifests: Mutex<HashMap<String, Arc<OnceCell<Manifests>>>>,
    /// Never asked about.
    private: HashSet<String>,
}

impl<'a> Planner<'a> {
    pub fn new(
        http: &'a Http,
        endpoints: &'a Endpoints,
        concurrency: usize,
        repositories: &[RepositoryReport],
    ) -> Self {
        Self {
            http,
            endpoints,
            concurrency,
            manifests: Mutex::new(HashMap::new()),
            private: repositories
                .iter()
                .flat_map(|r| &r.graphs)
                .flat_map(|g| g.private.iter().cloned())
                .collect(),
        }
    }

    pub async fn plan(
        &self,
        components: &[ComponentReport],
        repositories: &[RepositoryReport],
    ) -> Vec<Action> {
        let mut jobs = Vec::new();
        for (index, component) in components.iter().enumerate() {
            if component.security_updates.is_empty() {
                continue;
            }
            let mut places = graphs_with(component, repositories)
                .map(|(r, g, graph, node)| (index, Some((r, g, graph, node))))
                .collect::<Vec<_>>();
            if places.is_empty() {
                places.push((index, None));
            }
            jobs.extend(places);
        }
        let proposals = futures::stream::iter(jobs)
            .map(|(index, place)| async move {
                let component = &components[index];
                let (place, graph) = match place {
                    Some((r, g, graph, node)) => (Some((r, g)), Some((graph, node))),
                    None => (None, None),
                };
                let (update, steps) = self.best(component, graph).await?;
                Some(proposal(index, component, place, update, steps))
            })
            .buffered(self.concurrency)
            .filter_map(|proposal| async { proposal })
            .collect::<Vec<_>>()
            .await;

        let mut actions = Vec::new();
        let mut by_lock_file: BTreeMap<(usize, usize), Vec<Proposal>> = BTreeMap::new();
        for proposal in proposals {
            match proposal.place {
                Some(place) => by_lock_file.entry(place).or_default().push(proposal),
                None => actions.push(by_hand(&components[proposal.component], proposal)),
            }
        }
        for ((r, g), proposals) in by_lock_file {
            let repository = &repositories[r];
            let graph = &repository.graphs[g];
            for mut action in self.merge(graph, components, proposals).await {
                action.project = Some(repository.project.clone());
                self.check_targets(graph, &mut action).await;
                actions.push(action);
            }
        }
        actions.extend(components.iter().filter_map(end_of_life));
        for action in &mut actions {
            action
                .fixes
                .sort_by_key(|f| (f.less_urgent.is_some(), Reverse(f.severity), f.clone()));
            action.fixes.dedup();
            if let Some(text) = action.less_urgent() {
                action.notes.insert(0, text);
            }
        }
        actions.sort_by(|a, b| {
            let undecided = |action: &Action| action.kind == ActionKind::Override;
            b.urgency()
                .cmp(&a.urgency())
                .then_with(|| b.known_exploited.cmp(&a.known_exploited))
                .then_with(|| b.severity().cmp(&a.severity()))
                .then_with(|| undecided(a).cmp(&undecided(b)))
                .then_with(|| b.fixes.len().cmp(&a.fixes.len()))
                .then_with(|| a.level.cmp(&b.level))
        });
        actions
    }

    /// The upgrade that fixes everything serious, and then preferably one that does
    /// not break anything.
    async fn best<'c>(
        &self,
        component: &'c ComponentReport,
        place: Option<(&Graph, Node)>,
    ) -> Option<(&'c SecurityUpdate, Vec<Step>)> {
        let published = component.security_updates.iter().any(|u| u.published);
        let mut best: Option<Choice<'c>> = None;
        for update in &component.security_updates {
            if published && !update.published {
                continue;
            }
            let steps = match &place {
                Some((graph, node)) => self.steps(component, graph, node, update).await,
                None => vec![Step::Upgrade {
                    node: (component.name.clone(), component.current.to_string()),
                    options: vec![update.version.clone()],
                }],
            };
            let cost = steps.iter().map(Step::cost).max().unwrap_or(0);
            let serious = component
                .vulnerabilities
                .iter()
                .filter(|v| v.severity >= Severity::High && update.fixes.contains(&v.id))
                .count();
            // What an upgrade brings counts against it.
            let new = &update.introduces;
            let new_serious = new.iter().filter(|v| v.severity >= Severity::High).count();
            let balance = |fixed: usize, new: usize| fixed as i64 - new as i64;
            let rank = (
                cost < 3,
                balance(serious, new_serious),
                cost < 2,
                balance(update.fixes.len(), new.len()),
            );
            if best.as_ref().is_none_or(|(known, ..)| rank > *known) {
                best = Some((rank, update, steps));
            }
        }
        best.map(|(_, update, steps)| (update, steps))
    }

    async fn steps(
        &self,
        component: &ComponentReport,
        graph: &Graph,
        node: &Node,
        update: &SecurityUpdate,
    ) -> Vec<Step> {
        let to = update.version.as_str().to_owned();
        if graph.manager.is_javascript() {
            let wanted = component
                .vulnerabilities
                .iter()
                .filter(|v| update.fixes.contains(&v.id))
                .collect::<Vec<_>>();
            let safe = |version: &Version| {
                *version >= update.version
                    && !wanted
                        .iter()
                        .any(|v| v.ranges.iter().any(|r| r.contains(version)))
            };
            if let Some(manifests) = self.manifests(&node.0).await {
                let safe = versions(&manifests, safe);
                if !safe.is_empty() {
                    return self.search(graph, node, safe).await;
                }
            }
        }
        let mut steps = Vec::new();
        if graph.nodes.get(node).is_some_and(|d| d.direct) {
            steps.push(Step::Upgrade {
                node: node.clone(),
                options: vec![update.version.clone()],
            });
        } else {
            steps.push(Step::Try {
                node: node.clone(),
                to,
                roots: roots(graph, node),
            });
        }
        steps
    }

    /// Walks from a package towards the direct dependencies until everybody on the
    /// way allows one of the `safe` versions.
    async fn search(&self, graph: &Graph, start: &Node, safe: Vec<Version>) -> Vec<Step> {
        let text = |v: Option<&Version>| v.map(|v| v.as_str().to_owned()).unwrap_or_default();
        let fixed = text(safe.first());
        let mut steps = Vec::new();
        let mut seen = HashSet::from([start.clone()]);
        let mut queue = VecDeque::from([(start.clone(), safe)]);
        let mut budget = MAX_STEPS;
        while let Some((node, safe)) = queue.pop_front() {
            let (name, current) = &node;
            let target = text(safe.first());
            let parents = graph.parents(&node);
            if graph.nodes.get(&node).is_some_and(|d| d.direct) {
                steps.push(Step::Upgrade {
                    node: node.clone(),
                    options: safe.clone(),
                });
            } else if parents.is_empty() {
                steps.push(Step::Try {
                    node: node.clone(),
                    to: target.clone(),
                    roots: Vec::new(),
                });
            }
            let available = self.manifests(name).await;
            // What the package manager would install for a range.
            let newest = |range: &str| {
                let allowed = |v: &Version| npm_range::allows(range, v) == Some(true);
                versions(available.as_deref().map_or(&[], |v| v), allowed).pop()
            };
            let is_safe = |range: &str| newest(range).is_some_and(|v| safe.contains(&v));
            for parent in parents {
                budget = budget.saturating_sub(1);
                let forced = graph
                    .overrides
                    .iter()
                    .find(|o| o.name == *name && o.parent.as_ref().is_none_or(|p| *p == parent.0));
                let releases = self.manifests(&parent.0).await;
                let releases = releases.as_deref().map_or(&[][..], |v| v);
                let asks = match forced {
                    Some(rule) => Some(rule.range.clone()),
                    None => releases
                        .iter()
                        .find(|m| m.version.as_str() == parent.1)
                        .and_then(|m| m.needs.get(name).cloned()),
                };
                let Some(range) = asks else {
                    steps.push(Step::Try {
                        node: node.clone(),
                        to: target.clone(),
                        roots: roots(graph, &node),
                    });
                    continue;
                };
                if is_safe(&range) {
                    let to = newest(&range).map_or(target.clone(), |v| v.as_str().to_owned());
                    steps.push(Step::Refresh {
                        node: node.clone(),
                        to,
                    });
                    continue;
                }
                // Forcing the vulnerable package itself disturbs the least.
                let force = |holder| Step::Force {
                    node: start.clone(),
                    to: fixed.clone(),
                    holder,
                };
                if forced.is_some() {
                    steps.push(force(None));
                    continue;
                }
                let installed = Version::parse(&parent.1);
                let newer = releases
                    .iter()
                    .filter(|m| m.recommended)
                    .filter(|m| installed.as_ref().is_some_and(|v| m.version > *v))
                    .filter(|m| m.needs.get(name).is_none_or(|range| is_safe(range)))
                    .collect::<Vec<_>>();
                let mut options = newer.iter().map(|m| m.version.clone()).collect::<Vec<_>>();
                options.sort();
                let Some(first) = options.first() else {
                    steps.push(force(Some(with_version(&parent.0, &parent.1))));
                    continue;
                };
                // The old version may still be allowed, and lock files are sticky.
                let sticks = newer
                    .iter()
                    .find(|m| m.version == *first)
                    .and_then(|m| m.needs.get(name))
                    .zip(Version::parse(current))
                    .is_some_and(|(range, v)| npm_range::allows(range, &v) == Some(true));
                if sticks {
                    steps.push(Step::Refresh {
                        node: node.clone(),
                        to: target.clone(),
                    });
                }
                if budget > 0 && seen.insert(parent.clone()) {
                    queue.push_back((parent.clone(), options));
                }
            }
        }
        steps
    }

    /// Says when a version that is recommended has vulnerabilities of its own. The
    /// package to move is often not the vulnerable one, so nobody looked at it yet.
    async fn check_targets(&self, graph: &Graph, action: &mut Action) {
        let registry = commands::registry(graph.manager).as_str();
        let changes = action
            .changes
            .iter()
            .filter(|c| !self.private.contains(&c.name));
        let checked = futures::stream::iter(changes)
            .map(|change| async move {
                let found = self.new_in(registry, change).await;
                (with_version(&change.name, &change.to), found)
            })
            .buffered(self.concurrency)
            .collect::<Vec<_>>()
            .await;
        let mut failed = Vec::new();
        for (name, found) in checked {
            match found {
                Some(found) => action.new_vulnerabilities.extend(found),
                None => failed.push(name),
            }
        }
        warn_about(action, &failed);
    }

    /// Nothing if OSV could not be asked.
    async fn new_in(&self, registry: &str, change: &Change) -> Option<Vec<Fixed>> {
        let package = format!("{registry}:{}", change.name).parse().ok()?;
        let target = Target::Package(&package);
        let ask = async |version: &str| {
            let version = Version::parse(version)?;
            let found = osv::query(self.http, self.endpoints, target, &version).await;
            found.ok()
        };
        let found = ask(&change.to).await?;
        if found.is_empty() {
            return Some(Vec::new());
        }
        let known = ask(&change.from).await?;
        let found = merge(found).into_iter().filter(|v| !v.is_one_of(&known));
        let fixed = found.map(|v| Fixed {
            component: change.name.clone(),
            id: v.id,
            severity: v.severity,
            less_urgent: None,
        });
        Some(fixed.collect())
    }

    async fn manifests(&self, name: &str) -> Manifests {
        if self.private.contains(name) {
            return None;
        }
        let cell = {
            let mut known = self.manifests.lock().await;
            Arc::clone(known.entry(name.to_owned()).or_default())
        };
        cell.get_or_init(|| async {
            match registry::npm_manifests(self.http, self.endpoints, name).await {
                Ok(found) => Some(Arc::new(found)),
                Err(error) => {
                    tracing::debug!(package = name, %error, "no manifests");
                    None
                }
            }
        })
        .await
        .clone()
    }

    /// Combines the proposals for one lock file into as few actions as possible.
    async fn merge(
        &self,
        graph: &Graph,
        components: &[ComponentReport],
        proposals: Vec<Proposal>,
    ) -> Vec<Action> {
        let mut upgrades: Vec<Upgrade> = Vec::new();
        let mut refresh = Draft::default();
        let mut force = Draft::default();
        let mut held: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for proposal in &proposals {
            let mut places = BTreeSet::new();
            for step in &proposal.steps {
                match step {
                    Step::Upgrade { node, options } => {
                        let family = family(node);
                        let position = upgrades.iter().position(|u| u.family == family);
                        let position = position.unwrap_or_else(|| {
                            upgrades.push(Upgrade {
                                family,
                                options: BTreeMap::new(),
                                draft: Draft::default(),
                            });
                            upgrades.len() - 1
                        });
                        let upgrade = &mut upgrades[position];
                        let known = upgrade.options.entry(node.clone());
                        let known = known.or_insert_with(|| options.clone());
                        let both = known.iter().filter(|v| options.contains(v)).cloned();
                        let both = both.collect::<Vec<_>>();
                        if both.is_empty() {
                            let lowest = known.first().max(options.first()).cloned();
                            *known = lowest.into_iter().collect();
                        } else {
                            *known = both;
                        }
                        upgrade.draft.cover(proposal);
                        places.insert(position + 2);
                    }
                    Step::Refresh { node, to } => {
                        refresh.change(node, to);
                        refresh.cover(proposal);
                        places.insert(0);
                    }
                    Step::Try { node, to, roots } => {
                        refresh.change(node, to);
                        refresh.cover(proposal);
                        places.insert(0);
                        if !roots.is_empty() {
                            refresh.notes.insert(format!(
                                "If {} stays at {}, upgrade what pulls it in: {}",
                                node.0,
                                node.1,
                                shorten(roots)
                            ));
                        }
                    }
                    Step::Force { node, to, holder } => {
                        force.change(node, to);
                        force.cover(proposal);
                        places.insert(1);
                        let name = format!("{} {}", node.0, node.1);
                        held.entry(name).or_default().insert(match holder {
                            Some(holder) => holder.clone(),
                            None => "an override in your package.json".to_owned(),
                        });
                    }
                }
            }
            if places.len() > 1 {
                let name = &components[proposal.component].name;
                for place in places {
                    let draft = match place {
                        0 => &mut refresh,
                        1 => &mut force,
                        other => &mut upgrades[other - 2].draft,
                    };
                    draft.partly.insert(name.clone());
                }
            }
        }

        let mut actions = Vec::new();
        for upgrade in upgrades {
            actions.push(self.upgrade(graph, upgrade).await);
        }
        if !refresh.changes.is_empty() {
            let count = refresh.changes.len();
            let title = match refresh.changes.first() {
                Some(change) if count == 1 => {
                    format!("Update {} {} → {}", change.name, change.from, change.to)
                }
                _ => format!("Update {}", name_first(&refresh.changes)),
            };
            let command = commands::refresh(graph.manager, &refresh.changes);
            refresh.notes.extend(commands::refresh_note(graph.manager));
            actions.push(refresh.action(ActionKind::Refresh, title, graph, command));
        }
        if !force.changes.is_empty() {
            for (name, holders) in held {
                let holders = holders.into_iter().collect::<Vec<_>>();
                let note = format!("{name} is held back by {}", shorten(&holders));
                force.notes.insert(note);
            }
            let breaking = force.changes.iter().any(|c| {
                let versions = Version::parse(&c.from).zip(Version::parse(&c.to));
                versions.is_some_and(|(from, to)| is_breaking(&from, &to))
            });
            let mut advice =
                "Wait for new releases of those, replace them, or force the version".to_owned();
            if breaking {
                advice += "; test well, as that can break them";
            }
            let lines = commands::overrides(graph.manager, &force.changes);
            force.advice = std::iter::once(advice).chain(lines).collect();
            let title = match force.changes.as_slice() {
                [only] => format!("Decide about {} {}", only.name, only.from),
                all => format!(
                    "Decide about {} packages without a compatible fix",
                    all.len()
                ),
            };
            actions.push(force.action(ActionKind::Override, title, graph, None));
        }
        actions
    }

    async fn upgrade(&self, graph: &Graph, upgrade: Upgrade) -> Action {
        let Upgrade {
            family: key,
            options,
            mut draft,
        } = upgrade;
        // Packages that are released together have to move together.
        let target = options.values().filter_map(|o| o.first()).max().cloned();
        let target = target.map(|v| v.as_str().to_owned()).unwrap_or_default();
        let mut alias = false;
        let mut workspaces = BTreeSet::new();
        for (node, details) in graph.nodes.iter().filter(|(_, d)| d.direct) {
            let chosen = options.contains_key(node);
            if !chosen && (key.0 != family(node).0 || key.1 != node.1) {
                continue;
            }
            if options.len() > 1 || !chosen {
                let releases = self.manifests(&node.0).await;
                let exists =
                    releases.is_some_and(|all| all.iter().any(|m| m.version.as_str() == target));
                if !exists && !chosen {
                    continue;
                }
            }
            alias |= details.alias;
            workspaces.extend(details.workspaces.iter().cloned());
            draft.change(node, &target);
        }
        // What the advice is about comes first.
        draft.changes.sort_by_key(|c| {
            let node = (c.name.clone(), c.from.clone());
            (!options.contains_key(&node), c.name.clone())
        });
        let title = match draft.changes.as_slice() {
            [only] => format!("Upgrade {} {} → {}", only.name, only.from, only.to),
            [first, rest @ ..] => format!(
                "Upgrade {} {} → {} with {}",
                first.name,
                first.from,
                first.to,
                plural(rest.len(), "related package", "related packages")
            ),
            [] => String::new(),
        };
        draft.notes.extend(commands::upgrade_note(graph.manager));
        let found = (!alias).then(|| commands::upgrade(graph.manager, &draft.changes, &workspaces));
        let (command, workspace) = found.unwrap_or_default();
        let mut action = draft.action(ActionKind::Upgrade, title, graph, command);
        if !workspace.is_empty() {
            action.directory = match action.directory.as_str() {
                "" => workspace,
                directory => format!("{directory}/{workspace}"),
            };
        }
        action
    }
}

/// Puts the warning first, where messages look for the most important note.
fn warn_about(action: &mut Action, unchecked: &[String]) {
    action
        .new_vulnerabilities
        .sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.cmp(b)));
    action.new_vulnerabilities.dedup();
    if !unchecked.is_empty() {
        let note = format!(
            "Could not check {} for new vulnerabilities",
            shorten(unchecked)
        );
        action.notes.insert(0, note);
    }
    if !action.new_vulnerabilities.is_empty() {
        let names = action
            .new_vulnerabilities
            .iter()
            .map(|v| format!("{} in {} ({})", v.id, v.component, v.severity.as_str()))
            .collect::<Vec<_>>();
        let note = format!("Brings new vulnerabilities: {}", shorten(&names));
        action.notes.insert(0, note);
    }
}

fn versions(manifests: &[Manifest], test: impl Fn(&Version) -> bool) -> Vec<Version> {
    let recommended = manifests.iter().filter(|m| m.recommended);
    let versions = recommended.map(|m| &m.version).filter(|v| test(v));
    let mut versions = versions.cloned().collect::<Vec<_>>();
    versions.sort();
    versions
}

fn roots(graph: &Graph, node: &Node) -> Vec<String> {
    let chains = graph.chains(node);
    let roots = chains.iter().filter_map(|chain| chain.first());
    roots
        .map(|(name, _)| name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `engine.io, ws and 6 more indirect packages`: the most urgent ones come first.
fn name_first(changes: &[Change]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for change in changes {
        if names.len() < 2 && !names.contains(&change.name.as_str()) {
            names.push(&change.name);
        }
    }
    let hidden = changes.iter().filter(|c| !names.contains(&c.name.as_str()));
    match (names.as_slice(), hidden.count()) {
        ([a, b], 0) => format!("{a} and {b}"),
        ([a, b], more) => {
            let more = plural(more, "more indirect package", "more indirect packages");
            format!("{a}, {b} and {more}")
        }
        _ => format!("{} indirect packages", changes.len()),
    }
}

pub fn shorten(names: &[String]) -> String {
    let shown = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    match names.len().saturating_sub(3) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// `@nx` and the version for `nx` and `@nx/js`, which are released together.
fn family(node: &Node) -> Node {
    let scope = match node.0.split_once('/') {
        // Type definitions follow the packages that they describe.
        Some(("@types", _)) => node.0.clone(),
        Some((scope, _)) if scope.starts_with('@') => scope.to_owned(),
        _ => format!("@{}", node.0),
    };
    (scope, node.1.clone())
}

struct Upgrade {
    family: Node,
    options: BTreeMap<Node, Vec<Version>>,
    draft: Draft,
}

/// An action that still grows.
#[derive(Default)]
struct Draft {
    changes: Vec<Change>,
    fixes: Vec<Fixed>,
    exploited: bool,
    notes: BTreeSet<String>,
    /// Goes after the notes, in this order.
    advice: Vec<String>,
    /// Components that also need another action.
    partly: BTreeSet<String>,
}

impl Draft {
    fn cover(&mut self, proposal: &Proposal) {
        self.fixes.extend(proposal.fixes.iter().cloned());
        self.exploited |= proposal.exploited;
        self.notes.extend(proposal.notes.iter().cloned());
    }

    fn change(&mut self, node: &Node, to: &str) {
        let known = self
            .changes
            .iter_mut()
            .find(|c| (&c.name, &c.from) == (&node.0, &node.1));
        match known {
            Some(change) => {
                if Version::parse(to) > Version::parse(&change.to) {
                    to.clone_into(&mut change.to);
                }
            }
            None => self.changes.push(Change {
                name: node.0.clone(),
                from: node.1.clone(),
                to: to.to_owned(),
            }),
        }
    }

    fn action(
        self,
        kind: ActionKind,
        title: String,
        graph: &Graph,
        command: Option<String>,
    ) -> Action {
        let partly = self.partly.into_iter().collect::<Vec<_>>();
        let partly =
            (!partly.is_empty()).then(|| format!("Only part of the fix for {}", shorten(&partly)));
        Action {
            kind,
            project: None,
            title,
            level: level(&self.changes),
            changes: self.changes,
            files: vec![graph.file.clone()],
            directory: graph
                .file
                .rsplit_once('/')
                .map_or("", |(d, _)| d)
                .to_owned(),
            command,
            fixes: self.fixes,
            new_vulnerabilities: Vec::new(),
            known_exploited: self.exploited,
            notes: partly
                .into_iter()
                .chain(self.notes)
                .chain(self.advice)
                .collect(),
        }
    }
}

fn level(changes: &[Change]) -> Level {
    let levels = changes.iter().filter_map(|c| {
        Some(Level::between(
            &Version::parse(&c.from)?,
            &Version::parse(&c.to)?,
        ))
    });
    levels.max().unwrap_or(Level::Patch)
}

fn proposal(
    index: usize,
    component: &ComponentReport,
    place: Option<(usize, usize)>,
    update: &SecurityUpdate,
    steps: Vec<Step>,
) -> Proposal {
    let mut notes = Vec::new();
    let further = component
        .security_updates
        .iter()
        .filter(|u| u.published && u.fixes.len() > update.fixes.len())
        .max_by_key(|u| u.fixes.len());
    if let Some(further) = further {
        let more = further.fixes.len() - update.fixes.len();
        notes.push(format!(
            "{} {} for {more} more in {} {}",
            further.version,
            if further.level == Level::Major {
                "(major) is needed"
            } else {
                "is needed"
            },
            component.name,
            component.current
        ));
    }
    let smaller = component
        .security_updates
        .iter()
        .filter(|u| u.published && u.level < update.level)
        .filter(|u| u.fixes.len() < update.fixes.len())
        .max_by_key(|u| u.fixes.len());
    if let Some(smaller) = smaller {
        notes.push(format!(
            "{} ({}) is a smaller step for {}, but fixes only {} of {}",
            smaller.version,
            smaller.level.as_str(),
            component.name,
            smaller.fixes.len(),
            update.fixes.len()
        ));
    }
    let fixed = component
        .vulnerabilities
        .iter()
        .filter(|v| update.fixes.contains(&v.id));
    Proposal {
        place,
        component: index,
        steps,
        exploited: fixed.clone().any(|v| v.known_exploited),
        fixes: fixed
            .map(|v| Fixed {
                component: component.name.clone(),
                id: v.id.clone(),
                severity: v.severity,
                less_urgent: v.less_urgent,
            })
            .collect(),
        notes,
    }
}

/// Images, runtimes, manifests without a lock file and software from `stack`.
fn by_hand(component: &ComponentReport, proposal: Proposal) -> Action {
    let to = match proposal.steps.first() {
        Some(Step::Upgrade { options, .. }) => options.first().cloned(),
        _ => None,
    };
    let to = to.unwrap_or_else(|| component.current.clone());
    let mut notes = proposal.notes;
    if component.security_updates.iter().all(|u| !u.published) {
        notes.push(format!(
            "{to} is not published where Ronda looked; see the advisory"
        ));
    }
    if let Some(eol) = component
        .eol
        .as_ref()
        .filter(|e| e.status == EolStatus::EndOfLife)
    {
        let date = eol.date.map_or(String::new(), |d| format!(" on {d}"));
        notes.push(format!("Support for {} ended{date}", eol.cycle));
    }
    let chosen = component.security_updates.iter().find(|u| u.version == to);
    let mut action = Action {
        kind: ActionKind::Upgrade,
        project: component.project.clone(),
        title: format!("Upgrade {} {} → {to}", component.name, component.current),
        changes: vec![Change {
            name: component.name.clone(),
            from: component.current.to_string(),
            to: to.to_string(),
        }],
        level: Level::between(&component.current, &to),
        files: component.files.clone(),
        directory: String::new(),
        command: None,
        fixes: proposal.fixes,
        new_vulnerabilities: chosen.map_or(Vec::new(), |update| {
            let found = update.introduces.iter().map(|v| Fixed {
                component: component.name.clone(),
                id: v.id.clone(),
                severity: v.severity,
                less_urgent: None,
            });
            found.collect()
        }),
        known_exploited: proposal.exploited,
        notes,
    };
    let unchecked = chosen.is_some_and(|update| update.unchecked);
    let unchecked = unchecked.then(|| format!("{} {to}", component.name));
    warn_about(&mut action, unchecked.as_slice());
    action
}

/// Software without support needs a plan even before something is found in it.
fn end_of_life(component: &ComponentReport) -> Option<Action> {
    let eol = component.eol.as_ref()?;
    if eol.status != EolStatus::EndOfLife || !component.security_updates.is_empty() {
        return None;
    }
    let newest = component.updates.iter().map(|u| &u.version).max();
    let to = newest
        .or(component.latest.as_ref())
        .filter(|v| **v > component.current);
    let date = eol.date.map_or(String::new(), |d| format!(" on {d}"));
    Some(Action {
        kind: ActionKind::Replace,
        project: component.project.clone(),
        title: format!(
            "Move {} {} to a supported version",
            component.name, component.current
        ),
        changes: to
            .map(|to| Change {
                name: component.name.clone(),
                from: component.current.to_string(),
                to: to.to_string(),
            })
            .into_iter()
            .collect(),
        level: to.map_or(Level::Major, |to| Level::between(&component.current, to)),
        files: component.files.clone(),
        directory: String::new(),
        command: None,
        fixes: Vec::new(),
        new_vulnerabilities: Vec::new(),
        known_exploited: false,
        notes: vec![format!("Support for {} ended{date}", eol.cycle)],
    })
}
