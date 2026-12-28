// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lock-graph roots, edges, scope, and shortest dependency paths (W6-1).

use std::collections::{HashMap, HashSet, VecDeque};

use vlz_db::{NUGET_ECOSYSTEM, PYPI_ECOSYSTEM, Package};

/// Maximum shortest paths retained per package (NFR-024).
pub const MAX_DEPENDENCY_PATHS: usize = 8;

/// CycloneDX `bom-ref` / `dependencies.ref` for the scan subject (W6-2).
pub const VLZ_SBOM_SUBJECT_BOM_REF: &str = "vlz:subject";

/// SPDX 3.0 subject package id for the scan subject (W6-2).
pub const VLZ_SBOM_SUBJECT_SPDX_ID: &str = "urn:spdx.dev:pkg-vlz-subject";

/// CycloneDX property and SPDX comment name for recovered scope (W6-2).
pub const VLZ_SCOPE_PROPERTY: &str = "vlz:scope";

/// SPDX comment prefix for `vlz:scope=<token>` (W6-2).
pub const VLZ_SCOPE_COMMENT_PREFIX: &str = "vlz:scope=";

/// Finding / package scope derived from lock-graph roots (W6-1).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default,
)]
pub enum DependencyScope {
    /// Reachable from a production root.
    Production,
    /// Reachable only from optional / provided roots.
    Optional,
    /// Reachable only from development, test, or build roots.
    Development,
    /// Graph data is missing or the package is unreachable from known roots.
    #[default]
    Unknown,
}

impl DependencyScope {
    /// Stable report token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Optional => "optional",
            Self::Development => "development",
            Self::Unknown => "unknown",
        }
    }

    /// Production wins over optional, then development, then unknown.
    pub fn merge(self, other: Self) -> Self {
        match (self.rank(), other.rank()) {
            (a, b) if a <= b => self,
            _ => other,
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Production => 0,
            Self::Optional => 1,
            Self::Development => 2,
            Self::Unknown => 3,
        }
    }

    /// True when `--scope-gate production` still counts this finding.
    pub fn counts_toward_production_gate(self) -> bool {
        !matches!(self, Self::Development)
    }
}

/// Direct dependency root with declared scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphRoot {
    /// Resolved or declared package identity.
    pub package: Package,
    /// Root scope from the manifest or lock.
    pub scope: DependencyScope,
}

/// Directed parent -> child lock edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyEdge {
    /// Parent package.
    pub from: Package,
    /// Child package.
    pub to: Package,
}

/// One hop on a reported dependency path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathHop {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Ecosystem when known.
    pub ecosystem: Option<String>,
}

impl PathHop {
    /// Build a hop from a resolved package.
    pub fn from_package(pkg: &Package) -> Self {
        Self {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            ecosystem: pkg.ecosystem.clone(),
        }
    }
}

/// Computed scope and capped shortest paths for one package.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageGraphView {
    /// Merged scope; `Unknown` is omitted from reports.
    pub scope: DependencyScope,
    /// Shortest paths from a direct root; empty means omit from reports.
    pub dependency_paths: Vec<Vec<PathHop>>,
}

impl PackageGraphView {
    /// Union paths and merge scope across manifests for one package.
    pub fn merge_from(&mut self, other: &PackageGraphView) {
        self.scope = self.scope.merge(other.scope);
        self.dependency_paths
            .extend(other.dependency_paths.iter().cloned());
        self.dependency_paths.sort_by(|a, b| {
            a.len()
                .cmp(&b.len())
                .then_with(|| path_sort_key(a).cmp(&path_sort_key(b)))
        });
        self.dependency_paths.dedup();
        self.dependency_paths.truncate(MAX_DEPENDENCY_PATHS);
    }
}

/// Graph retained after parse / resolve (W6-1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedGraph {
    /// Direct roots.
    pub roots: Vec<GraphRoot>,
    /// Parent -> child edges.
    pub edges: Vec<DependencyEdge>,
    /// Non-fatal edge extraction warnings.
    pub warnings: Vec<String>,
    /// Lock-declared scopes that must not invent dependency paths (W6-1).
    pub scope_hints: Vec<GraphRoot>,
}

impl ResolvedGraph {
    /// Merge another graph into this one.
    pub fn merge_from(&mut self, other: &ResolvedGraph) {
        self.roots.extend(other.roots.iter().cloned());
        self.edges.extend(other.edges.iter().cloned());
        self.warnings.extend(other.warnings.iter().cloned());
        self.scope_hints.extend(other.scope_hints.iter().cloned());
    }

    /// Classify `package` using retained roots, edges, and lock scope hints.
    pub fn view_for(&self, package: &Package) -> PackageGraphView {
        let mut view = classify_package(package, &self.roots, &self.edges);
        for hint in &self.scope_hints {
            if packages_equivalent(&hint.package, package) {
                view.scope = view.scope.merge(hint.scope);
            }
        }
        view
    }

    /// Scope for `package` without enumerating dependency paths (W6-2).
    pub fn scope_for(&self, package: &Package) -> DependencyScope {
        let mut scope = classify_scope(package, &self.roots, &self.edges);
        for hint in &self.scope_hints {
            if packages_equivalent(&hint.package, package) {
                scope = scope.merge(hint.scope);
            }
        }
        scope
    }
}

type PackageKey = (Option<String>, String, String);
type PathSearchState = (Package, Vec<PathHop>, HashSet<PackageKey>);

fn pkg_key(pkg: &Package) -> PackageKey {
    (
        pkg.ecosystem.clone(),
        graph_name_key(pkg),
        pkg.version.clone(),
    )
}

/// PEP 503 normalized project name: lowercase and collapse `-_.` runs to `-`.
fn normalize_pypi_name(name: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.extend(ch.to_lowercase());
            prev_sep = false;
        }
    }
    out
}

fn graph_name_key(pkg: &Package) -> String {
    match pkg.ecosystem.as_deref() {
        Some(eco) if eco.eq_ignore_ascii_case(PYPI_ECOSYSTEM) => {
            normalize_pypi_name(&pkg.name)
        }
        Some(eco) if eco.eq_ignore_ascii_case(NUGET_ECOSYSTEM) => {
            pkg.name.to_ascii_lowercase()
        }
        _ => pkg.name.clone(),
    }
}

fn graph_names_match(left: &Package, right: &Package) -> bool {
    left.ecosystem == right.ecosystem
        && graph_name_key(left) == graph_name_key(right)
}

/// True when two package identities refer to the same resolved pin.
pub fn packages_equivalent(left: &Package, right: &Package) -> bool {
    left.version == right.version && graph_names_match(left, right)
}

fn hop_sort_key(hop: &PathHop) -> (&str, &str, Option<&str>) {
    (
        hop.name.as_str(),
        hop.version.as_str(),
        hop.ecosystem.as_deref(),
    )
}

fn path_sort_key(path: &[PathHop]) -> Vec<(&str, &str, Option<&str>)> {
    path.iter().map(hop_sort_key).collect()
}

/// Compute scope and shortest paths for `package`.
pub fn classify_package(
    package: &Package,
    roots: &[GraphRoot],
    edges: &[DependencyEdge],
) -> PackageGraphView {
    if roots.is_empty() && edges.is_empty() {
        return PackageGraphView::default();
    }

    let adj = adjacency(edges);

    let target = pkg_key(package);
    let mut scope = DependencyScope::Unknown;
    let mut paths: Vec<Vec<PathHop>> = Vec::new();

    for root in roots {
        if let Some(found) = shortest_paths(&root.package, &target, &adj)
            && !found.is_empty()
        {
            scope = scope.merge(root.scope);
            paths.extend(found);
        }
    }

    paths.sort_by(|a, b| {
        a.len()
            .cmp(&b.len())
            .then_with(|| path_sort_key(a).cmp(&path_sort_key(b)))
    });
    paths.dedup();
    paths.truncate(MAX_DEPENDENCY_PATHS);

    PackageGraphView {
        scope,
        dependency_paths: paths,
    }
}

fn adjacency(edges: &[DependencyEdge]) -> HashMap<PackageKey, Vec<Package>> {
    let mut adj: HashMap<PackageKey, Vec<Package>> = HashMap::new();
    for edge in edges {
        adj.entry(pkg_key(&edge.from))
            .or_default()
            .push(edge.to.clone());
    }
    for children in adj.values_mut() {
        children.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then(a.version.cmp(&b.version))
                .then(a.ecosystem.cmp(&b.ecosystem))
        });
        children.dedup();
    }
    adj
}

fn classify_scope(
    package: &Package,
    roots: &[GraphRoot],
    edges: &[DependencyEdge],
) -> DependencyScope {
    if roots.is_empty() && edges.is_empty() {
        return DependencyScope::Unknown;
    }
    let adj = adjacency(edges);
    let target = pkg_key(package);
    let mut scope = DependencyScope::Unknown;
    for root in roots {
        if reachable(&root.package, &target, &adj) {
            scope = scope.merge(root.scope);
        }
    }
    scope
}

fn reachable(
    start: &Package,
    target: &PackageKey,
    adj: &HashMap<PackageKey, Vec<Package>>,
) -> bool {
    let start_key = pkg_key(start);
    if &start_key == target {
        return true;
    }
    let mut seen = HashSet::new();
    seen.insert(start_key.clone());
    let mut queue = VecDeque::new();
    queue.push_back(start_key);
    while let Some(node) = queue.pop_front() {
        let Some(children) = adj.get(&node) else {
            continue;
        };
        for child in children {
            let child_key = pkg_key(child);
            if &child_key == target {
                return true;
            }
            if seen.insert(child_key.clone()) {
                queue.push_back(child_key);
            }
        }
    }
    false
}

fn shortest_paths(
    start: &Package,
    target: &PackageKey,
    adj: &HashMap<PackageKey, Vec<Package>>,
) -> Option<Vec<Vec<PathHop>>> {
    let start_key = pkg_key(start);
    if &start_key == target {
        return Some(vec![vec![PathHop::from_package(start)]]);
    }

    let mut best_len: Option<usize> = None;
    let mut found: Vec<Vec<PathHop>> = Vec::new();
    let mut queue: VecDeque<PathSearchState> = VecDeque::new();
    let mut start_seen = HashSet::new();
    start_seen.insert(start_key.clone());
    queue.push_back((
        start.clone(),
        vec![PathHop::from_package(start)],
        start_seen,
    ));

    while let Some((node, path, seen)) = queue.pop_front() {
        if let Some(limit) = best_len
            && path.len() >= limit
        {
            continue;
        }
        let Some(children) = adj.get(&pkg_key(&node)) else {
            continue;
        };
        for child in children {
            let child_key = pkg_key(child);
            if seen.contains(&child_key) {
                continue;
            }
            let mut next_path = path.clone();
            next_path.push(PathHop::from_package(child));
            if &child_key == target {
                match best_len {
                    None => {
                        best_len = Some(next_path.len());
                        found.push(next_path);
                    }
                    Some(len) if next_path.len() == len => {
                        found.push(next_path);
                    }
                    Some(_) => {}
                }
                continue;
            }
            if let Some(limit) = best_len
                && next_path.len() >= limit
            {
                continue;
            }
            let mut next_seen = seen.clone();
            next_seen.insert(child_key);
            queue.push_back((child.clone(), next_path, next_seen));
        }
    }

    if found.is_empty() { None } else { Some(found) }
}

/// Match a root declared without a resolved version to a resolved package.
pub fn match_root_to_resolved(
    root: &GraphRoot,
    resolved: &[Package],
) -> Option<Package> {
    let name_matches: Vec<&Package> = resolved
        .iter()
        .filter(|pkg| graph_names_match(pkg, &root.package))
        .collect();
    if let Some(exact) = name_matches.iter().find(|pkg| {
        !root.package.version.is_empty()
            && root.package.version != "any"
            && pkg.version == root.package.version
    }) {
        return Some((*exact).clone());
    }
    if name_matches.len() == 1 {
        return Some(name_matches[0].clone());
    }
    let constrained: Vec<&Package> = name_matches
        .iter()
        .copied()
        .filter(|pkg| constraint_matches(&root.package.version, &pkg.version))
        .collect();
    if constrained.len() == 1 {
        return Some(constrained[0].clone());
    }
    None
}

fn constraint_matches(declared: &str, resolved: &str) -> bool {
    let declared = declared.trim();
    if declared.is_empty() || declared == "any" || declared == "*" {
        return true;
    }
    if declared == resolved {
        return true;
    }
    let stripped = declared
        .trim_start_matches(['^', '~', '>', '<', '=', ' '])
        .trim();
    if stripped.is_empty() {
        return false;
    }
    if stripped == resolved {
        return true;
    }
    if resolved.starts_with(stripped)
        && resolved
            .as_bytes()
            .get(stripped.len())
            .is_none_or(|b| *b == b'.')
    {
        return true;
    }
    if declared.starts_with('^') {
        let declared_major = stripped.split('.').next().unwrap_or("");
        let resolved_major = resolved
            .trim_start_matches('v')
            .split('.')
            .next()
            .unwrap_or("");
        return !declared_major.is_empty() && declared_major == resolved_major;
    }
    false
}

/// Rewrite roots onto resolved package identities when names match.
pub fn resolve_roots(
    roots: &[GraphRoot],
    resolved: &[Package],
) -> Vec<GraphRoot> {
    roots
        .iter()
        .map(|root| {
            let package = match_root_to_resolved(root, resolved)
                .unwrap_or_else(|| root.package.clone());
            GraphRoot {
                package,
                scope: root.scope,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, version: &str) -> Package {
        Package {
            name: name.into(),
            version: version.into(),
            ecosystem: Some("crates.io".into()),
            ..Default::default()
        }
    }

    fn root(name: &str, version: &str, scope: DependencyScope) -> GraphRoot {
        GraphRoot {
            package: pkg(name, version),
            scope,
        }
    }

    fn edge(from: (&str, &str), to: (&str, &str)) -> DependencyEdge {
        DependencyEdge {
            from: pkg(from.0, from.1),
            to: pkg(to.0, to.1),
        }
    }

    #[test]
    fn production_wins_over_development() {
        let roots = vec![
            root("app", "1.0.0", DependencyScope::Development),
            root("lib", "1.0.0", DependencyScope::Production),
        ];
        let edges = vec![
            edge(("app", "1.0.0"), ("shared", "2.0.0")),
            edge(("lib", "1.0.0"), ("shared", "2.0.0")),
        ];
        let view = classify_package(&pkg("shared", "2.0.0"), &roots, &edges);
        assert_eq!(view.scope, DependencyScope::Production);
        assert_eq!(view.dependency_paths.len(), 2);
    }

    #[test]
    fn optional_used_when_no_production_root() {
        let roots = vec![root("opt", "1.0.0", DependencyScope::Optional)];
        let edges = vec![edge(("opt", "1.0.0"), ("dep", "2.0.0"))];
        let view = classify_package(&pkg("dep", "2.0.0"), &roots, &edges);
        assert_eq!(view.scope, DependencyScope::Optional);
        assert_eq!(view.dependency_paths[0].len(), 2);
    }

    #[test]
    fn cycle_does_not_loop() {
        let roots = vec![root("a", "1.0.0", DependencyScope::Production)];
        let edges = vec![
            edge(("a", "1.0.0"), ("b", "1.0.0")),
            edge(("b", "1.0.0"), ("a", "1.0.0")),
        ];
        let view = classify_package(&pkg("b", "1.0.0"), &roots, &edges);
        assert_eq!(view.scope, DependencyScope::Production);
        assert_eq!(view.dependency_paths.len(), 1);
        assert_eq!(view.dependency_paths[0][1].name, "b");
    }

    #[test]
    fn diamond_keeps_shortest_paths_and_caps() {
        let roots = vec![root("root", "1.0.0", DependencyScope::Production)];
        let mut edges = Vec::new();
        for i in 0..12 {
            let mid = format!("m{i}");
            edges.push(DependencyEdge {
                from: pkg("root", "1.0.0"),
                to: pkg(&mid, "1.0.0"),
            });
            edges.push(DependencyEdge {
                from: pkg(&mid, "1.0.0"),
                to: pkg("leaf", "1.0.0"),
            });
        }
        let view = classify_package(&pkg("leaf", "1.0.0"), &roots, &edges);
        assert_eq!(view.dependency_paths.len(), MAX_DEPENDENCY_PATHS);
        assert!(view.dependency_paths.iter().all(|p| p.len() == 3));
        assert_eq!(view.dependency_paths[0][1].name, "m0");
    }

    #[test]
    fn unknown_when_unreachable() {
        let roots = vec![root("a", "1.0.0", DependencyScope::Production)];
        let view = classify_package(&pkg("z", "1.0.0"), &roots, &[]);
        assert_eq!(view.scope, DependencyScope::Unknown);
        assert!(view.dependency_paths.is_empty());
    }

    #[test]
    fn merge_prefers_production() {
        assert_eq!(
            DependencyScope::Development.merge(DependencyScope::Production),
            DependencyScope::Production
        );
        assert!(DependencyScope::Unknown.counts_toward_production_gate());
        assert!(!DependencyScope::Development.counts_toward_production_gate());
    }

    #[test]
    fn resolve_roots_fills_lock_version() {
        let roots = vec![GraphRoot {
            package: Package {
                name: "serde".into(),
                version: String::new(),
                ecosystem: Some("crates.io".into()),
                ..Default::default()
            },
            scope: DependencyScope::Production,
        }];
        let resolved = vec![pkg("serde", "1.0.0")];
        let mapped = resolve_roots(&roots, &resolved);
        assert_eq!(mapped[0].package.version, "1.0.0");
    }

    #[test]
    fn view_merge_unions_paths_and_prefers_production() {
        let mut left = PackageGraphView {
            scope: DependencyScope::Development,
            dependency_paths: vec![vec![PathHop {
                name: "dev".into(),
                version: "1.0.0".into(),
                ecosystem: Some("crates.io".into()),
            }]],
        };
        let right = PackageGraphView {
            scope: DependencyScope::Production,
            dependency_paths: vec![vec![PathHop {
                name: "prod".into(),
                version: "1.0.0".into(),
                ecosystem: Some("crates.io".into()),
            }]],
        };
        left.merge_from(&right);
        assert_eq!(left.scope, DependencyScope::Production);
        assert_eq!(left.dependency_paths.len(), 2);
        assert_eq!(left.dependency_paths[0][0].name, "dev");
        assert_eq!(left.dependency_paths[1][0].name, "prod");
    }

    #[test]
    fn resolve_roots_maps_requirement_to_unique_pin() {
        let roots = vec![GraphRoot {
            package: Package {
                name: "serde".into(),
                version: "1.0".into(),
                ecosystem: Some("crates.io".into()),
                ..Default::default()
            },
            scope: DependencyScope::Production,
        }];
        let resolved = vec![pkg("serde", "1.0.228")];
        let mapped = resolve_roots(&roots, &resolved);
        assert_eq!(mapped[0].package.version, "1.0.228");
    }

    #[test]
    fn resolve_roots_maps_range_when_duplicate_versions_exist() {
        let roots = vec![GraphRoot {
            package: Package {
                name: "lodash".into(),
                version: "^4.17.0".into(),
                ecosystem: Some("npm".into()),
                ..Default::default()
            },
            scope: DependencyScope::Production,
        }];
        let resolved = vec![
            Package {
                name: "lodash".into(),
                version: "4.17.21".into(),
                ecosystem: Some("npm".into()),
                ..Default::default()
            },
            Package {
                name: "lodash".into(),
                version: "3.10.1".into(),
                ecosystem: Some("npm".into()),
                ..Default::default()
            },
        ];
        let mapped = resolve_roots(&roots, &resolved);
        assert_eq!(mapped[0].package.version, "4.17.21");
    }

    #[test]
    fn scope_for_matches_view_scope_without_enumerating_paths() {
        let graph = ResolvedGraph {
            roots: vec![root("app", "1.0.0", DependencyScope::Production)],
            edges: vec![
                edge(("app", "1.0.0"), ("mid", "1.0.0")),
                edge(("mid", "1.0.0"), ("leaf", "1.0.0")),
            ],
            scope_hints: vec![root(
                "hinted",
                "2.0.0",
                DependencyScope::Development,
            )],
            ..Default::default()
        };
        assert_eq!(
            graph.scope_for(&pkg("leaf", "1.0.0")),
            graph.view_for(&pkg("leaf", "1.0.0")).scope
        );
        assert_eq!(
            graph.scope_for(&pkg("app", "1.0.0")),
            DependencyScope::Production
        );
        assert_eq!(
            graph.scope_for(&pkg("hinted", "2.0.0")),
            DependencyScope::Development
        );
        assert_eq!(
            graph.scope_for(&pkg("other", "1.0.0")),
            DependencyScope::Unknown
        );
    }

    #[test]
    fn scope_hints_set_scope_without_inventing_paths() {
        let graph = ResolvedGraph {
            scope_hints: vec![root(
                "spring-core",
                "5.0.5",
                DependencyScope::Production,
            )],
            ..Default::default()
        };
        let view = graph.view_for(&pkg("spring-core", "5.0.5"));
        assert_eq!(view.scope, DependencyScope::Production);
        assert!(view.dependency_paths.is_empty());
    }

    fn pypi_pkg(name: &str, version: &str) -> Package {
        Package {
            name: name.into(),
            version: version.into(),
            ecosystem: Some("PyPI".into()),
            ..Default::default()
        }
    }

    #[test]
    fn resolve_roots_matches_pep_503_names() {
        let roots = vec![GraphRoot {
            package: pypi_pkg("Flask", ">=2"),
            scope: DependencyScope::Production,
        }];
        let resolved = vec![pypi_pkg("flask", "3.0.0")];
        let mapped = resolve_roots(&roots, &resolved);
        assert_eq!(mapped[0].package.name, "flask");
        assert_eq!(mapped[0].package.version, "3.0.0");
    }

    #[test]
    fn resolve_roots_matches_pypi_hyphen_and_underscore() {
        let roots = vec![GraphRoot {
            package: pypi_pkg("google-auth", "*"),
            scope: DependencyScope::Production,
        }];
        let resolved = vec![pypi_pkg("google_auth", "2.0.0")];
        let mapped = resolve_roots(&roots, &resolved);
        assert_eq!(mapped[0].package.name, "google_auth");
        assert_eq!(mapped[0].package.version, "2.0.0");
    }

    #[test]
    fn view_for_matches_pep_503_scope_hints() {
        let graph = ResolvedGraph {
            scope_hints: vec![GraphRoot {
                package: pypi_pkg("Pytest", "8.0.0"),
                scope: DependencyScope::Development,
            }],
            ..Default::default()
        };
        let view = graph.view_for(&pypi_pkg("pytest", "8.0.0"));
        assert_eq!(view.scope, DependencyScope::Development);
        assert!(view.dependency_paths.is_empty());
    }

    #[test]
    fn classify_walks_pep_503_equivalent_edge_names() {
        let roots = vec![GraphRoot {
            package: pypi_pkg("Requests", "2.31.0"),
            scope: DependencyScope::Production,
        }];
        let edges = vec![DependencyEdge {
            from: pypi_pkg("requests", "2.31.0"),
            to: pypi_pkg("urllib3", "2.0.0"),
        }];
        let view =
            classify_package(&pypi_pkg("urllib3", "2.0.0"), &roots, &edges);
        assert_eq!(view.scope, DependencyScope::Production);
        assert_eq!(view.dependency_paths.len(), 1);
        assert_eq!(view.dependency_paths[0].len(), 2);
    }

    #[test]
    fn scope_tokens_and_gate_cover_every_variant() {
        assert_eq!(DependencyScope::Production.as_str(), "production");
        assert_eq!(DependencyScope::Optional.as_str(), "optional");
        assert_eq!(DependencyScope::Development.as_str(), "development");
        assert_eq!(DependencyScope::Unknown.as_str(), "unknown");
        assert!(DependencyScope::Production.counts_toward_production_gate());
        assert!(DependencyScope::Optional.counts_toward_production_gate());
        assert_eq!(
            DependencyScope::Optional.merge(DependencyScope::Optional),
            DependencyScope::Optional
        );
    }

    #[test]
    fn resolved_graph_merge_from_unions_fields() {
        let mut left = ResolvedGraph {
            roots: vec![root("a", "1.0.0", DependencyScope::Production)],
            edges: vec![edge(("a", "1.0.0"), ("b", "1.0.0"))],
            warnings: vec!["left".into()],
            scope_hints: vec![root(
                "c",
                "1.0.0",
                DependencyScope::Development,
            )],
        };
        let right = ResolvedGraph {
            roots: vec![root("d", "1.0.0", DependencyScope::Optional)],
            edges: vec![edge(("d", "1.0.0"), ("e", "1.0.0"))],
            warnings: vec!["right".into()],
            scope_hints: vec![root("f", "1.0.0", DependencyScope::Unknown)],
        };
        left.merge_from(&right);
        assert_eq!(left.roots.len(), 2);
        assert_eq!(left.edges.len(), 2);
        assert_eq!(left.warnings, vec!["left", "right"]);
        assert_eq!(left.scope_hints.len(), 2);
    }

    #[test]
    fn packages_equivalent_nuget_is_case_insensitive() {
        let left = Package {
            name: "Newtonsoft.Json".into(),
            version: "13.0.3".into(),
            ecosystem: Some("NuGet".into()),
            ..Default::default()
        };
        let right = Package {
            name: "newtonsoft.json".into(),
            version: "13.0.3".into(),
            ecosystem: Some("NuGet".into()),
            ..Default::default()
        };
        assert!(packages_equivalent(&left, &right));
        let other_ver = Package {
            version: "12.0.0".into(),
            ..right.clone()
        };
        assert!(!packages_equivalent(&left, &other_ver));
        assert!(!packages_equivalent(
            &left,
            &pkg("Newtonsoft.Json", "13.0.3")
        ));
    }

    #[test]
    fn classify_empty_graph_is_unknown() {
        let view = classify_package(&pkg("a", "1.0.0"), &[], &[]);
        assert_eq!(view.scope, DependencyScope::Unknown);
        assert!(view.dependency_paths.is_empty());
    }

    #[test]
    fn classify_root_package_is_a_single_hop() {
        let roots = vec![root("app", "1.0.0", DependencyScope::Production)];
        let view = classify_package(&pkg("app", "1.0.0"), &roots, &[]);
        assert_eq!(view.scope, DependencyScope::Production);
        assert_eq!(view.dependency_paths.len(), 1);
        assert_eq!(view.dependency_paths[0].len(), 1);
    }

    #[test]
    fn longer_path_is_dropped_after_shortest_found() {
        let roots = vec![root("root", "1.0.0", DependencyScope::Production)];
        let edges = vec![
            edge(("root", "1.0.0"), ("mid", "1.0.0")),
            edge(("mid", "1.0.0"), ("leaf", "1.0.0")),
            edge(("root", "1.0.0"), ("leaf", "1.0.0")),
        ];
        let view = classify_package(&pkg("leaf", "1.0.0"), &roots, &edges);
        assert_eq!(view.dependency_paths.len(), 1);
        assert_eq!(view.dependency_paths[0].len(), 2);
    }

    #[test]
    fn match_root_uses_exact_version_among_duplicates() {
        let root = GraphRoot {
            package: pkg("dup", "2.0.0"),
            scope: DependencyScope::Production,
        };
        let resolved = vec![pkg("dup", "1.0.0"), pkg("dup", "2.0.0")];
        let matched = match_root_to_resolved(&root, &resolved).unwrap();
        assert_eq!(matched.version, "2.0.0");
    }

    #[test]
    fn match_root_returns_none_when_duplicates_do_not_match() {
        let root = GraphRoot {
            package: pkg("dup", "^9.0.0"),
            scope: DependencyScope::Production,
        };
        let resolved = vec![pkg("dup", "1.0.0"), pkg("dup", "2.0.0")];
        assert!(match_root_to_resolved(&root, &resolved).is_none());
        let mapped = resolve_roots(&[root], &resolved);
        assert_eq!(mapped[0].package.version, "^9.0.0");
    }

    #[test]
    fn constraint_prefix_and_caret_and_any() {
        let roots_any = GraphRoot {
            package: Package {
                name: "serde".into(),
                version: "*".into(),
                ecosystem: Some("crates.io".into()),
                ..Default::default()
            },
            scope: DependencyScope::Production,
        };
        let resolved = vec![pkg("serde", "1.0.228"), pkg("serde", "0.9.0")];
        assert!(match_root_to_resolved(&roots_any, &resolved).is_none());

        let prefix = GraphRoot {
            package: Package {
                name: "serde".into(),
                version: "1.0".into(),
                ecosystem: Some("crates.io".into()),
                ..Default::default()
            },
            scope: DependencyScope::Production,
        };
        let unique = vec![pkg("serde", "1.0.228")];
        assert_eq!(
            match_root_to_resolved(&prefix, &unique).unwrap().version,
            "1.0.228"
        );

        let empty_op = GraphRoot {
            package: Package {
                name: "serde".into(),
                version: "^".into(),
                ecosystem: Some("crates.io".into()),
                ..Default::default()
            },
            scope: DependencyScope::Production,
        };
        let two = vec![pkg("serde", "1.0.0"), pkg("serde", "2.0.0")];
        assert!(match_root_to_resolved(&empty_op, &two).is_none());

        let exact = GraphRoot {
            package: pkg("serde", "1.0.228"),
            scope: DependencyScope::Production,
        };
        assert_eq!(
            match_root_to_resolved(&exact, &unique).unwrap().version,
            "1.0.228"
        );
    }

    #[test]
    fn view_merge_caps_paths() {
        let mut left = PackageGraphView {
            scope: DependencyScope::Unknown,
            dependency_paths: (0..6)
                .map(|i| {
                    vec![PathHop {
                        name: format!("a{i}"),
                        version: "1".into(),
                        ecosystem: None,
                    }]
                })
                .collect(),
        };
        let right = PackageGraphView {
            scope: DependencyScope::Development,
            dependency_paths: (0..6)
                .map(|i| {
                    vec![PathHop {
                        name: format!("b{i}"),
                        version: "1".into(),
                        ecosystem: None,
                    }]
                })
                .collect(),
        };
        left.merge_from(&right);
        assert_eq!(left.scope, DependencyScope::Development);
        assert_eq!(left.dependency_paths.len(), MAX_DEPENDENCY_PATHS);
    }

    #[test]
    fn view_for_ignores_unrelated_scope_hints() {
        let graph = ResolvedGraph {
            roots: vec![root("app", "1.0.0", DependencyScope::Production)],
            scope_hints: vec![root(
                "other",
                "1.0.0",
                DependencyScope::Development,
            )],
            ..Default::default()
        };
        let view = graph.view_for(&pkg("app", "1.0.0"));
        assert_eq!(view.scope, DependencyScope::Production);
    }

    #[test]
    fn pypi_name_normalization_collapses_separator_runs() {
        let roots = vec![GraphRoot {
            package: pypi_pkg("zope..interface", "*"),
            scope: DependencyScope::Production,
        }];
        let resolved = vec![pypi_pkg("zope-interface", "6.0")];
        let mapped = resolve_roots(&roots, &resolved);
        assert_eq!(mapped[0].package.name, "zope-interface");
    }
}
