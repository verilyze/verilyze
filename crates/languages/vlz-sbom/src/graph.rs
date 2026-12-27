// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Parse CycloneDX / SPDX dependency graphs without inventing roots (W6-2).

use std::collections::{HashMap, HashSet};

use vlz_db::{Package, purl_for_package};
use vlz_manifest_parser::{
    DependencyEdge, DependencyScope, GraphRoot, VLZ_SBOM_SUBJECT_BOM_REF,
    VLZ_SBOM_SUBJECT_SPDX_ID, VLZ_SCOPE_COMMENT_PREFIX, VLZ_SCOPE_PROPERTY,
};

/// Maximum retained SBOM graph edges / dependency records (W6-2).
pub const MAX_SBOM_GRAPH_EDGES: usize = 65_536;

/// Cap stored graph warnings so untrusted SBOMs cannot flood stderr.
const MAX_SBOM_GRAPH_WARNINGS: usize = 8;

/// Parsed SBOM inventory plus optional graph fields.
#[derive(Debug, Default)]
pub struct SbomInventory {
    /// Pin packages (subject is never included).
    pub packages: Vec<Package>,
    /// Direct roots recovered from subject `dependsOn`.
    pub roots: Vec<GraphRoot>,
    /// Library-to-library edges.
    pub edges: Vec<DependencyEdge>,
    /// Scope without recovered paths.
    pub scope_hints: Vec<GraphRoot>,
    /// Bounded optional-graph warnings.
    pub warnings: Vec<String>,
}

#[derive(Default)]
struct RefIndex {
    by_key: HashMap<String, Vec<Package>>,
}

impl RefIndex {
    fn insert(&mut self, key: impl Into<String>, pkg: &Package) {
        let key = key.into();
        if key.is_empty() {
            return;
        }
        let slot = self.by_key.entry(key).or_default();
        if !slot.iter().any(|existing| {
            purl_for_package(existing) == purl_for_package(pkg)
        }) {
            slot.push(pkg.clone());
        }
    }

    fn lookup(&self, key: &str) -> Result<Package, RefError> {
        match self.by_key.get(key) {
            None => Err(RefError::Missing),
            Some(pkgs) if pkgs.len() == 1 => Ok(pkgs[0].clone()),
            Some(_) => Err(RefError::Ambiguous),
        }
    }
}

enum RefError {
    Missing,
    Ambiguous,
}

fn push_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_SBOM_GRAPH_WARNINGS {
        warnings.push(msg);
    }
}

fn parse_scope_token(raw: &str) -> Option<DependencyScope> {
    match raw.trim() {
        "production" => Some(DependencyScope::Production),
        "optional" => Some(DependencyScope::Optional),
        "development" => Some(DependencyScope::Development),
        _ => None,
    }
}

fn scope_from_comment(comment: &str) -> Option<DependencyScope> {
    comment
        .split_whitespace()
        .find_map(|part| part.strip_prefix(VLZ_SCOPE_COMMENT_PREFIX))
        .and_then(parse_scope_token)
}

fn cyclonedx_scope(component: &serde_json::Value) -> Option<DependencyScope> {
    if let Some(props) = component.get("properties").and_then(|p| p.as_array())
    {
        for prop in props {
            let name = prop.get("name").and_then(|n| n.as_str()).unwrap_or("");
            if name == VLZ_SCOPE_PROPERTY
                && let Some(value) = prop.get("value").and_then(|v| v.as_str())
                && let Some(scope) = parse_scope_token(value)
            {
                return Some(scope);
            }
        }
    }
    match component.get("scope").and_then(|s| s.as_str()) {
        Some("optional") => Some(DependencyScope::Optional),
        _ => None,
    }
}

fn spdx_scope(element: &serde_json::Value) -> Option<DependencyScope> {
    if let Some(comment) = element.get("comment").and_then(|c| c.as_str())
        && let Some(scope) = scope_from_comment(comment)
    {
        return Some(scope);
    }
    if let Some(anns) = element.get("annotation").and_then(|a| a.as_array()) {
        for ann in anns {
            if let Some(comment) = ann.get("comment").and_then(|c| c.as_str())
                && let Some(scope) = scope_from_comment(comment)
            {
                return Some(scope);
            }
        }
    }
    None
}

fn spdx2_purl_locator(package: &serde_json::Value) -> Option<&str> {
    let refs = package.get("externalRefs")?.as_array()?;
    for reference in refs {
        let ref_type = reference
            .get("referenceType")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        if !ref_type.eq_ignore_ascii_case("purl") {
            continue;
        }
        return reference.get("referenceLocator").and_then(|l| l.as_str());
    }
    None
}

fn json_string_list(value: Option<&serde_json::Value>) -> Vec<String> {
    match value {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn index_package(index: &mut RefIndex, pkg: &Package, extra_keys: &[&str]) {
    let full = purl_for_package(pkg);
    index.insert(full.clone(), pkg);
    if let Some((base, _)) = full.split_once('?') {
        index.insert(base.to_string(), pkg);
    } else if let Some((base, _)) = full.split_once('#') {
        index.insert(base.to_string(), pkg);
    }
    for key in extra_keys {
        index.insert(*key, pkg);
    }
}

fn apply_scopes(
    packages: &[Package],
    scopes: &HashMap<String, DependencyScope>,
    roots: &mut [GraphRoot],
    hints: &mut Vec<GraphRoot>,
) {
    let root_purls: HashSet<String> =
        roots.iter().map(|r| purl_for_package(&r.package)).collect();
    for root in roots.iter_mut() {
        if let Some(scope) = scopes.get(&purl_for_package(&root.package)) {
            root.scope = *scope;
        }
    }
    for pkg in packages {
        let purl = purl_for_package(pkg);
        if root_purls.contains(&purl) {
            continue;
        }
        if let Some(scope) = scopes.get(&purl) {
            hints.push(GraphRoot {
                package: pkg.clone(),
                scope: *scope,
            });
        }
    }
}

fn resolve_or_warn(
    index: &RefIndex,
    key: &str,
    warnings: &mut Vec<String>,
) -> Option<Package> {
    match index.lookup(key) {
        Ok(pkg) => Some(pkg),
        Err(RefError::Missing) => {
            push_warning(warnings, format!("unmapped SBOM graph ref {key}"));
            None
        }
        Err(RefError::Ambiguous) => {
            push_warning(warnings, format!("ambiguous SBOM graph ref {key}"));
            None
        }
    }
}

fn add_library_edge(
    from: Package,
    to: Package,
    edges: &mut Vec<DependencyEdge>,
    warnings: &mut Vec<String>,
) {
    if purl_for_package(&from) == purl_for_package(&to) {
        push_warning(
            warnings,
            format!("skipping SBOM self-edge {}", purl_for_package(&from)),
        );
        return;
    }
    edges.push(DependencyEdge { from, to });
}

fn drop_graph_keep_pins(inv: &mut SbomInventory, reason: &str) {
    inv.roots.clear();
    inv.edges.clear();
    push_warning(&mut inv.warnings, reason.to_string());
}

fn over_cap(count: usize, inv: &mut SbomInventory) -> bool {
    if count > MAX_SBOM_GRAPH_EDGES {
        drop_graph_keep_pins(
            inv,
            "SBOM graph exceeds MAX_SBOM_GRAPH_EDGES; pins kept",
        );
        true
    } else {
        false
    }
}

fn finish_graph(
    inv: &mut SbomInventory,
    scopes: HashMap<String, DependencyScope>,
) {
    apply_scopes(&inv.packages, &scopes, &mut inv.roots, &mut inv.scope_hints);
    if inv.roots.is_empty() {
        // Scope on recovered directs is applied above. Remaining scopes
        // stay as hints so graph-less scoped components still classify.
    }
}

/// Parse CycloneDX graph fields onto an inventory.
pub fn parse_cyclonedx_graph(
    value: &serde_json::Value,
    packages: Vec<Package>,
    component_meta: &[(Package, &serde_json::Value)],
) -> SbomInventory {
    let mut inv = SbomInventory {
        packages,
        ..SbomInventory::default()
    };
    let mut index = RefIndex::default();
    let mut scopes = HashMap::new();
    for (pkg, component) in component_meta {
        let bom_ref = component
            .get("bom-ref")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let purl =
            component.get("purl").and_then(|v| v.as_str()).unwrap_or("");
        index_package(&mut index, pkg, &[bom_ref, purl]);
        if let Some(scope) = cyclonedx_scope(component) {
            scopes.insert(purl_for_package(pkg), scope);
        }
    }

    let subject_ref = value
        .get("metadata")
        .and_then(|m| m.get("component"))
        .and_then(|c| c.get("bom-ref"))
        .and_then(|v| v.as_str())
        .unwrap_or(VLZ_SBOM_SUBJECT_BOM_REF);
    let has_subject = value
        .get("metadata")
        .and_then(|m| m.get("component"))
        .is_some();

    let Some(deps_val) = value.get("dependencies") else {
        finish_graph(&mut inv, scopes);
        return inv;
    };
    let Some(deps) = deps_val.as_array() else {
        drop_graph_keep_pins(
            &mut inv,
            "CycloneDX dependencies field is not an array",
        );
        finish_graph(&mut inv, scopes);
        return inv;
    };
    if over_cap(deps.len(), &mut inv) {
        finish_graph(&mut inv, scopes);
        return inv;
    }

    let mut edge_count = 0usize;
    for entry in deps {
        let Some(from_ref) = entry.get("ref").and_then(|v| v.as_str()) else {
            push_warning(
                &mut inv.warnings,
                "CycloneDX dependency entry missing ref".to_string(),
            );
            continue;
        };
        let depends = match entry.get("dependsOn") {
            None => Vec::new(),
            Some(v) if v.is_array() => json_string_list(Some(v)),
            Some(_) => {
                push_warning(
                    &mut inv.warnings,
                    format!(
                        "CycloneDX dependsOn for {from_ref} is not an array"
                    ),
                );
                continue;
            }
        };
        edge_count = edge_count.saturating_add(depends.len());
        if over_cap(edge_count, &mut inv) {
            finish_graph(&mut inv, scopes);
            return inv;
        }
        let from_is_subject = has_subject
            && (from_ref == subject_ref
                || from_ref == VLZ_SBOM_SUBJECT_BOM_REF);
        if from_is_subject {
            for child in depends {
                if let Some(pkg) =
                    resolve_or_warn(&index, &child, &mut inv.warnings)
                {
                    inv.roots.push(GraphRoot {
                        package: pkg,
                        scope: DependencyScope::Unknown,
                    });
                }
            }
            continue;
        }
        let Some(from_pkg) =
            resolve_or_warn(&index, from_ref, &mut inv.warnings)
        else {
            continue;
        };
        for child in depends {
            if has_subject
                && (child == subject_ref || child == VLZ_SBOM_SUBJECT_BOM_REF)
            {
                continue;
            }
            if let Some(to_pkg) =
                resolve_or_warn(&index, &child, &mut inv.warnings)
            {
                add_library_edge(
                    from_pkg.clone(),
                    to_pkg,
                    &mut inv.edges,
                    &mut inv.warnings,
                );
            }
        }
    }

    finish_graph(&mut inv, scopes);
    inv
}

fn collect_spdx2_subject_ids(value: &serde_json::Value) -> HashSet<String> {
    let mut ids = HashSet::new();
    for id in json_string_list(value.get("documentDescribes")) {
        ids.insert(id);
    }
    let Some(rels) = value.get("relationships").and_then(|r| r.as_array())
    else {
        return ids;
    };
    for rel in rels {
        let ty = rel
            .get("relationshipType")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        let from = rel
            .get("spdxElementId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let to = rel
            .get("relatedSpdxElement")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if ty == "DESCRIBES" && !to.is_empty() {
            ids.insert(to.to_string());
        } else if ty == "DESCRIBED_BY" && !from.is_empty() {
            ids.insert(from.to_string());
        }
    }
    ids
}

fn collect_spdx3_subject_ids(value: &serde_json::Value) -> HashSet<String> {
    let mut ids = HashSet::new();
    ids.insert(VLZ_SBOM_SUBJECT_SPDX_ID.to_string());
    for id in json_string_list(value.get("rootElement")) {
        ids.insert(id);
    }
    if let Some(rels) = value.get("relationship").and_then(|r| r.as_array()) {
        for rel in rels {
            let ty = rel
                .get("relationshipType")
                .and_then(|t| t.as_str())
                .unwrap_or("");
            if ty.eq_ignore_ascii_case("describes") {
                for id in json_string_list(rel.get("to")) {
                    ids.insert(id);
                }
            }
        }
    }
    ids
}

/// True when an SPDX package id is the scan subject.
pub fn is_spdx_subject_id(id: &str, subjects: &HashSet<String>) -> bool {
    subjects.contains(id)
}

/// Collect SPDX subject ids for package skipping.
pub fn spdx_subject_ids(
    value: &serde_json::Value,
    spdx3: bool,
) -> HashSet<String> {
    if spdx3 {
        collect_spdx3_subject_ids(value)
    } else {
        collect_spdx2_subject_ids(value)
    }
}

/// Parse SPDX 2.x graph fields.
pub fn parse_spdx2_graph(
    value: &serde_json::Value,
    packages: Vec<Package>,
    package_meta: &[(Package, &serde_json::Value)],
    subjects: &HashSet<String>,
) -> SbomInventory {
    let mut inv = SbomInventory {
        packages,
        ..SbomInventory::default()
    };
    let mut index = RefIndex::default();
    let mut scopes = HashMap::new();
    for (pkg, element) in package_meta {
        let spdx_id =
            element.get("SPDXID").and_then(|v| v.as_str()).unwrap_or("");
        let purl = spdx2_purl_locator(element).unwrap_or("");
        index_package(&mut index, pkg, &[spdx_id, purl]);
        if let Some(scope) = spdx_scope(element) {
            scopes.insert(purl_for_package(pkg), scope);
        }
    }

    let Some(rels) = value.get("relationships").and_then(|r| r.as_array())
    else {
        finish_graph(&mut inv, scopes);
        return inv;
    };
    if over_cap(rels.len(), &mut inv) {
        finish_graph(&mut inv, scopes);
        return inv;
    }

    for rel in rels {
        let ty = rel
            .get("relationshipType")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        let from = rel
            .get("spdxElementId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let to = rel
            .get("relatedSpdxElement")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if from.is_empty() || to.is_empty() {
            continue;
        }
        match ty.as_str() {
            "DEPENDS_ON" => {
                apply_spdx_depends(from, to, subjects, &index, &mut inv);
            }
            "DEPENDENCY_OF" => {
                apply_spdx_depends(to, from, subjects, &index, &mut inv);
            }
            _ => {}
        }
    }
    finish_graph(&mut inv, scopes);
    inv
}

fn apply_spdx_depends(
    parent: &str,
    child: &str,
    subjects: &HashSet<String>,
    index: &RefIndex,
    inv: &mut SbomInventory,
) {
    if subjects.contains(child) {
        return;
    }
    if subjects.contains(parent) {
        if let Some(pkg) = resolve_or_warn(index, child, &mut inv.warnings) {
            inv.roots.push(GraphRoot {
                package: pkg,
                scope: DependencyScope::Unknown,
            });
        }
        return;
    }
    let Some(from_pkg) = resolve_or_warn(index, parent, &mut inv.warnings)
    else {
        return;
    };
    if let Some(to_pkg) = resolve_or_warn(index, child, &mut inv.warnings) {
        add_library_edge(from_pkg, to_pkg, &mut inv.edges, &mut inv.warnings);
    }
}

/// Parse SPDX 3.0 graph fields.
pub fn parse_spdx3_graph(
    value: &serde_json::Value,
    packages: Vec<Package>,
    package_meta: &[(Package, &serde_json::Value)],
    subjects: &HashSet<String>,
) -> SbomInventory {
    let mut inv = SbomInventory {
        packages,
        ..SbomInventory::default()
    };
    let mut index = RefIndex::default();
    let mut scopes = HashMap::new();
    for (pkg, element) in package_meta {
        let spdx_id =
            element.get("spdxId").and_then(|v| v.as_str()).unwrap_or("");
        let purl = element
            .get("packageUrl")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        index_package(&mut index, pkg, &[spdx_id, purl]);
        if let Some(scope) = spdx_scope(element) {
            scopes.insert(purl_for_package(pkg), scope);
        }
    }

    let Some(rels) = value.get("relationship").and_then(|r| r.as_array())
    else {
        finish_graph(&mut inv, scopes);
        return inv;
    };
    if over_cap(rels.len(), &mut inv) {
        finish_graph(&mut inv, scopes);
        return inv;
    }

    let mut edge_count = 0usize;
    for rel in rels {
        let ty = rel
            .get("relationshipType")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        if !ty.eq_ignore_ascii_case("dependsOn") {
            continue;
        }
        let from = rel.get("from").and_then(|v| v.as_str()).unwrap_or("");
        if from.is_empty() {
            continue;
        }
        let targets = json_string_list(rel.get("to"));
        edge_count = edge_count.saturating_add(targets.len());
        if over_cap(edge_count, &mut inv) {
            finish_graph(&mut inv, scopes);
            return inv;
        }
        for to in targets {
            apply_spdx_depends(from, &to, subjects, &index, &mut inv);
        }
    }
    finish_graph(&mut inv, scopes);
    inv
}

/// Emit one bounded stderr summary for optional graph issues.
pub fn warn_graph_issues(warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    eprintln!(
        "vlz warning: SBOM graph incomplete ({} issue(s)); pin scan continues",
        warnings.len()
    );
    for warning in warnings.iter().take(MAX_SBOM_GRAPH_WARNINGS) {
        eprintln!("vlz warning: {warning}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vlz_db::CRATES_IO_ECOSYSTEM;

    fn pkg(name: &str, version: &str) -> Package {
        Package {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem: Some(CRATES_IO_ECOSYSTEM.to_string()),
            ..Default::default()
        }
    }

    fn cdx_meta<'a>(
        packages: &'a [Package],
        components: &'a [serde_json::Value],
    ) -> Vec<(Package, &'a serde_json::Value)> {
        packages.iter().cloned().zip(components.iter()).collect()
    }

    #[test]
    fn helpers_cover_scope_refs_and_string_lists() {
        assert_eq!(
            parse_scope_token(" optional "),
            Some(DependencyScope::Optional)
        );
        assert_eq!(parse_scope_token("nope"), None);
        let annotated = serde_json::json!({
            "annotation": [{ "comment": "note vlz:scope=development" }]
        });
        assert_eq!(spdx_scope(&annotated), Some(DependencyScope::Development));
        assert_eq!(
            json_string_list(Some(&serde_json::json!("solo"))),
            vec!["solo".to_string()]
        );
        assert!(json_string_list(Some(&serde_json::json!(1))).is_empty());
        let hashed = pkg("serde", "1.0.2");
        let mut index = RefIndex::default();
        index_package(&mut index, &hashed, &["pkg:cargo/serde@1.0.2#src"]);
        assert!(index.lookup("pkg:cargo/serde@1.0.2").is_ok());
        index.insert("", &hashed);
        let jar = Package {
            name: "commons-lang3".to_string(),
            version: "3.12.0".to_string(),
            ecosystem: Some("Maven".to_string()),
            purl_qualifiers: Some(
                [("type".to_string(), "jar".to_string())]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        };
        let sources = Package {
            name: "commons-lang3".to_string(),
            version: "3.12.0".to_string(),
            ecosystem: Some("Maven".to_string()),
            purl_qualifiers: Some(
                [("classifier".to_string(), "sources".to_string())]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        };
        index_package(&mut index, &jar, &[]);
        index_package(&mut index, &sources, &[]);
        let mut warnings = Vec::new();
        assert!(
            resolve_or_warn(
                &index,
                "pkg:maven/commons-lang3@3.12.0",
                &mut warnings
            )
            .is_none()
        );
        assert!(
            warnings.iter().any(|w| w.contains("ambiguous")),
            "warnings={warnings:?}"
        );
        for i in 0..12 {
            push_warning(&mut warnings, format!("extra {i}"));
        }
        assert_eq!(warnings.len(), MAX_SBOM_GRAPH_WARNINGS);
        warn_graph_issues(&[]);
        warn_graph_issues(&warnings);
    }

    #[test]
    fn cyclonedx_skips_malformed_self_and_subject_children() {
        let serde = pkg("serde", "1.0.2");
        let libc = pkg("libc", "0.2.0");
        let packages = vec![serde.clone(), libc.clone()];
        let components = vec![
            serde_json::json!({
                "bom-ref": "serde",
                "purl": "pkg:cargo/serde@1.0.2"
            }),
            serde_json::json!({
                "bom-ref": "libc",
                "purl": "pkg:cargo/libc@0.2.0"
            }),
        ];
        let meta_packages = packages.clone();
        let meta = cdx_meta(&meta_packages, &components);
        let json = serde_json::json!({
            "metadata": { "component": { "bom-ref": "app" } },
            "dependencies": [
                { "dependsOn": ["serde"] },
                { "ref": "serde", "dependsOn": "libc" },
                { "ref": "serde" },
                { "ref": "serde", "dependsOn": ["serde"] },
                { "ref": "app", "dependsOn": ["missing-root"] },
                { "ref": "libc", "dependsOn": ["app"] },
                { "ref": "unknown-parent", "dependsOn": ["libc"] }
            ]
        });
        let inv = parse_cyclonedx_graph(&json, packages, &meta);
        assert!(
            inv.warnings.iter().any(|w| w.contains("missing ref")),
            "warnings={:?}",
            inv.warnings
        );
        assert!(
            inv.warnings
                .iter()
                .any(|w| w.contains("dependsOn") && w.contains("not an array")),
            "warnings={:?}",
            inv.warnings
        );
        assert!(
            inv.warnings.iter().any(|w| w.contains("self-edge")),
            "warnings={:?}",
            inv.warnings
        );
        assert!(inv.edges.is_empty(), "edges={:?}", inv.edges);
    }

    #[test]
    fn cyclonedx_expanded_depends_on_over_cap_keeps_pins() {
        let serde = pkg("serde", "1.0.2");
        let packages = vec![serde.clone()];
        let components = vec![serde_json::json!({
            "bom-ref": "serde",
            "purl": "pkg:cargo/serde@1.0.2",
            "properties": [{ "name": "vlz:scope", "value": "development" }]
        })];
        let meta_packages = packages.clone();
        let meta = cdx_meta(&meta_packages, &components);
        let targets = vec!["serde"; MAX_SBOM_GRAPH_EDGES + 1];
        let json = serde_json::json!({
            "dependencies": [{ "ref": "serde", "dependsOn": targets }]
        });
        let inv = parse_cyclonedx_graph(&json, packages, &meta);
        assert!(inv.edges.is_empty());
        assert!(inv.roots.is_empty());
        assert_eq!(inv.scope_hints.len(), 1);
        assert!(
            inv.warnings
                .iter()
                .any(|w| w.contains("MAX_SBOM_GRAPH_EDGES")),
            "warnings={:?}",
            inv.warnings
        );
    }

    #[test]
    fn spdx_depends_skips_subject_and_unmapped_ends() {
        let serde = pkg("serde", "1.0.2");
        let libc = pkg("libc", "0.2.0");
        let packages = vec![serde.clone(), libc.clone()];
        let meta_owned = [
            (
                serde.clone(),
                serde_json::json!({
                    "SPDXID": "SPDXRef-serde",
                    "externalRefs": [{
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/serde@1.0.2"
                    }]
                }),
            ),
            (
                libc.clone(),
                serde_json::json!({
                    "SPDXID": "SPDXRef-libc",
                    "externalRefs": [{
                        "referenceType": "OTHER",
                        "referenceLocator": "ignored"
                    }, {
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/libc@0.2.0"
                    }]
                }),
            ),
        ];
        let meta: Vec<(Package, &serde_json::Value)> = meta_owned
            .iter()
            .map(|(pkg, value)| (pkg.clone(), value))
            .collect();
        let subjects = ["SPDXRef-App".to_string()].into_iter().collect();
        let json = serde_json::json!({
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-serde",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-App"
                },
                {
                    "spdxElementId": "",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-libc"
                },
                {
                    "spdxElementId": "SPDXRef-missing",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-libc"
                },
                {
                    "spdxElementId": "SPDXRef-serde",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-missing"
                },
                {
                    "spdxElementId": "SPDXRef-serde",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-libc"
                }
            ]
        });
        let inv = parse_spdx2_graph(&json, packages, &meta, &subjects);
        assert_eq!(inv.edges.len(), 1);
        assert_eq!(inv.edges[0].from.name, "serde");
        assert_eq!(inv.edges[0].to.name, "libc");
        assert!(!inv.warnings.is_empty());
    }

    #[test]
    fn spdx3_collects_describes_and_skips_empty_from() {
        let serde = pkg("serde", "1.0.2");
        let packages = vec![serde.clone()];
        let element = serde_json::json!({
            "spdxId": "urn:spdx.dev:pkg-serde",
            "packageUrl": "pkg:cargo/serde@1.0.2",
            "comment": "vlz:scope=production"
        });
        let meta = vec![(serde, &element)];
        let json = serde_json::json!({
            "relationship": [
                {
                    "relationshipType": "describes",
                    "to": "urn:spdx.dev:pkg-app"
                },
                {
                    "relationshipType": "dependsOn",
                    "from": "",
                    "to": ["urn:spdx.dev:pkg-serde"]
                },
                {
                    "relationshipType": "dependsOn",
                    "from": "urn:spdx.dev:pkg-app",
                    "to": ["urn:spdx.dev:pkg-serde"]
                }
            ]
        });
        let subjects = spdx_subject_ids(&json, true);
        assert!(subjects.contains("urn:spdx.dev:pkg-app"));
        let inv = parse_spdx3_graph(&json, packages, &meta, &subjects);
        assert_eq!(inv.roots.len(), 1);
        assert_eq!(inv.roots[0].package.name, "serde");
        assert_eq!(inv.roots[0].scope, DependencyScope::Production);
    }

    #[test]
    fn spdx3_relationship_count_over_cap_keeps_pins() {
        let serde = pkg("serde", "1.0.2");
        let packages = vec![serde.clone()];
        let element = serde_json::json!({
            "spdxId": "urn:spdx.dev:pkg-serde",
            "packageUrl": "pkg:cargo/serde@1.0.2",
            "comment": "vlz:scope=optional"
        });
        let meta = vec![(serde, &element)];
        let rels: Vec<serde_json::Value> = (0..=MAX_SBOM_GRAPH_EDGES)
            .map(|_| {
                serde_json::json!({
                    "relationshipType": "describes",
                    "to": ["urn:spdx.dev:pkg-vlz-subject"]
                })
            })
            .collect();
        let json = serde_json::json!({ "relationship": rels });
        let subjects = spdx_subject_ids(&json, true);
        let inv = parse_spdx3_graph(&json, packages, &meta, &subjects);
        assert!(inv.roots.is_empty());
        assert_eq!(inv.scope_hints.len(), 1);
        assert!(
            inv.warnings
                .iter()
                .any(|w| w.contains("MAX_SBOM_GRAPH_EDGES")),
            "warnings={:?}",
            inv.warnings
        );
    }

    #[test]
    fn spdx_graphs_without_relationships_keep_scope_hints() {
        let serde = pkg("serde", "1.0.2");
        let spdx2 = serde_json::json!({
            "SPDXID": "SPDXRef-serde",
            "comment": "vlz:scope=optional",
            "externalRefs": [{
                "referenceType": "purl",
                "referenceLocator": "pkg:cargo/serde@1.0.2"
            }]
        });
        let packages = vec![serde.clone()];
        let meta = vec![(serde.clone(), &spdx2)];
        let subjects = HashSet::new();
        let inv = parse_spdx2_graph(
            &serde_json::json!({}),
            packages,
            &meta,
            &subjects,
        );
        assert_eq!(inv.scope_hints.len(), 1);

        let spdx3 = serde_json::json!({
            "spdxId": "urn:spdx.dev:pkg-serde",
            "packageUrl": "pkg:cargo/serde@1.0.2",
            "comment": "vlz:scope=optional"
        });
        let packages = vec![serde.clone()];
        let meta = vec![(serde, &spdx3)];
        let inv = parse_spdx3_graph(
            &serde_json::json!({}),
            packages,
            &meta,
            &subjects,
        );
        assert_eq!(inv.scope_hints.len(), 1);
    }
}
