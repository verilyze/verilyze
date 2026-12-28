// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! CycloneDX / SPDX graph emit from a retained `ResolvedGraph` (W6-2).

use std::collections::{BTreeMap, BTreeSet};

use vlz_db::{Package, purl_for_package};
use vlz_manifest_parser::{
    DependencyScope, ResolvedGraph, VLZ_SBOM_SUBJECT_BOM_REF,
    VLZ_SCOPE_PROPERTY,
};

use crate::ReportData;

/// Graph payload attached to CycloneDX and SPDX writers.
#[derive(Debug, Default)]
pub(crate) struct SbomGraphEmit {
    /// True when roots or lock edges produced a known graph.
    pub emit: bool,
    /// Subject display name.
    pub subject_name: String,
    /// Subject `dependsOn` refs (mapped roots).
    pub subject_depends_on: Vec<String>,
    /// Library ref -> sorted child refs. Present only for known-graph libs.
    pub library_depends_on: BTreeMap<String, Vec<String>>,
    /// Library ref -> known scope token.
    pub scopes: BTreeMap<String, &'static str>,
}

/// Subject name: `--project-id`, else scan-root basename.
pub(crate) fn sbom_subject_name(data: &ReportData) -> String {
    if let Some(pid) = data
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return pid.to_string();
    }
    data.root_path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "scan".to_string())
}

fn inventory_index(
    packages: &[&Package],
) -> std::collections::HashMap<String, usize> {
    let mut index = std::collections::HashMap::new();
    for pkg in packages {
        *index.entry(purl_for_package(pkg)).or_insert(0) += 1;
    }
    index
}

fn map_inventory_ref(
    index: &std::collections::HashMap<String, usize>,
    needle: &Package,
) -> Option<String> {
    let want = purl_for_package(needle);
    match index.get(&want).copied().unwrap_or(0) {
        1 => Some(want),
        0 => {
            eprintln!(
                "vlz warning: skipping SBOM graph endpoint missing from inventory: {} {}",
                needle.name, needle.version
            );
            None
        }
        _ => {
            eprintln!(
                "vlz warning: skipping ambiguous SBOM graph endpoint: {want}"
            );
            None
        }
    }
}

fn known_scope_token(scope: DependencyScope) -> Option<&'static str> {
    match scope {
        DependencyScope::Unknown => None,
        other => Some(other.as_str()),
    }
}

/// Build sorted graph emit data from report packages and the retained graph.
pub(crate) fn build_sbom_graph_emit(
    data: &ReportData,
    packages: &[&Package],
) -> SbomGraphEmit {
    let graph: &ResolvedGraph = &data.resolved_graph;
    let mut emit = SbomGraphEmit {
        subject_name: sbom_subject_name(data),
        ..SbomGraphEmit::default()
    };

    for pkg in packages {
        let scope = graph.scope_for(pkg);
        if let Some(token) = known_scope_token(scope) {
            emit.scopes.insert(purl_for_package(pkg), token);
        }
    }

    if graph.roots.is_empty() && graph.edges.is_empty() {
        return emit;
    }

    let index = inventory_index(packages);
    let mut known: BTreeSet<String> = BTreeSet::new();
    let mut root_refs: BTreeSet<String> = BTreeSet::new();
    for root in &graph.roots {
        if let Some(r) = map_inventory_ref(&index, &root.package) {
            known.insert(r.clone());
            root_refs.insert(r);
        }
    }

    let mut children: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut incomplete: BTreeSet<String> = BTreeSet::new();
    for edge in &graph.edges {
        let from = map_inventory_ref(&index, &edge.from);
        let to = map_inventory_ref(&index, &edge.to);
        match (from, to) {
            (Some(from), Some(to)) if from == to => {
                eprintln!(
                    "vlz warning: skipping SBOM graph self-edge for {from}"
                );
            }
            (Some(from), Some(to)) => {
                known.insert(from.clone());
                known.insert(to.clone());
                children.entry(from).or_default().insert(to);
            }
            (Some(from), None) => {
                incomplete.insert(from);
            }
            _ => {}
        }
    }

    if known.is_empty() {
        return emit;
    }

    emit.emit = true;
    emit.subject_depends_on = root_refs.into_iter().collect();
    for lib in known {
        if incomplete.contains(&lib) {
            // A skipped child would otherwise look like a known leaf.
            continue;
        }
        let deps = children
            .remove(&lib)
            .map(|set| set.into_iter().collect())
            .unwrap_or_default();
        emit.library_depends_on.insert(lib, deps);
    }
    emit
}

/// CycloneDX `dependencies` array for an emitted graph.
pub(crate) fn cyclonedx_dependencies(
    emit: &SbomGraphEmit,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    out.push(serde_json::json!({
        "ref": VLZ_SBOM_SUBJECT_BOM_REF,
        "dependsOn": emit.subject_depends_on,
    }));
    for (lib, deps) in &emit.library_depends_on {
        out.push(serde_json::json!({
            "ref": lib,
            "dependsOn": deps,
        }));
    }
    out.sort_by(|a, b| {
        a["ref"]
            .as_str()
            .unwrap_or("")
            .cmp(b["ref"].as_str().unwrap_or(""))
    });
    out
}

/// Attach `vlz:scope` when the package has a known scope.
pub(crate) fn cyclonedx_scope_properties(
    emit: &SbomGraphEmit,
    pkg: &Package,
) -> Option<serde_json::Value> {
    let token = emit.scopes.get(&purl_for_package(pkg))?;
    Some(serde_json::json!([{
        "name": VLZ_SCOPE_PROPERTY,
        "value": token
    }]))
}

/// SPDX comment for a known package scope.
pub(crate) fn spdx_scope_comment(
    emit: &SbomGraphEmit,
    pkg: &Package,
) -> Option<String> {
    let token = emit.scopes.get(&purl_for_package(pkg))?;
    Some(format!(
        "{}{}",
        vlz_manifest_parser::VLZ_SCOPE_COMMENT_PREFIX,
        token
    ))
}
