// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! JavaScript manifest roots and lockfile edges (W6-1).

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;
use vlz_db::{NPM_ECOSYSTEM, Package};
use vlz_manifest_parser::{
    DependencyEdge, DependencyScope, GraphRoot, ParserError,
};

use crate::parser::strip_jsonc_for_graph;

fn npm_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: version.to_string(),
        ecosystem: Some(NPM_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

/// Direct roots from package.json dependency tables.
pub fn package_json_roots(
    content: &str,
) -> Result<Vec<GraphRoot>, ParserError> {
    let value: Value = serde_json::from_str(content).map_err(|e| {
        ParserError::Parse(format!("package.json parse error: {e}"))
    })?;
    let mut roots = Vec::new();
    for (key, scope) in [
        ("dependencies", DependencyScope::Production),
        ("optionalDependencies", DependencyScope::Optional),
        ("devDependencies", DependencyScope::Development),
    ] {
        let Some(map) = value.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        for (name, spec) in map {
            let version = spec.as_str().unwrap_or("").to_string();
            roots.push(GraphRoot {
                package: npm_pkg(name, &version),
                scope,
            });
        }
    }
    Ok(roots)
}

fn resolve_npm_child(
    packages: &BTreeMap<String, Value>,
    parent_path: &str,
    child: &str,
) -> Option<Package> {
    let mut candidates = Vec::new();
    if !parent_path.is_empty() {
        candidates.push(format!("{parent_path}/node_modules/{child}"));
    }
    let mut prefix = parent_path.to_string();
    loop {
        if prefix.is_empty() {
            candidates.push(format!("node_modules/{child}"));
            break;
        }
        if let Some(idx) = prefix.rfind("/node_modules/") {
            prefix.truncate(idx);
            candidates.push(format!("{prefix}/node_modules/{child}"));
        } else {
            candidates.push(format!("node_modules/{child}"));
            break;
        }
    }
    for key in candidates {
        if let Some(entry) = packages.get(&key)
            && let Some(version) =
                entry.get("version").and_then(|v| v.as_str())
            && !version.is_empty()
        {
            return Some(npm_pkg(child, version));
        }
    }
    None
}

/// Edges from npm lockfileVersion 1 nested trees or v2/v3 package maps.
pub fn npm_lock_edges(
    content: &str,
) -> Result<(Vec<DependencyEdge>, Vec<String>), ParserError> {
    let value: Value = serde_json::from_str(content).map_err(|e| {
        ParserError::Parse(format!("npm lock parse error: {e}"))
    })?;
    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    if let Some(packages) = value.get("packages").and_then(|v| v.as_object()) {
        let map: BTreeMap<String, Value> = packages
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (path, entry) in &map {
            if path.is_empty() {
                continue;
            }
            let name = npm_name_from_path(path);
            let Some(version) = entry.get("version").and_then(|v| v.as_str())
            else {
                continue;
            };
            let parent = npm_pkg(name, version);
            for dep_key in
                ["dependencies", "optionalDependencies", "peerDependencies"]
            {
                let Some(deps) =
                    entry.get(dep_key).and_then(|v| v.as_object())
                else {
                    continue;
                };
                for child_name in deps.keys() {
                    match resolve_npm_child(&map, path, child_name) {
                        Some(child) => edges.push(DependencyEdge {
                            from: parent.clone(),
                            to: child,
                        }),
                        None => warnings.push(format!(
                            "npm lock edge {child_name} from {name} could not be resolved"
                        )),
                    }
                }
            }
        }
        return Ok((edges, warnings));
    }
    if let Some(deps) = value.get("dependencies").and_then(|v| v.as_object()) {
        collect_v1_edges(deps, &mut edges);
    }
    Ok((edges, warnings))
}

/// Direct roots recorded on the npm lock root package entry.
pub fn npm_lock_roots(content: &str) -> Result<Vec<GraphRoot>, ParserError> {
    let value: Value = serde_json::from_str(content).map_err(|e| {
        ParserError::Parse(format!("npm lock parse error: {e}"))
    })?;
    let mut roots = Vec::new();
    if let Some(packages) = value.get("packages").and_then(|v| v.as_object()) {
        let map: BTreeMap<String, Value> = packages
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if let Some(root) = packages.get("") {
            for (key, scope) in [
                ("dependencies", DependencyScope::Production),
                ("optionalDependencies", DependencyScope::Optional),
                ("devDependencies", DependencyScope::Development),
            ] {
                let Some(deps) = root.get(key).and_then(|v| v.as_object())
                else {
                    continue;
                };
                for name in deps.keys() {
                    if let Some(pkg) = resolve_npm_child(&map, "", name) {
                        roots.push(GraphRoot {
                            package: pkg,
                            scope,
                        });
                    }
                }
            }
        }
        return Ok(roots);
    }
    if let Some(deps) = value.get("dependencies").and_then(|v| v.as_object()) {
        for (name, entry) in deps {
            if let Some(version) =
                entry.get("version").and_then(|v| v.as_str())
            {
                roots.push(GraphRoot {
                    package: npm_pkg(name, version),
                    scope: DependencyScope::Production,
                });
            }
        }
    }
    Ok(roots)
}

fn collect_v1_edges(
    deps: &serde_json::Map<String, Value>,
    edges: &mut Vec<DependencyEdge>,
) {
    for (name, entry) in deps {
        let Some(version) = entry.get("version").and_then(|v| v.as_str())
        else {
            continue;
        };
        let parent = npm_pkg(name, version);
        if let Some(children) =
            entry.get("dependencies").and_then(|v| v.as_object())
        {
            for (child_name, child_entry) in children {
                if let Some(child_ver) =
                    child_entry.get("version").and_then(|v| v.as_str())
                {
                    edges.push(DependencyEdge {
                        from: parent.clone(),
                        to: npm_pkg(child_name, child_ver),
                    });
                }
            }
            collect_v1_edges(children, edges);
        }
    }
}

fn npm_name_from_path(path: &str) -> &str {
    let trimmed = path.trim_start_matches("node_modules/");
    if let Some(idx) = trimmed.rfind("node_modules/") {
        &trimmed[idx + "node_modules/".len()..]
    } else {
        trimmed
    }
}

fn yarn_name(descriptor: &str) -> String {
    let d = descriptor.trim().trim_matches('"');
    if let Some(rest) = d.strip_prefix('@') {
        if let Some(slash) = rest.find('/') {
            let after = &rest[slash + 1..];
            if let Some(at) = after.find('@') {
                return d[..1 + slash + 1 + at].to_string();
            }
        }
        return d.to_string();
    }
    d.split('@').next().unwrap_or(d).to_string()
}

/// Yarn Classic / Berry dependency stanzas.
pub fn yarn_lock_edges(
    content: &str,
) -> Result<(Vec<DependencyEdge>, Vec<String>), ParserError> {
    if content.contains("__metadata:") {
        match yarn_berry_edges(content) {
            Ok(parsed) => Ok(parsed),
            Err(_) => yarn_berry_line_edges(content),
        }
    } else {
        yarn_classic_edges(content)
    }
}

type YarnDep = (String, String);
type YarnClassicStanza = (Vec<String>, String, Vec<YarnDep>);
type YarnBerryStanza = (String, String, Vec<YarnDep>);

fn unique_pin(versions: &[String]) -> Option<String> {
    let mut uniq = versions.to_vec();
    uniq.sort();
    uniq.dedup();
    if uniq.len() == 1 {
        uniq.into_iter().next()
    } else {
        None
    }
}

fn yarn_descriptor_key(name: &str, spec: &str) -> String {
    if spec.is_empty() {
        name.to_string()
    } else {
        format!("{name}@{spec}")
    }
}

fn resolve_yarn_child(
    by_descriptor: &HashMap<String, String>,
    pins_by_name: &HashMap<String, Vec<String>>,
    child_name: &str,
    spec: &str,
) -> Option<String> {
    let key = yarn_descriptor_key(child_name, spec);
    if let Some(version) = by_descriptor.get(&key) {
        return Some(version.clone());
    }
    if spec.is_empty() {
        return pins_by_name
            .get(child_name)
            .and_then(|versions| unique_pin(versions));
    }
    None
}

fn yarn_classic_edges(
    content: &str,
) -> Result<(Vec<DependencyEdge>, Vec<String>), ParserError> {
    let mut stanzas: Vec<YarnClassicStanza> = Vec::new();
    let mut current_descriptors: Vec<String> = Vec::new();
    let mut current_version = String::new();
    let mut in_deps = false;
    let mut current_deps: Vec<YarnDep> = Vec::new();

    let flush = |descriptors: &mut Vec<String>,
                 version: &mut String,
                 deps: &mut Vec<YarnDep>,
                 stanzas: &mut Vec<YarnClassicStanza>| {
        if version.is_empty() {
            descriptors.clear();
            deps.clear();
            return;
        }
        stanzas.push((
            std::mem::take(descriptors),
            std::mem::take(version),
            std::mem::take(deps),
        ));
    };

    for line in content.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ')
            && !line.starts_with('\t')
            && line.contains(':')
        {
            flush(
                &mut current_descriptors,
                &mut current_version,
                &mut current_deps,
                &mut stanzas,
            );
            in_deps = false;
            let header = line.trim().trim_end_matches(':');
            for key in header.split(',') {
                current_descriptors
                    .push(key.trim().trim_matches('"').to_string());
            }
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("version ") {
            current_version = rest.trim().trim_matches('"').to_string();
            in_deps = false;
        } else if trimmed == "dependencies:"
            || trimmed == "optionalDependencies:"
            || trimmed == "peerDependencies:"
        {
            in_deps = true;
        } else if in_deps {
            if trimmed.ends_with(':') && !trimmed.contains(' ') {
                in_deps = false;
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            if let Some(name) = parts.next() {
                let spec =
                    parts.next().unwrap_or("").trim_matches('"').to_string();
                current_deps.push((yarn_name(name), spec));
            }
        }
    }
    flush(
        &mut current_descriptors,
        &mut current_version,
        &mut current_deps,
        &mut stanzas,
    );

    let mut by_descriptor: HashMap<String, String> = HashMap::new();
    let mut pins_by_name: HashMap<String, Vec<String>> = HashMap::new();
    for (descriptors, version, _) in &stanzas {
        for descriptor in descriptors {
            by_descriptor.insert(descriptor.clone(), version.clone());
            pins_by_name
                .entry(yarn_name(descriptor))
                .or_default()
                .push(version.clone());
        }
    }

    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    for (descriptors, parent_ver, deps) in &stanzas {
        let Some(first) = descriptors.first() else {
            continue;
        };
        let parent_name = yarn_name(first);
        let parent = npm_pkg(&parent_name, parent_ver);
        for (child_name, spec) in deps {
            match resolve_yarn_child(
                &by_descriptor,
                &pins_by_name,
                child_name,
                spec,
            ) {
                Some(child_ver) => edges.push(DependencyEdge {
                    from: parent.clone(),
                    to: npm_pkg(child_name, &child_ver),
                }),
                None => warnings.push(format!(
                    "yarn.lock edge {child_name} from {parent_name} could not be resolved"
                )),
            }
        }
    }
    Ok((edges, warnings))
}

fn yarn_berry_edges(
    content: &str,
) -> Result<(Vec<DependencyEdge>, Vec<String>), ParserError> {
    let value: serde_norway::Value =
        serde_norway::from_str(content).map_err(|e| {
            ParserError::Parse(format!("yarn berry YAML parse error: {e}"))
        })?;
    let Some(map) = value.as_mapping() else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut by_descriptor: HashMap<String, String> = HashMap::new();
    let mut pins_by_name: HashMap<String, Vec<String>> = HashMap::new();
    let mut stanzas: Vec<YarnBerryStanza> = Vec::new();
    for (key, entry) in map {
        let Some(key_str) = key.as_str() else {
            continue;
        };
        if key_str == "__metadata" {
            continue;
        }
        let Some(entry_map) = entry.as_mapping() else {
            continue;
        };
        let Some(ver) = entry_map
            .get(serde_norway::Value::String("version".into()))
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let mut descriptors = Vec::new();
        for part in key_str.split(',') {
            let descriptor = part.trim().trim_matches('"').to_string();
            if descriptor.is_empty() {
                continue;
            }
            by_descriptor.insert(descriptor.clone(), ver.to_string());
            pins_by_name
                .entry(yarn_name(&descriptor))
                .or_default()
                .push(ver.to_string());
            descriptors.push(descriptor);
        }
        let Some(first) = descriptors.first() else {
            continue;
        };
        let mut children = Vec::new();
        for section in
            ["dependencies", "optionalDependencies", "peerDependencies"]
        {
            if let Some(deps) = entry_map
                .get(serde_norway::Value::String(section.into()))
                .and_then(|v| v.as_mapping())
            {
                for (child, spec) in deps {
                    let Some(child) = child.as_str() else {
                        continue;
                    };
                    let spec = spec.as_str().unwrap_or("").to_string();
                    children.push((child.to_string(), spec));
                }
            }
        }
        stanzas.push((yarn_name(first), ver.to_string(), children));
    }
    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    for (parent_name, parent_ver, children) in stanzas {
        let parent = npm_pkg(&parent_name, &parent_ver);
        for (child_name, spec) in children {
            match resolve_yarn_child(
                &by_descriptor,
                &pins_by_name,
                &child_name,
                &spec,
            ) {
                Some(child_ver) => edges.push(DependencyEdge {
                    from: parent.clone(),
                    to: npm_pkg(&child_name, &child_ver),
                }),
                None => warnings.push(format!(
                    "yarn.lock edge {child_name} from {parent_name} could not be resolved"
                )),
            }
        }
    }
    Ok((edges, warnings))
}

fn yarn_berry_line_edges(
    content: &str,
) -> Result<(Vec<DependencyEdge>, Vec<String>), ParserError> {
    let mut stanzas: Vec<YarnClassicStanza> = Vec::new();
    let mut current_descriptors: Vec<String> = Vec::new();
    let mut current_version = String::new();
    let mut in_deps = false;
    let mut current_deps: Vec<YarnDep> = Vec::new();

    let flush = |descriptors: &mut Vec<String>,
                 version: &mut String,
                 deps: &mut Vec<YarnDep>,
                 stanzas: &mut Vec<YarnClassicStanza>| {
        if version.is_empty() {
            descriptors.clear();
            deps.clear();
            return;
        }
        stanzas.push((
            std::mem::take(descriptors),
            std::mem::take(version),
            std::mem::take(deps),
        ));
    };

    for line in content.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("__metadata") {
            flush(
                &mut current_descriptors,
                &mut current_version,
                &mut current_deps,
                &mut stanzas,
            );
            in_deps = false;
            current_descriptors.clear();
            continue;
        }
        if !line.starts_with(' ')
            && !line.starts_with('\t')
            && line.contains(':')
        {
            flush(
                &mut current_descriptors,
                &mut current_version,
                &mut current_deps,
                &mut stanzas,
            );
            in_deps = false;
            let header = line.trim().trim_end_matches(':');
            for key in header.split(',') {
                current_descriptors
                    .push(key.trim().trim_matches('"').to_string());
            }
            continue;
        }
        if current_descriptors.is_empty() {
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("version:") {
            current_version = rest.trim().trim_matches('"').to_string();
            in_deps = false;
        } else if trimmed == "dependencies:"
            || trimmed == "optionalDependencies:"
            || trimmed == "peerDependencies:"
        {
            in_deps = true;
        } else if in_deps {
            if trimmed.ends_with(':') && !trimmed.contains(' ') {
                in_deps = false;
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            if let Some(name) = parts.next() {
                let name = name.trim_end_matches(':');
                let spec =
                    parts.next().unwrap_or("").trim_matches('"').to_string();
                current_deps.push((yarn_name(name), spec));
            }
        }
    }
    flush(
        &mut current_descriptors,
        &mut current_version,
        &mut current_deps,
        &mut stanzas,
    );

    let mut by_descriptor: HashMap<String, String> = HashMap::new();
    let mut pins_by_name: HashMap<String, Vec<String>> = HashMap::new();
    for (descriptors, version, _) in &stanzas {
        for descriptor in descriptors {
            by_descriptor.insert(descriptor.clone(), version.clone());
            pins_by_name
                .entry(yarn_name(descriptor))
                .or_default()
                .push(version.clone());
        }
    }

    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    for (descriptors, parent_ver, deps) in &stanzas {
        let Some(first) = descriptors.first() else {
            continue;
        };
        let parent_name = yarn_name(first);
        let parent = npm_pkg(&parent_name, parent_ver);
        for (child_name, spec) in deps {
            match resolve_yarn_child(
                &by_descriptor,
                &pins_by_name,
                child_name,
                spec,
            ) {
                Some(child_ver) => edges.push(DependencyEdge {
                    from: parent.clone(),
                    to: npm_pkg(child_name, &child_ver),
                }),
                None => warnings.push(format!(
                    "yarn.lock edge {child_name} from {parent_name} could not be resolved"
                )),
            }
        }
    }
    Ok((edges, warnings))
}

fn strip_pnpm_peer(version: &str) -> String {
    version
        .split('(')
        .next()
        .unwrap_or(version)
        .trim()
        .to_string()
}

fn pnpm_key(key: &str) -> Option<(String, String)> {
    let key = key.trim().trim_start_matches('/').split('(').next()?;
    if let Some(rest) = key.strip_prefix('@') {
        let slash = rest.find('/')?;
        let after = &rest[slash + 1..];
        if let Some(at) = after.find('@') {
            let name_end = 1 + slash + 1 + at;
            return Some((
                key[..name_end].to_string(),
                key[name_end + 1..].to_string(),
            ));
        }
        if let Some(vslash) = after.rfind('/') {
            return Some((
                key[..1 + slash + 1 + vslash].to_string(),
                after[vslash + 1..].to_string(),
            ));
        }
        return None;
    }
    if let Some(at) = key.find('@') {
        return Some((key[..at].to_string(), key[at + 1..].to_string()));
    }
    if let Some(slash) = key.rfind('/') {
        return Some((key[..slash].to_string(), key[slash + 1..].to_string()));
    }
    None
}

type LockGraph = (Vec<GraphRoot>, Vec<DependencyEdge>, Vec<String>);

/// pnpm importers and package/snapshot dependency maps.
pub fn pnpm_lock_edges(content: &str) -> Result<LockGraph, ParserError> {
    let value: serde_norway::Value =
        serde_norway::from_str(content).map_err(|e| {
            ParserError::Parse(format!("pnpm-lock.yaml parse error: {e}"))
        })?;
    let mut roots = Vec::new();
    if let Some(importers) =
        value.get("importers").and_then(|v| v.as_mapping())
    {
        for (_path, importer) in importers {
            for (section, scope) in [
                ("dependencies", DependencyScope::Production),
                ("optionalDependencies", DependencyScope::Optional),
                ("devDependencies", DependencyScope::Development),
            ] {
                if let Some(deps) =
                    importer.get(section).and_then(|v| v.as_mapping())
                {
                    for (name, spec) in deps {
                        let Some(name) = name.as_str() else {
                            continue;
                        };
                        let version = strip_pnpm_peer(
                            spec.get("version")
                                .and_then(|v| v.as_str())
                                .or_else(|| spec.as_str())
                                .unwrap_or(""),
                        );
                        roots.push(GraphRoot {
                            package: npm_pkg(name, &version),
                            scope,
                        });
                    }
                }
            }
        }
    } else if let Some(deps) =
        value.get("dependencies").and_then(|v| v.as_mapping())
    {
        for (name, spec) in deps {
            let Some(name) = name.as_str() else {
                continue;
            };
            let version = strip_pnpm_peer(
                spec.get("version")
                    .and_then(|v| v.as_str())
                    .or_else(|| spec.as_str())
                    .unwrap_or(""),
            );
            roots.push(GraphRoot {
                package: npm_pkg(name, &version),
                scope: DependencyScope::Production,
            });
        }
    }

    let mut pins_by_name: HashMap<String, Vec<String>> = HashMap::new();
    let mut dep_maps: HashMap<(String, String), Vec<(String, String)>> =
        HashMap::new();
    for section in ["packages", "snapshots"] {
        if let Some(map) = value.get(section).and_then(|v| v.as_mapping()) {
            for (key, entry) in map {
                let Some(key) = key.as_str() else {
                    continue;
                };
                let Some((name, version)) = pnpm_key(key) else {
                    continue;
                };
                let version = strip_pnpm_peer(&version);
                pins_by_name
                    .entry(name.clone())
                    .or_default()
                    .push(version.clone());
                let mut children = Vec::new();
                for dep_section in [
                    "dependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ] {
                    if let Some(deps) =
                        entry.get(dep_section).and_then(|v| v.as_mapping())
                    {
                        for (child, spec) in deps {
                            let Some(child) = child.as_str() else {
                                continue;
                            };
                            let child_ver = strip_pnpm_peer(
                                spec.as_str()
                                    .or_else(|| {
                                        spec.get("version")
                                            .and_then(|v| v.as_str())
                                    })
                                    .unwrap_or(""),
                            );
                            children.push((child.to_string(), child_ver));
                        }
                    }
                }
                dep_maps.insert((name, version), children);
            }
        }
    }

    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    for ((parent_name, parent_ver), children) in dep_maps {
        let parent = npm_pkg(&parent_name, &parent_ver);
        for (child_name, child_ver) in children {
            let resolved = if !child_ver.is_empty() {
                child_ver
            } else if let Some(v) = pins_by_name
                .get(&child_name)
                .and_then(|versions| unique_pin(versions))
            {
                v
            } else {
                warnings.push(format!(
                    "pnpm-lock.yaml edge {child_name} from {parent_name} could not be resolved"
                ));
                continue;
            };
            edges.push(DependencyEdge {
                from: parent.clone(),
                to: npm_pkg(&child_name, &resolved),
            });
        }
    }
    Ok((roots, edges, warnings))
}

fn bun_resolved_version(spec: &str) -> bool {
    let spec = spec.trim();
    let numeric = spec.strip_prefix('v').unwrap_or(spec);
    numeric.chars().next().is_some_and(|ch| ch.is_ascii_digit())
        && !spec.contains(':')
}

fn parse_bun_ref(spec: &str) -> Option<(String, String)> {
    let spec = spec.trim();
    if let Some(rest) = spec.strip_prefix('@') {
        let at = rest.rfind('@')?;
        return Some((
            format!("@{}", &rest[..at]),
            rest[at + 1..].to_string(),
        ));
    }
    let at = spec.rfind('@')?;
    Some((spec[..at].to_string(), spec[at + 1..].to_string()))
}

/// bun.lock dependency maps when the entry object records them.
pub fn bun_lock_edges(
    content: &str,
) -> Result<(Vec<DependencyEdge>, Vec<String>), ParserError> {
    let cleaned = strip_jsonc_for_graph(content);
    let value: Value = serde_json::from_str(&cleaned).map_err(|e| {
        ParserError::Parse(format!("bun.lock parse error: {e}"))
    })?;
    let Some(packages) = value.get("packages").and_then(|v| v.as_object())
    else {
        return Ok((
            Vec::new(),
            vec![
                "bun.lock has no packages map; omitting dependency paths"
                    .to_string(),
            ],
        ));
    };
    let mut by_key: HashMap<String, (String, String)> = HashMap::new();
    let mut pins_by_name: HashMap<String, Vec<String>> = HashMap::new();
    for (key, entry) in packages {
        let (name, version) = match entry {
            Value::Array(arr) => {
                let first = arr.first().and_then(|v| v.as_str()).unwrap_or("");
                parse_bun_ref(first)
                    .unwrap_or_else(|| (key.clone(), String::new()))
            }
            Value::Object(map) => (
                key.clone(),
                map.get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            ),
            Value::String(s) => {
                parse_bun_ref(s).unwrap_or_else(|| (key.clone(), s.clone()))
            }
            _ => continue,
        };
        if version.is_empty() {
            continue;
        }
        pins_by_name
            .entry(name.clone())
            .or_default()
            .push(version.clone());
        by_key.insert(key.clone(), (name, version));
    }
    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    let mut saw_deps = false;
    for (key, entry) in packages {
        let Some((parent_name, parent_ver)) = by_key.get(key) else {
            continue;
        };
        let parent = npm_pkg(parent_name, parent_ver);
        let dep_obj = match entry {
            Value::Object(map) => map.get("dependencies"),
            Value::Array(arr) => {
                arr.iter().find_map(|v| v.get("dependencies"))
            }
            _ => None,
        };
        let Some(deps) = dep_obj.and_then(|v| v.as_object()) else {
            continue;
        };
        saw_deps = true;
        for (child_name, spec) in deps {
            let spec_ver = spec.as_str().unwrap_or("");
            let nested_key = format!("{key}/{child_name}");
            let resolved = if bun_resolved_version(spec_ver) {
                Some(spec_ver.to_string())
            } else if let Some((_, version)) = by_key.get(&nested_key) {
                Some(version.clone())
            } else {
                pins_by_name
                    .get(child_name)
                    .and_then(|versions| unique_pin(versions))
            };
            match resolved {
                Some(child_ver) => edges.push(DependencyEdge {
                    from: parent.clone(),
                    to: npm_pkg(child_name, &child_ver),
                }),
                None => warnings.push(format!(
                    "bun.lock edge {child_name} from {parent_name} could not be resolved"
                )),
            }
        }
    }
    if !saw_deps {
        warnings.push(
            "bun.lock entries have no dependency maps; omitting dependency paths"
                .to_string(),
        );
    }
    Ok((edges, warnings))
}

/// Dispatch lock graph extraction by basename.
pub fn lock_graph_for(lock_name: &str, content: &str) -> LockGraph {
    match lock_name {
        "package-lock.json" | "npm-shrinkwrap.json" => {
            match (npm_lock_roots(content), npm_lock_edges(content)) {
                (Ok(roots), Ok((edges, warnings))) => (roots, edges, warnings),
                _ => (
                    Vec::new(),
                    Vec::new(),
                    vec![
                        "npm lock edges could not be parsed; omitting dependency paths"
                            .to_string(),
                    ],
                ),
            }
        }
        "yarn.lock" => match yarn_lock_edges(content) {
            Ok((edges, warnings)) => (Vec::new(), edges, warnings),
            Err(_) => (
                Vec::new(),
                Vec::new(),
                vec![
                    "yarn.lock edges could not be parsed; omitting dependency paths"
                        .to_string(),
                ],
            ),
        },
        "pnpm-lock.yaml" => match pnpm_lock_edges(content) {
            Ok(parsed) => parsed,
            Err(_) => (
                Vec::new(),
                Vec::new(),
                vec![
                    "pnpm-lock.yaml edges could not be parsed; omitting dependency paths"
                        .to_string(),
                ],
            ),
        },
        "bun.lock" => match bun_lock_edges(content) {
            Ok((edges, warnings)) => (Vec::new(), edges, warnings),
            Err(_) => (
                Vec::new(),
                Vec::new(),
                vec![
                    "bun.lock edges could not be parsed; omitting dependency paths"
                        .to_string(),
                ],
            ),
        },
        _ => (Vec::new(), Vec::new(), Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_json_roots_split_scopes() {
        let content = r#"{
          "dependencies": {"lodash": "4.17.21"},
          "optionalDependencies": {"fsevents": "2.3.0"},
          "devDependencies": {"typescript": "5.0.0"}
        }"#;
        let roots = package_json_roots(content).unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "lodash"
                && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "fsevents"
                && r.scope == DependencyScope::Optional
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "typescript"
                && r.scope == DependencyScope::Development
        }));
    }

    #[test]
    fn npm_v3_edges_resolve_nested_and_scoped() {
        let content = r#"{
          "lockfileVersion": 3,
          "packages": {
            "": {},
            "node_modules/foo": {
              "version": "1.0.0",
              "dependencies": {"@scope/bar": "2.0.0", "dup": "1.0.0"}
            },
            "node_modules/@scope/bar": {"version": "2.0.0"},
            "node_modules/dup": {"version": "1.0.0"},
            "node_modules/foo/node_modules/dup": {"version": "2.0.0"}
          }
        }"#;
        let (edges, warnings) = npm_lock_edges(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(edges.iter().any(|e| {
            e.from.name == "foo"
                && e.to.name == "@scope/bar"
                && e.to.version == "2.0.0"
        }));
        assert!(edges.iter().any(|e| {
            e.from.name == "foo"
                && e.to.name == "dup"
                && e.to.version == "2.0.0"
        }));
    }

    #[test]
    fn npm_v1_nested_edges() {
        let content = r#"{
          "lockfileVersion": 1,
          "dependencies": {
            "left-pad": {
              "version": "1.3.0",
              "dependencies": { "ms": { "version": "2.1.0" } }
            }
          }
        }"#;
        let (edges, _) = npm_lock_edges(content).unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from.name, "left-pad");
        assert_eq!(edges[0].to.name, "ms");
    }

    #[test]
    fn yarn_classic_duplicate_names_resolve_requested_range() {
        let content = r#"# yarn lockfile v1

foo@^1.0.0:
  version "1.0.0"
  dependencies:
    lodash "^3.0.0"

lodash@^3.0.0:
  version "3.10.1"

lodash@^4.17.0:
  version "4.17.21"
"#;
        let (edges, warnings) = yarn_lock_edges(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(edges.iter().any(|e| {
            e.from.name == "foo"
                && e.to.name == "lodash"
                && e.to.version == "3.10.1"
        }));
    }

    #[test]
    fn yarn_berry_duplicate_names_resolve_requested_range() {
        let content = r#"
__metadata:
  version: 6
"foo@npm:^1.0.0":
  version: 1.0.0
  dependencies:
    lodash: "npm:^3.0.0"
"lodash@npm:^3.0.0":
  version: 3.10.1
"lodash@npm:^4.17.0":
  version: 4.17.21
"#;
        let (edges, warnings) = yarn_lock_edges(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(edges.iter().any(|e| {
            e.from.name == "foo"
                && e.to.name == "lodash"
                && e.to.version == "3.10.1"
        }));
    }

    #[test]
    fn pnpm_strips_peer_suffixes_from_versions() {
        let content = r#"
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      foo:
        specifier: 1.0.0
        version: 1.0.0(bar@2.0.0)
packages:
  /foo@1.0.0(bar@2.0.0):
    resolution: {integrity: sha512-x}
snapshots:
  /foo@1.0.0(bar@2.0.0):
    dependencies:
      bar: 2.0.0(peer@1.0.0)
  /bar@2.0.0(peer@1.0.0):
    resolution: {integrity: sha512-y}
"#;
        let (roots, edges, warnings) = pnpm_lock_edges(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(roots.iter().any(|r| {
            r.package.name == "foo" && r.package.version == "1.0.0"
        }));
        assert!(edges.iter().any(|e| {
            e.from.name == "foo"
                && e.from.version == "1.0.0"
                && e.to.name == "bar"
                && e.to.version == "2.0.0"
        }));
    }

    #[test]
    fn pnpm_fallback_does_not_use_last_duplicate_version() {
        let content = r#"
lockfileVersion: '6.0'
packages:
  /foo@1.0.0:
    dependencies:
      lodash: ""
  /lodash@3.10.1: {}
  /lodash@4.17.21: {}
"#;
        let (_roots, edges, warnings) = pnpm_lock_edges(content).unwrap();
        assert!(
            !edges
                .iter()
                .any(|e| { e.from.name == "foo" && e.to.name == "lodash" }),
            "ambiguous duplicate pins must not invent an edge: {edges:?} {warnings:?}"
        );
    }

    #[test]
    fn bun_duplicate_names_keep_distinct_versions() {
        let content = r#"{
          "packages": {
            "foo": ["foo@1.0.0", "", { "dependencies": { "lodash": "3.10.1" } }],
            "lodash": ["lodash@4.17.21", "", {}],
            "foo/lodash": ["lodash@3.10.1", "", {}]
          }
        }"#;
        let (edges, warnings) = bun_lock_edges(content).unwrap();
        assert!(
            edges.iter().any(|e| {
                e.from.name == "foo"
                    && e.to.name == "lodash"
                    && e.to.version == "3.10.1"
            }),
            "{edges:?} {warnings:?}"
        );
    }

    #[test]
    fn npm_lock_roots_come_from_root_package_entry() {
        let content = r#"{
          "lockfileVersion": 3,
          "packages": {
            "": {
              "dependencies": {"foo": "1.0.0"},
              "devDependencies": {"typescript": "5.0.0"},
              "optionalDependencies": {"fsevents": "2.3.0"}
            },
            "node_modules/foo": {
              "version": "1.0.0",
              "dependencies": {"bar": "2.0.0"}
            },
            "node_modules/bar": {"version": "2.0.0"},
            "node_modules/typescript": {"version": "5.0.0", "dev": true},
            "node_modules/fsevents": {"version": "2.3.0", "optional": true}
          }
        }"#;
        let (roots, edges, warnings) =
            lock_graph_for("package-lock.json", content);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(roots.iter().any(|r| {
            r.package.name == "foo" && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "typescript"
                && r.scope == DependencyScope::Development
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "fsevents"
                && r.scope == DependencyScope::Optional
        }));
        assert!(
            edges
                .iter()
                .any(|e| e.from.name == "foo" && e.to.name == "bar")
        );
    }

    #[test]
    fn npm_lock_records_peer_dependency_edges() {
        let content = r#"{
          "lockfileVersion": 3,
          "packages": {
            "": {"dependencies": {"foo": "1.0.0"}},
            "node_modules/foo": {
              "version": "1.0.0",
              "peerDependencies": {"react": "18.0.0"}
            },
            "node_modules/react": {"version": "18.2.0"}
          }
        }"#;
        let (_roots, edges, warnings) =
            lock_graph_for("package-lock.json", content);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            edges.iter().any(|e| {
                e.from.name == "foo"
                    && e.to.name == "react"
                    && e.to.version == "18.2.0"
            }),
            "{edges:?}"
        );
    }

    #[test]
    fn yarn_classic_records_optional_dependency_edges() {
        let content = r#"# yarn lockfile v1

foo@^1.0.0:
  version "1.0.0"
  dependencies:
    bar "^1.0.0"
  optionalDependencies:
    baz "^2.0.0"

bar@^1.0.0:
  version "1.0.0"

baz@^2.0.0:
  version "2.0.0"
"#;
        let (edges, warnings) = yarn_lock_edges(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            edges
                .iter()
                .any(|e| e.from.name == "foo" && e.to.name == "bar")
        );
        assert!(
            edges
                .iter()
                .any(|e| e.from.name == "foo" && e.to.name == "baz")
        );
    }

    #[test]
    fn yarn_unique_pin_does_not_override_unmatched_descriptor() {
        let content = r#"# yarn lockfile v1

foo@^1.0.0:
  version "1.0.0"
  dependencies:
    lodash "^3.0.0"

lodash@^4.17.0:
  version "4.17.21"
"#;
        let (edges, warnings) = yarn_lock_edges(content).unwrap();
        assert!(
            !edges
                .iter()
                .any(|e| e.from.name == "foo" && e.to.name == "lodash"),
            "unmatched descriptor must not invent a unique-pin edge: {edges:?} {warnings:?}"
        );
        assert!(!warnings.is_empty());
    }

    #[test]
    fn yarn_berry_line_fallback_extracts_edges_when_yaml_fails() {
        // Trailing unterminated flow sequence makes YAML fail; line parse
        // still sees version and dependency fields.
        let content = r#"
__metadata:
  version: 6

"foo@npm:^1.0.0":
  version: 1.2.0
  resolution: "foo@npm:1.2.0"
  dependencies:
    bar: "npm:^2.0.0"

"bar@npm:^2.0.0":
  version: 2.0.0
  resolution: "bar@npm:2.0.0"
broken: [unterminated
"#;
        let (edges, warnings) = yarn_lock_edges(content).unwrap();
        assert!(
            edges.iter().any(|e| {
                e.from.name == "foo"
                    && e.to.name == "bar"
                    && e.to.version == "2.0.0"
            }),
            "{edges:?} {warnings:?}"
        );
    }

    #[test]
    fn bun_does_not_treat_latest_as_a_resolved_version() {
        let content = r#"{
          "packages": {
            "foo": ["foo@1.0.0", "", { "dependencies": { "lodash": "latest" } }],
            "lodash": ["lodash@4.17.21", "", {}]
          }
        }"#;
        let (edges, warnings) = bun_lock_edges(content).unwrap();
        assert!(
            edges.iter().any(|e| {
                e.from.name == "foo"
                    && e.to.name == "lodash"
                    && e.to.version == "4.17.21"
            }),
            "latest must resolve through the unique pin, not hop version latest: {edges:?} {warnings:?}"
        );
        assert!(!edges.iter().any(|e| e.to.version == "latest"));
    }

    #[test]
    fn parse_errors_and_lock_dispatch() {
        assert!(package_json_roots("{").is_err());
        assert!(npm_lock_edges("{").is_err());
        assert!(npm_lock_roots("{").is_err());
        assert!(
            pnpm_lock_edges(
                ":
  -"
            )
            .is_err()
        );
        assert!(bun_lock_edges("{").is_err());
        let unknown = lock_graph_for("other.lock", "{}");
        assert!(unknown.0.is_empty() && unknown.1.is_empty());
        let bad_npm = lock_graph_for("package-lock.json", "{");
        assert!(bad_npm.2.iter().any(|w| w.contains("npm lock")));
        let bad_yarn = lock_graph_for("yarn.lock", ":\n  -");
        // Classic line parser accepts this; berry YAML failure falls back.
        let _ = bad_yarn;
        let bad_pnpm = lock_graph_for(
            "pnpm-lock.yaml",
            ":
  -",
        );
        assert!(bad_pnpm.2.iter().any(|w| w.contains("pnpm-lock")));
        let bad_bun = lock_graph_for("bun.lock", "{");
        assert!(bad_bun.2.iter().any(|w| w.contains("bun.lock")));
        let shrink = lock_graph_for(
            "npm-shrinkwrap.json",
            r#"{"packages":{"":{"dependencies":{"foo":"1.0.0"}},"node_modules/foo":{"version":"1.0.0"}}}"#,
        );
        assert!(shrink.0.iter().any(|r| r.package.name == "foo"));
    }

    #[test]
    fn npm_unresolved_nested_walk_and_v1_roots() {
        let nested = r#"{
          "packages": {
            "": {"dependencies": {"foo": "1.0.0"}},
            "node_modules/foo/node_modules/bar": {
              "version": "1.0.0",
              "dependencies": {"baz": "1.0.0", "missing": "1.0.0"}
            },
            "node_modules/foo": {"version": "2.0.0"},
            "node_modules/baz": {"version": "1.0.0"},
            "node_modules/no-version": {}
          }
        }"#;
        let (edges, warnings) = npm_lock_edges(nested).unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e.from.name == "bar" && e.to.name == "baz")
        );
        assert!(warnings.iter().any(|w| w.contains("missing")));

        let v1 = r#"{
          "dependencies": {
            "left-pad": {
              "version": "1.3.0",
              "dependencies": { "ms": { "version": "2.1.0" }, "nov": {} }
            },
            "skip": {}
          }
        }"#;
        let roots = npm_lock_roots(v1).unwrap();
        assert!(roots.iter().any(|r| r.package.name == "left-pad"));
        let (edges, _) = npm_lock_edges(v1).unwrap();
        assert!(edges.iter().any(|e| e.to.name == "ms"));
        let empty_roots = npm_lock_roots("{}").unwrap();
        assert!(empty_roots.is_empty());
        let no_root_pkg = npm_lock_roots(
            r#"{"packages":{"node_modules/foo":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        assert!(no_root_pkg.is_empty());
    }

    #[test]
    fn yarn_scoped_names_classic_and_berry_warnings() {
        assert_eq!(yarn_name("@scope/pkg@^1.0.0"), "@scope/pkg");
        assert_eq!(yarn_name("@scope/pkg"), "@scope/pkg");
        let classic = r#"# yarn lockfile v1

foo@^1.0.0, foo@^1.2.0:
  version "1.2.0"
  dependencies:
    "@scope/pkg" "^1.0.0"
    missing "^1.0.0"
  optionalDependencies:
    opt "^1.0.0"
  something:
    ignored true

"@scope/pkg@^1.0.0":
  version "1.0.0"

opt@^1.0.0:
  version "1.0.0"

noversion@^1.0.0:
  dependencies:
    foo "^1.0.0"
"#;
        let (edges, warnings) = yarn_classic_edges(classic).unwrap();
        assert!(edges.iter().any(|e| e.to.name == "@scope/pkg"));
        assert!(warnings.iter().any(|w| w.contains("missing")));

        let berry_ok = r#"
__metadata:
  version: 6
"?":
  version: 1.0.0
"foo@npm:^1.0.0":
  version: 1.0.0
  dependencies:
    missing: "npm:^1.0.0"
    foo: "npm:^1.0.0"
"#;
        let (edges, warnings) = yarn_berry_edges(berry_ok).unwrap();
        assert!(warnings.iter().any(|w| w.contains("missing")));
        let _ = edges;
        let not_map = yarn_berry_edges("[]").unwrap();
        assert!(not_map.0.is_empty());
        let (edges, warnings) = yarn_berry_line_edges(
            "__metadata:\n  version: 6\norphan\n\"foo@npm:^1.0.0\":\n  version: 1.0.0\n  dependencies:\n    bar: \"npm:^2.0.0\"\n    missing: \"npm:^1.0.0\"\n  checksum: x\n\"bar@npm:^2.0.0\":\n  version: 2.0.0\n",
        )
        .unwrap();
        assert!(edges.iter().any(|e| e.to.name == "bar"));
        assert!(warnings.iter().any(|w| w.contains("missing")));
        let fallback = yarn_lock_edges("__metadata:\n  version: 6\nbroken: [unterminated\n\"foo@npm:^1.0.0\":\n  version: 1.0.0\n").unwrap();
        let _ = fallback;
    }

    #[test]
    fn pnpm_legacy_dependencies_scoped_keys_and_warnings() {
        assert_eq!(
            pnpm_key("/@scope/pkg@1.0.0"),
            Some(("@scope/pkg".into(), "1.0.0".into()))
        );
        assert_eq!(
            pnpm_key("/@scope/pkg/1.0.0"),
            Some(("@scope/pkg".into(), "1.0.0".into()))
        );
        assert!(pnpm_key("/@scope").is_none());
        assert_eq!(
            pnpm_key("foo/1.0.0"),
            Some(("foo".into(), "1.0.0".into()))
        );
        assert!(pnpm_key("nosep").is_none());

        let legacy = r#"
lockfileVersion: 5.4
dependencies:
  foo: 1.0.0
packages:
  /foo@1.0.0:
    dependencies:
      bar: 2.0.0
      missing: ""
  /bar@2.0.0: {}
  not-a-key: {}
"#;
        let (roots, edges, warnings) = pnpm_lock_edges(legacy).unwrap();
        assert!(roots.iter().any(|r| r.package.name == "foo"));
        assert!(edges.iter().any(|e| e.to.name == "bar"));
        assert!(warnings.iter().any(|w| w.contains("missing")));

        let importers = r#"
importers:
  .:
    dependencies:
      foo:
        specifier: 1.0.0
        version: 1.0.0
    optionalDependencies:
      opt: 1.0.0
    devDependencies:
      dev:
        version: 1.0.0
    1: {}
snapshots:
  /foo@1.0.0:
    optionalDependencies:
      opt: 1.0.0
    peerDependencies:
      peer:
        version: 1.0.0
  /opt@1.0.0: {}
  /peer@1.0.0: {}
"#;
        let (roots, edges, warnings) = pnpm_lock_edges(importers).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(roots.iter().any(|r| {
            r.package.name == "opt" && r.scope == DependencyScope::Optional
        }));
        assert!(edges.iter().any(|e| e.to.name == "peer"));
    }

    #[test]
    fn bun_object_string_missing_packages_and_unresolved() {
        assert!(parse_bun_ref("@scope/pkg@1.2.3").is_some());
        assert!(parse_bun_ref("noscopeless").is_none());
        assert!(bun_resolved_version("1.2.3"));
        assert!(!bun_resolved_version("latest"));

        let no_map = bun_lock_edges("{}").unwrap();
        assert!(no_map.1.iter().any(|w| w.contains("no packages map")));

        let mixed = r#"{
          "packages": {
            "foo": { "version": "1.0.0", "dependencies": { "bar": "2.0.0", "missing": "latest" } },
            "bar": "bar@2.0.0",
            "empty": { "version": "" },
            "weird": 1,
            "nested": ["not-a-ref", "", { "dependencies": { "bar": "" } }]
          }
        }"#;
        let (edges, warnings) = bun_lock_edges(mixed).unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e.from.name == "foo" && e.to.name == "bar")
        );
        assert!(warnings.iter().any(|w| w.contains("missing")));

        let no_deps =
            bun_lock_edges(r#"{"packages":{"foo":["foo@1.0.0","",{}]}}"#)
                .unwrap();
        assert!(no_deps.1.iter().any(|w| w.contains("no dependency maps")));
        let via_lock = lock_graph_for(
            "bun.lock",
            r#"{"packages":{"foo":["foo@1.0.0","",{"dependencies":{"bar":"1.0.0"}}],"bar":["bar@1.0.0","",{}]}}"#,
        );
        assert!(via_lock.1.iter().any(|e| e.to.name == "bar"));
        let yarn_ok =
            lock_graph_for("yarn.lock", "foo@^1.0.0:\n  version \"1.0.0\"\n");
        assert!(yarn_ok.2.is_empty());
        let pnpm_ok =
            lock_graph_for("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        assert!(pnpm_ok.2.is_empty());
    }
}
