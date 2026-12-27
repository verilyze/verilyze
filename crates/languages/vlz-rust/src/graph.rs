// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Cargo manifest roots and lock / metadata edges (W6-1).

use vlz_db::{CRATES_IO_ECOSYSTEM, Package};
use vlz_manifest_parser::{
    DependencyEdge, DependencyScope, GraphRoot, ParserError,
};

fn crate_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: version.to_string(),
        ecosystem: Some(CRATES_IO_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

fn scope_for_section(section: &str, optional: bool) -> DependencyScope {
    if optional {
        return DependencyScope::Optional;
    }
    match section {
        "dev-dependencies" | "build-dependencies" => {
            DependencyScope::Development
        }
        _ => DependencyScope::Production,
    }
}

/// Direct roots from Cargo.toml dependency tables.
pub fn cargo_toml_roots(content: &str) -> Result<Vec<GraphRoot>, ParserError> {
    let value: toml::Value = toml::from_str(content).map_err(|e| {
        ParserError::Parse(format!("Cargo.toml parse error: {e}"))
    })?;
    let mut roots = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let Some(deps) = value.get(section).and_then(|d| d.as_table()) else {
            continue;
        };
        for (name, val) in deps {
            let optional = val
                .as_table()
                .and_then(|t| t.get("optional"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let version = if let Some(s) = val.as_str() {
                s.to_string()
            } else if let Some(tbl) = val.as_table() {
                tbl.get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("any")
                    .to_string()
            } else {
                continue;
            };
            roots.push(GraphRoot {
                package: crate_pkg(name, &version),
                scope: scope_for_section(section, optional),
            });
        }
    }
    Ok(roots)
}

fn parse_dep_spec(spec: &str) -> (String, Option<String>) {
    let spec = spec.trim();
    if let Some((name, version)) = spec.split_once(' ') {
        (name.to_string(), Some(version.trim().to_string()))
    } else {
        (spec.to_string(), None)
    }
}

fn unique_or_named<'a>(
    packages: &'a [Package],
    name: &str,
    version: Option<&str>,
) -> Option<&'a Package> {
    if let Some(version) = version {
        return packages
            .iter()
            .find(|p| p.name == name && p.version == version);
    }
    let matches: Vec<&Package> =
        packages.iter().filter(|p| p.name == name).collect();
    if matches.len() == 1 {
        Some(matches[0])
    } else {
        None
    }
}

/// Parent -> child edges from Cargo.lock `dependencies` arrays.
pub fn cargo_lock_edges(
    content: &str,
) -> Result<(Vec<DependencyEdge>, Vec<String>), ParserError> {
    let value: toml::Value = toml::from_str(content).map_err(|e| {
        ParserError::Parse(format!("Cargo.lock parse error: {e}"))
    })?;
    let mut packages = Vec::new();
    let mut raw_deps: Vec<(Package, Vec<String>)> = Vec::new();
    let mut warnings = Vec::new();
    if let Some(arr) = value.get("package").and_then(|p| p.as_array()) {
        for entry in arr {
            let Some(tbl) = entry.as_table() else {
                continue;
            };
            let Some(name) = tbl.get("name").and_then(|n| n.as_str()) else {
                continue;
            };
            let version =
                tbl.get("version").and_then(|v| v.as_str()).unwrap_or("any");
            let pkg = crate_pkg(name, version);
            packages.push(pkg.clone());
            let mut deps = Vec::new();
            if let Some(list) =
                tbl.get("dependencies").and_then(|d| d.as_array())
            {
                for item in list {
                    if let Some(spec) = item.as_str() {
                        deps.push(spec.to_string());
                    } else {
                        warnings.push(
                            "Cargo.lock dependency entry is not a string"
                                .to_string(),
                        );
                    }
                }
            }
            raw_deps.push((pkg, deps));
        }
    }
    let mut edges = Vec::new();
    for (parent, deps) in raw_deps {
        for spec in deps {
            let (name, version) = parse_dep_spec(&spec);
            match unique_or_named(&packages, &name, version.as_deref()) {
                Some(child) => edges.push(DependencyEdge {
                    from: parent.clone(),
                    to: child.clone(),
                }),
                None => warnings.push(format!(
                    "Cargo.lock edge {name} from {} could not be resolved",
                    parent.name
                )),
            }
        }
    }
    Ok((edges, warnings))
}

type MetadataGraph = (Vec<Package>, Vec<DependencyEdge>, Vec<String>);

/// Edges from `cargo metadata` `resolve.nodes`.
pub fn cargo_metadata_edges(json: &str) -> Result<MetadataGraph, ParserError> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| {
            ParserError::Parse(format!("cargo metadata JSON parse error: {e}"))
        })?;
    let mut id_to_pkg = std::collections::HashMap::new();
    let mut packages = Vec::new();
    if let Some(arr) = value.get("packages").and_then(|p| p.as_array()) {
        for entry in arr {
            if let (Some(id), Some(name), Some(version)) = (
                entry.get("id").and_then(|v| v.as_str()),
                entry.get("name").and_then(|v| v.as_str()),
                entry.get("version").and_then(|v| v.as_str()),
            ) {
                let pkg = crate_pkg(name, version);
                id_to_pkg.insert(id.to_string(), pkg.clone());
                packages.push(pkg);
            }
        }
    }
    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    if let Some(nodes) = value
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(|n| n.as_array())
    {
        for node in nodes {
            let Some(id) = node.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(parent) = id_to_pkg.get(id) else {
                warnings
                    .push(format!("cargo metadata node {id} has no package"));
                continue;
            };
            let Some(deps) =
                node.get("dependencies").and_then(|d| d.as_array())
            else {
                continue;
            };
            for dep in deps {
                let Some(dep_id) = dep.as_str() else {
                    continue;
                };
                match id_to_pkg.get(dep_id) {
                    Some(child) => edges.push(DependencyEdge {
                        from: parent.clone(),
                        to: child.clone(),
                    }),
                    None => warnings.push(format!(
                        "cargo metadata edge {dep_id} could not be resolved"
                    )),
                }
            }
        }
    } else {
        warnings.push(
            "cargo metadata JSON has no resolve.nodes; omitting dependency paths"
                .to_string(),
        );
    }
    Ok((packages, edges, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_toml_roots_map_optional_and_dev() {
        let content = r#"
[dependencies]
serde = "1.0"
maybe = { version = "1", optional = true }

[dev-dependencies]
pretty = "0.1"

[build-dependencies]
cc = "1"
"#;
        let roots = cargo_toml_roots(content).unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "serde" && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "maybe" && r.scope == DependencyScope::Optional
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "pretty"
                && r.scope == DependencyScope::Development
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "cc" && r.scope == DependencyScope::Development
        }));
    }

    #[test]
    fn cargo_lock_edges_resolve_name_and_version() {
        let content = r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde",
 "dup 2.0.0",
]

[[package]]
name = "serde"
version = "1.0.228"

[[package]]
name = "dup"
version = "1.0.0"

[[package]]
name = "dup"
version = "2.0.0"
"#;
        let (edges, warnings) = cargo_lock_edges(content).unwrap();
        assert!(warnings.is_empty());
        assert!(edges.iter().any(|e| {
            e.from.name == "app"
                && e.to.name == "serde"
                && e.to.version == "1.0.228"
        }));
        assert!(edges.iter().any(|e| {
            e.from.name == "app"
                && e.to.name == "dup"
                && e.to.version == "2.0.0"
        }));
    }

    #[test]
    fn cargo_metadata_edges_use_resolve_nodes() {
        let json = r#"{
          "packages": [
            {"id": "app 0.1.0", "name": "app", "version": "0.1.0"},
            {"id": "serde 1.0.0", "name": "serde", "version": "1.0.0"}
          ],
          "resolve": {
            "nodes": [
              {"id": "app 0.1.0", "dependencies": ["serde 1.0.0"]},
              {"id": "serde 1.0.0", "dependencies": []}
            ]
          }
        }"#;
        let (_pkgs, edges, warnings) = cargo_metadata_edges(json).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from.name, "app");
        assert_eq!(edges[0].to.name, "serde");
    }

    #[test]
    fn cargo_toml_rejects_invalid_and_skips_non_table_deps() {
        assert!(cargo_toml_roots("[").is_err());
        let roots = cargo_toml_roots(
            "[dependencies]\nserde = \"1\"\nbad = 1\npathdep = { path = \"x\" }\n",
        )
        .unwrap();
        assert!(roots.iter().any(|r| r.package.name == "serde"));
        assert!(roots.iter().any(|r| {
            r.package.name == "pathdep" && r.package.version == "any"
        }));
        assert!(!roots.iter().any(|r| r.package.name == "bad"));
    }

    #[test]
    fn cargo_lock_warns_on_ambiguous_or_missing_and_non_string() {
        assert!(cargo_lock_edges("[").is_err());
        let content = r#"
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["dup", "missing", 1]

[[package]]
name = "dup"
version = "1.0.0"

[[package]]
name = "dup"
version = "2.0.0"

[[package]]
version = "9.0.0"
"#;
        let (_edges, warnings) = cargo_lock_edges(content).unwrap();
        assert!(warnings.iter().any(|w| w.contains("dup")));
        assert!(warnings.iter().any(|w| w.contains("missing")));
        assert!(warnings.iter().any(|w| w.contains("not a string")));
    }

    #[test]
    fn cargo_metadata_warns_when_nodes_or_ids_are_missing() {
        assert!(cargo_metadata_edges("{").is_err());
        let no_nodes = cargo_metadata_edges(r#"{"packages":[]}"#).unwrap();
        assert!(no_nodes.2.iter().any(|w| w.contains("no resolve.nodes")));
        let json = r#"{
          "packages": [
            {"id": "app 0.1.0", "name": "app", "version": "0.1.0"}
          ],
          "resolve": {
            "nodes": [
              {"dependencies": []},
              {"id": "ghost 1.0.0", "dependencies": ["missing 1.0.0"]},
              {"id": "app 0.1.0"},
              {"id": "app 0.1.0", "dependencies": [1, "missing 1.0.0"]}
            ]
          }
        }"#;
        let (_pkgs, _edges, warnings) = cargo_metadata_edges(json).unwrap();
        assert!(warnings.iter().any(|w| w.contains("has no package")));
        assert!(warnings.iter().any(|w| w.contains("could not be resolved")));
    }
}
