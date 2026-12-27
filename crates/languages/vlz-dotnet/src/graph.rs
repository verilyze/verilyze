// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! NuGet Direct/Transitive roots and nested lock edges (W6-1).

use std::collections::HashMap;

use serde_json::Value;
use vlz_db::{NUGET_ECOSYSTEM, Package};
use vlz_manifest_parser::{
    DependencyEdge, DependencyScope, GraphRoot, ParserError,
};

fn nuget_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: version.to_string(),
        ecosystem: Some(NUGET_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

type NugetGraph = (Vec<GraphRoot>, Vec<DependencyEdge>, Vec<String>);

/// Direct vs transitive roots from packages.lock.json. Direct is not prod/dev.
pub fn packages_lock_graph(content: &str) -> Result<NugetGraph, ParserError> {
    let value: Value = serde_json::from_str(content).map_err(|e| {
        ParserError::Parse(format!("packages.lock.json parse error: {e}"))
    })?;
    let mut roots = Vec::new();
    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    if let Some(frameworks) =
        value.get("dependencies").and_then(|v| v.as_object())
    {
        for deps in frameworks.values() {
            let Some(map) = deps.as_object() else {
                continue;
            };
            let mut versions: HashMap<String, String> = HashMap::new();
            for (name, entry) in map {
                let version = entry
                    .get("resolved")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                versions.insert(name.clone(), version.to_string());
                let entry_type =
                    entry.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if entry_type.eq_ignore_ascii_case("Direct") {
                    roots.push(GraphRoot {
                        package: nuget_pkg(name, version),
                        scope: DependencyScope::Unknown,
                    });
                }
            }
            for (name, entry) in map {
                let Some(parent_ver) = versions.get(name) else {
                    continue;
                };
                let parent = nuget_pkg(name, parent_ver);
                let Some(nested) =
                    entry.get("dependencies").and_then(|v| v.as_object())
                else {
                    continue;
                };
                for (child_name, child_spec) in nested {
                    let child_ver =
                        versions.get(child_name).cloned().or_else(|| {
                            child_spec
                                .as_str()
                                .map(ToOwned::to_owned)
                                .filter(|v| !v.is_empty())
                        });
                    match child_ver {
                        Some(child_ver) => edges.push(DependencyEdge {
                            from: parent.clone(),
                            to: nuget_pkg(child_name, &child_ver),
                        }),
                        None => warnings.push(format!(
                            "packages.lock.json edge {child_name} from {name} could not be resolved"
                        )),
                    }
                }
            }
        }
    }
    Ok((roots, edges, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_lock_direct_and_nested_edge() {
        let content = r#"{
          "version": 1,
          "dependencies": {
            "net8.0": {
              "Newtonsoft.Json": {
                "type": "Direct",
                "resolved": "13.0.3",
                "dependencies": { "Child.Pkg": "1.0.0" }
              },
              "Child.Pkg": { "type": "Transitive", "resolved": "1.0.0" }
            }
          }
        }"#;
        let (roots, edges, warnings) = packages_lock_graph(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(roots.iter().any(|r| r.package.name == "Newtonsoft.Json"));
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].to.name, "Child.Pkg");
    }

    #[test]
    fn packages_lock_keeps_framework_specific_versions() {
        let content = r#"{
          "version": 1,
          "dependencies": {
            "net6.0": {
              "Parent.Pkg": {
                "type": "Direct",
                "resolved": "1.0.0",
                "dependencies": { "Child.Pkg": "1.0.0" }
              },
              "Child.Pkg": { "type": "Transitive", "resolved": "1.0.0" }
            },
            "net8.0": {
              "Parent.Pkg": {
                "type": "Direct",
                "resolved": "2.0.0",
                "dependencies": { "Child.Pkg": "2.0.0" }
              },
              "Child.Pkg": { "type": "Transitive", "resolved": "2.0.0" }
            }
          }
        }"#;
        let (_roots, edges, warnings) = packages_lock_graph(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(edges.iter().any(|e| {
            e.from.version == "1.0.0" && e.to.version == "1.0.0"
        }));
        assert!(edges.iter().any(|e| {
            e.from.version == "2.0.0" && e.to.version == "2.0.0"
        }));
    }

    #[test]
    fn packages_lock_rejects_invalid_json() {
        assert!(packages_lock_graph("{").is_err());
    }

    #[test]
    fn packages_lock_warns_on_unresolved_child_and_skips_bad_framework() {
        let content = r#"{
          "dependencies": {
            "net8.0": {
              "Parent.Pkg": {
                "type": "Direct",
                "resolved": "1.0.0",
                "dependencies": { "Missing.Pkg": "", "Spec.Only": "9.9.9" }
              }
            },
            "broken": []
          }
        }"#;
        let (_roots, edges, warnings) = packages_lock_graph(content).unwrap();
        assert!(edges.iter().any(|e| e.to.name == "Spec.Only"));
        assert!(warnings.iter().any(|w| w.contains("Missing.Pkg")));
        let empty = packages_lock_graph("{}").unwrap();
        assert!(empty.0.is_empty());
    }
}
