// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Composer roots and lock require-map edges (W6-1).

use std::collections::HashMap;

use serde_json::Value;
use vlz_db::{PACKAGIST_ECOSYSTEM, Package};
use vlz_manifest_parser::{
    DependencyEdge, DependencyScope, GraphRoot, ParserError,
};

use crate::parser::{is_packagist_package_name, normalize_composer_version};

fn php_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: normalize_composer_version(version),
        ecosystem: Some(PACKAGIST_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

/// Roots from composer.json require / require-dev.
pub fn composer_json_roots(
    content: &str,
) -> Result<Vec<GraphRoot>, ParserError> {
    let value: Value = serde_json::from_str(content).map_err(|e| {
        ParserError::Parse(format!("composer.json parse error: {e}"))
    })?;
    let mut roots = Vec::new();
    for (key, scope) in [
        ("require", DependencyScope::Production),
        ("require-dev", DependencyScope::Development),
    ] {
        let Some(map) = value.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        for (name, spec) in map {
            if !is_packagist_package_name(name) {
                continue;
            }
            roots.push(GraphRoot {
                package: php_pkg(name, spec.as_str().unwrap_or("")),
                scope,
            });
        }
    }
    Ok(roots)
}

type ComposerGraph = (Vec<GraphRoot>, Vec<DependencyEdge>, Vec<String>);

/// Scope from packages vs packages-dev and edges from require maps.
pub fn composer_lock_graph(
    content: &str,
) -> Result<ComposerGraph, ParserError> {
    let value: Value = serde_json::from_str(content).map_err(|e| {
        ParserError::Parse(format!("composer.lock parse error: {e}"))
    })?;
    let mut versions: HashMap<String, String> = HashMap::new();
    let mut scopes: HashMap<String, DependencyScope> = HashMap::new();
    let mut raw_edges: Vec<(String, Vec<String>)> = Vec::new();
    let mut required = std::collections::HashSet::new();
    for (section, scope) in [
        ("packages", DependencyScope::Production),
        ("packages-dev", DependencyScope::Development),
    ] {
        let Some(arr) = value.get(section).and_then(|v| v.as_array()) else {
            continue;
        };
        for entry in arr {
            let Some(name) = entry.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            if !is_packagist_package_name(name) {
                continue;
            }
            let version =
                entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
            versions.insert(name.to_string(), version.to_string());
            scopes.insert(name.to_string(), scope);
            let mut deps = Vec::new();
            if let Some(req) = entry.get("require").and_then(|v| v.as_object())
            {
                for child in req.keys() {
                    if is_packagist_package_name(child) {
                        required.insert(child.clone());
                        deps.push(child.clone());
                    }
                }
            }
            raw_edges.push((name.to_string(), deps));
        }
    }
    let mut roots = Vec::new();
    for (name, version) in &versions {
        if required.contains(name) {
            continue;
        }
        roots.push(GraphRoot {
            package: php_pkg(name, version),
            scope: scopes
                .get(name)
                .copied()
                .unwrap_or(DependencyScope::Unknown),
        });
    }
    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    for (parent_name, deps) in raw_edges {
        let Some(parent_ver) = versions.get(&parent_name) else {
            continue;
        };
        let parent = php_pkg(&parent_name, parent_ver);
        for child_name in deps {
            match versions.get(&child_name) {
                Some(child_ver) => edges.push(DependencyEdge {
                    from: parent.clone(),
                    to: php_pkg(&child_name, child_ver),
                }),
                None => warnings.push(format!(
                    "composer.lock edge {child_name} from {parent_name} could not be resolved"
                )),
            }
        }
    }
    Ok((roots, edges, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composer_lock_edges_and_dev_scope() {
        let content = r#"{
          "packages": [
            {"name": "vendor/lib", "version": "1.0.0", "require": {"vendor/dep": "^2"}}
          ],
          "packages-dev": [
            {"name": "vendor/phpunit", "version": "10.0.0"}
          ]
        }"#;
        // vendor/dep missing -> warning, phpunit scoped development
        let (roots, _edges, warnings) = composer_lock_graph(content).unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "vendor/phpunit"
                && r.scope == DependencyScope::Development
        }));
        assert!(!warnings.is_empty());
    }

    #[test]
    fn composer_lock_roots_are_directs_only() {
        let content = r#"{
          "packages": [
            {"name": "vendor/lib", "version": "1.0.0", "require": {"vendor/dep": "^2"}},
            {"name": "vendor/dep", "version": "2.0.0"}
          ],
          "packages-dev": [
            {"name": "vendor/phpunit", "version": "10.0.0"}
          ]
        }"#;
        let (roots, edges, warnings) = composer_lock_graph(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(edges.len(), 1);
        assert!(roots.iter().any(|r| r.package.name == "vendor/lib"));
        assert!(roots.iter().any(|r| r.package.name == "vendor/phpunit"));
        assert!(
            !roots.iter().any(|r| r.package.name == "vendor/dep"),
            "transitive lock entries must not be roots: {roots:?}"
        );
    }

    #[test]
    fn composer_versions_strip_uppercase_v_prefix() {
        let content = r#"{
          "packages": [
            {"name": "vendor/lib", "version": "V1.2.3"}
          ]
        }"#;
        let (roots, _edges, warnings) = composer_lock_graph(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(roots[0].package.version, "1.2.3");
    }

    #[test]
    fn composer_json_splits_require_dev_and_skips_platform() {
        let roots = composer_json_roots(
            r#"{"require":{"vendor/lib":"^1","php":">=8"},"require-dev":{"vendor/phpunit":"^10"}}"#,
        )
        .unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "vendor/lib"
                && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "vendor/phpunit"
                && r.scope == DependencyScope::Development
        }));
        assert!(!roots.iter().any(|r| r.package.name == "php"));
        assert!(composer_json_roots("{").is_err());
        assert!(composer_lock_graph("{").is_err());
    }

    #[test]
    fn composer_lock_skips_platform_and_nameless_entries() {
        let content = r#"{
          "packages": [
            {"version": "1.0.0"},
            {"name": "php", "version": "8.0.0"},
            {"name": "vendor/lib", "version": "1.0.0", "require": {"php": ">=8", "vendor/dep": "^2"}},
            {"name": "vendor/dep", "version": "2.0.0"}
          ]
        }"#;
        let (roots, edges, warnings) = composer_lock_graph(content).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(edges.len(), 1);
        assert!(roots.iter().any(|r| r.package.name == "vendor/lib"));
    }
}
