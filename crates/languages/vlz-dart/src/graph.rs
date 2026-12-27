// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Dart pubspec roots and lock scope. Paths only for directs (W6-1).

use vlz_db::{PUB_ECOSYSTEM, Package};
use vlz_manifest_parser::{DependencyScope, GraphRoot, ParserError};

fn pub_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: version.to_string(),
        ecosystem: Some(PUB_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

/// pubspec.yaml dependencies vs dev_dependencies.
pub fn pubspec_yaml_roots(
    content: &str,
) -> Result<Vec<GraphRoot>, ParserError> {
    let doc: serde_norway::Value =
        serde_norway::from_str(content).map_err(|e| {
            ParserError::Parse(format!("pubspec.yaml parse error: {e}"))
        })?;
    let mut roots = Vec::new();
    for (section, scope) in [
        ("dependencies", DependencyScope::Production),
        ("dev_dependencies", DependencyScope::Development),
    ] {
        let Some(map) = doc.get(section).and_then(|v| v.as_mapping()) else {
            continue;
        };
        for (name, spec) in map {
            let Some(name) = name.as_str() else {
                continue;
            };
            let version = spec.as_str().unwrap_or("any");
            roots.push(GraphRoot {
                package: pub_pkg(name, version),
                scope,
            });
        }
    }
    Ok(roots)
}

/// Lock `dependency` field for scope. No invented transitive edges.
pub fn pubspec_lock_roots(
    content: &str,
) -> Result<Vec<GraphRoot>, ParserError> {
    let doc: serde_norway::Value =
        serde_norway::from_str(content).map_err(|e| {
            ParserError::Parse(format!("pubspec.lock parse error: {e}"))
        })?;
    let mut roots = Vec::new();
    let Some(packages) = doc.get("packages").and_then(|v| v.as_mapping())
    else {
        return Ok(roots);
    };
    for (name, entry) in packages {
        let Some(name) = name.as_str() else {
            continue;
        };
        let version =
            entry.get("version").and_then(|v| v.as_str()).unwrap_or("");
        let dep = entry
            .get("dependency")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let scope = match dep {
            "direct main" => DependencyScope::Production,
            "direct dev" => DependencyScope::Development,
            "direct overridden" => DependencyScope::Production,
            _ => continue,
        };
        roots.push(GraphRoot {
            package: pub_pkg(name, version),
            scope,
        });
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_direct_dev_is_development() {
        let content = "packages:\n  http:\n    dependency: \"direct main\"\n    version: \"1.0.0\"\n  test:\n    dependency: \"direct dev\"\n    version: \"1.2.0\"\n  meta:\n    dependency: transitive\n    version: \"1.9.0\"\n";
        let roots = pubspec_lock_roots(content).unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "http" && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "test" && r.scope == DependencyScope::Development
        }));
        assert!(!roots.iter().any(|r| r.package.name == "meta"));
    }

    #[test]
    fn pubspec_yaml_splits_dev_and_rejects_invalid() {
        let roots = pubspec_yaml_roots(
            "dependencies:\n  http: ^1.0.0\ndev_dependencies:\n  test: ^1.2.0\n",
        )
        .unwrap();
        assert!(roots.iter().any(|r| {
            r.package.name == "http" && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "test" && r.scope == DependencyScope::Development
        }));
        assert!(pubspec_yaml_roots(":\n  -").is_err());
        assert!(pubspec_lock_roots(":\n  -").is_err());
        let overridden = pubspec_lock_roots(
            "packages:\n  foo:\n    dependency: \"direct overridden\"\n    version: \"1.0.0\"\n  1:\n    dependency: \"direct main\"\n    version: \"2.0.0\"\n",
        )
        .unwrap();
        assert!(overridden.iter().any(|r| r.package.name == "foo"));
        let empty = pubspec_lock_roots("packages: []\n").unwrap();
        assert!(empty.is_empty());
        let skipped = pubspec_yaml_roots("dependencies:\n  1: foo\n").unwrap();
        assert!(skipped.is_empty());
    }
}
