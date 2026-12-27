// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Gemfile groups and Gemfile.lock SPECS edges (W6-1).

use std::collections::HashMap;

use vlz_db::{Package, RUBYGEMS_ECOSYSTEM};
use vlz_manifest_parser::{DependencyEdge, DependencyScope, GraphRoot};

fn gem_pkg(name: &str, version: &str) -> Package {
    Package {
        name: name.to_string(),
        version: version.to_string(),
        ecosystem: Some(RUBYGEMS_ECOSYSTEM.to_string()),
        ..Default::default()
    }
}

/// Gemfile `gem` lines with optional `group :development`.
pub fn gemfile_roots(content: &str) -> Vec<GraphRoot> {
    let mut roots = Vec::new();
    let mut group = DependencyScope::Production;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("group ") {
            group = if trimmed.contains("development")
                || trimmed.contains("test")
            {
                DependencyScope::Development
            } else {
                DependencyScope::Production
            };
            continue;
        }
        if trimmed == "end" {
            group = DependencyScope::Production;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("gem ") {
            let name = rest
                .trim()
                .trim_start_matches(['\'', '"', ':'])
                .split(['\'', '"', ',', ' '])
                .next()
                .unwrap_or("")
                .to_string();
            if !name.is_empty() {
                roots.push(GraphRoot {
                    package: gem_pkg(&name, "*"),
                    scope: group,
                });
            }
        }
    }
    roots
}

type GemfileGraph = (Vec<GraphRoot>, Vec<DependencyEdge>, Vec<String>);

/// Gemfile.lock DEPENDENCIES plus nested SPECS requirements.
pub fn gemfile_lock_graph(content: &str) -> GemfileGraph {
    let mut versions: HashMap<String, String> = HashMap::new();
    let mut spec_deps: HashMap<String, Vec<String>> = HashMap::new();
    let mut roots = Vec::new();
    let mut section = "";
    let mut current_gem: Option<String> = None;
    for line in content.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            section = line.trim();
            current_gem = None;
            continue;
        }
        if section == "GEM" || section.starts_with("GEM") {
            if line.starts_with("    ") && !line.starts_with("      ") {
                let spec = line.trim();
                let mut parts = spec.split_whitespace();
                if let Some(name) = parts.next() {
                    let version = parts
                        .next()
                        .unwrap_or("")
                        .trim_matches(['(', ')'])
                        .to_string();
                    versions.insert(name.to_string(), version);
                    current_gem = Some(name.to_string());
                }
            } else if line.starts_with("      ")
                && let Some(parent) = &current_gem
            {
                let child =
                    line.split_whitespace().next().unwrap_or("").to_string();
                if !child.is_empty() {
                    spec_deps.entry(parent.clone()).or_default().push(child);
                }
            }
        } else if section == "DEPENDENCIES" {
            let name = line
                .trim()
                .trim_end_matches('!')
                .split_whitespace()
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                let version =
                    versions.get(name).cloned().unwrap_or_else(|| "*".into());
                roots.push(GraphRoot {
                    package: gem_pkg(name, &version),
                    scope: DependencyScope::Unknown,
                });
            }
        }
    }
    let mut edges = Vec::new();
    let mut warnings = Vec::new();
    for (parent_name, children) in spec_deps {
        let Some(parent_ver) = versions.get(&parent_name) else {
            continue;
        };
        let parent = gem_pkg(&parent_name, parent_ver);
        for child_name in children {
            match versions.get(&child_name) {
                Some(child_ver) => edges.push(DependencyEdge {
                    from: parent.clone(),
                    to: gem_pkg(&child_name, child_ver),
                }),
                None => warnings.push(format!(
                    "Gemfile.lock edge {child_name} from {parent_name} could not be resolved"
                )),
            }
        }
    }
    (roots, edges, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemfile_lock_records_nested_specs() {
        let content = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n    rails (7.0.0)\n      rack (~> 3.0)\n\nDEPENDENCIES\n  rails\n";
        let (roots, edges, warnings) = gemfile_lock_graph(content);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(roots.iter().any(|r| r.package.name == "rails"));
        assert!(
            edges
                .iter()
                .any(|e| { e.from.name == "rails" && e.to.name == "rack" })
        );
    }

    #[test]
    fn gemfile_groups_and_quoted_names() {
        let roots = gemfile_roots(
            "gem 'rack'\ngroup :development, :test do\n  gem \"rspec\"\nend\ngroup :production do\n  gem :pg\nend\ngem ''\n",
        );
        assert!(roots.iter().any(|r| {
            r.package.name == "rack" && r.scope == DependencyScope::Production
        }));
        assert!(roots.iter().any(|r| {
            r.package.name == "rspec"
                && r.scope == DependencyScope::Development
        }));
        assert!(roots.iter().any(|r| r.package.name == "pg"));
    }

    #[test]
    fn gemfile_lock_warns_when_child_is_missing() {
        let content = "GEM\n  specs:\n    rails (7.0.0)\n      missing (~> 1.0)\n\nDEPENDENCIES\n  rails!\n  ghost\n";
        let (roots, _edges, warnings) = gemfile_lock_graph(content);
        assert!(roots.iter().any(|r| r.package.name == "rails"));
        assert!(roots.iter().any(|r| {
            r.package.name == "ghost" && r.package.version == "*"
        }));
        assert!(!warnings.is_empty());
    }
}
