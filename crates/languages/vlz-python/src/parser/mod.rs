// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

mod decl_spans;
mod lockfile;
pub(crate) mod pep508;
pub(crate) use pep508::parse_pep508_dependency;
mod pipfile;
mod pyproject;
mod recursion;
mod requirements;
mod setup_cfg;
pub(crate) mod setup_py;

#[cfg(feature = "tier-d")]
pub(crate) use recursion::parse_guarded_module;

use async_trait::async_trait;

use decl_spans::{
    graph_from_packages, graph_from_parsed, parsed_from_packages,
    scan_toml_dep_keys,
};
use vlz_manifest_parser::{DependencyGraph, Parser, ParserError};

use crate::finder::is_requirements_manifest_name;
use crate::lock_names::is_python_lock_file;

pub use lockfile::{
    parse_lock_file, parse_lock_file_with_declarations, parse_pylock_toml,
};
pub use pipfile::parse_pipfile;
pub use pyproject::parse_pyproject_toml;
pub use requirements::{
    parse_requirements_txt, parse_requirements_txt_with_includes,
};
pub use setup_cfg::{parse_setup_cfg, parse_setup_cfg_with_declarations};
pub use setup_py::{parse_setup_py, parse_setup_py_with_declarations};

/// Parser for Python manifest files (requirements.txt, pyproject.toml, etc.).
/// Dispatches by manifest file name; returns empty graph for unknown types
/// (callers should only pass files found by the PythonManifestFinder).
#[derive(Debug, Default)]
pub struct RequirementsTxtParser;

impl RequirementsTxtParser {
    /// Create a new Python manifest parser.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Parser for RequirementsTxtParser {
    fn language_name(&self) -> &'static str {
        "python"
    }

    async fn parse(
        &self,
        manifest: &std::path::Path,
    ) -> Result<DependencyGraph, ParserError> {
        let name = manifest.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let manifest_path = Some(manifest.to_path_buf());

        if is_requirements_manifest_name(name) {
            let parsed =
                parse_requirements_txt_with_includes(manifest).await?;
            let mut graph = graph_from_parsed(parsed, manifest_path);
            let scope = if name.to_ascii_lowercase().contains("dev") {
                vlz_manifest_parser::DependencyScope::Development
            } else {
                vlz_manifest_parser::DependencyScope::Production
            };
            graph.roots = graph
                .parsed_dependencies
                .iter()
                .map(|dep| vlz_manifest_parser::GraphRoot {
                    package: dep.package.clone(),
                    scope,
                })
                .collect();
            return Ok(graph);
        }

        if name == "pyproject.toml" {
            let content = tokio::fs::read_to_string(manifest).await?;
            let packages = parse_pyproject_toml(&content)?;
            let lines = scan_toml_dep_keys(&content);
            let parsed =
                parsed_from_packages(packages.clone(), manifest, &lines);
            let mut graph =
                graph_from_packages(packages, parsed, manifest_path);
            graph.roots =
                crate::graph::python_manifest_roots(manifest, &content)
                    .unwrap_or_default();
            return Ok(graph);
        }

        if name == "Pipfile" {
            let content = tokio::fs::read_to_string(manifest).await?;
            let packages = parse_pipfile(&content)?;
            let lines = scan_toml_dep_keys(&content);
            let parsed =
                parsed_from_packages(packages.clone(), manifest, &lines);
            let mut graph =
                graph_from_packages(packages, parsed, manifest_path);
            graph.roots =
                crate::graph::python_manifest_roots(manifest, &content)
                    .unwrap_or_default();
            return Ok(graph);
        }

        if name == "setup.cfg" {
            let content = tokio::fs::read_to_string(manifest).await?;
            let parsed =
                parse_setup_cfg_with_declarations(&content, manifest)?;
            let mut graph = graph_from_parsed(parsed, manifest_path);
            graph.roots =
                crate::graph::python_manifest_roots(manifest, &content)
                    .unwrap_or_default();
            return Ok(graph);
        }

        if name == "setup.py" {
            let content = tokio::fs::read_to_string(manifest).await?;
            let parsed = parse_setup_py_with_declarations(&content, manifest)?;
            let mut graph = graph_from_parsed(parsed, manifest_path);
            graph.roots =
                crate::graph::python_manifest_roots(manifest, &content)
                    .unwrap_or_default();
            return Ok(graph);
        }

        if is_python_lock_file(name) {
            let content = tokio::fs::read_to_string(manifest).await?;
            let (packages, parsed) =
                parse_lock_file_with_declarations(manifest, &content)?;
            let (roots, edges, _warnings) =
                crate::graph::python_lock_graph(manifest, &content);
            if parsed.is_empty() {
                return Ok(DependencyGraph {
                    packages,
                    parsed_dependencies: Vec::new(),
                    manifest_path,
                    roots,
                    edges,
                    ..Default::default()
                });
            }
            let mut graph = graph_from_parsed(parsed, manifest_path);
            graph.roots = roots;
            graph.edges = edges;
            return Ok(graph);
        }

        Ok(DependencyGraph {
            packages: Vec::new(),
            parsed_dependencies: Vec::new(),
            manifest_path,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn parse_orphan_pylock_entry_point() {
        let dir = tempfile::tempdir().unwrap();
        let pylock = dir.path().join("pylock.toml");
        std::fs::write(
            &pylock,
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n[[packages]]\nname = \"pkg\"\nversion = \"1.0\"\n",
        )
        .unwrap();
        let parser = RequirementsTxtParser::new();
        let graph = parser.parse(&pylock).await.unwrap();
        assert_eq!(graph.packages.len(), 1);
        assert_eq!(graph.packages[0].name, "pkg");
    }

    #[tokio::test]
    async fn parse_valid_empty_pylock_returns_empty_packages() {
        let dir = tempfile::tempdir().unwrap();
        let pylock = dir.path().join("pylock.toml");
        std::fs::write(
            &pylock,
            "lock-version = \"1.0\"\ncreated-by = \"test\"\npackages = []\n",
        )
        .unwrap();
        let parser = RequirementsTxtParser::new();
        let graph = parser.parse(&pylock).await.unwrap();
        assert!(graph.packages.is_empty());
    }

    #[tokio::test]
    async fn parse_requirements_variant_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("requirements-dev.txt");
        std::fs::write(&path, "requests==2.31.0\n").unwrap();
        let parser = RequirementsTxtParser::new();
        let graph = parser.parse(&path).await.unwrap();
        assert_eq!(graph.packages.len(), 1);
        assert_eq!(graph.packages[0].name, "requests");
        assert_eq!(graph.packages[0].version, "2.31.0");
    }

    #[tokio::test]
    async fn parse_requirements_txt_records_production_roots() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("requirements.txt");
        std::fs::write(&path, "Flask==3.0.0\n").unwrap();
        let graph = RequirementsTxtParser::new().parse(&path).await.unwrap();
        assert!(
            graph.roots.iter().any(|root| {
                root.package.name == "Flask"
                    && root.scope
                        == vlz_manifest_parser::DependencyScope::Production
            }),
            "requirements.txt directs must be production roots: {:?}",
            graph.roots
        );
    }

    #[tokio::test]
    async fn parse_requirements_dev_txt_records_development_roots() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("requirements-dev.txt");
        std::fs::write(&path, "pytest==8.0.0\n").unwrap();
        let graph = RequirementsTxtParser::new().parse(&path).await.unwrap();
        assert!(
            graph.roots.iter().any(|root| {
                root.package.name == "pytest"
                    && root.scope
                        == vlz_manifest_parser::DependencyScope::Development
            }),
            "requirements-dev.txt directs must be development roots: {:?}",
            graph.roots
        );
    }

    #[tokio::test]
    async fn parse_setup_cfg_records_install_and_extra_roots() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("setup.cfg");
        std::fs::write(
            &path,
            "[options]\ninstall_requires =\n    requests>=2\n[options.extras_require]\ndev =\n    pytest>=8\n",
        )
        .unwrap();
        let graph = RequirementsTxtParser::new().parse(&path).await.unwrap();
        assert!(graph.roots.iter().any(|root| {
            root.package.name == "requests"
                && root.scope
                    == vlz_manifest_parser::DependencyScope::Production
        }));
        assert!(graph.roots.iter().any(|root| {
            root.package.name == "pytest"
                && root.scope == vlz_manifest_parser::DependencyScope::Optional
        }));
    }

    #[tokio::test]
    async fn parse_orphan_poetry_lock_records_edges() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("poetry.lock");
        std::fs::write(
            &path,
            "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n[package.dependencies]\nurllib3 = \">=1\"\n\n[[package]]\nname = \"urllib3\"\nversion = \"2.0.0\"\n",
        )
        .unwrap();
        let graph = RequirementsTxtParser::new().parse(&path).await.unwrap();
        assert!(
            graph.edges.iter().any(|edge| {
                edge.from.name == "requests" && edge.to.name == "urllib3"
            }),
            "orphan poetry.lock must keep recorded edges: {:?}",
            graph.edges
        );
    }

    #[tokio::test]
    async fn unknown_manifest_fallthrough_returns_empty_graph() {
        // An unrecognised file name that somehow reaches the parser returns
        // an empty graph (defensive fallthrough). The finder is responsible
        // for only passing known manifest files; this covers the fallthrough.
        let parser = RequirementsTxtParser::new();
        let path = PathBuf::from("/some/path/requirements.pip");
        let graph = parser.parse(&path).await.unwrap();
        assert!(graph.packages.is_empty());
        assert_eq!(graph.manifest_path.as_deref(), Some(path.as_path()));
    }
}
