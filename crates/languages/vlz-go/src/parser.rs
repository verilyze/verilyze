// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

use async_trait::async_trait;
use std::collections::HashSet;
use std::path::Path;

use vlz_manifest_parser::{
    DependencyGraph, ParsedDependency, Parser, ParserError,
};

use vlz_db::DeclarationKind;
/// Go ecosystem for OSV.dev (PRD MOD-002, OSV schema).
pub use vlz_db::GO_ECOSYSTEM;

/// Parse go.mod content with declaration line metadata.
pub fn parse_go_mod_with_declarations(
    content: &str,
    path: &Path,
) -> Result<Vec<ParsedDependency>, ParserError> {
    let (replaced, excluded) = parse_replace_and_exclude(content);
    let mut parsed = Vec::new();

    let mut in_require = false;
    for (i, line) in content.lines().enumerate() {
        let start_line = (i + 1) as u32;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("require (") {
            in_require = true;
            continue;
        }
        if in_require {
            if trimmed == ")" {
                in_require = false;
                continue;
            }
            if let Some(pkg) =
                parse_require_line(trimmed, &replaced, &excluded)
            {
                parsed.push(ParsedDependency {
                    package: pkg,
                    path: path.to_path_buf(),
                    start_line,
                    end_line: None,
                    kind: DeclarationKind::Manifest,
                });
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("require ").map(str::trim)
            && let Some(pkg) = parse_require_line(rest, &replaced, &excluded)
        {
            parsed.push(ParsedDependency {
                package: pkg,
                path: path.to_path_buf(),
                start_line,
                end_line: None,
                kind: DeclarationKind::Manifest,
            });
        }
    }

    Ok(parsed)
}

/// Parse go.mod content into a list of packages from require blocks.
/// Excludes modules listed in replace and exclude directives.
/// Public for fuzzing (NFR-020).
pub fn parse_go_mod(
    content: &str,
) -> Result<Vec<vlz_db::Package>, ParserError> {
    Ok(
        parse_go_mod_with_declarations(content, Path::new("go.mod"))?
            .into_iter()
            .map(|dep| dep.package)
            .collect(),
    )
}

/// Parse `go.sum` into unique `module@version` pins (checksum set, not `go list`).
/// Ignores `/go.mod` hash lines as separate packages. Public for fuzzing (NFR-020).
pub fn parse_go_sum(
    content: &str,
) -> Result<Vec<vlz_db::Package>, ParserError> {
    let mut packages = Vec::new();
    let mut seen = HashSet::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(version) = parts.next() else {
            continue;
        };
        if version.ends_with("/go.mod") || version.starts_with("h1:") {
            continue;
        }
        if parts.next().is_none() {
            continue;
        }
        if name.is_empty() || version.is_empty() {
            continue;
        }
        let key = format!("{name}\0{version}");
        if !seen.insert(key) {
            continue;
        }
        packages.push(vlz_db::Package {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem: Some(GO_ECOSYSTEM.to_string()),
            ..Default::default()
        });
    }
    Ok(packages)
}

/// Parse a single require line: "module/path v1.2.3" or "module/path v1.2.3 // indirect"
fn parse_require_line(
    line: &str,
    replaced: &std::collections::HashSet<String>,
    excluded: &std::collections::HashSet<(String, String)>,
) -> Option<vlz_db::Package> {
    let line = line.split("//").next().unwrap_or(line).trim();
    if line.is_empty() {
        return None;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let module_path = parts[0];
    let version = parts[1];
    if replaced.contains(module_path) {
        return None;
    }
    if excluded.contains(&(module_path.to_string(), version.to_string())) {
        return None;
    }
    Some(vlz_db::Package {
        name: module_path.to_string(),
        version: version.to_string(),
        ecosystem: Some(GO_ECOSYSTEM.to_string()),
        ..Default::default()
    })
}

/// Parse replace and exclude directives; return sets of module paths/versions
/// to skip. Replaced modules are skipped entirely; excluded are (path, version).
/// Handles both single-line and block (`replace (` / `exclude (` ... `)`) forms.
fn parse_replace_and_exclude(
    content: &str,
) -> (
    std::collections::HashSet<String>,
    std::collections::HashSet<(String, String)>,
) {
    let mut replaced = std::collections::HashSet::new();
    let mut excluded = std::collections::HashSet::new();

    let mut in_replace_block = false;
    let mut in_exclude_block = false;
    for line in content.lines() {
        let line = line.trim();
        if in_replace_block {
            if line == ")" {
                in_replace_block = false;
            } else if let Some(path) = extract_replace_module_from_entry(line)
            {
                replaced.insert(path);
            }
            continue;
        }
        if in_exclude_block {
            if line == ")" {
                in_exclude_block = false;
            } else if let Some((path, ver)) = extract_module_version(line) {
                excluded.insert((path, ver));
            }
            continue;
        }
        if line == "replace (" {
            in_replace_block = true;
            continue;
        }
        if line == "exclude (" {
            in_exclude_block = true;
            continue;
        }
        if line.starts_with("replace ") {
            if let Some(path) = extract_replace_module(line) {
                replaced.insert(path);
            }
        } else if line.starts_with("exclude ")
            && let Some((path, ver)) = extract_exclude_module_version(line)
        {
            excluded.insert((path, ver));
        }
    }

    (replaced, excluded)
}

/// Extract module path from a block replace entry: "module [vX] => ...".
fn extract_replace_module_from_entry(line: &str) -> Option<String> {
    let before_arrow = line.split("=>").next()?.trim();
    let parts: Vec<&str> = before_arrow.split_whitespace().collect();
    parts.first().map(|s| (*s).to_string())
}

/// Extract module path from "replace module => ..." or "replace module v1 => ..."
fn extract_replace_module(line: &str) -> Option<String> {
    let rest = line["replace ".len()..].trim();
    let before_arrow = rest.split("=>").next()?.trim();
    let parts: Vec<&str> = before_arrow.split_whitespace().collect();
    parts.first().map(|s| (*s).to_string())
}

/// Extract (module path, version) from "exclude module v1.2.3"
fn extract_exclude_module_version(line: &str) -> Option<(String, String)> {
    let rest = line["exclude ".len()..].trim();
    extract_module_version(rest)
}

/// Extract (module path, version) from "module v1.2.3" (no directive prefix).
fn extract_module_version(rest: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() >= 2 {
        Some((parts[0].to_string(), parts[1].to_string()))
    } else {
        None
    }
}

/// Parser for Go go.mod manifest files.
#[derive(Debug, Default)]
pub struct GoModParser;

impl GoModParser {
    /// Create a new go.mod parser.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Parser for GoModParser {
    fn language_name(&self) -> &'static str {
        "go"
    }

    async fn parse(
        &self,
        manifest: &Path,
    ) -> Result<DependencyGraph, ParserError> {
        let content = tokio::fs::read_to_string(manifest).await?;
        let parsed_dependencies =
            parse_go_mod_with_declarations(&content, manifest)?;
        let packages = parsed_dependencies
            .iter()
            .map(|dep| dep.package.clone())
            .collect();
        Ok(DependencyGraph {
            packages,
            parsed_dependencies,
            manifest_path: Some(manifest.to_path_buf()),
            roots: crate::graph::go_mod_roots(&content),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_go_mod_require_block() {
        let content = r#"
module example.com/app
go 1.21

require (
    github.com/gin-gonic/gin v1.9.0
    github.com/stretchr/testify v1.8.0
)
"#;
        let packages = parse_go_mod(content).unwrap();
        assert_eq!(packages.len(), 2);
        assert!(
            packages.iter().any(|p| p.name == "github.com/gin-gonic/gin"
                && p.version == "v1.9.0")
        );
        assert!(
            packages
                .iter()
                .any(|p| p.name == "github.com/stretchr/testify"
                    && p.version == "v1.8.0")
        );
        assert!(
            packages
                .iter()
                .all(|p| p.ecosystem.as_deref() == Some(GO_ECOSYSTEM))
        );
    }

    #[test]
    fn parse_go_mod_indirect() {
        let content = r#"
module example.com/app
require (
    github.com/direct v1.0.0
    github.com/indirect v2.0.0 // indirect
)
"#;
        let packages = parse_go_mod(content).unwrap();
        assert_eq!(packages.len(), 2);
        assert!(packages.iter().any(|p| p.name == "github.com/indirect"));
    }

    #[test]
    fn parse_go_mod_replace_excluded() {
        let content = r#"
module example.com/app
require (
    github.com/kept v1.0.0
    github.com/replaced v1.0.0
    github.com/excluded v1.0.0
)
replace github.com/replaced => ./local/replaced
exclude github.com/excluded v1.0.0
"#;
        let packages = parse_go_mod(content).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "github.com/kept");
    }

    #[test]
    fn parse_go_mod_replace_block_drops_replaced() {
        let content = r#"
module example.com/app
require (
    github.com/kept v1.0.0
    github.com/replaced v1.0.0
    github.com/alsoreplaced v2.0.0
)
replace (
    github.com/replaced => github.com/fork/replaced v1.0.1
    github.com/alsoreplaced v2.0.0 => ./local/also
)
"#;
        let packages = parse_go_mod(content).unwrap();
        let names: Vec<&str> =
            packages.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"github.com/kept"));
        assert!(!names.contains(&"github.com/replaced"));
        assert!(!names.contains(&"github.com/alsoreplaced"));
    }

    #[test]
    fn parse_go_mod_exclude_block_drops_excluded() {
        let content = r#"
module example.com/app
require (
    github.com/kept v1.0.0
    github.com/old v1.0.0
    github.com/older v2.0.0
)
exclude (
    github.com/old v1.0.0
    github.com/older v2.0.0
)
"#;
        let packages = parse_go_mod(content).unwrap();
        let names: Vec<&str> =
            packages.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"github.com/kept"));
        assert!(!names.contains(&"github.com/old"));
        assert!(!names.contains(&"github.com/older"));
    }

    #[test]
    fn parse_go_mod_mixed_single_and_block_replace() {
        let content = r#"
module example.com/app
require (
    github.com/a v1.0.0
    github.com/b v1.0.0
    github.com/c v1.0.0
)
replace github.com/a => ./local/a
replace (
    github.com/b => github.com/fork/b v1.0.1
)
"#;
        let packages = parse_go_mod(content).unwrap();
        let names: Vec<&str> =
            packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["github.com/c"]);
    }

    #[test]
    fn parse_go_mod_single_line_require() {
        let content = r#"
module example.com/app
require github.com/foo v1.2.3
"#;
        let packages = parse_go_mod(content).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "github.com/foo");
        assert_eq!(packages[0].version, "v1.2.3");
    }

    #[test]
    fn parse_go_mod_pseudo_version() {
        let content = r#"
require (
    github.com/untagged v0.0.0-20210101000000-abcdef123456
)
"#;
        let packages = parse_go_mod(content).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].version, "v0.0.0-20210101000000-abcdef123456");
    }

    #[test]
    fn parse_go_mod_empty_returns_empty() {
        let content = "module example.com/app\n";
        let packages = parse_go_mod(content).unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    fn parse_go_sum_dedupes_and_skips_gomod_hash_lines() {
        let content = r#"
github.com/foo/bar v1.2.3 h1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
github.com/foo/bar v1.2.3/go.mod h1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
github.com/foo/bar v1.2.3 h1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
example.com/other v0.1.0 h1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=
"#;
        let packages = parse_go_sum(content).unwrap();
        assert_eq!(packages.len(), 2);
        assert!(
            packages
                .iter()
                .any(|p| p.name == "github.com/foo/bar"
                    && p.version == "v1.2.3")
        );
        assert!(
            packages.iter().any(
                |p| p.name == "example.com/other" && p.version == "v0.1.0"
            )
        );
        assert!(
            packages
                .iter()
                .all(|p| p.ecosystem.as_deref() == Some("Go"))
        );
    }

    #[test]
    fn parse_go_sum_skips_lines_without_version() {
        let content = "example.com/cli-contract-demo h1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\n";
        let packages = parse_go_sum(content).unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    fn go_ecosystem_constant() {
        assert_eq!(GO_ECOSYSTEM, "Go");
    }

    #[tokio::test]
    async fn go_mod_parser_returns_graph() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::create_dir_all(tmp).unwrap();
        std::fs::write(
            tmp.join("go.mod"),
            r#"module example.com/test
require github.com/gin-gonic/gin v1.9.0
"#,
        )
        .unwrap();

        let parser = GoModParser::new();
        let graph = parser.parse(&tmp.join("go.mod")).await.unwrap();
        assert_eq!(graph.packages.len(), 1);
        assert_eq!(graph.packages[0].name, "github.com/gin-gonic/gin");
        assert_eq!(graph.packages[0].version, "v1.9.0");
    }
}
