// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

use async_trait::async_trait;
use std::path::Path;
use vlz_db::{CRATES_IO_ECOSYSTEM, DeclarationKind};

use crate::finder::RUST_LOCK_FILE_NAME;
use crate::graph::cargo_toml_roots;
use vlz_manifest_parser::{
    DependencyGraph, ParsedDependency, Parser, ParserError,
    scan_toml_section_deps,
};

/// Maximum Cargo.toml size accepted before parsing (1 MiB).
pub const CARGO_TOML_MAX_BYTES: usize = 1024 * 1024;

/// Parse Cargo.toml with declaration line metadata for one manifest file.
pub fn parse_cargo_toml_with_declarations(
    content: &str,
    path: &Path,
) -> Result<Vec<ParsedDependency>, ParserError> {
    let packages = parse_cargo_toml(content)?;
    let scanned = scan_toml_section_deps(
        content,
        &["dependencies", "dev-dependencies", "build-dependencies"],
        CRATES_IO_ECOSYSTEM,
    );
    let mut parsed = Vec::new();
    for pkg in packages {
        if let Some((line, _, _)) =
            scanned.iter().find(|(_, name, _)| *name == pkg.name)
        {
            parsed.push(ParsedDependency {
                package: pkg,
                path: path.to_path_buf(),
                start_line: *line,
                end_line: None,
                kind: DeclarationKind::Manifest,
            });
        }
    }
    Ok(parsed)
}

/// Parse Cargo.toml content into a list of packages from [dependencies],
/// [dev-dependencies], and [build-dependencies]. Public for fuzzing (NFR-020).
///
/// Panics from the toml crate on pathological input are caught and converted to
/// `ParserError` (SEC-017). Pathological but successfully parsed version
/// strings (for example a lone `"`) yield `Ok` packages rather than errors so
/// fuzzers do not treat them as crashes.
pub fn parse_cargo_toml(
    content: &str,
) -> Result<Vec<vlz_db::Package>, ParserError> {
    if content.len() > CARGO_TOML_MAX_BYTES {
        return Err(ParserError::Parse(format!(
            "Cargo.toml exceeds maximum size of {CARGO_TOML_MAX_BYTES} bytes"
        )));
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        parse_cargo_toml_inner(content)
    })) {
        Ok(result) => result,
        Err(_) => Err(ParserError::Parse(
            "Cargo.toml parse error: invalid input caused parser error"
                .to_string(),
        )),
    }
}

fn parse_cargo_toml_inner(
    content: &str,
) -> Result<Vec<vlz_db::Package>, ParserError> {
    let value: toml::Value = toml::from_str(content).map_err(|e| {
        ParserError::Parse(format!("Cargo.toml parse error: {}", e))
    })?;

    let mut packages = Vec::new();

    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = value.get(section).and_then(|d| d.as_table()) {
            for (name, val) in deps {
                if let Some(pkg) = parse_dependency_entry(name, val) {
                    packages.push(pkg);
                }
            }
        }
    }

    Ok(packages)
}

/// Parse a single dependency entry (string or table format).
fn parse_dependency_entry(
    name: &str,
    val: &toml::Value,
) -> Option<vlz_db::Package> {
    if let Some(s) = val.as_str() {
        let version = extract_version_from_req(s);
        return Some(vlz_db::Package {
            name: name.to_string(),
            version,
            ecosystem: Some(CRATES_IO_ECOSYSTEM.to_string()),
            ..Default::default()
        });
    }
    if let Some(tbl) = val.as_table() {
        if tbl.get("path").is_some() || tbl.get("git").is_some() {
            return Some(vlz_db::Package {
                name: name.to_string(),
                version: "any".to_string(),
                ecosystem: Some(CRATES_IO_ECOSYSTEM.to_string()),
                ..Default::default()
            });
        }
        let version = tbl
            .get("version")
            .and_then(|v| v.as_str())
            .map(extract_version_from_req)
            .unwrap_or_else(|| "any".to_string());
        return Some(vlz_db::Package {
            name: name.to_string(),
            version,
            ecosystem: Some(CRATES_IO_ECOSYSTEM.to_string()),
            ..Default::default()
        });
    }
    None
}

/// Extract a version-like string from a SemVer requirement (e.g. "1.0.0", ">=1.0", "any").
///
/// A single `"` is returned unchanged (not treated as a quoted pair). Callers
/// therefore receive `Ok` with that version for pathological manifests instead
/// of a panic converted to `ParserError`.
fn extract_version_from_req(req: &str) -> String {
    let req = req.trim();
    if req.is_empty() {
        return "any".to_string();
    }
    if let Some((_, v)) = req.split_once('=') {
        return v.trim().trim_matches('"').to_string();
    }
    for prefix in [">=", "<=", ">", "<", "~", "^"] {
        if let Some((_, v)) = req.split_once(prefix) {
            let v = v
                .trim()
                .trim_matches('"')
                .split(',')
                .next()
                .unwrap_or("")
                .trim();
            return if v.is_empty() {
                "any".to_string()
            } else {
                v.to_string()
            };
        }
    }
    // Require len >= 2 so a lone `"` is not treated as a quoted pair
    // (starts_with and ends_with both match the same byte; slicing `1..0`
    // panics and AFL records SIGABRT).
    if let Some(inner) =
        req.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
    {
        return inner.to_string();
    }
    req.to_string()
}

/// Parser for Rust Cargo.toml manifest files.
#[derive(Debug, Default)]
pub struct CargoTomlParser;

impl CargoTomlParser {
    /// Create a new Cargo.toml parser.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Parser for CargoTomlParser {
    fn language_name(&self) -> &'static str {
        "rust"
    }

    async fn parse(
        &self,
        manifest: &Path,
    ) -> Result<DependencyGraph, ParserError> {
        let basename =
            manifest.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if basename == RUST_LOCK_FILE_NAME {
            // Lock-only projects: `CargoResolver` can parse `Cargo.lock`
            // later using `graph.manifest_path`, so the skeleton graph
            // can safely omit package declarations here.
            return Ok(DependencyGraph {
                packages: Vec::new(),
                parsed_dependencies: Vec::new(),
                manifest_path: Some(manifest.to_path_buf()),
                ..Default::default()
            });
        }
        let content = tokio::fs::read_to_string(manifest).await?;
        let value: toml::Value = toml::from_str(&content).map_err(|e| {
            ParserError::Parse(format!("Cargo.toml parse error: {}", e))
        })?;

        let mut roots = cargo_toml_roots(&content)?;
        let mut parsed_dependencies =
            parse_cargo_toml_with_declarations(&content, manifest)?;

        if let Some(workspace) = value.get("workspace")
            && let Some(members) =
                workspace.get("members").and_then(|m| m.as_array())
        {
            let manifest_dir = manifest.parent().ok_or_else(|| {
                ParserError::Other("manifest has no parent".to_string())
            })?;
            let member_paths = expand_workspace_members(manifest_dir, members);
            for member_manifest in member_paths {
                if let Ok(c) =
                    tokio::fs::read_to_string(&member_manifest).await
                {
                    if let Ok(member_roots) = cargo_toml_roots(&c) {
                        roots.extend(member_roots);
                    }
                    let member_parsed = parse_cargo_toml_with_declarations(
                        &c,
                        &member_manifest,
                    )?;
                    for dep in &member_parsed {
                        if !parsed_dependencies.iter().any(|x| {
                            x.package.name == dep.package.name
                                && x.package.version == dep.package.version
                        }) {
                            parsed_dependencies.push(dep.clone());
                        }
                    }
                }
            }
        }

        let packages = parsed_dependencies
            .iter()
            .map(|dep| dep.package.clone())
            .collect();

        Ok(DependencyGraph {
            packages,
            parsed_dependencies,
            manifest_path: Some(manifest.to_path_buf()),
            roots,
            ..Default::default()
        })
    }
}

/// Expand workspace member patterns relative to manifest dir (e.g. "crates/*", "packages/foo").
/// Returns paths to Cargo.toml files for each member. Simple glob: "crates/*" = all subdirs.
fn expand_workspace_members(
    manifest_dir: &std::path::Path,
    members: &[toml::Value],
) -> Vec<std::path::PathBuf> {
    let mut result = Vec::new();
    for m in members {
        let s = match m.as_str() {
            Some(s) => s,
            None => continue,
        };
        let pattern = manifest_dir.join(s);
        if pattern.exists()
            && pattern.is_dir()
            && pattern.join("Cargo.toml").exists()
        {
            result.push(pattern.join("Cargo.toml"));
        } else if s.contains('*') {
            let (prefix, _suffix) = s.split_once('*').unwrap_or((s, ""));
            let prefix_path = manifest_dir.join(prefix.trim_end_matches('/'));
            if let Ok(entries) = std::fs::read_dir(&prefix_path) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() && p.join("Cargo.toml").exists() {
                        result.push(p.join("Cargo.toml"));
                    }
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cargo_toml_dependencies() {
        let content = r#"
[package]
name = "foo"
version = "0.1.0"

[dependencies]
serde = "1.0"
tokio = { version = "1.0", features = ["full"] }
clap = ">= 4.0"
"#;
        let packages = parse_cargo_toml(content).unwrap();
        assert_eq!(packages.len(), 3);
        assert!(
            packages
                .iter()
                .any(|p| p.name == "serde" && p.version == "1.0")
        );
        assert!(
            packages
                .iter()
                .any(|p| p.name == "tokio" && p.version == "1.0")
        );
        assert!(packages.iter().any(|p| p.name == "clap"));
    }

    #[test]
    fn parse_cargo_toml_workspace_root_empty_deps() {
        let content = r#"
[workspace]
members = ["crates/*"]
"#;
        let packages = parse_cargo_toml(content).unwrap();
        assert!(packages.is_empty());
    }

    #[test]
    fn test_extract_version_from_req() {
        assert_eq!(super::extract_version_from_req("1.0.0"), "1.0.0");
        assert_eq!(super::extract_version_from_req("= 1.0.0"), "1.0.0");
        assert_eq!(super::extract_version_from_req(r#""1.0.0""#), "1.0.0");
        assert_eq!(super::extract_version_from_req(">= 1.0"), "1.0");
        assert_eq!(super::extract_version_from_req("^1.2"), "1.2");
        assert_eq!(super::extract_version_from_req("<= 2.0"), "2.0");
        assert_eq!(super::extract_version_from_req("> 0.5"), "0.5");
        assert_eq!(super::extract_version_from_req("< 3.0"), "3.0");
        assert_eq!(super::extract_version_from_req("~1.2"), "1.2");
        assert_eq!(super::extract_version_from_req(""), "any");
        assert_eq!(super::extract_version_from_req("   "), "any");
        assert_eq!(super::extract_version_from_req("^ "), "any");
        // Single `"` is both prefix and suffix; must not slice `1..0` (AFL SIGABRT).
        // Contract: return the character unchanged (Ok path), not Err via catch_unwind.
        assert_eq!(super::extract_version_from_req("\""), "\"");
    }

    #[test]
    fn parse_cargo_toml_lone_double_quote_versions_ok() {
        // String and table forms both flow through extract_version_from_req.
        // Pathological `"` versions are Ok packages, not parse errors.
        let string_form = "[dependencies]\nx = \"\\\"\"\n";
        let packages = parse_cargo_toml(string_form).expect("must not panic");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "x");
        assert_eq!(packages[0].version, "\"");

        let table_form = "[dependencies]\ny = { version = \"\\\"\" }\n";
        let packages = parse_cargo_toml(table_form).expect("must not panic");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "y");
        assert_eq!(packages[0].version, "\"");
    }

    #[test]
    fn parse_cargo_toml_afl_sigabrt_exact_crash_fixture() {
        // Exact Coverage nightly AFL crash bytes (sig:06 / SIGABRT), stored under
        // tests/fixtures (codespell-skipped) so CI pins the real artifact.
        let bytes =
            include_bytes!("../tests/fixtures/afl_cargo_toml_sigabrt.bin");
        let content = std::str::from_utf8(bytes).expect("fixture is UTF-8");
        let packages = parse_cargo_toml(content)
            .expect("exact AFL crash input must not panic");
        assert!(
            packages.iter().any(|p| p.name == "a" && p.version == "\""),
            "expected dep a with version \"{packages:?}\""
        );
    }

    #[test]
    fn parse_cargo_toml_path_and_git_deps() {
        let content = r#"
[package]
name = "foo"
version = "0.1.0"

[dependencies]
local = { path = "../local" }
gitdep = { git = "https://example.com/repo" }
tabled = { version = "1.0" }
"#;
        let packages = parse_cargo_toml(content).unwrap();
        assert_eq!(packages.len(), 3);
        assert!(
            packages
                .iter()
                .any(|p| p.name == "local" && p.version == "any")
        );
        assert!(
            packages
                .iter()
                .any(|p| p.name == "gitdep" && p.version == "any")
        );
        assert!(
            packages
                .iter()
                .any(|p| p.name == "tabled" && p.version == "1.0")
        );
    }

    #[test]
    fn parse_cargo_toml_dev_and_build_deps() {
        let content = r#"
[package]
name = "foo"
version = "0.1.0"

[dev-dependencies]
devdep = "1.0"

[build-dependencies]
builddep = "2.0"
"#;
        let packages = parse_cargo_toml(content).unwrap();
        assert_eq!(packages.len(), 2);
        assert!(packages.iter().any(|p| p.name == "devdep"));
        assert!(packages.iter().any(|p| p.name == "builddep"));
    }

    #[test]
    fn parse_cargo_toml_malformed_returns_error() {
        let content = "invalid toml {{{";
        let err = parse_cargo_toml(content).unwrap_err();
        assert!(format!("{:?}", err).contains("parse"));
    }

    #[test]
    fn parse_cargo_toml_malformed_number_returns_error_sec017() {
        // Input that triggers toml_parser panic (e.g. "0onccbttj" after =).
        // SEC-017: return error, not panic (AFL must not see a crash).
        let content = "[dependencies]\nserde =0onccbttj";
        assert!(parse_cargo_toml(content).is_err());
    }

    #[test]
    fn parse_cargo_toml_exceeds_max_bytes_returns_error() {
        let mut content = "[dependencies]\nx = \"1.0\"\n".to_string();
        content.push_str(&" ".repeat(CARGO_TOML_MAX_BYTES));
        let err = parse_cargo_toml(&content).unwrap_err();
        assert!(err.to_string().contains("maximum size"));
    }

    #[test]
    fn parse_cargo_toml_table_without_version_uses_any() {
        let content = r#"
[dependencies]
no_version = {}
"#;
        let packages = parse_cargo_toml(content).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "no_version");
        assert_eq!(packages[0].version, "any");
    }

    #[tokio::test]
    async fn cargo_toml_parser_nonexistent_manifest_returns_error() {
        let parser = CargoTomlParser::new();
        let result = parser
            .parse(&std::path::PathBuf::from("/nonexistent/path/Cargo.toml"))
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn expand_workspace_members_explicit_path() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::create_dir_all(tmp.join("packages/foo")).unwrap();
        std::fs::write(
            tmp.join("Cargo.toml"),
            r#"[workspace]
members = ["packages/foo"]
"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("packages/foo/Cargo.toml"),
            r#"[package]
name = "foo"
version = "0.1.0"

[dependencies]
serde = "1.0"
"#,
        )
        .unwrap();

        let parser = CargoTomlParser::new();
        let graph = parser.parse(&tmp.join("Cargo.toml")).await.unwrap();
        assert_eq!(graph.packages.len(), 1);
        assert_eq!(graph.packages[0].name, "serde");
    }

    #[tokio::test]
    async fn cargo_toml_parser_returns_graph() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::create_dir_all(tmp).unwrap();
        std::fs::write(
            tmp.join("Cargo.toml"),
            r#"[package]
name = "test"
version = "0.1.0"

[dependencies]
serde = "1.0"
"#,
        )
        .unwrap();

        let parser = CargoTomlParser::new();
        let graph = parser.parse(&tmp.join("Cargo.toml")).await.unwrap();
        assert_eq!(graph.packages.len(), 1);
        assert_eq!(graph.packages[0].name, "serde");
        assert_eq!(graph.packages[0].version, "1.0");
    }

    #[tokio::test]
    async fn cargo_toml_parser_workspace_members() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::create_dir_all(tmp.join("crates/foo")).unwrap();
        std::fs::create_dir_all(tmp.join("crates/bar")).unwrap();

        std::fs::write(
            tmp.join("Cargo.toml"),
            r#"[workspace]
members = ["crates/*"]
"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("crates/foo").join("Cargo.toml"),
            r#"[package]
name = "foo"
version = "0.1.0"

[dependencies]
serde = "1.0"
"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("crates/bar").join("Cargo.toml"),
            r#"[package]
name = "bar"
version = "0.1.0"

[dependencies]
tokio = "1.0"
"#,
        )
        .unwrap();

        let parser = CargoTomlParser::new();
        let graph = parser.parse(&tmp.join("Cargo.toml")).await.unwrap();
        assert_eq!(graph.packages.len(), 2);
        assert!(graph.packages.iter().any(|p| p.name == "serde"));
        assert!(graph.packages.iter().any(|p| p.name == "tokio"));
    }
}
