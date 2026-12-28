// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Parse CycloneDX 1.x and SPDX 2.x / 3.0 JSON into packages (FR-038).

use async_trait::async_trait;
use std::path::Path;

use vlz_db::{Package, package_from_purl};
use vlz_manifest_parser::{DependencyGraph, Parser, ParserError};

use crate::graph::{
    SbomInventory, is_spdx_subject_id, parse_cyclonedx_graph,
    parse_spdx2_graph, parse_spdx3_graph, spdx_subject_ids, warn_graph_issues,
};
use crate::names::SBOM_LANGUAGE_NAME;

#[cfg(test)]
use crate::graph::MAX_SBOM_GRAPH_EDGES;

/// Parse SBOM JSON bytes into packages (CycloneDX 1.x or SPDX 2.x / 3.0).
///
/// Graph fields are parsed on this path so fuzzing exercises W6-2 consume.
pub fn parse_sbom_bytes(bytes: &[u8]) -> Result<Vec<Package>, ParserError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| ParserError::Parse(format!("invalid SBOM JSON: {e}")))?;
    parse_sbom_json(&value)
}

/// Parse a JSON value as CycloneDX 1.x or SPDX 2.x / 3.0 inventory.
///
/// A recognized document with zero usable packages returns `Ok([])`
/// (`scanned_transitive` empty set per FR-038).
pub fn parse_sbom_json(
    value: &serde_json::Value,
) -> Result<Vec<Package>, ParserError> {
    Ok(parse_sbom_inventory(value)?.packages)
}

/// Parse packages plus optional dependency graph fields (W6-2).
pub fn parse_sbom_inventory(
    value: &serde_json::Value,
) -> Result<SbomInventory, ParserError> {
    let inv = if is_cyclonedx(value) {
        parse_cyclonedx_inventory(value)
    } else if is_spdx2(value) {
        parse_spdx2_inventory(value)
    } else if is_spdx3(value) {
        parse_spdx3_inventory(value)
    } else {
        return Err(ParserError::Parse(
            "unrecognized SBOM: expected CycloneDX (bomFormat) or SPDX 2.x/3.0 JSON"
                .to_string(),
        ));
    };
    warn_graph_issues(&inv.warnings);
    Ok(inv)
}

fn is_cyclonedx(value: &serde_json::Value) -> bool {
    value
        .get("bomFormat")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("CycloneDX"))
}

fn is_spdx3(value: &serde_json::Value) -> bool {
    value
        .get("@type")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s == "SpdxDocument")
}

fn is_spdx2(value: &serde_json::Value) -> bool {
    value
        .get("spdxVersion")
        .and_then(|v| v.as_str())
        .is_some_and(|s| {
            let upper = s.to_ascii_uppercase();
            upper.starts_with("SPDX-2.")
        })
}

fn parse_cyclonedx_inventory(value: &serde_json::Value) -> SbomInventory {
    let mut packages = Vec::new();
    let mut owned_meta: Vec<(Package, serde_json::Value)> = Vec::new();
    collect_cyclonedx_components(value, &mut packages, &mut owned_meta);
    packages = dedupe_packages(packages);
    let meta: Vec<(Package, &serde_json::Value)> = owned_meta
        .iter()
        .map(|(pkg, component)| (pkg.clone(), component))
        .collect();
    parse_cyclonedx_graph(value, packages, &meta)
}

fn collect_cyclonedx_components(
    value: &serde_json::Value,
    out: &mut Vec<Package>,
    meta: &mut Vec<(Package, serde_json::Value)>,
) {
    let Some(components) = value.get("components").and_then(|c| c.as_array())
    else {
        return;
    };
    for component in components {
        match package_from_component(component) {
            Some(pkg) => {
                meta.push((pkg.clone(), component.clone()));
                out.push(pkg);
            }
            None => {
                let name = component
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("<unknown>");
                eprintln!(
                    "vlz warning: skipping SBOM component without usable purl/version: {name}"
                );
            }
        }
        collect_cyclonedx_components(component, out, meta);
    }
}

fn package_from_component(component: &serde_json::Value) -> Option<Package> {
    let purl = component.get("purl").and_then(|p| p.as_str())?;
    package_from_purl(purl)
}

fn parse_spdx3_inventory(value: &serde_json::Value) -> SbomInventory {
    let subjects = spdx_subject_ids(value, true);
    let mut packages = Vec::new();
    let mut owned_meta: Vec<(Package, serde_json::Value)> = Vec::new();
    for element in spdx3_elements(value) {
        let ty = element.get("@type").and_then(|t| t.as_str()).unwrap_or("");
        if ty != "Package" {
            continue;
        }
        let spdx_id =
            element.get("spdxId").and_then(|v| v.as_str()).unwrap_or("");
        match package_from_spdx3_package(element) {
            Some(pkg) => {
                owned_meta.push((pkg.clone(), element.clone()));
                packages.push(pkg);
            }
            None if is_spdx_subject_id(spdx_id, &subjects) => {}
            None => {
                let name = element
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("<unknown>");
                eprintln!(
                    "vlz warning: skipping SPDX package without usable packageUrl/version: {name}"
                );
            }
        }
    }
    packages = dedupe_packages(packages);
    let meta: Vec<(Package, &serde_json::Value)> = owned_meta
        .iter()
        .map(|(pkg, element)| (pkg.clone(), element))
        .collect();
    parse_spdx3_graph(value, packages, &meta, &subjects)
}

fn spdx3_elements(value: &serde_json::Value) -> Vec<&serde_json::Value> {
    match value.get("element") {
        Some(serde_json::Value::Array(elements)) => elements.iter().collect(),
        Some(element) => vec![element],
        None => Vec::new(),
    }
}

fn package_from_spdx3_package(element: &serde_json::Value) -> Option<Package> {
    if let Some(purl) = element.get("packageUrl").and_then(|p| p.as_str()) {
        return package_from_purl(purl);
    }
    None
}

fn parse_spdx2_inventory(value: &serde_json::Value) -> SbomInventory {
    let subjects = spdx_subject_ids(value, false);
    let Some(raw_packages) = value.get("packages").and_then(|p| p.as_array())
    else {
        return parse_spdx2_graph(value, Vec::new(), &[], &subjects);
    };
    let mut packages = Vec::new();
    let mut owned_meta: Vec<(Package, serde_json::Value)> = Vec::new();
    for package in raw_packages {
        let spdx_id =
            package.get("SPDXID").and_then(|v| v.as_str()).unwrap_or("");
        match package_from_spdx2_package(package) {
            Some(pkg) => {
                owned_meta.push((pkg.clone(), package.clone()));
                packages.push(pkg);
            }
            None if is_spdx_subject_id(spdx_id, &subjects) => {}
            None => {
                let name = package
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("<unknown>");
                eprintln!(
                    "vlz warning: skipping SPDX package without usable purl/version: {name}"
                );
            }
        }
    }
    packages = dedupe_packages(packages);
    let meta: Vec<(Package, &serde_json::Value)> = owned_meta
        .iter()
        .map(|(pkg, element)| (pkg.clone(), element))
        .collect();
    parse_spdx2_graph(value, packages, &meta, &subjects)
}

fn package_from_spdx2_package(package: &serde_json::Value) -> Option<Package> {
    let refs = package.get("externalRefs")?.as_array()?;
    for reference in refs {
        let ref_type = reference
            .get("referenceType")
            .and_then(|t| t.as_str())
            .unwrap_or("");
        if !ref_type.eq_ignore_ascii_case("purl") {
            continue;
        }
        let locator =
            reference.get("referenceLocator").and_then(|l| l.as_str())?;
        if let Some(pkg) = package_from_purl(locator) {
            return Some(pkg);
        }
    }
    None
}

fn dedupe_packages(mut packages: Vec<Package>) -> Vec<Package> {
    // Keep distinct PURL qualifier / subpath variants (W3-3). Package Eq/Hash
    // intentionally ignore those fields for OSV query identity, so dedupe by
    // a full inventory key instead of PartialEq.
    packages.sort_by(|a, b| {
        package_inventory_key(a).cmp(&package_inventory_key(b))
    });
    packages
        .dedup_by(|a, b| package_inventory_key(a) == package_inventory_key(b));
    packages
}

fn package_inventory_key(
    p: &Package,
) -> (String, String, String, Vec<(String, String)>, String) {
    let quals = p
        .purl_qualifiers
        .as_ref()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    (
        p.ecosystem.clone().unwrap_or_default(),
        p.name.clone(),
        p.version.clone(),
        quals,
        p.purl_subpath.clone().unwrap_or_default(),
    )
}

/// Parser for CycloneDX / SPDX JSON SBOM entry points.
#[derive(Debug, Default)]
pub struct SbomParser;

impl SbomParser {
    /// Create an SBOM parser.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Parser for SbomParser {
    fn language_name(&self) -> &'static str {
        SBOM_LANGUAGE_NAME
    }

    async fn parse(
        &self,
        manifest: &Path,
    ) -> Result<DependencyGraph, ParserError> {
        let bytes =
            tokio::fs::read(manifest).await.map_err(ParserError::Io)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| {
                ParserError::Parse(format!("invalid SBOM JSON: {e}"))
            })?;
        let inv = parse_sbom_inventory(&value)?;
        Ok(DependencyGraph {
            packages: inv.packages,
            parsed_dependencies: Vec::new(),
            manifest_path: Some(manifest.to_path_buf()),
            roots: inv.roots,
            edges: inv.edges,
            scope_hints: inv.scope_hints,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use vlz_db::{CRATES_IO_ECOSYSTEM, PYPI_ECOSYSTEM};

    #[test]
    fn dedupe_keeps_distinct_purl_qualifiers() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library",
                    "name": "commons-lang3",
                    "version": "3.12.0",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0?type=jar"
                },
                {
                    "type": "library",
                    "name": "commons-lang3",
                    "version": "3.12.0",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0?classifier=sources"
                }
            ]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs.iter().any(|p| {
            p.purl_qualifiers
                .as_ref()
                .and_then(|m| m.get("type"))
                .map(String::as_str)
                == Some("jar")
        }));
        assert!(pkgs.iter().any(|p| {
            p.purl_qualifiers
                .as_ref()
                .and_then(|m| m.get("classifier"))
                .map(String::as_str)
                == Some("sources")
        }));
    }

    #[test]
    fn parse_cyclonedx_1_6_with_purls() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "requests",
                    "version": "2.31.0",
                    "purl": "pkg:pypi/requests@2.31.0"
                },
                {
                    "type": "library",
                    "name": "serde",
                    "version": "1.0.0",
                    "purl": "pkg:cargo/serde@1.0.0"
                }
            ]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs.iter().any(|p| {
            p.name == "requests"
                && p.version == "2.31.0"
                && p.ecosystem.as_deref() == Some(PYPI_ECOSYSTEM)
        }));
        assert!(pkgs.iter().any(|p| {
            p.name == "serde"
                && p.ecosystem.as_deref() == Some(CRATES_IO_ECOSYSTEM)
        }));
    }

    #[test]
    fn parse_spdx3_with_package_url() {
        let json = serde_json::json!({
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@type": "SpdxDocument",
            "spdxId": "urn:spdx.dev:doc-test",
            "element": [
                {
                    "@type": "Package",
                    "spdxId": "urn:spdx.dev:pkg-pypi-requests-2-31-0",
                    "name": "requests",
                    "versionInfo": "2.31.0",
                    "packageUrl": "pkg:pypi/requests@2.31.0"
                },
                {
                    "@type": "Vulnerability",
                    "spdxId": "urn:spdx.dev:vuln-CVE-1"
                }
            ]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "requests");
        assert_eq!(pkgs[0].version, "2.31.0");
    }

    #[test]
    fn rejects_unrecognized_json() {
        let err = parse_sbom_json(&serde_json::json!({"foo": 1})).unwrap_err();
        assert!(matches!(err, ParserError::Parse(_)));
    }

    #[test]
    fn empty_recognized_bom_yields_empty_package_set() {
        let empty_components = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": []
        });
        assert!(parse_sbom_json(&empty_components).unwrap().is_empty());

        let all_skipped = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "components": [
                { "type": "library", "name": "x", "version": "1.0.0" }
            ]
        });
        assert!(parse_sbom_json(&all_skipped).unwrap().is_empty());
    }

    #[test]
    fn parse_cyclonedx_1_4_through_1_7() {
        for spec in ["1.4", "1.5", "1.6", "1.7"] {
            let json = serde_json::json!({
                "bomFormat": "CycloneDX",
                "specVersion": spec,
                "components": [{
                    "type": "library",
                    "name": "lodash",
                    "version": "4.17.21",
                    "purl": "pkg:npm/lodash@4.17.21"
                }]
            });
            let pkgs = parse_sbom_json(&json).unwrap();
            assert_eq!(pkgs.len(), 1, "specVersion {spec}");
            assert_eq!(pkgs[0].name, "lodash");
        }
    }

    #[test]
    fn parse_spdx_2_3_json_with_purl_external_ref() {
        let json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "example",
            "documentNamespace": "https://example.com/spdx",
            "dataLicense": "CC0-1.0",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Package-requests",
                    "name": "requests",
                    "versionInfo": "2.31.0",
                    "downloadLocation": "NOASSERTION",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": "pkg:pypi/requests@2.31.0"
                        }
                    ]
                },
                {
                    "SPDXID": "SPDXRef-Package-skip",
                    "name": "no-purl",
                    "versionInfo": "1.0.0",
                    "downloadLocation": "NOASSERTION"
                }
            ]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "requests");
        assert_eq!(pkgs[0].version, "2.31.0");
        assert_eq!(pkgs[0].ecosystem.as_deref(), Some(PYPI_ECOSYSTEM));
    }

    #[test]
    fn parse_spdx_2_2_json() {
        let json = serde_json::json!({
            "spdxVersion": "SPDX-2.2",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "example",
            "documentNamespace": "https://example.com/spdx22",
            "dataLicense": "CC0-1.0",
            "packages": [{
                "SPDXID": "SPDXRef-Package-serde",
                "name": "serde",
                "versionInfo": "1.0.0",
                "downloadLocation": "NOASSERTION",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE_MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:cargo/serde@1.0.0"
                }]
            }]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "serde");
        assert_eq!(pkgs[0].ecosystem.as_deref(), Some(CRATES_IO_ECOSYSTEM));
    }

    #[test]
    fn skips_1_7_component_with_version_range_and_no_version() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [
                {
                    "type": "library",
                    "name": "range-only",
                    "versionRange": "vers:npm/>=1.0.0|<2.0.0",
                    "purl": "pkg:npm/range-only"
                },
                {
                    "type": "library",
                    "name": "lodash",
                    "version": "4.17.21",
                    "purl": "pkg:npm/lodash@4.17.21"
                }
            ]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "lodash");
    }

    #[test]
    fn skips_component_without_purl() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                { "type": "library", "name": "x", "version": "1.0.0" },
                {
                    "type": "library",
                    "name": "y",
                    "version": "2.0.0",
                    "purl": "pkg:npm/y@2.0.0"
                }
            ]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "y");
    }

    #[test]
    fn parse_cyclonedx_nested_components() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "library",
                "name": "parent",
                "version": "1.0.0",
                "components": [{
                    "type": "library",
                    "name": "child",
                    "version": "2.0.0",
                    "purl": "pkg:npm/child@2.0.0"
                }]
            }]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "child");
    }

    #[test]
    fn parse_spdx3_single_element_object() {
        let json = serde_json::json!({
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@type": "SpdxDocument",
            "spdxId": "urn:spdx.dev:doc-single",
            "element": {
                "@type": "Package",
                "spdxId": "urn:spdx.dev:pkg-pypi-requests",
                "name": "requests",
                "versionInfo": "2.31.0",
                "packageUrl": "pkg:pypi/requests@2.31.0"
            }
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "requests");
    }

    #[test]
    fn spdx2_takes_precedence_over_spdx3_shape() {
        let json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "example",
            "documentNamespace": "https://example.com/spdx",
            "dataLicense": "CC0-1.0",
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "element": [],
            "packages": [{
                "SPDXID": "SPDXRef-Package-requests",
                "name": "requests",
                "versionInfo": "2.31.0",
                "downloadLocation": "NOASSERTION",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:pypi/requests@2.31.0"
                }]
            }]
        });
        let pkgs = parse_sbom_json(&json).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "requests");
    }

    #[tokio::test]
    async fn parser_reads_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bom.json");
        let body = br#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "library",
                "name": "lodash",
                "version": "4.17.21",
                "purl": "pkg:npm/lodash@4.17.21"
            }]
        }"#;
        std::fs::File::create(&path)
            .unwrap()
            .write_all(body)
            .unwrap();
        let graph = SbomParser::new().parse(&path).await.unwrap();
        assert_eq!(graph.packages.len(), 1);
        assert_eq!(graph.manifest_path.as_deref(), Some(path.as_path()));
    }

    #[test]
    fn parse_cyclonedx_subject_depends_on_become_roots() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "demo",
                    "bom-ref": "vlz:subject"
                }
            },
            "components": [
                {
                    "type": "library",
                    "name": "serde",
                    "version": "1.0.2",
                    "bom-ref": "pkg:cargo/serde@1.0.2",
                    "purl": "pkg:cargo/serde@1.0.2",
                    "properties": [{ "name": "vlz:scope", "value": "production" }]
                },
                {
                    "type": "library",
                    "name": "libc",
                    "version": "0.2.0",
                    "bom-ref": "pkg:cargo/libc@0.2.0",
                    "purl": "pkg:cargo/libc@0.2.0"
                }
            ],
            "dependencies": [
                { "ref": "vlz:subject", "dependsOn": ["pkg:cargo/serde@1.0.2"] },
                { "ref": "pkg:cargo/serde@1.0.2", "dependsOn": ["pkg:cargo/libc@0.2.0"] },
                { "ref": "pkg:cargo/libc@0.2.0", "dependsOn": [] }
            ]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 2);
        assert!(inv.packages.iter().all(|p| p.name != "demo"));
        assert_eq!(inv.roots.len(), 1);
        assert_eq!(inv.roots[0].package.name, "serde");
        assert_eq!(
            inv.roots[0].scope,
            vlz_manifest_parser::DependencyScope::Production
        );
        assert_eq!(inv.edges.len(), 1);
        assert_eq!(inv.edges[0].from.name, "serde");
        assert_eq!(inv.edges[0].to.name, "libc");
    }

    #[test]
    fn parse_cyclonedx_edges_without_subject_do_not_invent_roots() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library",
                    "name": "serde",
                    "version": "1.0.2",
                    "purl": "pkg:cargo/serde@1.0.2"
                },
                {
                    "type": "library",
                    "name": "libc",
                    "version": "0.2.0",
                    "purl": "pkg:cargo/libc@0.2.0"
                }
            ],
            "dependencies": [
                { "ref": "pkg:cargo/serde@1.0.2", "dependsOn": ["pkg:cargo/libc@0.2.0"] }
            ]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert!(inv.roots.is_empty());
        assert_eq!(inv.edges.len(), 1);
    }

    #[test]
    fn parse_spdx23_describes_and_depends_on() {
        let json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "example",
            "documentNamespace": "https://example.com/spdx",
            "dataLicense": "CC0-1.0",
            "packages": [
                {
                    "SPDXID": "SPDXRef-App",
                    "name": "demo",
                    "versionInfo": "0.1.0",
                    "downloadLocation": "NOASSERTION"
                },
                {
                    "SPDXID": "SPDXRef-serde",
                    "name": "serde",
                    "versionInfo": "1.0.2",
                    "downloadLocation": "NOASSERTION",
                    "comment": "vlz:scope=development",
                    "externalRefs": [{
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/serde@1.0.2"
                    }]
                }
            ],
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-App"
                },
                {
                    "spdxElementId": "SPDXRef-App",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-serde"
                }
            ]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 1);
        assert_eq!(inv.roots.len(), 1);
        assert_eq!(inv.roots[0].package.name, "serde");
        assert_eq!(
            inv.roots[0].scope,
            vlz_manifest_parser::DependencyScope::Development
        );
    }

    #[test]
    fn parse_spdx23_dependency_of_swaps_ends() {
        let json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "example",
            "documentNamespace": "https://example.com/spdx",
            "dataLicense": "CC0-1.0",
            "packages": [
                {
                    "SPDXID": "SPDXRef-child",
                    "name": "libc",
                    "versionInfo": "0.2.0",
                    "downloadLocation": "NOASSERTION",
                    "externalRefs": [{
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/libc@0.2.0"
                    }]
                },
                {
                    "SPDXID": "SPDXRef-parent",
                    "name": "serde",
                    "versionInfo": "1.0.2",
                    "downloadLocation": "NOASSERTION",
                    "externalRefs": [{
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/serde@1.0.2"
                    }]
                }
            ],
            "relationships": [{
                "spdxElementId": "SPDXRef-child",
                "relationshipType": "DEPENDENCY_OF",
                "relatedSpdxElement": "SPDXRef-parent"
            }]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert!(inv.roots.is_empty());
        assert_eq!(inv.edges.len(), 1);
        assert_eq!(inv.edges[0].from.name, "serde");
        assert_eq!(inv.edges[0].to.name, "libc");
    }

    #[test]
    fn parse_spdx3_depends_on_and_root_element() {
        let json = serde_json::json!({
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@type": "SpdxDocument",
            "spdxId": "urn:spdx.dev:doc-test",
            "rootElement": "urn:spdx.dev:pkg-vlz-subject",
            "element": [
                {
                    "@type": "Package",
                    "spdxId": "urn:spdx.dev:pkg-vlz-subject",
                    "name": "demo"
                },
                {
                    "@type": "Package",
                    "spdxId": "urn:spdx.dev:pkg-crates-io-serde-1-0-2",
                    "name": "serde",
                    "versionInfo": "1.0.2",
                    "packageUrl": "pkg:cargo/serde@1.0.2",
                    "comment": "vlz:scope=optional"
                }
            ],
            "relationship": [
                {
                    "@type": "Relationship",
                    "relationshipType": "describes",
                    "from": "urn:spdx.dev:doc-test",
                    "to": ["urn:spdx.dev:pkg-vlz-subject"]
                },
                {
                    "@type": "Relationship",
                    "relationshipType": "dependsOn",
                    "from": "urn:spdx.dev:pkg-vlz-subject",
                    "to": ["urn:spdx.dev:pkg-crates-io-serde-1-0-2"]
                }
            ]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 1);
        assert_eq!(inv.roots.len(), 1);
        assert_eq!(
            inv.roots[0].scope,
            vlz_manifest_parser::DependencyScope::Optional
        );
    }

    #[test]
    fn parse_graphless_sbom_has_empty_graph() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "library",
                "name": "requests",
                "version": "2.31.0",
                "purl": "pkg:pypi/requests@2.31.0"
            }]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 1);
        assert!(inv.roots.is_empty());
        assert!(inv.edges.is_empty());
        assert!(inv.scope_hints.is_empty());
    }

    #[test]
    fn parse_skips_unmapped_and_ambiguous_qualifier_refs() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library",
                    "name": "commons-lang3",
                    "version": "3.12.0",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0?type=jar"
                },
                {
                    "type": "library",
                    "name": "commons-lang3",
                    "version": "3.12.0",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0?classifier=sources"
                }
            ],
            "dependencies": [
                {
                    "ref": "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
                    "dependsOn": ["pkg:maven/missing@1.0.0"]
                }
            ]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 2);
        assert!(inv.edges.is_empty());
        assert!(!inv.warnings.is_empty());
    }

    #[test]
    fn parse_ignores_invalid_scope_and_maps_cdx_optional() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library",
                    "name": "opt",
                    "version": "1.0.0",
                    "purl": "pkg:npm/opt@1.0.0",
                    "scope": "optional"
                },
                {
                    "type": "library",
                    "name": "bad",
                    "version": "1.0.0",
                    "purl": "pkg:npm/bad@1.0.0",
                    "properties": [{ "name": "vlz:scope", "value": "prod" }]
                },
                {
                    "type": "library",
                    "name": "req",
                    "version": "1.0.0",
                    "purl": "pkg:npm/req@1.0.0",
                    "scope": "required"
                }
            ]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.scope_hints.len(), 1);
        assert_eq!(inv.scope_hints[0].package.name, "opt");
        assert_eq!(
            inv.scope_hints[0].scope,
            vlz_manifest_parser::DependencyScope::Optional
        );
    }

    #[test]
    fn parse_over_cap_graph_keeps_packages() {
        let mut deps = Vec::new();
        deps.push(serde_json::json!({
            "ref": "pkg:npm/a@1.0.0",
            "dependsOn": ["pkg:npm/b@1.0.0"]
        }));
        for i in 0..(MAX_SBOM_GRAPH_EDGES + 1) {
            deps.push(serde_json::json!({
                "ref": format!("pkg:npm/n{i}@1.0.0"),
                "dependsOn": []
            }));
        }
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                { "type": "library", "name": "a", "version": "1.0.0", "purl": "pkg:npm/a@1.0.0" },
                { "type": "library", "name": "b", "version": "1.0.0", "purl": "pkg:npm/b@1.0.0" }
            ],
            "dependencies": deps
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 2);
        assert!(inv.edges.is_empty());
        assert!(inv.roots.is_empty());
        assert!(!inv.warnings.is_empty());
    }

    #[test]
    fn parse_sbom_bytes_returns_inventory_graph() {
        let bytes = br#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": { "component": { "type": "application", "name": "demo", "bom-ref": "vlz:subject" } },
            "components": [{
                "type": "library",
                "name": "serde",
                "version": "1.0.2",
                "purl": "pkg:cargo/serde@1.0.2"
            }],
            "dependencies": [
                { "ref": "vlz:subject", "dependsOn": ["pkg:cargo/serde@1.0.2"] }
            ]
        }"#;
        let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        let inv = parse_sbom_inventory(&value).unwrap();
        assert_eq!(inv.packages.len(), 1);
        assert_eq!(inv.roots.len(), 1);
        let pkgs = parse_sbom_bytes(bytes).unwrap();
        assert_eq!(pkgs.len(), 1);
    }

    #[test]
    fn spdx2_keeps_purl_bearing_described_package() {
        let json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "example",
            "documentNamespace": "https://example.com/spdx",
            "dataLicense": "CC0-1.0",
            "packages": [
                {
                    "SPDXID": "SPDXRef-App",
                    "name": "demo",
                    "versionInfo": "0.1.0",
                    "downloadLocation": "NOASSERTION",
                    "externalRefs": [{
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/demo@0.1.0"
                    }]
                },
                {
                    "SPDXID": "SPDXRef-serde",
                    "name": "serde",
                    "versionInfo": "1.0.2",
                    "downloadLocation": "NOASSERTION",
                    "externalRefs": [{
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/serde@1.0.2"
                    }]
                }
            ],
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-App"
                },
                {
                    "spdxElementId": "SPDXRef-App",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-serde"
                }
            ]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert!(
            inv.packages.iter().any(|p| p.name == "demo"),
            "purl-bearing described packages stay in the pin set: {:?}",
            inv.packages
        );
        assert!(inv.packages.iter().any(|p| p.name == "serde"));
        assert_eq!(inv.roots.len(), 1);
        assert_eq!(inv.roots[0].package.name, "serde");
    }

    #[test]
    fn spdx3_keeps_purl_bearing_root_element_package() {
        let json = serde_json::json!({
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@type": "SpdxDocument",
            "spdxId": "urn:spdx.dev:doc-test",
            "rootElement": "urn:spdx.dev:pkg-app",
            "element": [
                {
                    "@type": "Package",
                    "spdxId": "urn:spdx.dev:pkg-app",
                    "name": "demo",
                    "versionInfo": "0.1.0",
                    "packageUrl": "pkg:cargo/demo@0.1.0"
                },
                {
                    "@type": "Package",
                    "spdxId": "urn:spdx.dev:pkg-serde",
                    "name": "serde",
                    "versionInfo": "1.0.2",
                    "packageUrl": "pkg:cargo/serde@1.0.2"
                }
            ],
            "relationship": [{
                "@type": "Relationship",
                "relationshipType": "dependsOn",
                "from": "urn:spdx.dev:pkg-app",
                "to": ["urn:spdx.dev:pkg-serde"]
            }]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert!(inv.packages.iter().any(|p| p.name == "demo"));
        assert_eq!(inv.roots.len(), 1);
        assert_eq!(inv.roots[0].package.name, "serde");
    }

    #[test]
    fn cyclonedx_indexes_original_slash_and_encoded_purls() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "demo",
                    "bom-ref": "app"
                }
            },
            "components": [
                {
                    "type": "library",
                    "name": "commons-lang3",
                    "version": "3.12.0",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
                    "bom-ref": "lang3"
                },
                {
                    "type": "library",
                    "name": "@scope/pkg",
                    "version": "1.0.0",
                    "purl": "pkg:npm/%40scope/pkg@1.0.0",
                    "bom-ref": "scoped"
                }
            ],
            "dependencies": [
                {
                    "ref": "app",
                    "dependsOn": [
                        "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
                        "pkg:npm/%40scope/pkg@1.0.0"
                    ]
                }
            ]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.roots.len(), 2, "warnings={:?}", inv.warnings);
        assert!(
            inv.roots
                .iter()
                .any(|r| r.package.name.contains("commons-lang3"))
        );
        assert!(inv.roots.iter().any(|r| r.package.name == "@scope/pkg"));
    }

    #[test]
    fn spdx2_document_describes_identifies_subject() {
        let json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "example",
            "documentNamespace": "https://example.com/spdx",
            "dataLicense": "CC0-1.0",
            "documentDescribes": ["SPDXRef-App"],
            "packages": [
                {
                    "SPDXID": "SPDXRef-App",
                    "name": "demo",
                    "versionInfo": "0.1.0",
                    "downloadLocation": "NOASSERTION"
                },
                {
                    "SPDXID": "SPDXRef-serde",
                    "name": "serde",
                    "versionInfo": "1.0.2",
                    "downloadLocation": "NOASSERTION",
                    "externalRefs": [{
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/serde@1.0.2"
                    }]
                }
            ],
            "relationships": [{
                "spdxElementId": "SPDXRef-App",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-serde"
            }]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.roots.len(), 1);
        assert_eq!(inv.roots[0].package.name, "serde");
    }

    #[test]
    fn spdx3_over_cap_counts_expanded_depends_on_targets() {
        let targets = vec!["urn:spdx.dev:pkg-serde"; MAX_SBOM_GRAPH_EDGES + 1];
        let json = serde_json::json!({
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@type": "SpdxDocument",
            "spdxId": "urn:spdx.dev:doc-cap",
            "rootElement": "urn:spdx.dev:pkg-vlz-subject",
            "element": [{
                "@type": "Package",
                "spdxId": "urn:spdx.dev:pkg-serde",
                "name": "serde",
                "versionInfo": "1.0.2",
                "packageUrl": "pkg:cargo/serde@1.0.2",
                "comment": "vlz:scope=development"
            }],
            "relationship": [{
                "@type": "Relationship",
                "relationshipType": "dependsOn",
                "from": "urn:spdx.dev:pkg-vlz-subject",
                "to": targets
            }]
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 1);
        assert!(
            inv.roots.is_empty(),
            "expanded dependsOn over the cap must drop the graph: {:?}",
            inv.roots
        );
        assert!(inv.edges.is_empty());
        assert!(
            inv.warnings
                .iter()
                .any(|w| w.contains("MAX_SBOM_GRAPH_EDGES")),
            "warnings={:?}",
            inv.warnings
        );
        assert_eq!(inv.scope_hints.len(), 1);
        assert_eq!(
            inv.scope_hints[0].scope,
            vlz_manifest_parser::DependencyScope::Development
        );
    }

    #[test]
    fn spdx2_over_cap_keeps_scope_hints() {
        let mut rels = vec![serde_json::json!({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-App"
        })];
        for i in 0..(MAX_SBOM_GRAPH_EDGES + 1) {
            rels.push(serde_json::json!({
                "spdxElementId": "SPDXRef-App",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": format!("SPDXRef-{i}")
            }));
        }
        let json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "example",
            "documentNamespace": "https://example.com/spdx",
            "dataLicense": "CC0-1.0",
            "packages": [
                {
                    "SPDXID": "SPDXRef-App",
                    "name": "demo",
                    "versionInfo": "0.1.0",
                    "downloadLocation": "NOASSERTION"
                },
                {
                    "SPDXID": "SPDXRef-serde",
                    "name": "serde",
                    "versionInfo": "1.0.2",
                    "downloadLocation": "NOASSERTION",
                    "comment": "vlz:scope=development",
                    "externalRefs": [{
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/serde@1.0.2"
                    }]
                }
            ],
            "relationships": rels
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 1);
        assert!(inv.edges.is_empty());
        assert_eq!(inv.scope_hints.len(), 1);
        assert_eq!(
            inv.scope_hints[0].scope,
            vlz_manifest_parser::DependencyScope::Development
        );
    }

    #[test]
    fn cyclonedx_non_array_dependencies_keeps_scope() {
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "library",
                "name": "serde",
                "version": "1.0.2",
                "purl": "pkg:cargo/serde@1.0.2",
                "properties": [{ "name": "vlz:scope", "value": "development" }]
            }],
            "dependencies": { "ref": "pkg:cargo/serde@1.0.2" }
        });
        let inv = parse_sbom_inventory(&json).unwrap();
        assert_eq!(inv.packages.len(), 1);
        assert!(inv.edges.is_empty());
        assert_eq!(inv.scope_hints.len(), 1);
        assert_eq!(
            inv.scope_hints[0].scope,
            vlz_manifest_parser::DependencyScope::Development
        );
    }
}
