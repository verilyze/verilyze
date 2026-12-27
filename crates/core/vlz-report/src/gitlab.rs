// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! GitLab dependency scanning report (roadmap W5-2, FR-051).

use async_trait::async_trait;
use std::io::Write;
use vlz_db::Severity;

use crate::{
    ReportData, ReportError, Reporter, VLZ_REPOSITORY_URL,
    format_timestamp_rfc3339, relative_path_string,
};

/// GitLab dependency-scanning schema version this reporter emits (FR-051).
pub const GITLAB_DEPENDENCY_SCANNING_SCHEMA_VERSION: &str = "15.2.5";

/// Stable scanner and analyzer id for the GitLab report (FR-051).
pub const GITLAB_SCANNER_ID: &str = "verilyze";

/// Human-readable scanner name.
pub const GITLAB_SCANNER_NAME: &str = "verilyze";

/// Vendor name embedded in the GitLab report.
pub const GITLAB_VENDOR_NAME: &str = "verilyze";

/// Location file used when a finding has no manifest path.
pub const GITLAB_UNKNOWN_LOCATION_FILE: &str = "unknown";

/// Reporter that outputs a GitLab `dependency_scanning` JSON report (FR-051).
#[derive(Debug, Clone)]
pub struct GitlabReporter {
    scanner_version: String,
}

impl GitlabReporter {
    /// Reporter whose `scan.scanner.version` is `version`.
    pub fn with_version(version: impl Into<String>) -> Self {
        Self {
            scanner_version: version.into(),
        }
    }
}

fn gitlab_timestamp() -> String {
    let stamp = format_timestamp_rfc3339();
    stamp.strip_suffix('Z').unwrap_or(&stamp).to_string()
}

fn gitlab_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Unknown => "Unknown",
    }
}

fn identifier_kind(id: &str) -> (&'static str, String) {
    let upper = id.to_ascii_uppercase();
    if upper.starts_with("CVE-") {
        ("cve", format!("https://nvd.nist.gov/vuln/detail/{id}"))
    } else if upper.starts_with("GHSA-") {
        ("ghsa", format!("https://github.com/advisories/{id}"))
    } else {
        ("osv", format!("https://osv.dev/vulnerability/{id}"))
    }
}

fn vulnerability_id(
    file: &str,
    package: &str,
    version: &str,
    advisory: &str,
) -> String {
    format!("verilyze:{file}:{package}:{version}:{advisory}")
}

fn tool_object(version: &str) -> serde_json::Value {
    serde_json::json!({
        "id": GITLAB_SCANNER_ID,
        "name": GITLAB_SCANNER_NAME,
        "version": version,
        "vendor": { "name": GITLAB_VENDOR_NAME },
        "url": VLZ_REPOSITORY_URL,
    })
}

#[async_trait]
impl Reporter for GitlabReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn Write + Send),
    ) -> Result<(), ReportError> {
        let now = gitlab_timestamp();
        let mut vulnerabilities = Vec::new();
        for finding in &data.findings {
            let files: Vec<String> = if finding.manifest_paths.is_empty() {
                vec![GITLAB_UNKNOWN_LOCATION_FILE.to_string()]
            } else {
                finding
                    .manifest_paths
                    .iter()
                    .map(|path| {
                        relative_path_string(path, data.root_path.as_deref())
                    })
                    .collect()
            };
            let solution = if finding.upgrade_plan.minimal_fixed_version
                == vlz_remediate::MIN_FIXED_VERSION_UNKNOWN
            {
                None
            } else {
                Some(format!(
                    "Upgrade {} to {}",
                    finding.package.name,
                    finding.upgrade_plan.minimal_fixed_version
                ))
            };
            for (cve, severity) in &finding.cves {
                let (kind, url) = identifier_kind(&cve.id);
                for file in &files {
                    let mut vuln = serde_json::json!({
                        "id": vulnerability_id(
                            file,
                            &finding.package.name,
                            &finding.package.version,
                            &cve.id,
                        ),
                        "category": "dependency_scanning",
                        "name": cve.id,
                        "message": format!(
                            "{} in {} {}",
                            cve.id,
                            finding.package.name,
                            finding.package.version
                        ),
                        "description": cve.description,
                        "severity": gitlab_severity(*severity),
                        "scanner": {
                            "id": GITLAB_SCANNER_ID,
                            "name": GITLAB_SCANNER_NAME,
                        },
                        "identifiers": [{
                            "type": kind,
                            "name": cve.id,
                            "value": cve.id,
                            "url": url,
                        }],
                        "location": {
                            "file": file,
                            "dependency": {
                                "package": { "name": finding.package.name },
                                "version": finding.package.version,
                            }
                        }
                    });
                    if let Some(ref text) = solution {
                        vuln["solution"] =
                            serde_json::Value::String(text.clone());
                    }
                    vulnerabilities.push(vuln);
                }
            }
        }
        let mut doc = serde_json::json!({
            "version": GITLAB_DEPENDENCY_SCANNING_SCHEMA_VERSION,
            "scan": {
                "scanner": tool_object(&self.scanner_version),
                "analyzer": tool_object(&self.scanner_version),
                "type": "dependency_scanning",
                "start_time": now,
                "end_time": now,
                "status": "success",
            },
            "vulnerabilities": vulnerabilities,
        });
        if let Some(ref pid) = data.project_id {
            doc["project_id"] = serde_json::Value::String(pid.clone());
        }
        let rendered = serde_json::to_string_pretty(&doc)?;
        writeln!(w, "{rendered}").map_err(ReportError::Io)?;
        w.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Finding, ReportData, VexConfig};
    use std::path::PathBuf;
    use vlz_db::{CveRecord, CvssVersion, Package};

    const TEST_SCANNER_VERSION: &str = "0.15.0";

    fn empty_data() -> ReportData {
        ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: None,
            project_id: None,
            root_path: None,
            manifest_coverage: vec![],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        }
    }

    fn finding(
        name: &str,
        version: &str,
        cve_id: &str,
        severity: Severity,
        manifests: Vec<PathBuf>,
        fixed: &str,
    ) -> Finding {
        Finding {
            package: Package {
                name: name.to_string(),
                version: version.to_string(),
                ecosystem: Some("crates.io".to_string()),
                ..Default::default()
            },
            manifest_paths: manifests,
            declarations: Vec::new(),
            upgrade_plan: vlz_remediate::UpgradePlan {
                minimal_fixed_version: fixed.to_string(),
                dependency_kind: vlz_remediate::DependencyKind::Direct,
                apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
                confidence: vlz_remediate::UpgradePlanConfidence::High,
            },
            cves: vec![(
                CveRecord {
                    id: cve_id.to_string(),
                    cvss_score: Some(9.1),
                    cvss_version: Some(CvssVersion::V3),
                    description: "Remote issue".to_string(),
                    reachable: None,
                    advisory_symbols: Vec::new(),
                    evidence: Vec::new(),
                    symbol_usage: None,
                    affected_ranges: Vec::new(),
                    in_kev: None,
                    epss: None,
                    epss_percentile: None,
                    match_explain: None,
                },
                severity,
            )],
            scope: None,
            dependency_paths: Vec::new(),
        }
    }

    async fn render(data: &ReportData) -> serde_json::Value {
        let mut buf = Vec::new();
        GitlabReporter::with_version(TEST_SCANNER_VERSION)
            .render_to_writer(data, &mut buf)
            .await
            .expect("gitlab render");
        serde_json::from_slice(&buf).expect("gitlab json")
    }

    fn time_ok(value: &str) -> bool {
        let bytes = value.as_bytes();
        bytes.len() == 19
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes[10] == b'T'
            && bytes[13] == b':'
            && bytes[16] == b':'
            && !value.ends_with('Z')
    }

    #[tokio::test]
    async fn gitlab_report_has_required_schema_fields() {
        let mut data = empty_data();
        data.project_id = Some("myproj".to_string());
        data.root_path = Some(PathBuf::from("/root"));
        data.findings.push(finding(
            "foo",
            "1.0.0",
            "CVE-2023-1234",
            Severity::Critical,
            vec![PathBuf::from("/root/Cargo.toml")],
            "1.2.3",
        ));
        let doc = render(&data).await;
        assert_eq!(
            doc["version"],
            crate::GITLAB_DEPENDENCY_SCANNING_SCHEMA_VERSION
        );
        assert_eq!(doc["scan"]["type"], "dependency_scanning");
        assert_eq!(doc["scan"]["status"], "success");
        assert!(time_ok(doc["scan"]["start_time"].as_str().unwrap()));
        assert!(time_ok(doc["scan"]["end_time"].as_str().unwrap()));
        assert_eq!(doc["scan"]["scanner"]["id"], crate::GITLAB_SCANNER_ID);
        assert_eq!(doc["scan"]["scanner"]["version"], TEST_SCANNER_VERSION);
        assert_eq!(doc["scan"]["scanner"]["vendor"]["name"], "verilyze");
        assert_eq!(doc["scan"]["analyzer"]["id"], crate::GITLAB_SCANNER_ID);
        assert_eq!(doc["project_id"], "myproj");
        let vuln = &doc["vulnerabilities"][0];
        assert!(vuln["id"].as_str().unwrap().len() > 8);
        assert_eq!(vuln["severity"], "Critical");
        assert_eq!(vuln["identifiers"][0]["type"], "cve");
        assert_eq!(vuln["identifiers"][0]["value"], "CVE-2023-1234");
        assert_eq!(vuln["location"]["file"], "Cargo.toml");
        assert_eq!(vuln["location"]["dependency"]["package"]["name"], "foo");
        assert_eq!(vuln["location"]["dependency"]["version"], "1.0.0");
        assert_eq!(vuln["solution"], "Upgrade foo to 1.2.3");
        assert!(!vuln.to_string().contains("9.1"));
    }

    #[tokio::test]
    async fn gitlab_emits_one_vulnerability_per_manifest() {
        let mut data = empty_data();
        data.findings.push(finding(
            "foo",
            "1.0.0",
            "CVE-2023-1234",
            Severity::High,
            vec![PathBuf::from("a/Cargo.toml"), PathBuf::from("b/Cargo.toml")],
            vlz_remediate::MIN_FIXED_VERSION_UNKNOWN,
        ));
        let doc = render(&data).await;
        let vulns = doc["vulnerabilities"].as_array().unwrap();
        assert_eq!(vulns.len(), 2);
        assert_ne!(vulns[0]["id"], vulns[1]["id"]);
        assert!(vulns[0].get("solution").is_none());
        assert_eq!(vulns[0]["severity"], "High");
    }

    #[tokio::test]
    async fn gitlab_maps_ghsa_and_osv_identifier_types() {
        let mut data = empty_data();
        data.findings.push(finding(
            "foo",
            "1.0.0",
            "GHSA-xxxx-yyyy-zzzz",
            Severity::Medium,
            vec![PathBuf::from("Cargo.toml")],
            vlz_remediate::MIN_FIXED_VERSION_UNKNOWN,
        ));
        data.findings.push(finding(
            "bar",
            "2.0.0",
            "RUSTSEC-2024-0001",
            Severity::Low,
            vec![PathBuf::from("Cargo.toml")],
            vlz_remediate::MIN_FIXED_VERSION_UNKNOWN,
        ));
        data.findings.push(finding(
            "baz",
            "3.0.0",
            "OSV-2024-1",
            Severity::Unknown,
            vec![],
            vlz_remediate::MIN_FIXED_VERSION_UNKNOWN,
        ));
        let doc = render(&data).await;
        let vulns = doc["vulnerabilities"].as_array().unwrap();
        assert_eq!(vulns[0]["identifiers"][0]["type"], "ghsa");
        assert_eq!(vulns[1]["identifiers"][0]["type"], "osv");
        assert_eq!(vulns[2]["identifiers"][0]["type"], "osv");
        assert_eq!(vulns[2]["location"]["file"], "unknown");
        assert_eq!(vulns[2]["severity"], "Unknown");
    }

    #[tokio::test]
    async fn gitlab_keeps_baseline_known_findings() {
        let mut data = empty_data();
        data.findings.push(finding(
            "foo",
            "1.0.0",
            "CVE-2023-1234",
            Severity::High,
            vec![PathBuf::from("Cargo.toml")],
            vlz_remediate::MIN_FIXED_VERSION_UNKNOWN,
        ));
        let index = crate::BaselineIndex::from_report_json(
            br#"{"$schema":"https://github.com/verilyze/verilyze/schemas/v1/report.json","findings":[{"package":{"name":"foo","version":"9.9","ecosystem":"crates.io"},"cves":[{"id":"CVE-2023-1234"}]}]}"#,
        )
        .expect("baseline");
        let pkg = data.findings[0].package.clone();
        let cve = data.findings[0].cves[0].0.clone();
        data.baseline = Some(crate::BaselineMarks::from_findings(
            &index,
            &[(pkg, vec![cve])],
            &std::collections::HashMap::new(),
        ));
        let doc = render(&data).await;
        assert_eq!(doc["vulnerabilities"].as_array().unwrap().len(), 1);
        assert_eq!(
            doc["vulnerabilities"][0]["identifiers"][0]["value"],
            "CVE-2023-1234"
        );
    }

    #[tokio::test]
    async fn gitlab_empty_scan_has_empty_vulnerabilities() {
        let doc = render(&empty_data()).await;
        assert!(doc["vulnerabilities"].as_array().unwrap().is_empty());
        assert_eq!(doc["scan"]["status"], "success");
    }
}
