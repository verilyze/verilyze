// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Markdown scan report (roadmap W5-2, FR-051).

use async_trait::async_trait;
use std::io::Write;

use crate::{
    BASELINE_PLAIN_MARKER_PREFIX, ReportData, ReportError, Reporter,
    format_affected_ranges_compact, format_exploitability_markers,
    format_manifest_paths, manifest_coverage_needs_section,
    relative_path_string,
};

/// Reporter that outputs a GitHub-flavored Markdown summary (FR-051).
#[derive(Debug, Default)]
pub struct MarkdownReporter;

impl MarkdownReporter {
    /// Create a new Markdown reporter.
    pub fn new() -> Self {
        Self
    }
}

/// Escape text for a Markdown table cell.
pub(crate) fn escape_markdown_cell(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

fn write_coverage(
    w: &mut (dyn Write + Send),
    data: &ReportData,
) -> Result<(), ReportError> {
    if !manifest_coverage_needs_section(&data.manifest_coverage) {
        return Ok(());
    }
    writeln!(w, "## Manifest coverage")?;
    writeln!(w)?;
    writeln!(
        w,
        "| Path | Language | Status | Direct-only reason | Error |"
    )?;
    writeln!(w, "| --- | --- | --- | --- | --- |")?;
    for entry in &data.manifest_coverage {
        let path =
            relative_path_string(&entry.path, data.root_path.as_deref());
        let direct_only = entry.direct_only_reason.as_deref().unwrap_or("-");
        let error = entry.error.as_deref().unwrap_or("-");
        writeln!(
            w,
            "| {} | {} | {} | {} | {} |",
            escape_markdown_cell(&path),
            escape_markdown_cell(&entry.language),
            entry.status.as_str(),
            escape_markdown_cell(direct_only),
            escape_markdown_cell(error),
        )?;
    }
    writeln!(w)?;
    Ok(())
}

#[async_trait]
impl Reporter for MarkdownReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn Write + Send),
    ) -> Result<(), ReportError> {
        writeln!(w, "# Vulnerability report")?;
        writeln!(w)?;
        if let Some(ref pid) = data.project_id {
            writeln!(w, "**Project:** {}", escape_markdown_cell(pid))?;
            writeln!(w)?;
        }
        write_coverage(w, data)?;
        if data.findings.is_empty() {
            writeln!(w, "{}", data.empty_findings_message())?;
            w.flush()?;
            return Ok(());
        }
        writeln!(
            w,
            "| Package | Version | CVE ID | Severity | Manifest(s) | Scope | Path | Ranges | Description |"
        )?;
        writeln!(
            w,
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
        )?;
        for finding in &data.findings {
            let manifests = format_manifest_paths(
                &finding.manifest_paths,
                data.root_path.as_deref(),
            );
            let scope = finding.scope.as_deref().unwrap_or("");
            let path = if finding.dependency_paths.is_empty() {
                String::new()
            } else {
                crate::format_dependency_paths_compact(
                    &finding.dependency_paths,
                )
            };
            for (cve, severity) in &finding.cves {
                let baseline_marker = data
                    .baseline_label(&finding.package, cve)
                    .map(|label| {
                        format!("{BASELINE_PLAIN_MARKER_PREFIX}{label}")
                    })
                    .unwrap_or_default();
                let id_display = format!(
                    "{}{}{}",
                    cve.id,
                    baseline_marker,
                    format_exploitability_markers(cve)
                );
                writeln!(
                    w,
                    "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                    escape_markdown_cell(&finding.package.name),
                    escape_markdown_cell(&finding.package.version),
                    escape_markdown_cell(&id_display),
                    severity.as_str(),
                    escape_markdown_cell(&manifests),
                    escape_markdown_cell(scope),
                    escape_markdown_cell(&path),
                    escape_markdown_cell(&format_affected_ranges_compact(cve)),
                    escape_markdown_cell(cve.description.trim()),
                )?;
            }
        }
        w.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Finding, ManifestCoverageEntry, ManifestScanStatus, ReportData,
        VexConfig,
    };
    use std::path::PathBuf;
    use vlz_db::{CveRecord, CvssVersion, Package, Severity};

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

    fn one_finding(description: &str) -> ReportData {
        let mut data = empty_data();
        data.findings.push(Finding {
            package: Package {
                name: "foo".to_string(),
                version: "1.0".to_string(),
                ..Default::default()
            },
            manifest_paths: vec![PathBuf::from("Cargo.toml")],
            declarations: Vec::new(),
            upgrade_plan: vlz_remediate::UpgradePlan {
                minimal_fixed_version:
                    vlz_remediate::MIN_FIXED_VERSION_UNKNOWN.to_string(),
                dependency_kind: vlz_remediate::DependencyKind::Unknown,
                apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
                confidence: vlz_remediate::UpgradePlanConfidence::Unknown,
            },
            cves: vec![(
                CveRecord {
                    id: "CVE-2023-1234".to_string(),
                    cvss_score: Some(7.0),
                    cvss_version: Some(CvssVersion::V3),
                    description: description.to_string(),
                    reachable: None,
                    advisory_symbols: Vec::new(),
                    evidence: Vec::new(),
                    symbol_usage: None,
                    affected_ranges: Vec::new(),
                    in_kev: Some(true),
                    epss: Some(0.42),
                    epss_percentile: None,
                    match_explain: None,
                },
                Severity::High,
            )],
            scope: None,
            dependency_paths: Vec::new(),
        });
        data
    }

    async fn render(data: &ReportData) -> String {
        let mut buf = Vec::new();
        MarkdownReporter::new()
            .render_to_writer(data, &mut buf)
            .await
            .expect("markdown render");
        String::from_utf8(buf).expect("utf8")
    }

    #[tokio::test]
    async fn markdown_lists_finding_severity_and_markers() {
        let out = render(&one_finding("A bug")).await;
        assert!(out.contains("# Vulnerability report"));
        assert!(out.contains("| Package | Version | CVE ID | Severity |"));
        assert!(
            out.contains("| foo | 1.0 | CVE-2023-1234 KEV EPSS=0.42 | HIGH |")
        );
        assert!(!out.contains("7.0"), "FR-013: severity label only");
        assert!(!out.contains("Project:"));
        assert!(out.contains("| Scope | Path |"));
    }

    #[tokio::test]
    async fn markdown_escapes_scope_and_path_cells() {
        let mut data = one_finding("A bug");
        data.findings[0].scope = Some("production".to_string());
        data.findings[0].dependency_paths =
            vec![vec![crate::DependencyPathHop {
                name: "foo|bar".to_string(),
                version: "1.0".to_string(),
                ecosystem: None,
            }]];
        let out = render(&data).await;
        assert!(out.contains("| production |"));
        assert!(out.contains("foo_bar@1.0"));
    }

    #[tokio::test]
    async fn markdown_includes_project_id_when_set() {
        let mut data = one_finding("A bug");
        data.project_id = Some("myproj".to_string());
        let out = render(&data).await;
        assert!(out.contains("**Project:** myproj"));
    }

    #[tokio::test]
    async fn markdown_empty_scan_uses_no_vulnerabilities_message() {
        let out = render(&empty_data()).await;
        assert!(out.contains(crate::NO_VULNERABILITIES_FOUND_MESSAGE));
        assert!(!out.contains("| Package |"));
    }

    #[tokio::test]
    async fn markdown_shows_coverage_when_not_fully_transitive() {
        let mut data = empty_data();
        data.root_path = Some(PathBuf::from("/root"));
        data.manifest_coverage = vec![ManifestCoverageEntry {
            path: PathBuf::from("/root/broken/requirements.txt"),
            language: "python".to_string(),
            status: ManifestScanStatus::FailedResolution,
            direct_only_reason: None,
            error: Some("resolve failed".to_string()),
            error_causes: Vec::new(),
        }];
        let out = render(&data).await;
        assert!(out.contains("## Manifest coverage"));
        assert!(out.contains("broken/requirements.txt"));
        assert!(out.contains("failed_resolution"));
        assert!(out.contains(crate::SCAN_INCOMPLETE_MESSAGE));
    }

    #[tokio::test]
    async fn markdown_escapes_table_cell_metacharacters() {
        let out = render(&one_finding("a|b `code` <tag>\nnext")).await;
        assert!(out.contains("a\\|b"));
        assert!(out.contains("\\`code\\`"));
        assert!(out.contains("&lt;tag&gt;"));
        assert!(!out.contains("| a|b `code`"));
        assert!(out.contains("next"));
    }

    #[tokio::test]
    async fn markdown_marks_baseline_known_and_new() {
        let mut data = one_finding("A bug");
        let index = crate::BaselineIndex::from_report_json(
            br#"{"$schema":"https://github.com/verilyze/verilyze/schemas/v1/report.json","findings":[{"package":{"name":"foo","version":"1.0"},"cves":[{"id":"CVE-2023-1234"}]}]}"#,
        )
        .expect("baseline");
        let pkg = data.findings[0].package.clone();
        let cve = data.findings[0].cves[0].0.clone();
        data.baseline = Some(crate::BaselineMarks::from_findings(
            &index,
            &[(pkg, vec![cve])],
            &std::collections::HashMap::new(),
        ));
        let out = render(&data).await;
        assert!(out.contains("BASELINE=known"));
    }
}
