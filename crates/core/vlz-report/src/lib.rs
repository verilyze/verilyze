// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

#![deny(unsafe_code)]

mod baseline;
mod gitlab;
mod markdown;
mod sbom_graph;
mod vex;
mod vex_ingest;

pub use gitlab::{
    GITLAB_DEPENDENCY_SCANNING_SCHEMA_VERSION, GITLAB_SCANNER_ID,
    GitlabReporter,
};
pub use markdown::MarkdownReporter;

pub use baseline::{
    BASELINE_PLAIN_MARKER_PREFIX, BASELINE_STATE_KNOWN, BASELINE_STATE_NEW,
    BaselineError, BaselineIndex, BaselineMarks, BaselineState,
};
pub use vex::{
    CISA_JUSTIFICATIONS, DEFAULT_FP_JUSTIFICATION, DEFAULT_FP_VEX_STATUS,
    DEFAULT_VEX_AUTHOR_NAME, OPENVEX_CONTEXT, VEX_FP_STATUSES, VexConfig,
    VexJustification, VexStatement, VexStatus,
    cisa_to_cyclonedx_justification, cyclonedx_analysis_for,
    derive_vex_statements, nonempty_optional_id,
};
pub use vex_ingest::{
    IngestStatus, IngestedVexStatement, OPENVEX_INGEST_CONTEXTS,
    VexIngestError, VexIngestKind, VexIngestParseResult, VexIngestPolicy,
    VexIngestSource, ingest_justification_as_vex, ingest_status_as_vex,
    merge_suppress_keys, parse_vex_ingest_bytes, parse_vex_ingest_file,
    parse_vex_ingest_value, suppress_vuln_ids,
};

use async_trait::async_trait;

/// Project repository URL; used in SARIF informationUri and elsewhere (DRY).
pub const VLZ_REPOSITORY_URL: &str = "https://github.com/verilyze/verilyze";

/// JSON Schema `$id` for `--format json` reports (DOC-005).
pub const REPORT_JSON_SCHEMA_ID: &str =
    "https://github.com/verilyze/verilyze/schemas/v1/report.json";

use serde::Serialize;
use std::io::Write;
use std::path::PathBuf;
use vlz_db::{
    CveEvidenceLocation, CveRecord, CvssVersion, DeclarationKind,
    MAX_DECLARATIONS_PER_FINDING, Package, PackageDeclarationLocation,
    Severity, dedupe_sort_declarations, purl_for_package,
    purl_type_for_ecosystem,
};
use vlz_remediate::UpgradePlan;

const DESCRIPTION_MAX_LEN: usize = 60;

/// SBOM / report property name for compact advisory ranges (FR-039, NFR-024).
pub const VLZ_AFFECTED_RANGES_PROPERTY: &str = "vlz:affected_ranges";

/// SARIF / CycloneDX property name for the CISA KEV flag (FR-048, NFR-024).
pub const VLZ_KEV_PROPERTY: &str = "vlz:kev";

/// SARIF / CycloneDX property name for the FIRST EPSS score (FR-048, NFR-024).
pub const VLZ_EPSS_PROPERTY: &str = "vlz:epss";

/// SARIF / CycloneDX property name for the FIRST EPSS percentile (FR-048, NFR-024).
pub const VLZ_EPSS_PERCENTILE_PROPERTY: &str = "vlz:epss_percentile";

/// Plain/HTML message when scan completed with no CVE findings (FR-010).
pub const NO_VULNERABILITIES_FOUND_MESSAGE: &str = "No vulnerabilities found.";
/// Plain/HTML message when findings are empty but analysis did not complete (FR-010).
pub const SCAN_INCOMPLETE_MESSAGE: &str =
    "Scan incomplete; see manifest coverage and stderr for details.";
/// Plain/HTML message when findings are empty but some manifests were direct-only (FR-010, FR-022a).
pub const DEGRADED_COVERAGE_NO_VULNERABILITIES_MESSAGE: &str = "No vulnerabilities found in scanned packages; see manifest coverage for incomplete resolution.";

/// Format a single path relative to scan root when possible (FR-037).
pub(crate) fn relative_path_string(
    path: &std::path::Path,
    root: Option<&std::path::Path>,
) -> String {
    if let Some(root) = root {
        path.strip_prefix(root)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string_lossy().into_owned())
    } else {
        path.to_string_lossy().into_owned()
    }
}

/// True when plain/HTML manifest coverage section should be shown (FR-037).
pub fn manifest_coverage_needs_section(
    coverage: &[ManifestCoverageEntry],
) -> bool {
    coverage
        .iter()
        .any(|e| e.status != ManifestScanStatus::ScannedTransitive)
}

fn write_manifest_coverage_plain(
    w: &mut (dyn std::io::Write + Send),
    coverage: &[ManifestCoverageEntry],
    root_path: Option<&std::path::Path>,
) -> Result<(), ReportError> {
    if !manifest_coverage_needs_section(coverage) {
        return Ok(());
    }
    writeln!(w, "Manifest coverage:")?;
    writeln!(w, "Path | Language | Status | Direct-only reason | Error")?;
    writeln!(w, "{}", "-".repeat(100))?;
    for entry in coverage {
        let path = relative_path_string(&entry.path, root_path);
        let direct_only = entry.direct_only_reason.as_deref().unwrap_or("-");
        let error = entry.error.as_deref().unwrap_or("-");
        writeln!(
            w,
            "{} | {} | {} | {} | {}",
            path,
            entry.language,
            entry.status.as_str(),
            direct_only,
            error
        )?;
    }
    writeln!(w)?;
    Ok(())
}

#[derive(Serialize)]
struct JsonManifestCoverageEntry<'a> {
    path: String,
    language: &'a str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    direct_only_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
}

fn json_manifest_coverage_entries<'a>(
    coverage: &'a [ManifestCoverageEntry],
    root_path: Option<&std::path::Path>,
) -> Vec<JsonManifestCoverageEntry<'a>> {
    coverage
        .iter()
        .map(|entry| JsonManifestCoverageEntry {
            path: relative_path_string(&entry.path, root_path),
            language: &entry.language,
            status: entry.status.as_str(),
            direct_only_reason: entry.direct_only_reason.as_deref(),
            error: entry.error.as_deref(),
        })
        .collect()
}

fn manifest_coverage_json_array(
    coverage: &[ManifestCoverageEntry],
    root_path: Option<&std::path::Path>,
) -> Vec<serde_json::Value> {
    json_manifest_coverage_entries(coverage, root_path)
        .into_iter()
        .map(|entry| {
            serde_json::to_value(entry).expect("manifest coverage entry")
        })
        .collect()
}

/// Compact advisory-range summary for plain/HTML/SBOM (FR-039).
///
/// Empty ranges render as `-`. Example: `ECOSYSTEM introduced:0 fixed:1.2.3`.
pub fn format_affected_ranges_compact(cve: &CveRecord) -> String {
    if cve.affected_ranges.is_empty() {
        return "-".to_string();
    }
    let pieces: Vec<String> = cve
        .affected_ranges
        .iter()
        .map(|range| {
            let mut parts = vec![range.range_type.as_str().to_string()];
            for event in &range.events {
                parts.extend(format_affected_event_parts(event));
            }
            parts.join(" ")
        })
        .collect();
    let joined = pieces.join("; ");
    truncate_display(&joined, DESCRIPTION_MAX_LEN)
}

/// Inline exploitability markers for plain and HTML CVE cells (FR-048).
///
/// Returns `""` when no ranking is attached, `" KEV"` for KEV-listed CVEs,
/// and appends ` EPSS=0.93` (two decimals) when a score is present.
pub fn format_exploitability_markers(cve: &CveRecord) -> String {
    format_exploitability_markers_for(cve.in_kev, cve.epss)
}

/// Marker text from raw ranking values (FR-048). Used where only
/// deserialized report JSON is available (e.g. the LSP adapter).
pub fn format_exploitability_markers_for(
    in_kev: Option<bool>,
    epss: Option<f32>,
) -> String {
    let mut out = String::new();
    if in_kev == Some(true) {
        out.push_str(" KEV");
    }
    if let Some(score) = epss {
        out.push_str(&format!(" EPSS={score:.2}"));
    }
    out
}

/// Compact representation of an upgrade plan for `vlz fix` dry-run text.
///
/// Empty/unknown plans render as `-`.
pub fn format_upgrade_plan_compact(plan: &UpgradePlan) -> String {
    if plan.minimal_fixed_version == vlz_remediate::MIN_FIXED_VERSION_UNKNOWN {
        return "-".to_string();
    }
    format!(
        "{} ({})",
        plan.minimal_fixed_version,
        plan.confidence.as_str()
    )
}

fn format_affected_event_parts(event: &vlz_db::AffectedEvent) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(v) = event.introduced.as_deref() {
        parts.push(format!("introduced:{v}"));
    }
    if let Some(v) = event.fixed.as_deref() {
        parts.push(format!("fixed:{v}"));
    }
    if let Some(v) = event.last_affected.as_deref() {
        parts.push(format!("last_affected:{v}"));
    }
    if let Some(v) = event.limit.as_deref() {
        parts.push(format!("limit:{v}"));
    }
    parts
}

fn truncate_display(s: &str, max_len: usize) -> String {
    let mut chars = s.chars();
    let truncated: String = chars.by_ref().take(max_len).collect();
    if chars.next().is_some() {
        format!("{}...", truncated.trim_end())
    } else {
        truncated
    }
}

/// Format manifest paths for display. When root_path is provided, makes paths relative.
pub(crate) fn format_manifest_paths(
    paths: &[PathBuf],
    root_path: Option<&std::path::Path>,
) -> String {
    if paths.is_empty() {
        return "-".to_string();
    }
    let formatted: Vec<String> = paths
        .iter()
        .map(|p| relative_path_string(p.as_path(), root_path))
        .collect();
    if formatted.len() <= 2 {
        formatted.join(", ")
    } else {
        format!("{} (+{} more)", formatted[0], formatted.len() - 1)
    }
}

fn format_evidence_location(loc: &CveEvidenceLocation) -> String {
    format!("{}:{} ({})", loc.path, loc.start_line, loc.symbol)
}

fn format_cve_symbol_details(cve: &CveRecord) -> Option<String> {
    if cve.advisory_symbols.is_empty()
        && cve.evidence.is_empty()
        && cve.symbol_usage.is_none()
    {
        return None;
    }
    let mut parts = Vec::new();
    if !cve.advisory_symbols.is_empty() {
        parts.push(format!(
            "advisory_symbols: {}",
            cve.advisory_symbols.join(", ")
        ));
    }
    if let Some(usage) = cve.symbol_usage.as_deref() {
        parts.push(format!("symbol_usage: {usage}"));
    }
    if !cve.evidence.is_empty() {
        let sites: Vec<String> =
            cve.evidence.iter().map(format_evidence_location).collect();
        parts.push(format!("evidence: {}", sites.join("; ")));
    }
    Some(parts.join("; "))
}

fn format_declarations(
    declarations: &[PackageDeclarationLocation],
    root_path: Option<&std::path::Path>,
) -> String {
    if declarations.is_empty() {
        return String::new();
    }
    let formatted: Vec<String> = declarations
        .iter()
        .map(|decl| {
            let path = relative_path_string(
                std::path::Path::new(&decl.path),
                root_path,
            );
            format!("{path}:{}", decl.start_line)
        })
        .collect();
    if formatted.len() <= 2 {
        formatted.join(", ")
    } else {
        format!("{} (+{} more)", formatted[0], formatted.len() - 1)
    }
}

fn sarif_physical_location(
    uri: &str,
    start_line: Option<u32>,
    end_line: Option<u32>,
) -> serde_json::Value {
    let mut physical = serde_json::json!({
        "artifactLocation": { "uri": uri }
    });
    if let Some(line) = start_line {
        let mut region = serde_json::json!({ "startLine": line });
        if let Some(end) = end_line {
            region["endLine"] = serde_json::json!(end);
        }
        physical["region"] = region;
    }
    serde_json::json!({ "physicalLocation": physical })
}

fn sarif_evidence_location(
    loc: &CveEvidenceLocation,
    root: Option<&std::path::Path>,
) -> serde_json::Value {
    let mut location = sarif_physical_location(
        &sarif_uri_for_path(&loc.path, root),
        Some(loc.start_line),
        loc.end_line,
    );
    location["properties"] = serde_json::json!({
        "location_kind": "evidence",
        "symbol": loc.symbol,
    });
    location["message"] =
        serde_json::json!({ "text": "First-party advisory symbol usage" });
    location
}

fn sarif_declaration_location(
    decl: &PackageDeclarationLocation,
    root: Option<&std::path::Path>,
) -> serde_json::Value {
    let mut location = sarif_physical_location(
        &sarif_uri_for_path(&decl.path, root),
        Some(decl.start_line),
        decl.end_line,
    );
    location["properties"] = serde_json::json!({
        "location_kind": "declaration",
        "declaration_kind": match decl.kind {
            DeclarationKind::Manifest => "manifest",
            DeclarationKind::Lockfile => "lockfile",
        },
    });
    location["message"] =
        serde_json::json!({ "text": "Dependency declaration" });
    location
}

fn sarif_declaration_locations(
    declarations: &[PackageDeclarationLocation],
    root: Option<&std::path::Path>,
) -> Vec<serde_json::Value> {
    let mut sorted = declarations.to_vec();
    dedupe_sort_declarations(&mut sorted);
    sorted
        .into_iter()
        .take(MAX_DECLARATIONS_PER_FINDING)
        .map(|decl| sarif_declaration_location(&decl, root))
        .collect()
}

fn sarif_uri_for_path(path: &str, root: Option<&std::path::Path>) -> String {
    let rel = if let Some(root) = root {
        std::path::Path::new(path)
            .strip_prefix(root)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string())
    } else {
        path.to_string()
    };
    sarif_percent_encode_path(&rel)
}

fn sarif_percent_encode_path(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .map(percent_encode_sarif_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_sarif_segment(segment: &str) -> String {
    let mut out = String::new();
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b'@' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Thresholds for mapping a CVSS score to a severity label (FR-013). Defaults per version.
#[derive(Debug, Clone)]
pub struct SeverityThresholds {
    pub critical_min: f32,
    pub high_min: f32,
    pub medium_min: f32,
    pub low_min: f32,
}

impl Default for SeverityThresholds {
    fn default() -> Self {
        Self {
            critical_min: 9.0,
            high_min: 7.0,
            medium_min: 4.0,
            low_min: 0.1,
        }
    }
}

/// Severity mapping configuration: default thresholds per CVSS version (FR-013).
#[derive(Debug, Clone, Default)]
pub struct SeverityConfig {
    pub v2: SeverityThresholds,
    pub v3: SeverityThresholds,
    pub v4: SeverityThresholds,
}

/// Resolve severity from primary CVSS score and version using the given config.
/// Returns Unknown if score or version is missing.
pub fn resolve_severity(
    score: Option<f32>,
    version: Option<CvssVersion>,
    config: &SeverityConfig,
) -> Severity {
    let Some(s) = score else {
        return Severity::Unknown;
    };
    let thresholds = match version {
        Some(CvssVersion::V2) => &config.v2,
        Some(CvssVersion::V3) => &config.v3,
        Some(CvssVersion::V4) => &config.v4,
        None => return Severity::Unknown,
    };
    if s >= thresholds.critical_min {
        Severity::Critical
    } else if s >= thresholds.high_min {
        Severity::High
    } else if s >= thresholds.medium_min {
        Severity::Medium
    } else if s >= thresholds.low_min {
        Severity::Low
    } else {
        Severity::Unknown
    }
}

#[derive(thiserror::Error, Debug)]
pub enum ReportError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Serialization error; source preserved for verbose mode (NFR-018).
    #[error("Serialization error")]
    Serde(#[from] serde_json::Error),

    #[error("{0}")]
    Other(String),
}

/// A single finding: a vulnerable package with its manifest path(s) and CVEs.
#[derive(Debug, Clone)]
pub struct Finding {
    pub package: Package,
    /// Manifest file path(s) that introduce this package. Sorted and deduplicated.
    pub manifest_paths: Vec<PathBuf>,
    /// Declaration line locations (FR-036a Tier 1). Sorted and deduplicated.
    pub declarations: Vec<PackageDeclarationLocation>,
    /// Finding-level upgrade plan (FR-040).
    pub upgrade_plan: vlz_remediate::UpgradePlan,
    pub cves: Vec<(CveRecord, Severity)>,
    /// Production / optional / development / unknown when graph data exists (W6-1).
    pub scope: Option<String>,
    /// Shortest dependency paths from a direct root (W6-1).
    pub dependency_paths: Vec<Vec<DependencyPathHop>>,
}

/// One hop on a reported dependency path (W6-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DependencyPathHop {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Ecosystem when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
}

fn sanitize_path_token(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\n' | '\r' | ';' | '>' | '|' => '_',
            other => other,
        })
        .collect()
}

/// Compact single-line path summary for plain / markdown / HTML (W6-1).
pub fn format_dependency_paths_compact(
    paths: &[Vec<DependencyPathHop>],
) -> String {
    paths
        .iter()
        .map(|path| {
            path.iter()
                .map(|hop| {
                    format!(
                        "{}@{}",
                        sanitize_path_token(&hop.name),
                        sanitize_path_token(&hop.version)
                    )
                })
                .collect::<Vec<_>>()
                .join(">")
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Manifest scan outcome for multi-manifest resilience (FR-037).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestScanStatus {
    ScannedTransitive,
    ScannedDirectOnly,
    FailedParse,
    FailedResolution,
}

/// JSON/status string for `scanned_transitive` (NFR-024).
pub const MANIFEST_STATUS_SCANNED_TRANSITIVE: &str = "scanned_transitive";
/// JSON/status string for `scanned_direct_only` (NFR-024).
pub const MANIFEST_STATUS_SCANNED_DIRECT_ONLY: &str = "scanned_direct_only";
/// JSON/status string for `failed_parse` (NFR-024).
pub const MANIFEST_STATUS_FAILED_PARSE: &str = "failed_parse";
/// JSON/status string for `failed_resolution` (NFR-024).
pub const MANIFEST_STATUS_FAILED_RESOLUTION: &str = "failed_resolution";

impl ManifestScanStatus {
    /// Stable snake_case label for reports and JSON (FR-037).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScannedTransitive => MANIFEST_STATUS_SCANNED_TRANSITIVE,
            Self::ScannedDirectOnly => MANIFEST_STATUS_SCANNED_DIRECT_ONLY,
            Self::FailedParse => MANIFEST_STATUS_FAILED_PARSE,
            Self::FailedResolution => MANIFEST_STATUS_FAILED_RESOLUTION,
        }
    }

    /// True when this status should cause exit 4 (FR-037).
    pub fn is_blocking(self) -> bool {
        matches!(self, Self::FailedParse | Self::FailedResolution)
    }
}

/// Per-manifest scan coverage entry (FR-037).
#[derive(Debug, Clone)]
pub struct ManifestCoverageEntry {
    pub path: PathBuf,
    pub language: String,
    pub status: ManifestScanStatus,
    pub direct_only_reason: Option<String>,
    pub error: Option<String>,
    /// Cause chain captured at failure time for verbose stderr replay (NFR-018).
    /// Omitted from JSON/SARIF reports.
    pub error_causes: Vec<String>,
}

/// Simple data structure handed to the reporter. Each CVE has a pre-resolved severity (FR-013).
/// FR-015a: project_id is included when the scan was run with --project-id (or config/env).
pub struct ReportData {
    pub findings: Vec<Finding>,
    /// Findings removed by the FP filter; retained for VEX `not_affected` (FR-044).
    pub suppressed_findings: Vec<Finding>,
    /// Marked FP entries keyed by CVE id (justification / status / detail).
    pub fp_entries: std::collections::HashMap<String, vlz_db::FpEntry>,
    /// VEX generation settings (FR-046).
    pub vex_config: VexConfig,
    /// When false (`--no-vex`), reporters omit analysis / VEX statements.
    pub emit_vex: bool,
    /// All resolved packages (for SBOM formats). When Some, SBOM reporters list all components.
    pub all_packages: Option<Vec<Package>>,
    /// Project ID for audit trail (FR-015a). Present when scan used --project-id or equivalent.
    pub project_id: Option<String>,
    /// Scan root for path normalization (relative paths in reports). When Some, paths are
    /// made relative to this root when possible.
    pub root_path: Option<PathBuf>,
    /// Per-manifest scan status (FR-037). Empty when no manifests were discovered.
    pub manifest_coverage: Vec<ManifestCoverageEntry>,
    /// True when `--offline` blocked a required CVE lookup (FR-031).
    pub offline_cache_miss: bool,
    /// True when CVE provider fetch failed after retries (FR-010).
    pub provider_fetch_failed: bool,
    /// Raw provider blobs per package (alias-aware FP / VEX lookup after merge).
    pub raw_vulns_by_package:
        std::collections::HashMap<Package, Vec<serde_json::Value>>,
    /// New / known state per CVE when `--baseline` is active (FR-050).
    pub baseline: Option<BaselineMarks>,
    /// Retained lock / SBOM graph for CycloneDX and SPDX export (W6-2).
    pub resolved_graph: vlz_manifest_parser::ResolvedGraph,
}

impl ReportData {
    /// Build a copy with replaced `findings` (ReportData is not Clone).
    /// Used when SARIF needs a reachability-filtered view (FR-032).
    /// `new` / `known` label for one CVE when a baseline is active (FR-050).
    pub fn baseline_label(
        &self,
        package: &Package,
        cve: &CveRecord,
    ) -> Option<&'static str> {
        self.baseline
            .as_ref()
            .map(|marks| marks.state_for(package, cve).as_str())
    }

    pub fn with_findings(&self, findings: Vec<Finding>) -> Self {
        Self {
            findings,
            suppressed_findings: self.suppressed_findings.clone(),
            fp_entries: self.fp_entries.clone(),
            vex_config: self.vex_config.clone(),
            emit_vex: self.emit_vex,
            all_packages: self.all_packages.clone(),
            project_id: self.project_id.clone(),
            root_path: self.root_path.clone(),
            manifest_coverage: self.manifest_coverage.clone(),
            offline_cache_miss: self.offline_cache_miss,
            provider_fetch_failed: self.provider_fetch_failed,
            raw_vulns_by_package: self.raw_vulns_by_package.clone(),
            baseline: self.baseline.clone(),
            resolved_graph: self.resolved_graph.clone(),
        }
    }

    /// True when the scan did not fully complete (FR-010).
    pub fn is_analysis_incomplete(&self) -> bool {
        self.offline_cache_miss
            || self.provider_fetch_failed
            || self
                .manifest_coverage
                .iter()
                .any(|e| e.status.is_blocking())
    }

    /// True when any manifest was scanned with direct dependencies only (FR-022a).
    pub fn has_degraded_coverage(&self) -> bool {
        self.manifest_coverage
            .iter()
            .any(|e| e.status == ManifestScanStatus::ScannedDirectOnly)
    }

    /// Message for empty findings in plain/HTML reports (FR-010).
    pub fn empty_findings_message(&self) -> &'static str {
        if self.is_analysis_incomplete() {
            SCAN_INCOMPLETE_MESSAGE
        } else if self.has_degraded_coverage() {
            DEGRADED_COVERAGE_NO_VULNERABILITIES_MESSAGE
        } else {
            NO_VULNERABILITIES_FOUND_MESSAGE
        }
    }
}

#[async_trait]
pub trait Reporter: Send + Sync {
    /// Render the report to the given writer (used for stdout and --report).
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn std::io::Write + Send),
    ) -> Result<(), ReportError>;

    /// Render the report to stdout.
    async fn render(&self, data: &ReportData) -> Result<(), ReportError> {
        let mut buf = Vec::new();
        self.render_to_writer(data, &mut buf).await?;
        std::io::stdout().lock().write_all(&buf)?;
        Ok(())
    }

    /// Render the report to a file (FR-008 --report / --summary-file).
    async fn render_to_path(
        &self,
        data: &ReportData,
        path: &std::path::Path,
    ) -> Result<(), ReportError> {
        let mut f = std::fs::File::create(path)?;
        self.render_to_writer(data, &mut f).await
    }
}

/// Default reporter that prints a plain-text table to stdout (FR-007).
#[derive(Debug, Default)]
pub struct DefaultReporter;

impl DefaultReporter {
    /// Create a new default reporter.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Reporter for DefaultReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn std::io::Write + Send),
    ) -> Result<(), ReportError> {
        if let Some(ref pid) = data.project_id {
            writeln!(w, "Project: {}", pid)?;
        }
        write_manifest_coverage_plain(
            w,
            &data.manifest_coverage,
            data.root_path.as_deref(),
        )?;
        if data.findings.is_empty() {
            writeln!(w, "{}", data.empty_findings_message())?;
            w.flush()?;
            return Ok(());
        }
        writeln!(
            w,
            "Package | Version | CVE ID | Severity | Manifest(s) | Ranges | Description"
        )?;
        writeln!(w, "{}", "-".repeat(100))?;
        for finding in &data.findings {
            let mut manifests_display = format_manifest_paths(
                &finding.manifest_paths,
                data.root_path.as_deref(),
            );
            let decl_display = format_declarations(
                &finding.declarations,
                data.root_path.as_deref(),
            );
            if !decl_display.is_empty() {
                manifests_display =
                    format!("{manifests_display}; decl: {decl_display}");
            }
            if let Some(scope) = finding.scope.as_deref() {
                manifests_display =
                    format!("{manifests_display}; SCOPE={scope}");
            }
            if !finding.dependency_paths.is_empty() {
                let paths =
                    format_dependency_paths_compact(&finding.dependency_paths);
                manifests_display =
                    format!("{manifests_display}; PATH={paths}");
            }
            for (idx, (cve, severity)) in finding.cves.iter().enumerate() {
                let severity_display = severity.as_str();
                let ranges_display = format_affected_ranges_compact(cve);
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
                let mut chars = cve.description.chars();
                let truncated: String =
                    chars.by_ref().take(DESCRIPTION_MAX_LEN).collect();
                let had_more = chars.next().is_some();
                let desc = truncated.trim().replace('\n', " ");
                let desc_display = if had_more {
                    format!("{}...", desc)
                } else {
                    desc
                };
                if idx == 0 {
                    writeln!(
                        w,
                        "{} | {} | {} | {} | {} | {} | {}",
                        finding.package.name,
                        finding.package.version,
                        id_display,
                        severity_display,
                        manifests_display,
                        ranges_display,
                        desc_display
                    )?;
                } else {
                    writeln!(
                        w,
                        "  |  | {} | {} |  | {} | {}",
                        id_display,
                        severity_display,
                        ranges_display,
                        desc_display
                    )?;
                }
                if let Some(details) = format_cve_symbol_details(cve) {
                    writeln!(w, "  {details}")?;
                }
            }
        }
        w.flush()?;
        Ok(())
    }
}

/// JSON report shape: findings array of { package, cves } with severity per CVE.
/// FR-015a: project_id included when scan used --project-id.
#[derive(Serialize)]
struct JsonReport<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    project_id: Option<&'a str>,
    manifest_coverage: Vec<JsonManifestCoverageEntry<'a>>,
    findings: Vec<JsonFinding<'a>>,
}

#[derive(Serialize)]
struct JsonFinding<'a> {
    package: &'a Package,
    #[serde(serialize_with = "serialize_manifest_paths")]
    manifest_paths: &'a [PathBuf],
    #[serde(
        default,
        skip_serializing_if = "<[PackageDeclarationLocation]>::is_empty"
    )]
    declarations: &'a [PackageDeclarationLocation],
    upgrade_plan: &'a UpgradePlan,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    #[serde(skip_serializing_if = "<[Vec<DependencyPathHop>]>::is_empty")]
    dependency_paths: &'a [Vec<DependencyPathHop>],
    cves: Vec<JsonCveWithSeverity<'a>>,
}

fn serialize_manifest_paths<S>(
    paths: &[PathBuf],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let strs: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    strs.serialize(serializer)
}

#[derive(Serialize)]
struct JsonCveWithSeverity<'a> {
    #[serde(flatten)]
    cve: &'a CveRecord,
    severity: String,
    /// `vulnerability` or `malicious` (OSV `MAL-*`; FR-011).
    finding_class: vlz_db::FindingClass,
    /// `new` or `known` relative to `--baseline` (FR-050).
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<&'static str>,
}

/// Reporter that outputs findings as JSON to stdout (FR-007 --format json).
#[derive(Debug, Default)]
pub struct JsonReporter;

impl JsonReporter {
    /// Create a new JSON reporter.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Reporter for JsonReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn std::io::Write + Send),
    ) -> Result<(), ReportError> {
        let report = JsonReport {
            schema: REPORT_JSON_SCHEMA_ID,
            project_id: data.project_id.as_deref(),
            manifest_coverage: json_manifest_coverage_entries(
                &data.manifest_coverage,
                data.root_path.as_deref(),
            ),
            findings: data
                .findings
                .iter()
                .map(|f| JsonFinding {
                    package: &f.package,
                    manifest_paths: &f.manifest_paths,
                    declarations: &f.declarations,
                    upgrade_plan: &f.upgrade_plan,
                    scope: f.scope.as_deref(),
                    dependency_paths: &f.dependency_paths,
                    cves: f
                        .cves
                        .iter()
                        .map(|(cve, severity)| JsonCveWithSeverity {
                            cve,
                            severity: severity.as_str().to_string(),
                            finding_class: vlz_db::finding_class_for_id(
                                &cve.id,
                            ),
                            baseline: data.baseline_label(&f.package, cve),
                        })
                        .collect(),
                })
                .collect(),
        };
        let s = serde_json::to_string_pretty(&report)?;
        writeln!(w, "{}", s).map_err(ReportError::Io)?;
        w.flush()?;
        Ok(())
    }
}

/// Reporter that outputs a minimal HTML table (FR-008 --report html:path).
#[derive(Debug, Default)]
pub struct HtmlReporter;

impl HtmlReporter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Reporter for HtmlReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn std::io::Write + Send),
    ) -> Result<(), ReportError> {
        writeln!(
            w,
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>vlz report</title></head><body>"
        )?;
        writeln!(w, "<h1>Vulnerability report</h1>")?;
        if let Some(ref pid) = data.project_id {
            writeln!(
                w,
                "<p><strong>Project:</strong> {}</p>",
                html_escape(pid)
            )?;
        }
        if manifest_coverage_needs_section(&data.manifest_coverage) {
            writeln!(w, "<h2>Manifest coverage</h2>")?;
            writeln!(
                w,
                "<table border=\"1\"><thead><tr><th>Path</th><th>Language</th><th>Status</th><th>Direct-only reason</th><th>Error</th></tr></thead><tbody>"
            )?;
            for entry in &data.manifest_coverage {
                let path = html_escape(&relative_path_string(
                    &entry.path,
                    data.root_path.as_deref(),
                ));
                let direct_only = html_escape(
                    entry.direct_only_reason.as_deref().unwrap_or("-"),
                );
                let error = html_escape(entry.error.as_deref().unwrap_or("-"));
                writeln!(
                    w,
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    path,
                    html_escape(&entry.language),
                    entry.status.as_str(),
                    direct_only,
                    error
                )?;
            }
            writeln!(w, "</tbody></table>")?;
        }
        if data.findings.is_empty() {
            writeln!(
                w,
                "<p>{}</p>",
                html_escape(data.empty_findings_message())
            )?;
        } else {
            writeln!(
                w,
                "<table border=\"1\"><thead><tr><th>Package</th><th>Version</th><th>CVE ID</th><th>Severity</th><th>Manifest(s)</th><th>Ranges</th><th>Description</th></tr></thead><tbody>"
            )?;
            for finding in &data.findings {
                let mut manifests_display = format_manifest_paths(
                    &finding.manifest_paths,
                    data.root_path.as_deref(),
                );
                if let Some(scope) = finding.scope.as_deref() {
                    manifests_display =
                        format!("{manifests_display}; SCOPE={scope}");
                }
                if !finding.dependency_paths.is_empty() {
                    let paths = format_dependency_paths_compact(
                        &finding.dependency_paths,
                    );
                    manifests_display =
                        format!("{manifests_display}; PATH={paths}");
                }
                for (cve, severity) in &finding.cves {
                    let desc_escaped = html_escape(&cve.description);
                    let ranges_display = format_affected_ranges_compact(cve);
                    let id_display = html_escape(&format!(
                        "{}{}",
                        cve.id,
                        format_exploitability_markers(cve)
                    ));
                    writeln!(
                        w,
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        html_escape(&finding.package.name),
                        html_escape(&finding.package.version),
                        id_display,
                        severity.as_str(),
                        html_escape(&manifests_display),
                        html_escape(&ranges_display),
                        desc_escaped
                    )?;
                    if let Some(details) = format_cve_symbol_details(cve) {
                        writeln!(
                            w,
                            "<tr><td colspan=\"7\"><em>{}</em></td></tr>",
                            html_escape(&details)
                        )?;
                    }
                }
            }
            writeln!(w, "</tbody></table>")?;
        }
        writeln!(w, "</body></html>")?;
        w.flush()?;
        Ok(())
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Reporter that outputs SARIF 2.1.0 JSON (FR-008 --report sarif:path).
#[derive(Debug, Default)]
pub struct SarifReporter;

impl SarifReporter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Reporter for SarifReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn std::io::Write + Send),
    ) -> Result<(), ReportError> {
        let results: Vec<serde_json::Value> = data
            .findings
            .iter()
            .flat_map(|finding| {
                finding.cves.iter().map(|(cve, severity)| {
                    let manifest_uris: Vec<String> = finding
                        .manifest_paths
                        .iter()
                        .map(|p| {
                            relative_path_string(
                                p.as_path(),
                                data.root_path.as_deref(),
                            )
                        })
                        .collect();
                    let evidence_locations: Vec<serde_json::Value> = cve
                        .evidence
                        .iter()
                        .map(|loc| {
                            sarif_evidence_location(
                                loc,
                                data.root_path.as_deref(),
                            )
                        })
                        .collect();
                    let declaration_locations = sarif_declaration_locations(
                        &finding.declarations,
                        data.root_path.as_deref(),
                    );
                    let manifest_fallback: Vec<serde_json::Value> =
                        manifest_uris
                            .iter()
                            .map(|uri| {
                                sarif_physical_location(uri, None, None)
                            })
                            .collect();
                    let has_evidence = !evidence_locations.is_empty();
                    let has_declarations = !declaration_locations.is_empty();
                    let locations = if has_evidence {
                        evidence_locations.clone()
                    } else if has_declarations {
                        declaration_locations.clone()
                    } else {
                        manifest_fallback.clone()
                    };
                    let related_locations = if has_evidence {
                        if has_declarations {
                            declaration_locations
                        } else {
                            manifest_fallback
                        }
                    } else {
                        Vec::new()
                    };
                    let mut result = serde_json::json!({
                        "ruleId": cve.id,
                        "level": severity_level_sarif(severity),
                        "message": { "text": cve.description },
                        "properties": {
                            "package": finding.package.name,
                            "version": finding.package.version,
                            "severity": severity.as_str(),
                            "manifest_paths": manifest_uris,
                            "finding_class": vlz_db::finding_class_for_id(
                                &cve.id
                            ).as_str()
                        }
                    });
                    result["properties"]["upgrade_plan"] =
                        serde_json::json!(finding.upgrade_plan);
                    if let Some(scope) = finding.scope.as_deref() {
                        result["properties"]["scope"] =
                            serde_json::json!(scope);
                    }
                    if !finding.dependency_paths.is_empty() {
                        result["properties"]["dependency_paths"] =
                            serde_json::json!(finding.dependency_paths);
                    }
                    if let Some(reachable) = cve.reachable {
                        result["properties"]["reachable"] =
                            serde_json::json!(reachable);
                    }
                    if let Some(label) =
                        data.baseline_label(&finding.package, cve)
                    {
                        result["properties"]["baseline"] =
                            serde_json::json!(label);
                    }
                    if !cve.affected_ranges.is_empty() {
                        result["properties"]["affected_ranges"] =
                            serde_json::json!(cve.affected_ranges);
                    }
                    if let Some(ref explain) = cve.match_explain {
                        result["properties"]["match"] =
                            serde_json::json!(explain);
                    }
                    if !cve.advisory_symbols.is_empty() {
                        result["properties"]["advisory_symbols"] =
                            serde_json::json!(cve.advisory_symbols);
                    }
                    if let Some(ref usage) = cve.symbol_usage {
                        result["properties"]["symbol_usage"] =
                            serde_json::json!(usage);
                    }
                    if cve.in_kev == Some(true) {
                        result["properties"][VLZ_KEV_PROPERTY] =
                            serde_json::json!(true);
                    }
                    if let Some(score) = cve.epss {
                        result["properties"][VLZ_EPSS_PROPERTY] =
                            serde_json::json!(score);
                    }
                    if let Some(percentile) = cve.epss_percentile {
                        result["properties"][VLZ_EPSS_PERCENTILE_PROPERTY] =
                            serde_json::json!(percentile);
                    }
                    if !cve.evidence.is_empty() {
                        let evidence_json: Vec<serde_json::Value> = cve
                            .evidence
                            .iter()
                            .map(|loc| {
                                serde_json::json!({
                                    "path": loc.path,
                                    "start_line": loc.start_line,
                                    "symbol": loc.symbol
                                })
                            })
                            .collect();
                        result["properties"]["evidence"] =
                            serde_json::json!(evidence_json);
                    }
                    if !locations.is_empty() {
                        result["locations"] =
                            serde_json::Value::Array(locations);
                    }
                    if has_evidence && !related_locations.is_empty() {
                        result["relatedLocations"] =
                            serde_json::Value::Array(related_locations);
                    }
                    result
                })
            })
            .collect();
        let rules: Vec<serde_json::Value> = data
            .findings
            .iter()
            .flat_map(|f| f.cves.iter().map(|(cve, _)| cve.id.clone()))
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .map(|id| {
                let help_uri = if vlz_db::is_mal_id(&id) {
                    format!("https://osv.dev/vulnerability/{}", id)
                } else {
                    format!("https://nvd.nist.gov/vuln/detail/{}", id)
                };
                serde_json::json!({
                    "id": id,
                    "shortDescription": { "text": id },
                    "helpUri": help_uri
                })
            })
            .collect();
        let mut run_obj = serde_json::json!({
            "tool": {
                "driver": {
                    "name": "vlz",
                    "informationUri": VLZ_REPOSITORY_URL,
                    "rules": rules
                }
            },
            "results": results
        });
        if let Some(ref pid) = data.project_id {
            run_obj["properties"] = serde_json::json!({ "project_id": pid });
        }
        if !data.manifest_coverage.is_empty() {
            let props = run_obj
                .get_mut("properties")
                .and_then(|v| v.as_object_mut());
            let coverage = manifest_coverage_json_array(
                &data.manifest_coverage,
                data.root_path.as_deref(),
            );
            match props {
                Some(obj) => {
                    obj.insert(
                        "manifest_coverage".to_string(),
                        serde_json::Value::Array(coverage),
                    );
                }
                None => {
                    run_obj["properties"] = serde_json::json!({
                        "manifest_coverage": coverage
                    });
                }
            }
        }
        let sarif = serde_json::json!({
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [run_obj]
        });
        let s = serde_json::to_string_pretty(&sarif)?;
        writeln!(w, "{}", s).map_err(ReportError::Io)?;
        w.flush()?;
        Ok(())
    }
}

fn severity_level_sarif(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "error",
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "warning",
        Severity::Unknown => "note",
    }
}

/// SPDX ID prefix for a package ecosystem (SEC-019 SPDX 3.0).
fn spdx_id_prefix_for_ecosystem(ecosystem: Option<&str>) -> &'static str {
    match purl_type_for_ecosystem(ecosystem) {
        "cargo" => "pkg-cargo",
        "golang" => "pkg-golang",
        "npm" => "pkg-npm",
        "maven" => "pkg-maven",
        "gem" => "pkg-gem",
        _ => "pkg-pypi",
    }
}

/// RFC 3339 timestamp for BOM metadata (no external deps).
pub(crate) fn format_timestamp_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (y, m, d, h, min, s) = secs_to_ymdhms(secs);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, h, min, s)
}

fn secs_to_ymdhms(secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    const SECS_PER_DAY: u64 = 86400;
    let days = secs / SECS_PER_DAY;
    let rem = secs % SECS_PER_DAY;
    let h = rem / 3600;
    let rem = rem % 3600;
    let min = rem / 60;
    let s = rem % 60;
    let (y, m, d) = days_to_ymd(days);
    (y, m, d, h, min, s)
}

fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    let mut d = days as i64 + 719468;
    let era = if d >= 0 {
        d / 146097
    } else {
        (d - 146096) / 146097
    };
    d -= era * 146097;
    let doe = if d >= 0 { d } else { d + 146097 };
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe + era * 400) as u64;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u64;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u64;
    let y = if mp >= 10 { y + 1 } else { y };
    (y, m, d)
}

/// CycloneDX 1.6 `specVersion` (FR-017, SEC-019).
pub const CYCLONEDX_SPEC_1_6: &str = "1.6";
/// CycloneDX 1.7 `specVersion` (FR-017, SEC-019).
pub const CYCLONEDX_SPEC_1_7: &str = "1.7";
/// Default CycloneDX `specVersion` for scan and export-sbom.
pub const DEFAULT_CYCLONEDX_SPEC: &str = CYCLONEDX_SPEC_1_7;

/// CycloneDX `ratings.severity` values (official lowercase enum).
pub const CYCLONEDX_SEVERITY_CRITICAL: &str = "critical";
pub const CYCLONEDX_SEVERITY_HIGH: &str = "high";
pub const CYCLONEDX_SEVERITY_MEDIUM: &str = "medium";
pub const CYCLONEDX_SEVERITY_LOW: &str = "low";
pub const CYCLONEDX_SEVERITY_UNKNOWN: &str = "unknown";

/// Invalid CycloneDX spec selector (CLI, env, or config).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycloneDxSpecError {
    /// Rejected value as supplied.
    pub value: String,
}

impl std::fmt::Display for CycloneDxSpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Invalid CycloneDX spec '{}'; expected {} or {}",
            self.value, CYCLONEDX_SPEC_1_6, CYCLONEDX_SPEC_1_7
        )
    }
}

impl std::error::Error for CycloneDxSpecError {}

/// Parse a CycloneDX spec selector (`1.6` or `1.7`) after trim.
pub fn parse_cyclonedx_spec(
    value: &str,
) -> Result<&'static str, CycloneDxSpecError> {
    match value.trim() {
        CYCLONEDX_SPEC_1_6 => Ok(CYCLONEDX_SPEC_1_6),
        CYCLONEDX_SPEC_1_7 => Ok(CYCLONEDX_SPEC_1_7),
        _ => Err(CycloneDxSpecError {
            value: value.to_string(),
        }),
    }
}

fn cyclonedx_rating_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => CYCLONEDX_SEVERITY_CRITICAL,
        Severity::High => CYCLONEDX_SEVERITY_HIGH,
        Severity::Medium => CYCLONEDX_SEVERITY_MEDIUM,
        Severity::Low => CYCLONEDX_SEVERITY_LOW,
        Severity::Unknown => CYCLONEDX_SEVERITY_UNKNOWN,
    }
}

/// Reporter that outputs CycloneDX BOM JSON (SEC-019, FR-008).
///
/// Default `specVersion` is [`DEFAULT_CYCLONEDX_SPEC`]. Use [`Self::with_spec`]
/// to emit 1.6 or 1.7.
#[derive(Debug, Clone)]
pub struct CycloneDxReporter {
    spec_version: &'static str,
}

impl Default for CycloneDxReporter {
    fn default() -> Self {
        Self::new()
    }
}

impl CycloneDxReporter {
    pub fn new() -> Self {
        Self {
            spec_version: DEFAULT_CYCLONEDX_SPEC,
        }
    }

    /// Build a reporter for an allow-listed CycloneDX spec.
    pub fn with_spec(spec: &str) -> Result<Self, CycloneDxSpecError> {
        Ok(Self {
            spec_version: parse_cyclonedx_spec(spec)?,
        })
    }
}

#[async_trait]
impl Reporter for CycloneDxReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn std::io::Write + Send),
    ) -> Result<(), ReportError> {
        let packages: Vec<&Package> = data
            .all_packages
            .as_ref()
            .map(|v| v.iter().collect())
            .unwrap_or_else(|| {
                data.findings.iter().map(|f| &f.package).collect::<Vec<_>>()
            });
        let graph_emit = sbom_graph::build_sbom_graph_emit(data, &packages);
        let mut components: Vec<serde_json::Value> = packages
            .iter()
            .map(|p| {
                let bom_ref = purl_for_package(p);
                let mut component = serde_json::json!({
                    "type": "library",
                    "name": p.name,
                    "version": p.version,
                    "bom-ref": bom_ref,
                    "purl": bom_ref
                });
                if let Some(props) =
                    sbom_graph::cyclonedx_scope_properties(&graph_emit, p)
                    && let Some(obj) = component.as_object_mut()
                {
                    obj.insert("properties".to_string(), props);
                }
                component
            })
            .collect();
        components.sort_by(|a, b| {
            a["bom-ref"]
                .as_str()
                .unwrap_or("")
                .cmp(b["bom-ref"].as_str().unwrap_or(""))
        });
        let statements = if data.emit_vex {
            derive_vex_statements(
                &data.findings,
                &data.suppressed_findings,
                &data.fp_entries,
                &data.vex_config,
                &data.raw_vulns_by_package,
            )
        } else {
            Vec::new()
        };
        let analysis_by_key: std::collections::HashMap<(String, String), _> =
            statements
                .iter()
                .map(|s| ((s.cve_id.clone(), s.purl.clone()), s))
                .collect();

        // Include FP-suppressed CVEs only when emitting VEX analysis. With
        // `--no-vex`, suppressed rows must not reappear as open vulns without
        // analysis (downstream tools treat bare vulnerabilities as affected).
        let report_findings: Vec<&Finding> = if data.emit_vex {
            data.findings
                .iter()
                .chain(data.suppressed_findings.iter())
                .collect()
        } else {
            data.findings.iter().collect()
        };
        let vulnerabilities: Vec<serde_json::Value> = report_findings
            .iter()
            .flat_map(|finding| {
                finding.cves.iter().map(|(cve, severity)| {
                    let bom_ref = purl_for_package(&finding.package);
                    let manifest_paths: Vec<String> = finding
                        .manifest_paths
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect();
                    let ranges_compact = format_affected_ranges_compact(cve);
                    let mut vuln = serde_json::json!({
                        "id": cve.id,
                        "description": cve.description,
                        "affects": [{ "ref": bom_ref }],
                        "properties": [
                            { "name": "vlz:manifest_paths", "value": manifest_paths.join("; ") },
                            { "name": VLZ_AFFECTED_RANGES_PROPERTY, "value": ranges_compact }
                        ]
                    });
                    if let Some(score) = cve.cvss_score {
                        let method = match cve.cvss_version {
                            Some(CvssVersion::V2) => "CVSSv2",
                            Some(CvssVersion::V3) => "CVSSv3",
                            Some(CvssVersion::V4) => "CVSSv4",
                            None => "CVSSv3",
                        };
                        let severity_str =
                            cyclonedx_rating_severity(*severity);
                        if let Some(obj) = vuln.as_object_mut() {
                            obj.insert(
                                "ratings".to_string(),
                                serde_json::json!([{
                                    "method": method,
                                    "score": score,
                                    "severity": severity_str
                                }]),
                            );
                        }
                    }
                    if data.emit_vex
                        && let Some(stmt) =
                            analysis_by_key.get(&(cve.id.clone(), bom_ref))
                        && let Some(obj) = vuln.as_object_mut()
                    {
                        obj.insert(
                            "analysis".to_string(),
                            cyclonedx_analysis_for(stmt),
                        );
                    }
                    if let Some(obj) = vuln.as_object_mut()
                        && let Some(props) = obj
                            .get_mut("properties")
                            .and_then(|p| p.as_array_mut())
                    {
                        if cve.in_kev == Some(true) {
                            props.push(serde_json::json!({
                                "name": VLZ_KEV_PROPERTY,
                                "value": "true"
                            }));
                        }
                        if let Some(score) = cve.epss {
                            props.push(serde_json::json!({
                                "name": VLZ_EPSS_PROPERTY,
                                "value": format!("{score:.2}")
                            }));
                        }
                        if let Some(percentile) = cve.epss_percentile {
                            props.push(serde_json::json!({
                                "name": VLZ_EPSS_PERCENTILE_PROPERTY,
                                "value": format!("{percentile:.2}")
                            }));
                        }
                    }
                    vuln
                })
            })
            .collect();
        let mut metadata = serde_json::json!({
            "timestamp": format_timestamp_rfc3339(),
            "tools": [{ "name": "vlz", "vendor": "verilyze" }]
        });
        if let Some(ref pid) = data.project_id {
            metadata["properties"] = serde_json::json!([{
                "name": "vlz:project_id",
                "value": pid
            }]);
        }
        if graph_emit.emit {
            metadata["component"] = serde_json::json!({
                "type": "application",
                "name": graph_emit.subject_name,
                "bom-ref": vlz_manifest_parser::VLZ_SBOM_SUBJECT_BOM_REF
            });
        }
        let mut bom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": self.spec_version,
            "version": 1,
            "metadata": metadata,
            "components": components,
            "vulnerabilities": vulnerabilities
        });
        if graph_emit.emit
            && let Some(obj) = bom.as_object_mut()
        {
            obj.insert(
                "dependencies".to_string(),
                serde_json::Value::Array(sbom_graph::cyclonedx_dependencies(
                    &graph_emit,
                )),
            );
        }
        let s = serde_json::to_string_pretty(&bom)?;
        writeln!(w, "{}", s).map_err(ReportError::Io)?;
        w.flush()?;
        Ok(())
    }
}

/// Reporter that outputs standalone OpenVEX JSON (FR-044).
#[derive(Debug, Default)]
pub struct OpenVexReporter;

impl OpenVexReporter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Reporter for OpenVexReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn std::io::Write + Send),
    ) -> Result<(), ReportError> {
        let product_id = data
            .vex_config
            .effective_product_id(data.project_id.as_deref())
            .ok_or_else(|| {
                ReportError::Other(
                    "OpenVEX requires product_id (set --vex-product-id, \
                     --project-id, or [vex].product_id)"
                        .into(),
                )
            })?;
        let statements = if data.emit_vex {
            derive_vex_statements(
                &data.findings,
                &data.suppressed_findings,
                &data.fp_entries,
                &data.vex_config,
                &data.raw_vulns_by_package,
            )
        } else {
            Vec::new()
        };
        let author = data.vex_config.author_name.clone();
        let timestamp = format_timestamp_rfc3339();
        let doc_id = format!(
            "https://openvex.dev/docs/{}/{}",
            product_id,
            timestamp.replace([':', '.'], "-")
        );
        let stmt_values: Vec<serde_json::Value> = statements
            .iter()
            .map(|s| {
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "vulnerability".to_string(),
                    serde_json::json!({ "name": s.cve_id }),
                );
                obj.insert(
                    "products".to_string(),
                    serde_json::json!([{
                        "@id": product_id,
                        "subcomponents": [{ "@id": s.purl }]
                    }]),
                );
                obj.insert(
                    "status".to_string(),
                    serde_json::Value::String(s.status.as_str().to_string()),
                );
                if let Some(j) = s.justification {
                    obj.insert(
                        "justification".to_string(),
                        serde_json::Value::String(j.as_str().to_string()),
                    );
                }
                if let Some(detail) = &s.detail {
                    obj.insert(
                        "impact_statement".to_string(),
                        serde_json::Value::String(detail.clone()),
                    );
                }
                serde_json::Value::Object(obj)
            })
            .collect();
        let mut doc = serde_json::json!({
            "@context": OPENVEX_CONTEXT,
            "@id": doc_id,
            "author": author,
            "timestamp": timestamp,
            "version": 1,
            "statements": stmt_values
        });
        if let Some(ns) = &data.vex_config.author_namespace
            && let Some(obj) = doc.as_object_mut()
        {
            obj.insert(
                "role".to_string(),
                serde_json::Value::String(ns.clone()),
            );
        }
        let s = serde_json::to_string_pretty(&doc)?;
        writeln!(w, "{}", s).map_err(ReportError::Io)?;
        w.flush()?;
        Ok(())
    }
}

/// SPDX ID for a package (SEC-019 SPDX 3.0).
fn spdx_id_pkg(pkg: &Package) -> String {
    let prefix = spdx_id_prefix_for_ecosystem(pkg.ecosystem.as_deref());
    format!(
        "urn:spdx.dev:{}-{}-{}",
        prefix,
        pkg.name.replace(['.', '-', '_'], "-"),
        pkg.version.replace(['.', '-', '_'], "-")
    )
}

/// SPDX ID for a vulnerability (SEC-019 SPDX 3.0).
fn spdx_id_vuln(cve_id: &str) -> String {
    format!("urn:spdx.dev:vuln-{}", cve_id.replace('.', "-"))
}

/// Reporter that outputs SPDX 3.0 JSON (SEC-019, FR-008).
#[derive(Debug, Default)]
pub struct SpdxReporter;

impl SpdxReporter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Reporter for SpdxReporter {
    async fn render_to_writer(
        &self,
        data: &ReportData,
        w: &mut (dyn std::io::Write + Send),
    ) -> Result<(), ReportError> {
        let packages: Vec<&Package> = data
            .all_packages
            .as_ref()
            .map(|v| v.iter().collect())
            .unwrap_or_else(|| {
                data.findings.iter().map(|f| &f.package).collect::<Vec<_>>()
            });
        let graph_emit = sbom_graph::build_sbom_graph_emit(data, &packages);
        let mut pkg_elements: Vec<serde_json::Value> = packages
            .iter()
            .map(|p| {
                let sid = spdx_id_pkg(p);
                let mut element = serde_json::json!({
                    "@type": "Package",
                    "spdxId": sid,
                    "name": p.name,
                    "versionInfo": p.version,
                    "packageUrl": purl_for_package(p)
                });
                if let Some(comment) =
                    sbom_graph::spdx_scope_comment(&graph_emit, p)
                    && let Some(obj) = element.as_object_mut()
                {
                    obj.insert(
                        "comment".to_string(),
                        serde_json::Value::String(comment),
                    );
                }
                element
            })
            .collect();
        if graph_emit.emit {
            pkg_elements.push(serde_json::json!({
                "@type": "Package",
                "spdxId": vlz_manifest_parser::VLZ_SBOM_SUBJECT_SPDX_ID,
                "name": graph_emit.subject_name
            }));
        }
        let vuln_elements: Vec<serde_json::Value> = data
            .findings
            .iter()
            .flat_map(|finding| {
                finding.cves.iter().map(|(cve, _)| {
                    let vuln_id = spdx_id_vuln(&cve.id);
                    let ranges_compact = format_affected_ranges_compact(cve);
                    serde_json::json!({
                        "@type": "Vulnerability",
                        "spdxId": vuln_id,
                        "description": cve.description,
                        "externalIdentifier": {
                            "@type": "ExternalIdentifier",
                            "externalIdentifierType": "securityAdvisory",
                            "identifier": cve.id,
                            "identifierLocation": format!("https://nvd.nist.gov/vuln/detail/{}", cve.id)
                        },
                        "annotation": [{
                            "@type": "Annotation",
                            "annotationType": "other",
                            "annotator": { "annotatorType": "tool", "name": "vlz" },
                            "annotationDate": format_timestamp_rfc3339(),
                            "comment": format!(
                                "{}={}",
                                VLZ_AFFECTED_RANGES_PROPERTY,
                                ranges_compact
                            )
                        }]
                    })
                })
            })
            .collect();
        let mut relationships: Vec<serde_json::Value> = data
            .findings
            .iter()
            .flat_map(|finding| {
                finding.cves.iter().map(|(cve, _)| {
                    let mut rel = serde_json::json!({
                        "@type": "Relationship",
                        "relationshipType": "hasAssociatedVulnerability",
                        "from": spdx_id_pkg(&finding.package),
                        "to": [spdx_id_vuln(&cve.id)]
                    });
                    if !finding.manifest_paths.is_empty() {
                        let paths: Vec<String> = finding
                            .manifest_paths
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        rel["annotations"] = serde_json::json!([{
                            "annotationType": "review",
                            "annotator": { "annotatorType": "tool", "name": "vlz" },
                            "annotationDate": format_timestamp_rfc3339(),
                            "comment": format!("Manifest(s): {}", paths.join("; "))
                        }]);
                    }
                    rel
                })
            })
            .collect();
        let doc_id = format!(
            "urn:spdx.dev:doc-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        );
        if graph_emit.emit {
            relationships.push(serde_json::json!({
                "@type": "Relationship",
                "relationshipType": "describes",
                "from": doc_id,
                "to": [vlz_manifest_parser::VLZ_SBOM_SUBJECT_SPDX_ID]
            }));
            let subject_children: Vec<String> = graph_emit
                .subject_depends_on
                .iter()
                .filter_map(|purl| {
                    packages.iter().find(|p| purl_for_package(p) == *purl)
                })
                .map(|p| spdx_id_pkg(p))
                .collect();
            if !subject_children.is_empty() {
                relationships.push(serde_json::json!({
                    "@type": "Relationship",
                    "relationshipType": "dependsOn",
                    "from": vlz_manifest_parser::VLZ_SBOM_SUBJECT_SPDX_ID,
                    "to": subject_children
                }));
            }
            for (from_purl, child_purls) in &graph_emit.library_depends_on {
                let Some(from_pkg) = packages
                    .iter()
                    .find(|p| purl_for_package(p) == *from_purl)
                else {
                    continue;
                };
                let to: Vec<String> = child_purls
                    .iter()
                    .filter_map(|purl| {
                        packages.iter().find(|p| purl_for_package(p) == *purl)
                    })
                    .map(|p| spdx_id_pkg(p))
                    .collect();
                relationships.push(serde_json::json!({
                    "@type": "Relationship",
                    "relationshipType": "dependsOn",
                    "from": spdx_id_pkg(from_pkg),
                    "to": to
                }));
            }
        }
        relationships.sort_by(|a, b| {
            let key = |v: &serde_json::Value| {
                (
                    v["relationshipType"].as_str().unwrap_or("").to_string(),
                    v["from"].as_str().unwrap_or("").to_string(),
                    v["to"].to_string(),
                )
            };
            key(a).cmp(&key(b))
        });
        let mut elements: Vec<serde_json::Value> =
            pkg_elements.into_iter().chain(vuln_elements).collect();
        elements.sort_by(|a, b| {
            a["spdxId"]
                .as_str()
                .unwrap_or("")
                .cmp(b["spdxId"].as_str().unwrap_or(""))
        });
        let mut spdx = serde_json::json!({
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@type": "SpdxDocument",
            "spdxId": doc_id,
            "creationInfo": {
                "created": format_timestamp_rfc3339(),
                "createdBy": ["urn:spdx.dev:tool-vlz"],
                "profile": ["Core", "Software"]
            },
            "element": elements,
            "relationship": relationships
        });
        if graph_emit.emit {
            spdx["rootElement"] = serde_json::json!(
                vlz_manifest_parser::VLZ_SBOM_SUBJECT_SPDX_ID
            );
        }
        if let Some(ref pid) = data.project_id {
            spdx["projectId"] = serde_json::json!(pid);
        }
        let s = serde_json::to_string_pretty(&spdx)?;
        writeln!(w, "{}", s).map_err(ReportError::Io)?;
        w.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vlz_db::{
        AffectedEvent, AffectedRange, AffectedRangeType, CRATES_IO_ECOSYSTEM,
        GO_ECOSYSTEM, MAVEN_ECOSYSTEM, NPM_ECOSYSTEM, PYPI_ECOSYSTEM,
        RUBYGEMS_ECOSYSTEM,
    };

    fn cve_with_ranges(ranges: Vec<AffectedRange>) -> CveRecord {
        CveRecord {
            id: "CVE-RANGE-1".to_string(),
            cvss_score: None,
            cvss_version: None,
            description: "range test".to_string(),
            reachable: None,
            advisory_symbols: Vec::new(),
            evidence: Vec::new(),
            symbol_usage: None,
            affected_ranges: ranges,
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        }
    }

    #[test]
    fn format_affected_ranges_compact_empty_is_dash() {
        let cve = cve_with_ranges(Vec::new());
        assert_eq!(format_affected_ranges_compact(&cve), "-");
    }

    #[test]
    fn format_affected_ranges_compact_ecosystem_fixed() {
        let cve = cve_with_ranges(vec![AffectedRange {
            range_type: AffectedRangeType::Ecosystem,
            events: vec![
                AffectedEvent {
                    introduced: Some("0".to_string()),
                    ..Default::default()
                },
                AffectedEvent {
                    fixed: Some("1.2.3".to_string()),
                    ..Default::default()
                },
            ],
            package_name: Some("pkg".to_string()),
            ecosystem: Some("npm".to_string()),
        }]);
        assert_eq!(
            format_affected_ranges_compact(&cve),
            "ECOSYSTEM introduced:0 fixed:1.2.3"
        );
    }

    #[test]
    fn format_affected_ranges_compact_joins_multiple_ranges() {
        let cve = cve_with_ranges(vec![
            AffectedRange {
                range_type: AffectedRangeType::Semver,
                events: vec![AffectedEvent {
                    fixed: Some("2.0.0".to_string()),
                    ..Default::default()
                }],
                package_name: None,
                ecosystem: None,
            },
            AffectedRange {
                range_type: AffectedRangeType::Git,
                events: vec![AffectedEvent {
                    last_affected: Some("abc".to_string()),
                    ..Default::default()
                }],
                package_name: None,
                ecosystem: None,
            },
        ]);
        assert_eq!(
            format_affected_ranges_compact(&cve),
            "SEMVER fixed:2.0.0; GIT last_affected:abc"
        );
    }

    fn sample_report_data_with_ranges() -> ReportData {
        let mut data = sample_report_data_one_finding();
        data.findings[0].cves[0].0.affected_ranges = vec![AffectedRange {
            range_type: AffectedRangeType::Ecosystem,
            events: vec![
                AffectedEvent {
                    introduced: Some("0".to_string()),
                    ..Default::default()
                },
                AffectedEvent {
                    fixed: Some("1.2.3".to_string()),
                    ..Default::default()
                },
            ],
            package_name: Some("foo".to_string()),
            ecosystem: Some("crates.io".to_string()),
        }];
        data.findings[0].upgrade_plan = vlz_remediate::UpgradePlan {
            minimal_fixed_version: "1.2.3".to_string(),
            dependency_kind: vlz_remediate::DependencyKind::Direct,
            apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
            confidence: vlz_remediate::UpgradePlanConfidence::High,
        };
        data.findings[0].declarations =
            vec![vlz_db::PackageDeclarationLocation {
                path: "Cargo.toml".to_string(),
                start_line: 1,
                end_line: None,
                kind: vlz_db::DeclarationKind::Manifest,
            }];
        data
    }

    #[tokio::test]
    async fn plain_and_html_include_ranges_column_fr039() {
        let data = sample_report_data_with_ranges();
        let mut plain = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&data, &mut plain)
            .await
            .unwrap();
        let plain_out = String::from_utf8(plain).unwrap();
        assert!(plain_out.contains("Ranges"));
        assert!(plain_out.contains("ECOSYSTEM introduced:0 fixed:1.2.3"));
        assert!(!plain_out.contains("| Fix |"));

        let mut html = Vec::new();
        HtmlReporter::new()
            .render_to_writer(&data, &mut html)
            .await
            .unwrap();
        let html_out = String::from_utf8(html).unwrap();
        assert!(html_out.contains("<th>Ranges</th>"));
        assert!(html_out.contains("ECOSYSTEM introduced:0 fixed:1.2.3"));
        assert!(!html_out.contains("<th>Fix</th>"));
    }

    #[tokio::test]
    async fn json_and_sarif_include_upgrade_plan_fr040() {
        let data = sample_report_data_with_ranges();
        let mut json_buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut json_buf)
            .await
            .unwrap();
        let json: serde_json::Value =
            serde_json::from_str(String::from_utf8(json_buf).unwrap().trim())
                .unwrap();
        let plan = &json["findings"][0]["upgrade_plan"];
        assert_eq!(plan["minimal_fixed_version"], "1.2.3");
        assert_eq!(plan["apply_strategy"], "unavailable");
        assert_eq!(plan["confidence"], "high");
        assert_eq!(plan["dependency_kind"], "direct");

        let mut sarif_buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut sarif_buf)
            .await
            .unwrap();
        let sarif: serde_json::Value =
            serde_json::from_str(String::from_utf8(sarif_buf).unwrap().trim())
                .unwrap();
        let props =
            &sarif["runs"][0]["results"][0]["properties"]["upgrade_plan"];
        assert_eq!(props["minimal_fixed_version"], "1.2.3");
        assert_eq!(props["apply_strategy"], "unavailable");
    }

    #[tokio::test]
    async fn json_and_sarif_include_structured_affected_ranges_fr039() {
        let data = sample_report_data_with_ranges();
        let mut json_buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut json_buf)
            .await
            .unwrap();
        let json: serde_json::Value =
            serde_json::from_str(String::from_utf8(json_buf).unwrap().trim())
                .unwrap();
        let ranges = json["findings"][0]["cves"][0]["affected_ranges"]
            .as_array()
            .expect("affected_ranges in JSON");
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0]["type"], "ECOSYSTEM");
        assert_eq!(ranges[0]["events"][1]["fixed"], "1.2.3");

        let mut sarif_buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut sarif_buf)
            .await
            .unwrap();
        let sarif: serde_json::Value =
            serde_json::from_str(String::from_utf8(sarif_buf).unwrap().trim())
                .unwrap();
        let result = &sarif["runs"][0]["results"][0];
        assert!(result.get("fixes").is_none());
        let props = result["properties"]["affected_ranges"]
            .as_array()
            .expect("affected_ranges in SARIF properties");
        assert_eq!(props[0]["type"], "ECOSYSTEM");
    }

    #[tokio::test]
    async fn json_and_sarif_include_match_explain_w3_1() {
        let mut data = sample_report_data_with_ranges();
        data.findings[0].cves[0].0.match_explain =
            Some(vlz_db::MatchExplain {
                providers: vec!["osv".to_string()],
                winner_provider: Some("osv".to_string()),
                winner_reason: Some(vlz_db::WINNER_REASON_SOLE.to_string()),
                query: Some(vlz_db::match_query_for(
                    "foo",
                    "1.0.0",
                    Some("crates.io"),
                )),
                aliases_collapsed: vec!["CVE-RANGE-1".to_string()],
                version_in_covering_range: Some(true),
                covering_range_index: Some(0),
                cpe: None,
            });

        let mut json_buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut json_buf)
            .await
            .unwrap();
        let json: serde_json::Value =
            serde_json::from_str(String::from_utf8(json_buf).unwrap().trim())
                .unwrap();
        let matched = &json["findings"][0]["cves"][0]["match"];
        assert_eq!(matched["winner_provider"], "osv");
        assert_eq!(matched["winner_reason"], "sole");
        assert_eq!(matched["version_in_covering_range"], true);
        assert_eq!(matched["query"]["name"], "foo");

        let mut sarif_buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut sarif_buf)
            .await
            .unwrap();
        let sarif: serde_json::Value =
            serde_json::from_str(String::from_utf8(sarif_buf).unwrap().trim())
                .unwrap();
        let props = &sarif["runs"][0]["results"][0]["properties"]["match"];
        assert_eq!(props["winner_provider"], "osv");
        assert_eq!(props["covering_range_index"], 0);
    }

    #[tokio::test]
    async fn cyclonedx_and_spdx_include_compact_range_property_fr039() {
        let data = sample_report_data_with_ranges();
        let mut cdx_buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut cdx_buf)
            .await
            .unwrap();
        let cdx: serde_json::Value =
            serde_json::from_str(String::from_utf8(cdx_buf).unwrap().trim())
                .unwrap();
        let props =
            cdx["vulnerabilities"][0]["properties"].as_array().unwrap();
        let range_prop = props
            .iter()
            .find(|p| p["name"] == VLZ_AFFECTED_RANGES_PROPERTY)
            .expect("vlz:affected_ranges property");
        assert_eq!(range_prop["value"], "ECOSYSTEM introduced:0 fixed:1.2.3");
        assert!(props.iter().all(|p| p["name"] != "recommendation"));

        let mut spdx_buf = Vec::new();
        SpdxReporter::new()
            .render_to_writer(&data, &mut spdx_buf)
            .await
            .unwrap();
        let spdx: serde_json::Value =
            serde_json::from_str(String::from_utf8(spdx_buf).unwrap().trim())
                .unwrap();
        let elements = spdx["element"].as_array().unwrap();
        let vuln = elements
            .iter()
            .find(|e| e["@type"] == "Vulnerability")
            .expect("vulnerability element");
        let comment = vuln["annotation"][0]["comment"].as_str().unwrap();
        assert!(comment.contains(VLZ_AFFECTED_RANGES_PROPERTY));
        assert!(comment.contains("ECOSYSTEM introduced:0 fixed:1.2.3"));
    }

    fn sample_report_data_with_ranking() -> ReportData {
        let mut data = sample_report_data_with_ranges();
        let cve = &mut data.findings[0].cves[0].0;
        cve.in_kev = Some(true);
        cve.epss = Some(0.93);
        cve.epss_percentile = Some(0.99);
        data
    }

    #[test]
    fn exploitability_markers_format() {
        let mut cve = sample_report_data_with_ranges().findings[0].cves[0]
            .0
            .clone();
        assert_eq!(format_exploitability_markers(&cve), "");
        cve.in_kev = Some(false);
        assert_eq!(format_exploitability_markers(&cve), "");
        cve.in_kev = Some(true);
        assert_eq!(format_exploitability_markers(&cve), " KEV");
        cve.epss = Some(0.93);
        assert_eq!(format_exploitability_markers(&cve), " KEV EPSS=0.93");
        cve.in_kev = None;
        assert_eq!(format_exploitability_markers(&cve), " EPSS=0.93");
    }

    #[tokio::test]
    async fn json_sarif_cyclonedx_carry_ranking_fr048() {
        let data = sample_report_data_with_ranking();
        let mut json_buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut json_buf)
            .await
            .unwrap();
        let json: serde_json::Value =
            serde_json::from_str(String::from_utf8(json_buf).unwrap().trim())
                .unwrap();
        let cve = &json["findings"][0]["cves"][0];
        assert_eq!(cve["in_kev"], true);
        assert!(((cve["epss"].as_f64().unwrap()) - 0.93).abs() < 0.001);
        assert!(
            ((cve["epss_percentile"].as_f64().unwrap()) - 0.99).abs() < 0.001
        );

        let mut sarif_buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut sarif_buf)
            .await
            .unwrap();
        let sarif: serde_json::Value =
            serde_json::from_str(String::from_utf8(sarif_buf).unwrap().trim())
                .unwrap();
        let props = &sarif["runs"][0]["results"][0]["properties"];
        assert_eq!(props[VLZ_KEV_PROPERTY], true);
        assert!(
            ((props[VLZ_EPSS_PROPERTY].as_f64().unwrap()) - 0.93).abs()
                < 0.001
        );
        assert!(
            ((props[VLZ_EPSS_PERCENTILE_PROPERTY].as_f64().unwrap()) - 0.99)
                .abs()
                < 0.001
        );

        let mut cdx_buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut cdx_buf)
            .await
            .unwrap();
        let cdx: serde_json::Value =
            serde_json::from_str(String::from_utf8(cdx_buf).unwrap().trim())
                .unwrap();
        let props =
            cdx["vulnerabilities"][0]["properties"].as_array().unwrap();
        let kev_prop = props
            .iter()
            .find(|p| p["name"] == VLZ_KEV_PROPERTY)
            .expect("vlz:kev property");
        assert_eq!(kev_prop["value"], "true");
        let epss_prop = props
            .iter()
            .find(|p| p["name"] == VLZ_EPSS_PROPERTY)
            .expect("vlz:epss property");
        assert_eq!(epss_prop["value"], "0.93");
        let percentile_prop = props
            .iter()
            .find(|p| p["name"] == VLZ_EPSS_PERCENTILE_PROPERTY)
            .expect("vlz:epss_percentile property");
        assert_eq!(percentile_prop["value"], "0.99");
    }

    #[tokio::test]
    async fn plain_and_html_use_ranking_markers_fr048() {
        let data = sample_report_data_with_ranking();
        let mut plain = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&data, &mut plain)
            .await
            .unwrap();
        let plain_out = String::from_utf8(plain).unwrap();
        assert!(plain_out.contains("KEV"));
        assert!(plain_out.contains("EPSS=0.93"));

        let mut html = Vec::new();
        HtmlReporter::new()
            .render_to_writer(&data, &mut html)
            .await
            .unwrap();
        let html_out = String::from_utf8(html).unwrap();
        assert!(html_out.contains("KEV"));
        assert!(html_out.contains("EPSS=0.93"));

        // Absent ranking leaves existing output untouched.
        let unranked = sample_report_data_with_ranges();
        let mut plain_unranked = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&unranked, &mut plain_unranked)
            .await
            .unwrap();
        let plain_unranked_out = String::from_utf8(plain_unranked).unwrap();
        assert!(!plain_unranked_out.contains("KEV"));
        assert!(!plain_unranked_out.contains("EPSS="));
    }

    #[test]
    fn secs_to_ymdhms_unix_epoch() {
        assert_eq!(secs_to_ymdhms(0), (1970, 1, 1, 0, 0, 0));
    }

    #[test]
    fn secs_to_ymdhms_known_recent_instant() {
        // 2026-07-25T11:02:00Z (seconds computed independently via Python datetime)
        assert_eq!(secs_to_ymdhms(1_784_977_320), (2026, 7, 25, 11, 2, 0));
    }

    #[test]
    fn secs_to_ymdhms_leap_day_and_year_boundaries() {
        assert_eq!(secs_to_ymdhms(1_709_164_800), (2024, 2, 29, 0, 0, 0));
        assert_eq!(secs_to_ymdhms(951_782_400), (2000, 2, 29, 0, 0, 0));
        assert_eq!(secs_to_ymdhms(1_677_628_800), (2023, 3, 1, 0, 0, 0));
        assert_eq!(secs_to_ymdhms(1_767_225_599), (2025, 12, 31, 23, 59, 59));
        assert_eq!(secs_to_ymdhms(1_767_225_600), (2026, 1, 1, 0, 0, 0));
    }

    #[test]
    fn format_timestamp_rfc3339_matches_current_time() {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (y, m, d, h, min, s) = secs_to_ymdhms(secs);
        let expected = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            y, m, d, h, min, s
        );
        assert_eq!(format_timestamp_rfc3339(), expected);
        assert!((1970..=2100).contains(&y), "year {y} out of sane range");
    }

    #[test]
    fn resolve_severity_none_returns_unknown() {
        let config = SeverityConfig::default();
        assert_eq!(
            resolve_severity(None, Some(CvssVersion::V3), &config),
            Severity::Unknown
        );
        assert_eq!(
            resolve_severity(Some(7.0), None, &config),
            Severity::Unknown
        );
    }

    #[test]
    fn resolve_severity_default_thresholds_fr013() {
        let config = SeverityConfig::default();
        assert_eq!(
            resolve_severity(Some(9.5), Some(CvssVersion::V3), &config),
            Severity::Critical
        );
        assert_eq!(
            resolve_severity(Some(7.5), Some(CvssVersion::V3), &config),
            Severity::High
        );
        assert_eq!(
            resolve_severity(Some(5.0), Some(CvssVersion::V3), &config),
            Severity::Medium
        );
        assert_eq!(
            resolve_severity(Some(0.5), Some(CvssVersion::V3), &config),
            Severity::Low
        );
        assert_eq!(
            resolve_severity(Some(0.0), Some(CvssVersion::V3), &config),
            Severity::Unknown
        );
    }

    #[test]
    fn resolve_severity_per_version_uses_correct_thresholds() {
        let config = SeverityConfig::default();
        assert_eq!(
            resolve_severity(Some(8.0), Some(CvssVersion::V2), &config),
            Severity::High
        );
        assert_eq!(
            resolve_severity(Some(8.0), Some(CvssVersion::V4), &config),
            Severity::High
        );
    }

    fn sample_report_data_empty() -> ReportData {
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

    #[test]
    fn report_data_carries_resolved_graph() {
        let mut data = sample_report_data_empty();
        data.resolved_graph
            .roots
            .push(vlz_manifest_parser::GraphRoot {
                package: Package {
                    name: "foo".to_string(),
                    version: "1.0".to_string(),
                    ..Default::default()
                },
                scope: vlz_manifest_parser::DependencyScope::Production,
            });
        assert_eq!(data.resolved_graph.roots.len(), 1);
        let copied = data.with_findings(Vec::new());
        assert_eq!(copied.resolved_graph.roots.len(), 1);
    }

    fn sample_report_data_one_finding() -> ReportData {
        let pkg = Package {
            name: "foo".to_string(),
            version: "1.0".to_string(),
            ..Default::default()
        };
        let cve = CveRecord {
            id: "CVE-2023-1234".to_string(),
            cvss_score: Some(7.0),
            cvss_version: Some(CvssVersion::V3),
            description: "A bug".to_string(),
            reachable: None,
            advisory_symbols: Vec::new(),
            evidence: Vec::new(),
            symbol_usage: None,
            affected_ranges: Vec::new(),
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        };
        ReportData {
            findings: vec![Finding {
                package: pkg,
                manifest_paths: vec![PathBuf::from("Cargo.toml")],
                declarations: Vec::new(),
                upgrade_plan: vlz_remediate::UpgradePlan {
                    minimal_fixed_version:
                        vlz_remediate::MIN_FIXED_VERSION_UNKNOWN.to_string(),
                    dependency_kind: vlz_remediate::DependencyKind::Unknown,
                    apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
                    confidence: vlz_remediate::UpgradePlanConfidence::Unknown,
                },
                cves: vec![(cve, Severity::High)],
                scope: None,
                dependency_paths: Vec::new(),
            }],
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

    fn sample_report_data_with_manifest_coverage() -> ReportData {
        ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: None,
            project_id: None,
            root_path: Some(PathBuf::from("/root")),
            manifest_coverage: vec![
                ManifestCoverageEntry {
                    path: PathBuf::from("/root/good/requirements.txt"),
                    language: "python".to_string(),
                    status: ManifestScanStatus::ScannedTransitive,
                    direct_only_reason: None,
                    error: None,
                    error_causes: Vec::new(),
                },
                ManifestCoverageEntry {
                    path: PathBuf::from("/root/broken/requirements.txt"),
                    language: "python".to_string(),
                    status: ManifestScanStatus::FailedResolution,
                    direct_only_reason: None,
                    error: Some("resolve failed".to_string()),
                    error_causes: Vec::new(),
                },
            ],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        }
    }

    fn sample_report_data_with_all_packages() -> ReportData {
        let pkg_foo = Package {
            name: "foo".to_string(),
            version: "1.0".to_string(),
            ecosystem: Some(CRATES_IO_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let pkg_bar = Package {
            name: "bar".to_string(),
            version: "2.0".to_string(),
            ecosystem: Some(PYPI_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let cve = CveRecord {
            id: "CVE-2023-1234".to_string(),
            cvss_score: Some(7.0),
            cvss_version: Some(CvssVersion::V3),
            description: "A bug".to_string(),
            reachable: None,
            advisory_symbols: Vec::new(),
            evidence: Vec::new(),
            symbol_usage: None,
            affected_ranges: Vec::new(),
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        };
        ReportData {
            findings: vec![Finding {
                package: pkg_foo.clone(),
                manifest_paths: vec![PathBuf::from("Cargo.toml")],
                declarations: Vec::new(),
                upgrade_plan: vlz_remediate::UpgradePlan {
                    minimal_fixed_version:
                        vlz_remediate::MIN_FIXED_VERSION_UNKNOWN.to_string(),
                    dependency_kind: vlz_remediate::DependencyKind::Unknown,
                    apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
                    confidence: vlz_remediate::UpgradePlanConfidence::Unknown,
                },
                cves: vec![(cve, Severity::High)],
                scope: None,
                dependency_paths: Vec::new(),
            }],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: Some(vec![pkg_foo, pkg_bar]),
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

    #[tokio::test]
    async fn default_reporter_empty_findings() {
        let data = sample_report_data_empty();
        let mut buf = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains(NO_VULNERABILITIES_FOUND_MESSAGE));
    }

    #[tokio::test]
    async fn default_reporter_incomplete_scan_empty_findings() {
        let data = sample_report_data_with_manifest_coverage();
        let mut buf = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains(SCAN_INCOMPLETE_MESSAGE));
        assert!(!out.contains(NO_VULNERABILITIES_FOUND_MESSAGE));
        assert!(!out.contains(DEGRADED_COVERAGE_NO_VULNERABILITIES_MESSAGE));
    }

    #[test]
    fn with_findings_replaces_findings_keeps_other_fields() {
        let mut data = sample_report_data_one_finding();
        data.project_id = Some("proj".to_string());
        data.offline_cache_miss = true;
        let original_len = data.findings.len();
        assert!(original_len > 0);
        let replaced = data.with_findings(vec![]);
        assert!(replaced.findings.is_empty());
        assert_eq!(replaced.project_id.as_deref(), Some("proj"));
        assert!(replaced.offline_cache_miss);
        assert_eq!(data.findings.len(), original_len);
    }

    #[test]
    fn empty_findings_message_degraded_coverage() {
        let data = ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: None,
            project_id: None,
            root_path: None,
            manifest_coverage: vec![ManifestCoverageEntry {
                path: PathBuf::from("pyproject.toml"),
                language: "python".to_string(),
                status: ManifestScanStatus::ScannedDirectOnly,
                direct_only_reason: Some("offline mode".to_string()),
                error: None,
                error_causes: Vec::new(),
            }],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        };
        assert!(data.has_degraded_coverage());
        assert!(!data.is_analysis_incomplete());
        assert_eq!(
            data.empty_findings_message(),
            DEGRADED_COVERAGE_NO_VULNERABILITIES_MESSAGE
        );
    }

    #[test]
    fn empty_findings_message_incomplete_overrides_degraded() {
        let data = ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: None,
            project_id: None,
            root_path: None,
            manifest_coverage: vec![
                ManifestCoverageEntry {
                    path: PathBuf::from("pyproject.toml"),
                    language: "python".to_string(),
                    status: ManifestScanStatus::ScannedDirectOnly,
                    direct_only_reason: Some("offline mode".to_string()),
                    error: None,
                    error_causes: Vec::new(),
                },
                ManifestCoverageEntry {
                    path: PathBuf::from("broken.txt"),
                    language: "python".to_string(),
                    status: ManifestScanStatus::FailedResolution,
                    direct_only_reason: None,
                    error: Some("err".to_string()),
                    error_causes: Vec::new(),
                },
            ],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        };
        assert!(data.has_degraded_coverage());
        assert!(data.is_analysis_incomplete());
        assert_eq!(data.empty_findings_message(), SCAN_INCOMPLETE_MESSAGE);
    }

    #[tokio::test]
    async fn default_reporter_degraded_coverage_empty_findings() {
        let data = ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: None,
            project_id: None,
            root_path: None,
            manifest_coverage: vec![ManifestCoverageEntry {
                path: PathBuf::from("requirements.txt"),
                language: "python".to_string(),
                status: ManifestScanStatus::ScannedDirectOnly,
                direct_only_reason: Some(
                    "transitive resolution failed; direct-only fallback enabled"
                        .to_string(),
                ),
                error: None,
                error_causes: Vec::new(),
            }],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        };
        let mut buf = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains(DEGRADED_COVERAGE_NO_VULNERABILITIES_MESSAGE));
        assert!(!out.contains(NO_VULNERABILITIES_FOUND_MESSAGE));
        assert!(!out.contains(SCAN_INCOMPLETE_MESSAGE));
    }

    #[tokio::test]
    async fn default_reporter_one_finding() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("foo"));
        assert!(out.contains("CVE-2023-1234"));
        assert!(out.contains("HIGH"));
        assert!(out.contains("Manifest(s)"));
        assert!(out.contains("Ranges"));
        assert!(out.contains("Cargo.toml"));
    }

    #[test]
    fn manifest_coverage_needs_section_true_for_failures() {
        let coverage = vec![ManifestCoverageEntry {
            path: PathBuf::from("requirements.txt"),
            language: "python".to_string(),
            status: ManifestScanStatus::FailedResolution,
            direct_only_reason: None,
            error: Some("err".to_string()),
            error_causes: Vec::new(),
        }];
        assert!(manifest_coverage_needs_section(&coverage));
    }

    #[test]
    fn manifest_coverage_needs_section_false_for_transitive_only() {
        let coverage = vec![ManifestCoverageEntry {
            path: PathBuf::from("requirements.txt"),
            language: "python".to_string(),
            status: ManifestScanStatus::ScannedTransitive,
            direct_only_reason: None,
            error: None,
            error_causes: Vec::new(),
        }];
        assert!(!manifest_coverage_needs_section(&coverage));
    }

    #[tokio::test]
    async fn json_reporter_includes_schema_reference_doc005() {
        let data = sample_report_data_empty();
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        assert_eq!(
            parsed.get("$schema").and_then(|v| v.as_str()),
            Some(REPORT_JSON_SCHEMA_ID)
        );
    }

    #[tokio::test]
    async fn json_reporter_includes_manifest_coverage() {
        let data = sample_report_data_with_manifest_coverage();
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let coverage = parsed
            .get("manifest_coverage")
            .expect("manifest_coverage")
            .as_array()
            .expect("array");
        assert_eq!(coverage.len(), 2);
        assert_eq!(
            coverage[1].get("status").unwrap(),
            MANIFEST_STATUS_FAILED_RESOLUTION
        );
        assert_eq!(
            coverage[1].get("path").unwrap(),
            "broken/requirements.txt"
        );
    }

    #[tokio::test]
    async fn default_reporter_includes_manifest_coverage_section() {
        let data = sample_report_data_with_manifest_coverage();
        let mut buf = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("Manifest coverage:"));
        assert!(out.contains("failed_resolution"));
        assert!(out.contains("broken/requirements.txt"));
    }

    #[tokio::test]
    async fn sarif_reporter_includes_manifest_coverage_in_properties() {
        let data = sample_report_data_with_manifest_coverage();
        let mut buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let props = parsed["runs"][0]["properties"]
            .get("manifest_coverage")
            .expect("manifest_coverage in properties")
            .as_array()
            .expect("array");
        assert_eq!(props.len(), 2);
    }

    #[tokio::test]
    async fn html_reporter_includes_manifest_coverage_table() {
        let data = sample_report_data_with_manifest_coverage();
        let mut buf = Vec::new();
        HtmlReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("Manifest coverage"));
        assert!(out.contains("failed_resolution"));
    }

    #[tokio::test]
    async fn json_reporter_empty_findings() {
        let data = sample_report_data_empty();
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(out.trim()).unwrap();
        assert!(
            parsed
                .get("findings")
                .unwrap()
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn json_reporter_one_finding() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(out.trim()).unwrap();
        let findings = parsed.get("findings").unwrap().as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].get("package").unwrap().get("name").unwrap(),
            "foo"
        );
        let cves = findings[0].get("cves").unwrap().as_array().unwrap();
        assert_eq!(cves[0].get("severity").unwrap(), "HIGH");
        let manifest_paths = findings[0]
            .get("manifest_paths")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(manifest_paths.len(), 1);
        assert_eq!(manifest_paths[0], "Cargo.toml");
        assert_eq!(cves[0].get("finding_class").unwrap(), "vulnerability");
        assert!(findings[0].get("scope").is_none());
        assert!(findings[0].get("dependency_paths").is_none());
    }

    #[tokio::test]
    async fn json_reporter_emits_scope_and_dependency_paths() {
        let mut data = sample_report_data_one_finding();
        data.findings[0].scope = Some("production".to_string());
        data.findings[0].dependency_paths = vec![vec![
            DependencyPathHop {
                name: "serde".to_string(),
                version: "1.0.0".to_string(),
                ecosystem: Some("crates.io".to_string()),
            },
            DependencyPathHop {
                name: "foo".to_string(),
                version: "1.0".to_string(),
                ecosystem: Some("crates.io".to_string()),
            },
        ]];
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let finding = &parsed["findings"][0];
        assert_eq!(finding["scope"], "production");
        assert_eq!(finding["dependency_paths"][0][0]["name"], "serde");
        assert_eq!(finding["dependency_paths"][0][1]["version"], "1.0");
    }

    #[tokio::test]
    async fn reporters_emit_scope_and_compact_paths() {
        let mut data = sample_report_data_one_finding();
        data.findings[0].scope = Some("development".to_string());
        data.findings[0].dependency_paths = vec![vec![DependencyPathHop {
            name: "foo;bar".to_string(),
            version: "1.0".to_string(),
            ecosystem: None,
        }]];
        let plain = render_plain(&data).await;
        assert!(plain.contains("SCOPE=development"));
        assert!(plain.contains("PATH=foo_bar@1.0"));
        let sarif = render_sarif(&data).await;
        let props = &sarif["runs"][0]["results"][0]["properties"];
        assert_eq!(props["scope"], "development");
        assert_eq!(props["dependency_paths"][0][0]["name"], "foo;bar");
        let mut html = Vec::new();
        HtmlReporter::new()
            .render_to_writer(&data, &mut html)
            .await
            .unwrap();
        let html = String::from_utf8(html).unwrap();
        assert!(html.contains("SCOPE=development"));
        assert!(html.contains("PATH=foo_bar@1.0"));
    }

    #[tokio::test]
    async fn json_reporter_mal_id_finding_class_fr011() {
        let mut data = sample_report_data_one_finding();
        data.findings[0].cves[0].0.id = "MAL-2025-6812".to_string();
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(out.trim()).unwrap();
        let cves = parsed["findings"][0]["cves"].as_array().unwrap();
        assert_eq!(cves[0].get("finding_class").unwrap(), "malicious");
    }

    /// Baseline marks built from a report listing every CVE in `data` when
    /// `known` is true, or from an empty baseline otherwise (FR-050).
    fn baseline_marks_for(data: &ReportData, known: bool) -> BaselineMarks {
        let findings: Vec<(Package, Vec<CveRecord>)> = data
            .findings
            .iter()
            .map(|f| {
                (
                    f.package.clone(),
                    f.cves.iter().map(|(c, _)| c.clone()).collect(),
                )
            })
            .collect();
        let baseline_findings: Vec<serde_json::Value> = if known {
            findings
                .iter()
                .map(|(p, cves)| {
                    serde_json::json!({
                        "package": p,
                        "cves": cves.iter().map(|c| serde_json::json!({"id": c.id})).collect::<Vec<_>>(),
                    })
                })
                .collect()
        } else {
            vec![]
        };
        let bytes = serde_json::to_vec(&serde_json::json!({
            "$schema": REPORT_JSON_SCHEMA_ID,
            "findings": baseline_findings,
        }))
        .unwrap();
        let index = BaselineIndex::from_report_json(&bytes).unwrap();
        BaselineMarks::from_findings(
            &index,
            &findings,
            &std::collections::HashMap::new(),
        )
    }

    async fn render_json(data: &ReportData) -> serde_json::Value {
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(data, &mut buf)
            .await
            .unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    async fn render_sarif(data: &ReportData) -> serde_json::Value {
        let mut buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(data, &mut buf)
            .await
            .unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    async fn render_plain(data: &ReportData) -> String {
        let mut buf = Vec::new();
        DefaultReporter::new()
            .render_to_writer(data, &mut buf)
            .await
            .unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[tokio::test]
    async fn json_reporter_omits_baseline_without_marks_fr050() {
        let data = sample_report_data_one_finding();
        let parsed = render_json(&data).await;
        assert!(parsed["findings"][0]["cves"][0].get("baseline").is_none());
    }

    #[tokio::test]
    async fn json_reporter_marks_known_and_new_fr050() {
        let mut data = sample_report_data_one_finding();
        data.baseline = Some(baseline_marks_for(&data, true));
        let parsed = render_json(&data).await;
        assert_eq!(
            parsed["findings"][0]["cves"][0]["baseline"],
            BASELINE_STATE_KNOWN
        );
        data.baseline = Some(baseline_marks_for(&data, false));
        let parsed = render_json(&data).await;
        assert_eq!(
            parsed["findings"][0]["cves"][0]["baseline"],
            BASELINE_STATE_NEW
        );
    }

    #[tokio::test]
    async fn sarif_reporter_baseline_property_fr050() {
        let mut data = sample_report_data_one_finding();
        let parsed = render_sarif(&data).await;
        let props = &parsed["runs"][0]["results"][0]["properties"];
        assert!(props.get("baseline").is_none());
        data.baseline = Some(baseline_marks_for(&data, true));
        let parsed = render_sarif(&data).await;
        let props = &parsed["runs"][0]["results"][0]["properties"];
        assert_eq!(props["baseline"], BASELINE_STATE_KNOWN);
    }

    #[tokio::test]
    async fn plain_reporter_baseline_marker_fr050() {
        let mut data = sample_report_data_one_finding();
        let out = render_plain(&data).await;
        assert!(!out.contains(BASELINE_PLAIN_MARKER_PREFIX));
        data.baseline = Some(baseline_marks_for(&data, false));
        let out = render_plain(&data).await;
        assert!(out.contains(&format!(
            "CVE-2023-1234{BASELINE_PLAIN_MARKER_PREFIX}{BASELINE_STATE_NEW}"
        )));
    }

    #[tokio::test]
    async fn json_reporter_includes_project_id_when_provided_fr015a() {
        let mut data = sample_report_data_one_finding();
        data.project_id = Some("myproj".to_string());
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(out.trim()).unwrap();
        assert_eq!(parsed.get("project_id").unwrap(), "myproj");
    }

    #[tokio::test]
    async fn json_reporter_omits_project_id_when_not_provided_fr015a() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        JsonReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(out.trim()).unwrap();
        assert!(parsed.get("project_id").is_none());
    }

    #[tokio::test]
    async fn default_reporter_includes_project_id_when_provided_fr015a() {
        let mut data = sample_report_data_empty();
        data.project_id = Some("myproj".to_string());
        let mut buf = Vec::new();
        DefaultReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("Project: myproj"));
    }

    #[tokio::test]
    async fn html_reporter_contains_table_and_escapes() {
        let pkg = Package {
            name: "pkg".to_string(),
            version: "1.0".to_string(),
            ..Default::default()
        };
        let cve = CveRecord {
            id: "CVE-X".to_string(),
            cvss_score: None,
            cvss_version: None,
            description: "a <b> & \"quoted\"".to_string(),
            reachable: None,
            advisory_symbols: Vec::new(),
            evidence: Vec::new(),
            symbol_usage: None,
            affected_ranges: Vec::new(),
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        };
        let data = ReportData {
            findings: vec![Finding {
                package: pkg,
                manifest_paths: vec![PathBuf::from("pyproject.toml")],
                declarations: Vec::new(),
                upgrade_plan: vlz_remediate::UpgradePlan {
                    minimal_fixed_version:
                        vlz_remediate::MIN_FIXED_VERSION_UNKNOWN.to_string(),
                    dependency_kind: vlz_remediate::DependencyKind::Unknown,
                    apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
                    confidence: vlz_remediate::UpgradePlanConfidence::Unknown,
                },
                cves: vec![(cve, Severity::Medium)],
                scope: None,
                dependency_paths: Vec::new(),
            }],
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
        };
        let mut buf = Vec::new();
        HtmlReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("<table"));
        assert!(out.contains("&lt;"));
        assert!(out.contains("&amp;"));
        assert!(out.contains("&quot;"));
    }

    #[test]
    fn sarif_percent_encodes_spaces_in_path() {
        assert_eq!(
            sarif_percent_encode_path("src/my file.rs"),
            "src/my%20file.rs"
        );
    }

    #[tokio::test]
    async fn sarif_reporter_uses_declarations_as_primary_when_no_evidence() {
        use vlz_db::{DeclarationKind, PackageDeclarationLocation};
        let pkg = Package {
            name: "requests".to_string(),
            version: "2.31.0".to_string(),
            ecosystem: Some(PYPI_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let cve = CveRecord {
            id: "CVE-DECL".to_string(),
            cvss_score: Some(5.0),
            cvss_version: Some(CvssVersion::V3),
            description: "Declaration only".to_string(),
            reachable: None,
            advisory_symbols: Vec::new(),
            evidence: Vec::new(),
            symbol_usage: None,
            affected_ranges: Vec::new(),
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        };
        let data = ReportData {
            findings: vec![Finding {
                package: pkg,
                manifest_paths: vec![PathBuf::from("pyproject.toml")],
                declarations: vec![
                    PackageDeclarationLocation::new(
                        "pyproject.toml",
                        8,
                        None,
                        DeclarationKind::Manifest,
                    )
                    .unwrap(),
                ],
                upgrade_plan: vlz_remediate::UpgradePlan {
                    minimal_fixed_version:
                        vlz_remediate::MIN_FIXED_VERSION_UNKNOWN.to_string(),
                    dependency_kind: vlz_remediate::DependencyKind::Unknown,
                    apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
                    confidence: vlz_remediate::UpgradePlanConfidence::Unknown,
                },
                cves: vec![(cve, Severity::Medium)],
                scope: None,
                dependency_paths: Vec::new(),
            }],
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
        };
        let mut buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let result = &parsed["runs"][0]["results"][0];
        let location = &result["locations"][0];
        assert_eq!(
            location["physicalLocation"]["region"]["startLine"].as_u64(),
            Some(8)
        );
        assert_eq!(
            location["properties"]["location_kind"].as_str(),
            Some("declaration")
        );
        assert!(result.get("relatedLocations").is_none());
    }

    #[tokio::test]
    async fn sarif_reporter_puts_declarations_in_related_when_evidence_present()
     {
        use vlz_db::{DeclarationKind, PackageDeclarationLocation};
        let pkg = Package {
            name: "foo".to_string(),
            version: "1.0".to_string(),
            ecosystem: Some(GO_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let cve = CveRecord {
            id: "CVE-EVID".to_string(),
            cvss_score: Some(7.0),
            cvss_version: Some(CvssVersion::V3),
            description: "Symbol usage".to_string(),
            reachable: Some(true),
            advisory_symbols: vec!["VulnFn".to_string()],
            evidence: vec![CveEvidenceLocation {
                path: "main.go".to_string(),
                start_line: 4,
                end_line: None,
                symbol: "VulnFn".to_string(),
            }],
            symbol_usage: Some("used".to_string()),
            affected_ranges: Vec::new(),
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        };
        let data = ReportData {
            findings: vec![Finding {
                package: pkg,
                manifest_paths: vec![PathBuf::from("go.mod")],
                declarations: vec![
                    PackageDeclarationLocation::new(
                        "go.mod",
                        3,
                        None,
                        DeclarationKind::Manifest,
                    )
                    .unwrap(),
                ],
                upgrade_plan: vlz_remediate::UpgradePlan {
                    minimal_fixed_version:
                        vlz_remediate::MIN_FIXED_VERSION_UNKNOWN.to_string(),
                    dependency_kind: vlz_remediate::DependencyKind::Unknown,
                    apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
                    confidence: vlz_remediate::UpgradePlanConfidence::Unknown,
                },
                cves: vec![(cve, Severity::High)],
                scope: None,
                dependency_paths: Vec::new(),
            }],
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
        };
        let mut buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let result = &parsed["runs"][0]["results"][0];
        let location = &result["locations"][0]["physicalLocation"];
        assert_eq!(
            location["artifactLocation"]["uri"].as_str(),
            Some("main.go")
        );
        let related = result["relatedLocations"]
            .as_array()
            .expect("relatedLocations");
        assert_eq!(related.len(), 1);
        assert_eq!(
            related[0]["physicalLocation"]["region"]["startLine"].as_u64(),
            Some(3)
        );
        assert_eq!(
            related[0]["properties"]["location_kind"].as_str(),
            Some("declaration")
        );
    }

    #[tokio::test]
    async fn sarif_reporter_uses_evidence_as_primary_location() {
        let pkg = Package {
            name: "foo".to_string(),
            version: "1.0".to_string(),
            ecosystem: Some(GO_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let cve = CveRecord {
            id: "CVE-EVID".to_string(),
            cvss_score: Some(7.0),
            cvss_version: Some(CvssVersion::V3),
            description: "Symbol usage".to_string(),
            reachable: Some(true),
            advisory_symbols: vec!["VulnFn".to_string()],
            evidence: vec![CveEvidenceLocation {
                path: "main.go".to_string(),
                start_line: 4,
                end_line: None,
                symbol: "VulnFn".to_string(),
            }],
            symbol_usage: Some("used".to_string()),
            affected_ranges: Vec::new(),
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        };
        let data = ReportData {
            findings: vec![Finding {
                package: pkg,
                manifest_paths: vec![PathBuf::from("go.mod")],
                declarations: Vec::new(),
                upgrade_plan: vlz_remediate::UpgradePlan {
                    minimal_fixed_version:
                        vlz_remediate::MIN_FIXED_VERSION_UNKNOWN.to_string(),
                    dependency_kind: vlz_remediate::DependencyKind::Unknown,
                    apply_strategy: vlz_remediate::ApplyStrategy::Unavailable,
                    confidence: vlz_remediate::UpgradePlanConfidence::Unknown,
                },
                cves: vec![(cve, Severity::High)],
                scope: None,
                dependency_paths: Vec::new(),
            }],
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
        };
        let mut buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let result = &parsed["runs"][0]["results"][0];
        let location = &result["locations"][0]["physicalLocation"];
        assert_eq!(
            location["artifactLocation"]["uri"].as_str(),
            Some("main.go")
        );
        assert_eq!(location["region"]["startLine"].as_u64(), Some(4));
        let related = result["relatedLocations"]
            .as_array()
            .expect("relatedLocations");
        assert_eq!(related.len(), 1);
        assert_eq!(
            related[0]["physicalLocation"]["artifactLocation"]["uri"].as_str(),
            Some("go.mod")
        );
        assert_eq!(
            result["properties"]["symbol_usage"].as_str(),
            Some("used")
        );
    }

    #[tokio::test]
    async fn sarif_reporter_contains_schema_version_and_results() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("$schema"));
        assert!(out.contains("2.1.0"));
        let parsed: serde_json::Value =
            serde_json::from_str(out.trim()).unwrap();
        let runs = parsed.get("runs").unwrap().as_array().unwrap();
        let results = runs[0].get("results").unwrap().as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].get("ruleId").unwrap(), "CVE-2023-1234");
        assert!(results[0].get("message").is_some());
    }

    #[tokio::test]
    async fn sarif_reporter_has_required_schema_fields() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        assert!(parsed.get("$schema").is_some());
        assert_eq!(parsed.get("version").unwrap(), "2.1.0");
        let runs = parsed.get("runs").unwrap().as_array().unwrap();
        assert!(!runs.is_empty());
        let driver = runs[0].get("tool").unwrap().get("driver").unwrap();
        assert!(driver.get("name").is_some());
        assert!(driver.get("rules").is_some());
    }

    #[tokio::test]
    async fn sarif_reporter_includes_rules_for_each_cve() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        SarifReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let rules = parsed
            .get("runs")
            .unwrap()
            .get(0)
            .unwrap()
            .get("tool")
            .unwrap()
            .get("driver")
            .unwrap()
            .get("rules")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].get("id").unwrap(), "CVE-2023-1234");
    }

    #[tokio::test]
    async fn cyclonedx_reporter_empty_findings_produces_valid_bom() {
        let data = ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: Some(vec![]),
            project_id: None,
            root_path: None,
            manifest_coverage: vec![],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        };
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        assert_eq!(parsed.get("bomFormat").unwrap(), "CycloneDX");
        assert_eq!(parsed.get("specVersion").unwrap(), DEFAULT_CYCLONEDX_SPEC);
        assert!(parsed.get("metadata").is_some());
        let components = parsed.get("components").unwrap().as_array().unwrap();
        assert!(components.is_empty());
    }

    #[tokio::test]
    async fn cyclonedx_reporter_includes_all_packages_as_components() {
        let data = sample_report_data_with_all_packages();
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let components = parsed.get("components").unwrap().as_array().unwrap();
        assert_eq!(components.len(), 2);
        let names: Vec<&str> = components
            .iter()
            .map(|c| c.get("name").unwrap().as_str().unwrap())
            .collect();
        assert!(names.contains(&"foo"));
        assert!(names.contains(&"bar"));
        let purls: Vec<&str> = components
            .iter()
            .map(|c| c.get("purl").unwrap().as_str().unwrap())
            .collect();
        assert!(purls.contains(&"pkg:cargo/foo@1.0"));
        assert!(purls.contains(&"pkg:pypi/bar@2.0"));
    }

    #[tokio::test]
    async fn cyclonedx_reporter_includes_vulnerabilities_with_affects() {
        let data = sample_report_data_with_all_packages();
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let vulns = parsed.get("vulnerabilities").unwrap().as_array().unwrap();
        assert_eq!(vulns.len(), 1);
        assert_eq!(vulns[0].get("id").unwrap(), "CVE-2023-1234");
        let affects = vulns[0].get("affects").unwrap().as_array().unwrap();
        assert_eq!(affects.len(), 1);
        assert_eq!(affects[0].get("ref").unwrap(), "pkg:cargo/foo@1.0");
    }

    #[tokio::test]
    async fn cyclonedx_reporter_collision_names_use_cargo_purls() {
        let collision_crates = [
            ("ryu", "1.0.23"),
            ("h2", "0.4.13"),
            ("idna", "1.1.0"),
            ("wiremock", "0.6.5"),
        ];
        let packages: Vec<Package> = collision_crates
            .iter()
            .map(|(name, version)| Package {
                name: (*name).to_string(),
                version: (*version).to_string(),
                ecosystem: Some(CRATES_IO_ECOSYSTEM.to_string()),
                ..Default::default()
            })
            .collect();
        let data = ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: Some(packages),
            project_id: None,
            root_path: None,
            manifest_coverage: vec![],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        };
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let components = parsed.get("components").unwrap().as_array().unwrap();
        for (name, version) in collision_crates {
            let expected = format!("pkg:cargo/{}@{}", name, version);
            assert!(
                components.iter().any(|c| {
                    c.get("purl").and_then(|p| p.as_str())
                        == Some(expected.as_str())
                }),
                "expected cargo PURL for {name}, not pkg:pypi"
            );
        }
    }

    #[tokio::test]
    async fn cyclonedx_reporter_go_packages_use_golang_purls() {
        let pkg = Package {
            name: "github.com/example/mod".to_string(),
            version: "v1.2.3".to_string(),
            ecosystem: Some(GO_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let data = ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: Some(vec![pkg]),
            project_id: None,
            root_path: None,
            manifest_coverage: vec![],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        };
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let purl = parsed["components"][0]["purl"].as_str().unwrap();
        assert_eq!(purl, "pkg:golang/github.com/example/mod@v1.2.3");
    }

    #[tokio::test]
    async fn cyclonedx_reporter_known_ecosystems_use_correct_purl_types() {
        let cases = [
            (NPM_ECOSYSTEM, "lodash", "4.17.21", "pkg:npm/lodash@4.17.21"),
            (
                MAVEN_ECOSYSTEM,
                "org.apache.commons:commons-lang3",
                "3.12.0",
                "pkg:maven/org.apache.commons:commons-lang3@3.12.0",
            ),
            (RUBYGEMS_ECOSYSTEM, "rack", "2.2.8", "pkg:gem/rack@2.2.8"),
        ];
        for (ecosystem, name, version, expected_purl) in cases {
            let pkg = Package {
                name: name.to_string(),
                version: version.to_string(),
                ecosystem: Some(ecosystem.to_string()),
                ..Default::default()
            };
            let data = ReportData {
                findings: vec![],
                suppressed_findings: vec![],
                fp_entries: std::collections::HashMap::new(),
                vex_config: VexConfig::default(),
                emit_vex: true,
                all_packages: Some(vec![pkg]),
                project_id: None,
                root_path: None,
                manifest_coverage: vec![],
                offline_cache_miss: false,
                provider_fetch_failed: false,
                raw_vulns_by_package: std::collections::HashMap::new(),
                baseline: None,
                resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
            };
            let mut buf = Vec::new();
            CycloneDxReporter::new()
                .render_to_writer(&data, &mut buf)
                .await
                .unwrap();
            let parsed: serde_json::Value =
                serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                    .unwrap();
            let purl = parsed["components"][0]["purl"].as_str().unwrap();
            assert_eq!(purl, expected_purl, "ecosystem {ecosystem}");
        }
    }

    #[tokio::test]
    async fn spdx_reporter_known_ecosystems_use_correct_purl_and_ids() {
        let cases = [
            (
                NPM_ECOSYSTEM,
                "lodash",
                "4.17.21",
                "pkg:npm/lodash@4.17.21",
                "urn:spdx.dev:pkg-npm-lodash-4-17-21",
            ),
            (
                MAVEN_ECOSYSTEM,
                "commons-lang3",
                "3.12.0",
                "pkg:maven/commons-lang3@3.12.0",
                "urn:spdx.dev:pkg-maven-commons-lang3-3-12-0",
            ),
            (
                RUBYGEMS_ECOSYSTEM,
                "rack",
                "2.2.8",
                "pkg:gem/rack@2.2.8",
                "urn:spdx.dev:pkg-gem-rack-2-2-8",
            ),
        ];
        for (ecosystem, name, version, expected_purl, expected_spdx_id) in
            cases
        {
            let pkg = Package {
                name: name.to_string(),
                version: version.to_string(),
                ecosystem: Some(ecosystem.to_string()),
                ..Default::default()
            };
            let data = ReportData {
                findings: vec![],
                suppressed_findings: vec![],
                fp_entries: std::collections::HashMap::new(),
                vex_config: VexConfig::default(),
                emit_vex: true,
                all_packages: Some(vec![pkg]),
                project_id: None,
                root_path: None,
                manifest_coverage: vec![],
                offline_cache_miss: false,
                provider_fetch_failed: false,
                raw_vulns_by_package: std::collections::HashMap::new(),
                baseline: None,
                resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
            };
            let mut buf = Vec::new();
            SpdxReporter::new()
                .render_to_writer(&data, &mut buf)
                .await
                .unwrap();
            let parsed: serde_json::Value =
                serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                    .unwrap();
            let pkg_el = parsed["element"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| {
                    e.get("@type").and_then(|t| t.as_str()) == Some("Package")
                })
                .unwrap();
            assert_eq!(
                pkg_el.get("packageUrl").and_then(|u| u.as_str()),
                Some(expected_purl),
                "ecosystem {ecosystem} packageUrl"
            );
            assert_eq!(
                pkg_el.get("spdxId").and_then(|u| u.as_str()),
                Some(expected_spdx_id),
                "ecosystem {ecosystem} spdxId"
            );
        }
    }

    #[tokio::test]
    async fn cyclonedx_reporter_schema_key_fields() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        assert_eq!(parsed.get("bomFormat").unwrap(), "CycloneDX");
        assert_eq!(parsed.get("specVersion").unwrap(), DEFAULT_CYCLONEDX_SPEC);
        assert!(parsed.get("metadata").is_some());
        assert!(parsed.get("components").is_some());
        assert!(parsed.get("vulnerabilities").is_some());
    }

    #[tokio::test]
    async fn spdx_reporter_empty_produces_valid_document() {
        let data = ReportData {
            findings: vec![],
            suppressed_findings: vec![],
            fp_entries: std::collections::HashMap::new(),
            vex_config: VexConfig::default(),
            emit_vex: true,
            all_packages: Some(vec![]),
            project_id: None,
            root_path: None,
            manifest_coverage: vec![],
            offline_cache_miss: false,
            provider_fetch_failed: false,
            raw_vulns_by_package: std::collections::HashMap::new(),
            baseline: None,
            resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
        };
        let mut buf = Vec::new();
        SpdxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        assert!(parsed.get("@context").is_some());
        assert!(parsed.get("@type").is_some());
        assert_eq!(parsed.get("@type").unwrap(), "SpdxDocument");
        assert!(parsed.get("spdxId").is_some());
        assert!(parsed.get("creationInfo").is_some());
    }

    #[tokio::test]
    async fn spdx_reporter_includes_packages_as_elements() {
        let data = sample_report_data_with_all_packages();
        let mut buf = Vec::new();
        SpdxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let elements = parsed.get("element").unwrap().as_array().unwrap();
        let pkg_count = elements
            .iter()
            .filter(|e| {
                e.get("@type").and_then(|t| t.as_str()) == Some("Package")
            })
            .count();
        assert!(pkg_count >= 2);
        let pkg_urls: Vec<&str> = elements
            .iter()
            .filter_map(|e| {
                if e.get("@type").and_then(|t| t.as_str()) == Some("Package") {
                    e.get("packageUrl").and_then(|u| u.as_str())
                } else {
                    None
                }
            })
            .collect();
        assert!(pkg_urls.contains(&"pkg:cargo/foo@1.0"));
        assert!(pkg_urls.contains(&"pkg:pypi/bar@2.0"));
    }

    #[tokio::test]
    async fn spdx_reporter_includes_vulnerabilities_and_relationships() {
        let data = sample_report_data_with_all_packages();
        let mut buf = Vec::new();
        SpdxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let elements = parsed.get("element").unwrap().as_array().unwrap();
        let vuln_count = elements
            .iter()
            .filter(|e| {
                e.get("@type").and_then(|t| t.as_str())
                    == Some("Vulnerability")
            })
            .count();
        assert_eq!(vuln_count, 1);
        let rels = parsed.get("relationship").unwrap().as_array().unwrap();
        assert!(rels.iter().any(|r| {
            r.get("relationshipType").and_then(|t| t.as_str())
                == Some("hasAssociatedVulnerability")
        }));
    }

    #[tokio::test]
    async fn spdx_reporter_uses_external_identifier_for_cve() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        SpdxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let elements = parsed.get("element").unwrap().as_array().unwrap();
        let vuln = elements
            .iter()
            .find(|e| {
                e.get("@type").and_then(|t| t.as_str())
                    == Some("Vulnerability")
            })
            .unwrap();
        assert_eq!(
            vuln.get("externalIdentifier")
                .unwrap()
                .get("identifier")
                .unwrap(),
            "CVE-2023-1234"
        );
    }

    #[tokio::test]
    async fn cyclonedx_includes_analysis_for_active_and_suppressed() {
        let mut data = sample_report_data_one_finding();
        data.findings[0].cves[0].0.reachable = Some(true);
        let mut suppressed = sample_report_data_one_finding().findings;
        suppressed[0].cves[0].0.id = "CVE-SUPPRESSED".into();
        data.suppressed_findings = suppressed;
        data.fp_entries.insert(
            "CVE-SUPPRESSED".into(),
            vlz_db::FpEntry {
                comment: "fp".into(),
                timestamp_secs: 1,
                user: None,
                host: None,
                project_id: None,
                justification: Some(
                    "vulnerable_code_not_in_execute_path".into(),
                ),
                status: Some("not_affected".into()),
                detail: None,
                expires_at_secs: None,
                paths: Vec::new(),
            },
        );
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let vulns = parsed["vulnerabilities"].as_array().unwrap();
        assert_eq!(vulns.len(), 2);
        let active =
            vulns.iter().find(|v| v["id"] == "CVE-2023-1234").unwrap();
        assert_eq!(active["analysis"]["state"], "exploitable");
        let suppressed =
            vulns.iter().find(|v| v["id"] == "CVE-SUPPRESSED").unwrap();
        assert_eq!(suppressed["analysis"]["state"], "not_affected");
        assert_eq!(
            suppressed["analysis"]["justification"],
            "code_not_reachable"
        );
    }

    #[tokio::test]
    async fn cyclonedx_no_vex_omits_analysis() {
        let mut data = sample_report_data_one_finding();
        data.emit_vex = false;
        data.findings[0].cves[0].0.reachable = Some(true);
        let mut suppressed = sample_report_data_one_finding().findings;
        suppressed[0].cves[0].0.id = "CVE-SUPPRESSED".into();
        data.suppressed_findings = suppressed;
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let vulns = parsed["vulnerabilities"].as_array().unwrap();
        assert_eq!(vulns.len(), 1);
        assert_eq!(vulns[0]["id"], "CVE-2023-1234");
        assert!(vulns[0].get("analysis").is_none());
        assert!(
            vulns.iter().all(|v| v["id"] != "CVE-SUPPRESSED"),
            "suppressed FP CVEs must not appear without VEX analysis"
        );
    }

    #[tokio::test]
    async fn cyclonedx_with_spec_1_6_emits_1_6() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        CycloneDxReporter::with_spec(CYCLONEDX_SPEC_1_6)
            .expect("1.6 is an allowed spec")
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        assert_eq!(parsed.get("specVersion").unwrap(), CYCLONEDX_SPEC_1_6);
        let vulns = parsed["vulnerabilities"].as_array().unwrap();
        assert!(vulns[0].get("analysis").is_some());
    }

    #[tokio::test]
    async fn cyclonedx_ratings_severity_is_lowercase() {
        let data = sample_report_data_one_finding();
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        let severity =
            parsed["vulnerabilities"][0]["ratings"][0]["severity"].as_str();
        assert_eq!(severity, Some(CYCLONEDX_SEVERITY_HIGH));
    }

    #[test]
    fn parse_cyclonedx_spec_accepts_allowlist_and_rejects_others() {
        assert_eq!(
            parse_cyclonedx_spec(CYCLONEDX_SPEC_1_6).unwrap(),
            CYCLONEDX_SPEC_1_6
        );
        assert_eq!(parse_cyclonedx_spec(" 1.7 ").unwrap(), CYCLONEDX_SPEC_1_7);
        assert!(parse_cyclonedx_spec("1.7.2").is_err());
        assert!(parse_cyclonedx_spec("1.8").is_err());
        assert!(parse_cyclonedx_spec("").is_err());
        assert!(
            CycloneDxReporter::with_spec("1.7.2").is_err(),
            "with_spec uses the same allow-list"
        );
    }

    #[tokio::test]
    async fn openvex_reporter_emits_statements_and_requires_product() {
        let mut data = sample_report_data_one_finding();
        data.vex_config.product_id = Some("pkg:generic/app@1".into());
        data.findings[0].cves[0].0.reachable = None;
        let mut buf = Vec::new();
        OpenVexReporter::new()
            .render_to_writer(&data, &mut buf)
            .await
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(String::from_utf8(buf).unwrap().trim())
                .unwrap();
        assert_eq!(parsed["@context"], OPENVEX_CONTEXT);
        assert_eq!(parsed["author"], DEFAULT_VEX_AUTHOR_NAME);
        let stmts = parsed["statements"].as_array().unwrap();
        assert_eq!(stmts.len(), 1);
        assert_eq!(stmts[0]["status"], "under_investigation");
        assert_eq!(stmts[0]["vulnerability"]["name"], "CVE-2023-1234");

        let mut missing = sample_report_data_one_finding();
        missing.project_id = None;
        missing.vex_config.product_id = None;
        let err = OpenVexReporter::new()
            .render_to_writer(&missing, &mut Vec::new())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("product_id"));

        let mut blank = sample_report_data_one_finding();
        blank.project_id = Some("   ".into());
        blank.vex_config.product_id = Some("".into());
        let err = OpenVexReporter::new()
            .render_to_writer(&blank, &mut Vec::new())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("product_id"));
    }

    fn graph_pkg(name: &str, version: &str) -> Package {
        Package {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem: Some(CRATES_IO_ECOSYSTEM.to_string()),
            ..Default::default()
        }
    }

    fn sample_report_data_with_lock_graph() -> ReportData {
        let parent = graph_pkg("serde", "1.0.2");
        let child = graph_pkg("libc", "0.2.0");
        let unknown = graph_pkg("orphan", "9.9.9");
        let mut data = sample_report_data_empty();
        data.all_packages = Some(vec![parent.clone(), child.clone(), unknown]);
        data.project_id = Some("demo".to_string());
        data.resolved_graph
            .roots
            .push(vlz_manifest_parser::GraphRoot {
                package: parent.clone(),
                scope: vlz_manifest_parser::DependencyScope::Production,
            });
        data.resolved_graph
            .edges
            .push(vlz_manifest_parser::DependencyEdge {
                from: parent,
                to: child,
            });
        data
    }

    fn sample_report_data_with_roots_only() -> ReportData {
        let root = graph_pkg("serde", "1.0.2");
        let unknown = graph_pkg("transitive", "0.1.0");
        let mut data = sample_report_data_empty();
        data.all_packages = Some(vec![root.clone(), unknown]);
        data.project_id = Some("demo".to_string());
        data.resolved_graph
            .roots
            .push(vlz_manifest_parser::GraphRoot {
                package: root,
                scope: vlz_manifest_parser::DependencyScope::Development,
            });
        data
    }

    async fn render_cyclonedx(data: &ReportData) -> serde_json::Value {
        let mut buf = Vec::new();
        CycloneDxReporter::new()
            .render_to_writer(data, &mut buf)
            .await
            .unwrap();
        serde_json::from_str(String::from_utf8(buf).unwrap().trim()).unwrap()
    }

    async fn render_spdx(data: &ReportData) -> serde_json::Value {
        let mut buf = Vec::new();
        SpdxReporter::new()
            .render_to_writer(data, &mut buf)
            .await
            .unwrap();
        serde_json::from_str(String::from_utf8(buf).unwrap().trim()).unwrap()
    }

    #[tokio::test]
    async fn cyclonedx_emits_subject_and_root_depends_on_without_lock_edges() {
        let parsed =
            render_cyclonedx(&sample_report_data_with_roots_only()).await;
        let subject = &parsed["metadata"]["component"];
        assert_eq!(subject["bom-ref"], "vlz:subject");
        assert_eq!(subject["name"], "demo");
        assert!(subject.get("purl").is_none());
        let deps = parsed["dependencies"].as_array().expect("dependencies");
        let subject_dep = deps
            .iter()
            .find(|d| d["ref"] == "vlz:subject")
            .expect("subject dependency");
        let depends = subject_dep["dependsOn"].as_array().unwrap();
        assert!(depends.iter().any(|r| r == "pkg:cargo/serde@1.0.2"));
        let serde_dep = deps
            .iter()
            .find(|d| d["ref"] == "pkg:cargo/serde@1.0.2")
            .expect("root leaf");
        assert_eq!(serde_dep["dependsOn"].as_array().unwrap().len(), 0);
        assert!(
            deps.iter()
                .all(|d| d["ref"] != "pkg:cargo/transitive@0.1.0"),
            "unknown graph membership must omit dependencies entries: {deps:?}"
        );
    }

    #[tokio::test]
    async fn cyclonedx_emits_library_edges_and_scope() {
        let parsed =
            render_cyclonedx(&sample_report_data_with_lock_graph()).await;
        let deps = parsed["dependencies"].as_array().expect("dependencies");
        let serde_dep = deps
            .iter()
            .find(|d| d["ref"] == "pkg:cargo/serde@1.0.2")
            .expect("parent");
        assert!(
            serde_dep["dependsOn"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "pkg:cargo/libc@0.2.0")
        );
        let libc_dep = deps
            .iter()
            .find(|d| d["ref"] == "pkg:cargo/libc@0.2.0")
            .expect("leaf");
        assert_eq!(libc_dep["dependsOn"].as_array().unwrap().len(), 0);
        assert!(
            deps.iter().all(|d| d["ref"] != "pkg:cargo/orphan@9.9.9"),
            "mixed graph must omit unknown packages: {deps:?}"
        );
        let serde = parsed["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "serde")
            .unwrap();
        let props = serde["properties"].as_array().expect("scope property");
        assert!(props.iter().any(|p| {
            p["name"] == "vlz:scope" && p["value"] == "production"
        }));
        let orphan = parsed["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "orphan")
            .unwrap();
        assert!(orphan.get("properties").is_none());
        let refs: Vec<&str> =
            deps.iter().filter_map(|d| d["ref"].as_str()).collect();
        let mut sorted = refs.clone();
        sorted.sort();
        assert_eq!(refs, sorted);
    }

    #[tokio::test]
    async fn cyclonedx_omits_graph_when_no_roots_or_edges() {
        let mut data = sample_report_data_empty();
        data.all_packages = Some(vec![graph_pkg("solo", "1.0.0")]);
        let parsed = render_cyclonedx(&data).await;
        assert!(parsed.get("dependencies").is_none());
        assert!(parsed["metadata"].get("component").is_none());
    }

    #[tokio::test]
    async fn spdx_emits_describes_depends_on_and_scope_comment() {
        let parsed = render_spdx(&sample_report_data_with_lock_graph()).await;
        assert_eq!(parsed["rootElement"], "urn:spdx.dev:pkg-vlz-subject");
        let rels = parsed["relationship"].as_array().unwrap();
        assert!(rels.iter().any(|r| {
            r["relationshipType"] == "describes"
                && r["from"] == parsed["spdxId"]
        }));
        assert!(rels.iter().any(|r| {
            r["relationshipType"] == "dependsOn"
                && r["from"] == "urn:spdx.dev:pkg-vlz-subject"
        }));
        assert!(rels.iter().any(|r| {
            r["relationshipType"] == "dependsOn"
                && r["from"].as_str().is_some_and(|s| s.contains("serde"))
        }));
        let elements = parsed["element"].as_array().unwrap();
        let serde = elements
            .iter()
            .find(|e| e["name"] == "serde")
            .expect("serde package");
        assert_eq!(serde["comment"], "vlz:scope=production");
        let subject = elements
            .iter()
            .find(|e| e["spdxId"] == "urn:spdx.dev:pkg-vlz-subject")
            .expect("subject");
        assert!(subject.get("packageUrl").is_none());
    }

    #[tokio::test]
    async fn cyclonedx_omits_parent_when_child_missing_from_inventory() {
        let parent = graph_pkg("serde", "1.0.2");
        let missing = graph_pkg("libc", "0.2.0");
        let mut data = sample_report_data_empty();
        data.all_packages = Some(vec![parent.clone()]);
        data.project_id = Some("demo".to_string());
        data.resolved_graph
            .roots
            .push(vlz_manifest_parser::GraphRoot {
                package: parent.clone(),
                scope: vlz_manifest_parser::DependencyScope::Production,
            });
        data.resolved_graph
            .edges
            .push(vlz_manifest_parser::DependencyEdge {
                from: parent,
                to: missing,
            });
        let parsed = render_cyclonedx(&data).await;
        let deps = parsed["dependencies"].as_array().expect("dependencies");
        assert!(
            deps.iter().all(|d| d["ref"] != "pkg:cargo/serde@1.0.2"),
            "incomplete parent must stay out of dependencies: {deps:?}"
        );
        let subject = deps
            .iter()
            .find(|d| d["ref"] == "vlz:subject")
            .expect("subject");
        assert!(
            subject["dependsOn"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "pkg:cargo/serde@1.0.2")
        );
    }

    #[test]
    fn sbom_subject_name_falls_back_to_root_basename_or_scan() {
        let mut data = sample_report_data_empty();
        data.project_id = Some("   ".to_string());
        data.root_path = Some(std::path::PathBuf::from("/tmp/demo-app"));
        assert_eq!(crate::sbom_graph::sbom_subject_name(&data), "demo-app");
        data.root_path = None;
        assert_eq!(crate::sbom_graph::sbom_subject_name(&data), "scan");
    }

    #[test]
    fn sbom_graph_skips_ambiguous_self_and_missing_endpoints() {
        let serde = graph_pkg("serde", "1.0.2");
        let libc = graph_pkg("libc", "0.2.0");
        let missing = graph_pkg("ghost", "0.0.1");
        let packages = [&serde, &serde, &libc];
        let mut data = sample_report_data_empty();
        data.project_id = Some("demo".to_string());
        data.resolved_graph
            .roots
            .push(vlz_manifest_parser::GraphRoot {
                package: missing.clone(),
                scope: vlz_manifest_parser::DependencyScope::Production,
            });
        data.resolved_graph
            .roots
            .push(vlz_manifest_parser::GraphRoot {
                package: libc.clone(),
                scope: vlz_manifest_parser::DependencyScope::Unknown,
            });
        data.resolved_graph
            .edges
            .push(vlz_manifest_parser::DependencyEdge {
                from: serde.clone(),
                to: serde.clone(),
            });
        data.resolved_graph
            .edges
            .push(vlz_manifest_parser::DependencyEdge {
                from: missing,
                to: libc.clone(),
            });
        data.resolved_graph
            .edges
            .push(vlz_manifest_parser::DependencyEdge {
                from: libc.clone(),
                to: libc.clone(),
            });
        let emit = crate::sbom_graph::build_sbom_graph_emit(&data, &packages);
        assert!(emit.emit);
        assert!(
            emit.library_depends_on
                .get("pkg:cargo/libc@0.2.0")
                .is_some_and(|deps| deps.is_empty()),
            "self-edge parent stays a known leaf: {:?}",
            emit.library_depends_on
        );
        assert!(
            !emit
                .library_depends_on
                .contains_key("pkg:cargo/serde@1.0.2"),
            "ambiguous inventory refs must not emit: {:?}",
            emit.library_depends_on
        );

        let mut empty = sample_report_data_empty();
        empty
            .resolved_graph
            .roots
            .push(vlz_manifest_parser::GraphRoot {
                package: graph_pkg("gone", "1.0.0"),
                scope: vlz_manifest_parser::DependencyScope::Production,
            });
        let skipped = crate::sbom_graph::build_sbom_graph_emit(
            &empty,
            &[&graph_pkg("solo", "1.0.0")],
        );
        assert!(!skipped.emit);
    }
}
