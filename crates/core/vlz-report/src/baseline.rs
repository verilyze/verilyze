// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Baseline gate (FR-050): compare scan findings with a prior JSON report.

use std::collections::{HashMap, HashSet};

use vlz_db::{CveRecord, Package};

/// JSON / SARIF value for a CVE absent from the baseline report (FR-050).
pub const BASELINE_STATE_NEW: &str = "new";
/// JSON / SARIF value for a CVE already present in the baseline report (FR-050).
pub const BASELINE_STATE_KNOWN: &str = "known";
/// Plain-output marker prefix appended to the CVE id (FR-050).
pub const BASELINE_PLAIN_MARKER_PREFIX: &str = " BASELINE=";

/// Whether a finding is new relative to the baseline report (FR-050).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselineState {
    New,
    Known,
}

impl BaselineState {
    /// Stable label for JSON, SARIF and plain output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => BASELINE_STATE_NEW,
            Self::Known => BASELINE_STATE_KNOWN,
        }
    }
}

#[derive(serde::Deserialize)]
struct BaselineReport {
    findings: Vec<BaselineFinding>,
}

#[derive(serde::Deserialize)]
struct BaselineFinding {
    package: BaselinePackage,
    #[serde(default)]
    cves: Vec<BaselineCve>,
}

#[derive(serde::Deserialize)]
struct BaselinePackage {
    name: String,
    #[serde(default)]
    ecosystem: Option<String>,
}

#[derive(serde::Deserialize)]
struct BaselineCve {
    id: String,
    #[serde(default, rename = "match")]
    match_explain: Option<BaselineMatch>,
}

#[derive(serde::Deserialize)]
struct BaselineMatch {
    #[serde(default)]
    aliases_collapsed: Vec<String>,
}

fn package_key(package: &Package) -> (Option<String>, String) {
    (package.ecosystem.clone(), package.name.clone())
}

/// Baseline report could not be used (fails closed; FR-050).
#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    #[error("baseline is not valid report JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error(
        "baseline $schema is {found:?}; expected a vlz report ({expected})"
    )]
    Schema {
        found: Option<String>,
        expected: &'static str,
    },
}

/// Advisory identities per (ecosystem, package name) from a baseline report.
#[derive(Debug, Clone, Default)]
pub struct BaselineIndex {
    advisories: HashMap<(Option<String>, String), HashSet<String>>,
}

impl BaselineIndex {
    /// Parse a `vlz scan --format json` report (FR-050).
    pub fn from_report_json(bytes: &[u8]) -> Result<Self, BaselineError> {
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        let schema = value.get("$schema").and_then(|s| s.as_str());
        if schema != Some(crate::REPORT_JSON_SCHEMA_ID) {
            return Err(BaselineError::Schema {
                found: schema.map(str::to_string),
                expected: crate::REPORT_JSON_SCHEMA_ID,
            });
        }
        let report: BaselineReport = serde_json::from_value(value)?;
        let mut advisories: HashMap<_, HashSet<String>> = HashMap::new();
        for finding in report.findings {
            let ids = advisories
                .entry((finding.package.ecosystem, finding.package.name))
                .or_default();
            for cve in finding.cves {
                ids.insert(vlz_db::normalize_vuln_id(&cve.id));
                for alias in cve
                    .match_explain
                    .map(|m| m.aliases_collapsed)
                    .unwrap_or_default()
                {
                    ids.insert(vlz_db::normalize_vuln_id(&alias));
                }
            }
        }
        Ok(Self { advisories })
    }

    /// True when `package` (ecosystem + name; version ignored) has a baseline
    /// advisory matching any of `identity_ids` (alias-aware, normalized).
    pub fn is_known<'a>(
        &self,
        package: &Package,
        identity_ids: impl IntoIterator<Item = &'a str>,
    ) -> bool {
        let Some(ids) = self.advisories.get(&package_key(package)) else {
            return false;
        };
        identity_ids
            .into_iter()
            .any(|id| ids.contains(&vlz_db::normalize_vuln_id(id)))
    }
}

/// Per-scan baseline state: the (package, CVE id) pairs found in the baseline.
#[derive(Debug, Clone, Default)]
pub struct BaselineMarks {
    known: HashSet<(Package, String)>,
}

impl BaselineMarks {
    /// Mark each CVE in `findings` known or new against `index`. Identity ids
    /// are the record id, its `match.aliases_collapsed`, and raw-blob aliases.
    pub fn from_findings(
        index: &BaselineIndex,
        findings: &[(Package, Vec<CveRecord>)],
        raw_vulns_by_package: &HashMap<Package, Vec<serde_json::Value>>,
    ) -> Self {
        let mut known = HashSet::new();
        for (package, cves) in findings {
            let raw = raw_vulns_by_package
                .get(package)
                .map(Vec::as_slice)
                .unwrap_or_default();
            for cve in cves {
                let mut ids = vlz_db::record_identity_ids(&cve.id, raw);
                if let Some(explain) = &cve.match_explain {
                    ids.extend(explain.aliases_collapsed.iter().cloned());
                }
                if index.is_known(package, ids.iter().map(String::as_str)) {
                    known.insert((package.clone(), cve.id.clone()));
                }
            }
        }
        Self { known }
    }

    /// Baseline state for one CVE of `package`.
    pub fn state_for(
        &self,
        package: &Package,
        cve: &CveRecord,
    ) -> BaselineState {
        if self.known.contains(&(package.clone(), cve.id.clone())) {
            BaselineState::Known
        } else {
            BaselineState::New
        }
    }

    /// Number of (package, CVE) pairs marked known.
    pub fn known_count(&self) -> usize {
        self.known.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::REPORT_JSON_SCHEMA_ID;
    use vlz_db::MatchExplain;

    fn pkg(name: &str, version: &str, ecosystem: &str) -> Package {
        Package {
            name: name.to_string(),
            version: version.to_string(),
            ecosystem: Some(ecosystem.to_string()),
            ..Default::default()
        }
    }

    fn cve(id: &str, aliases: &[&str]) -> CveRecord {
        CveRecord {
            id: id.to_string(),
            cvss_score: Some(7.5),
            cvss_version: None,
            description: String::new(),
            reachable: None,
            advisory_symbols: vec![],
            evidence: vec![],
            symbol_usage: None,
            affected_ranges: vec![],
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: if aliases.is_empty() {
                None
            } else {
                Some(MatchExplain {
                    aliases_collapsed: aliases
                        .iter()
                        .map(|a| a.to_string())
                        .collect(),
                    ..Default::default()
                })
            },
        }
    }

    fn report(findings: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "$schema": REPORT_JSON_SCHEMA_ID,
            "manifest_coverage": [],
            "findings": findings,
        }))
        .unwrap()
    }

    fn one_finding_report() -> Vec<u8> {
        report(serde_json::json!([{
            "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPI"},
            "manifest_paths": ["requirements.txt"],
            "upgrade_plan": {},
            "cves": [{
                "id": "CVE-2024-0001",
                "match": {"aliases_collapsed": ["GHSA-aaaa-bbbb-cccc"]}
            }]
        }]))
    }

    #[test]
    fn state_labels_use_constants() {
        assert_eq!(BaselineState::New.as_str(), BASELINE_STATE_NEW);
        assert_eq!(BaselineState::Known.as_str(), BASELINE_STATE_KNOWN);
    }

    #[test]
    fn exact_id_is_known() {
        let index =
            BaselineIndex::from_report_json(&one_finding_report()).unwrap();
        assert!(
            index.is_known(
                &pkg("requests", "2.0.0", "PyPI"),
                ["CVE-2024-0001"]
            )
        );
    }

    #[test]
    fn id_comparison_is_normalized() {
        let index =
            BaselineIndex::from_report_json(&one_finding_report()).unwrap();
        assert!(
            index.is_known(
                &pkg("requests", "2.0.0", "PyPI"),
                ["cve-2024-0001"]
            )
        );
    }

    #[test]
    fn baseline_alias_matches_current_id() {
        let index =
            BaselineIndex::from_report_json(&one_finding_report()).unwrap();
        assert!(index.is_known(
            &pkg("requests", "2.0.0", "PyPI"),
            ["GHSA-aaaa-bbbb-cccc"]
        ));
    }

    #[test]
    fn version_bump_is_still_known() {
        let index =
            BaselineIndex::from_report_json(&one_finding_report()).unwrap();
        assert!(
            index.is_known(
                &pkg("requests", "2.31.0", "PyPI"),
                ["CVE-2024-0001"]
            )
        );
    }

    #[test]
    fn other_package_or_ecosystem_is_new() {
        let index =
            BaselineIndex::from_report_json(&one_finding_report()).unwrap();
        assert!(
            !index
                .is_known(&pkg("urllib3", "2.0.0", "PyPI"), ["CVE-2024-0001"])
        );
        assert!(
            !index
                .is_known(&pkg("requests", "2.0.0", "npm"), ["CVE-2024-0001"])
        );
    }

    #[test]
    fn other_advisory_is_new() {
        let index =
            BaselineIndex::from_report_json(&one_finding_report()).unwrap();
        assert!(
            !index.is_known(
                &pkg("requests", "2.0.0", "PyPI"),
                ["CVE-2024-9999"]
            )
        );
    }

    #[test]
    fn baseline_without_match_field_parses() {
        let bytes = report(serde_json::json!([{
            "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPI"},
            "cves": [{"id": "CVE-2024-0001"}]
        }]));
        let index = BaselineIndex::from_report_json(&bytes).unwrap();
        assert!(index.is_known(
            &pkg("requests", "1.0.0", "PyPI"),
            ["GHSA-zzzz", "CVE-2024-0001"]
        ));
    }

    #[test]
    fn empty_findings_know_nothing() {
        let index =
            BaselineIndex::from_report_json(&report(serde_json::json!([])))
                .unwrap();
        assert!(
            !index.is_known(
                &pkg("requests", "2.0.0", "PyPI"),
                ["CVE-2024-0001"]
            )
        );
    }

    #[test]
    fn wrong_schema_is_rejected() {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "$schema": "https://example.com/other.json",
            "findings": [],
        }))
        .unwrap();
        assert!(matches!(
            BaselineIndex::from_report_json(&bytes),
            Err(BaselineError::Schema { .. })
        ));
    }

    #[test]
    fn missing_schema_is_rejected() {
        let bytes =
            serde_json::to_vec(&serde_json::json!({"findings": []})).unwrap();
        assert!(matches!(
            BaselineIndex::from_report_json(&bytes),
            Err(BaselineError::Schema { found: None, .. })
        ));
    }

    #[test]
    fn malformed_json_is_rejected() {
        assert!(matches!(
            BaselineIndex::from_report_json(b"{not json"),
            Err(BaselineError::Json(_))
        ));
    }

    #[test]
    fn missing_findings_is_rejected() {
        let bytes = serde_json::to_vec(
            &serde_json::json!({"$schema": REPORT_JSON_SCHEMA_ID}),
        )
        .unwrap();
        assert!(matches!(
            BaselineIndex::from_report_json(&bytes),
            Err(BaselineError::Json(_))
        ));
    }

    #[test]
    fn marks_known_and_new_cves() {
        let index =
            BaselineIndex::from_report_json(&one_finding_report()).unwrap();
        let requests = pkg("requests", "2.31.0", "PyPI");
        let known = cve("CVE-2024-0001", &[]);
        let fresh = cve("CVE-2024-0002", &[]);
        let findings =
            vec![(requests.clone(), vec![known.clone(), fresh.clone()])];
        let marks =
            BaselineMarks::from_findings(&index, &findings, &HashMap::new());
        assert_eq!(marks.state_for(&requests, &known), BaselineState::Known);
        assert_eq!(marks.state_for(&requests, &fresh), BaselineState::New);
        assert_eq!(marks.known_count(), 1);
    }

    #[test]
    fn marks_use_current_match_aliases() {
        let index = BaselineIndex::from_report_json(&report(
            serde_json::json!([{
                "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPI"},
                "cves": [{"id": "GHSA-aaaa-bbbb-cccc"}]
            }]),
        ))
        .unwrap();
        let requests = pkg("requests", "2.0.0", "PyPI");
        let record = cve("CVE-2024-0001", &["GHSA-aaaa-bbbb-cccc"]);
        let findings = vec![(requests.clone(), vec![record.clone()])];
        let marks =
            BaselineMarks::from_findings(&index, &findings, &HashMap::new());
        assert_eq!(marks.state_for(&requests, &record), BaselineState::Known);
    }

    #[test]
    fn marks_use_raw_blob_aliases() {
        let index = BaselineIndex::from_report_json(&report(
            serde_json::json!([{
                "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPI"},
                "cves": [{"id": "GHSA-aaaa-bbbb-cccc"}]
            }]),
        ))
        .unwrap();
        let requests = pkg("requests", "2.0.0", "PyPI");
        let record = cve("CVE-2024-0001", &[]);
        let findings = vec![(requests.clone(), vec![record.clone()])];
        let raw = HashMap::from([(
            requests.clone(),
            vec![serde_json::json!({
                "id": "GHSA-aaaa-bbbb-cccc",
                "aliases": ["CVE-2024-0001"]
            })],
        )]);
        let marks = BaselineMarks::from_findings(&index, &findings, &raw);
        assert_eq!(marks.state_for(&requests, &record), BaselineState::Known);
    }
}
