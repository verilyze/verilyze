// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

#![deny(unsafe_code)]

mod cache_entry;
mod corpus_import;
mod file_ignore;
mod match_explain;
mod purl;
mod seal;

pub use cache_entry::{
    PurgeEntry, StoredEntry, entry_is_expired, new_stored_entry,
    normalize_stored_entry, pkg_cache_key, unix_now_secs,
};
pub use corpus_import::{
    CORPUS_SCHEMA_VERSION, COSIGN_BIN_NAME, COSIGN_BUNDLE_SUFFIX,
    CorpusDocument, CorpusEntry, CorpusImportError, ImportableEntry,
    cosign_available, hex_encode, importable_entries, parse_corpus_json,
    parse_pkg_cache_key, sha256_hex, sibling_cosign_bundle,
    verify_cosign_blob, verify_sha256,
};
pub use file_ignore::{
    DEFAULT_IGNORE_FILE_NAME, FileIgnoreDb, FpEntry, FpMarkFields, FpMarkMeta,
    IGNORE_FILE_SCHEMA_VERSION, LEGACY_IGNORE_REDB_FILE_NAME,
    fp_entry_applies_to_paths, fp_entry_applies_to_paths_under_root,
    fp_entry_is_active, legacy_redb_path_for_json,
};
pub use match_explain::{
    MatchExplain, MatchQuery, WINNER_REASON_AFFECTED_RANGES,
    WINNER_REASON_CVSS_VERSION, WINNER_REASON_PROVIDER_ORDER,
    WINNER_REASON_SOLE, match_query_for,
};
pub use purl::{
    ecosystem_for_purl_type, package_from_purl, purl_for_package,
    purl_type_for_ecosystem,
};
pub use seal::{
    EntrySealer, INTEGRITY_DISABLED_MESSAGE, INTEGRITY_LABEL_DISABLED,
    INTEGRITY_LABEL_NOT_PERSISTED, INTEGRITY_LABEL_UNCHECKED, SEAL_TABLE_NAME,
    seal_message,
};

use async_trait::async_trait;

/// OSV / package ecosystem for PyPI (Python).
pub const PYPI_ECOSYSTEM: &str = "PyPI";

/// OSV / package ecosystem for crates.io (Rust).
pub const CRATES_IO_ECOSYSTEM: &str = "crates.io";

/// OSV / package ecosystem for Go modules.
pub const GO_ECOSYSTEM: &str = "Go";

/// OSV / package ecosystem for npm (JavaScript / TypeScript).
pub const NPM_ECOSYSTEM: &str = "npm";

/// OSV / package ecosystem for Maven (Java / Kotlin JVM libraries).
pub const MAVEN_ECOSYSTEM: &str = "Maven";

/// OSV / package ecosystem for RubyGems (Ruby).
pub const RUBYGEMS_ECOSYSTEM: &str = "RubyGems";

/// OSV / package ecosystem for Packagist (PHP / Composer).
pub const PACKAGIST_ECOSYSTEM: &str = "Packagist";

/// OSV / package ecosystem for NuGet (.NET).
pub const NUGET_ECOSYSTEM: &str = "NuGet";

/// OSV / package ecosystem for Pub (Dart / Flutter).
pub const PUB_ECOSYSTEM: &str = "Pub";

/// PURL type for Pub packages (`pkg:pub/<name>@<version>`).
pub const PUB_PURL_TYPE: &str = "pub";

/// Dart / Flutter manifest basename (FR-005).
pub const PUBSPEC_MANIFEST_FILE_NAME: &str = "pubspec.yaml";

/// Dart / Flutter lock basename (Appendix A).
pub const PUBSPEC_LOCK_FILE_NAME: &str = "pubspec.lock";

/// Scanned package identity for CVE lookup and reporting.
///
/// Equality and hashing intentionally ignore optional PURL qualifiers and
/// subpath (W3-3) so CVE cache keys and finding maps stay name@version based.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct Package {
    pub name: String,
    pub version: String,

    /// Ecosystem for CVE lookup (e.g. "PyPI", "crates.io"). When None, providers default to PyPI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// PURL qualifiers preserved from SBOM consume (W3-3). Not used in OSV queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl_qualifiers: Option<std::collections::BTreeMap<String, String>>,
    /// PURL subpath preserved from SBOM consume (W3-3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl_subpath: Option<String>,
}

impl PartialEq for Package {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.version == other.version
            && self.ecosystem == other.ecosystem
    }
}

impl Eq for Package {}

impl std::hash::Hash for Package {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.version.hash(state);
        self.ecosystem.hash(state);
    }
}

/// True when `s` looks like a CVE ID (`CVE-YYYY-NNNN`, case-insensitive).
pub fn is_cve_id(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    let rest = match upper.strip_prefix("CVE-") {
        Some(rest) => rest,
        None => return false,
    };
    let mut parts = rest.splitn(2, '-');
    let year = parts.next().unwrap_or("");
    let num = parts.next().unwrap_or("");
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// True when `s` looks like an OSV malicious-package ID (`MAL-YYYY-NNNN`).
///
/// OpenSSF Malicious Packages records use this prefix in OSV.dev (FR-011).
pub fn is_mal_id(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    let rest = match upper.strip_prefix("MAL-") {
        Some(rest) => rest,
        None => return false,
    };
    let mut parts = rest.splitn(2, '-');
    let year = parts.next().unwrap_or("");
    let num = parts.next().unwrap_or("");
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// Finding class for report consumers (OSV CVE/GHSA vs `MAL-*`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingClass {
    /// Ordinary vulnerability advisory (CVE, GHSA, etc.).
    #[default]
    Vulnerability,
    /// OpenSSF / OSV malicious-package record (`MAL-*`).
    Malicious,
}

impl FindingClass {
    /// Stable snake_case label for JSON/SARIF.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vulnerability => "vulnerability",
            Self::Malicious => "malicious",
        }
    }
}

/// Derive [`FindingClass`] from a vulnerability record id.
pub fn finding_class_for_id(id: &str) -> FindingClass {
    if is_mal_id(id) {
        FindingClass::Malicious
    } else {
        FindingClass::Vulnerability
    }
}

/// Canonical form for merge keys and ranking: uppercase CVE IDs, else as-is.
pub fn normalize_vuln_id(s: &str) -> String {
    if is_cve_id(s) || is_mal_id(s) {
        s.to_ascii_uppercase()
    } else {
        s.to_string()
    }
}

/// Scalar JSON keys that carry a vulnerability identity.
///
/// OSV/NVD use `id` (NVD also `cveId`); GitHub uses `ghsa_id`/`cve_id`;
/// Sonatype uses `id` and/or `cve`. OSV `related` is intentionally absent.
pub const RAW_IDENTITY_SCALAR_KEYS: &[&str] =
    &["id", "ghsa_id", "cve_id", "cve", "cveId"];

/// Identity strings from a raw provider blob (CVE-normalized matching later).
pub fn raw_identity_ids(raw: &serde_json::Value) -> Vec<&str> {
    let mut out = Vec::new();
    for key in RAW_IDENTITY_SCALAR_KEYS {
        if let Some(s) = raw.get(*key).and_then(|v| v.as_str())
            && !s.is_empty()
        {
            out.push(s);
        }
    }
    if let Some(aliases) = raw.get("aliases").and_then(|v| v.as_array()) {
        for alias in aliases {
            if let Some(s) = alias.as_str()
                && !s.is_empty()
            {
                out.push(s);
            }
        }
    }
    out
}

/// True when a raw identity field matches `record_id` (CVE-normalized).
pub fn raw_matches_record_id(
    raw: &serde_json::Value,
    record_id: &str,
) -> bool {
    let want = normalize_vuln_id(record_id);
    raw_identity_ids(raw)
        .into_iter()
        .any(|id| normalize_vuln_id(id) == want)
}

/// Identity strings for FP/VEX lookup: merged `record_id` plus matching raw fields.
pub fn record_identity_ids(
    record_id: &str,
    raw_vulns: &[serde_json::Value],
) -> Vec<String> {
    let mut out = vec![record_id.to_string()];
    for raw in raw_vulns {
        if raw_matches_record_id(raw, record_id) {
            for id in raw_identity_ids(raw) {
                out.push(id.to_string());
            }
        }
    }
    out
}

/// True when any identity for `record_id` matches a marked FP key (CVE-normalized).
pub fn record_is_fp_marked(
    record_id: &str,
    raw_vulns: &[serde_json::Value],
    marked_ids: &std::collections::HashSet<String>,
) -> bool {
    if marked_ids.is_empty() {
        return false;
    }
    for id in record_identity_ids(record_id, raw_vulns) {
        if marked_ids.contains(&id) {
            return true;
        }
        let norm = normalize_vuln_id(&id);
        for key in marked_ids {
            if normalize_vuln_id(key) == norm {
                return true;
            }
        }
    }
    false
}

/// FP entry for `record_id`, including marks stored under pre-merge alias keys.
pub fn matching_fp_entry(
    record_id: &str,
    raw_vulns: &[serde_json::Value],
    fp_entries: &std::collections::HashMap<String, FpEntry>,
) -> Option<FpEntry> {
    for id in record_identity_ids(record_id, raw_vulns) {
        if let Some(entry) = fp_entries.get(&id) {
            return Some(entry.clone());
        }
        let norm = normalize_vuln_id(&id);
        for (key, entry) in fp_entries {
            if normalize_vuln_id(key) == norm {
                return Some(entry.clone());
            }
        }
    }
    None
}

/// CVSS version used for the primary score (FR-034).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum CvssVersion {
    V2,
    V3,
    V4,
}

/// Severity label for display in reports (FR-013). Derived from primary CVSS score + configurable thresholds.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

impl Severity {
    /// Display label for reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Unknown => "UNKNOWN",
        }
    }
}

/// First-party source line referencing an advisory symbol (FR-032 evidence).
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
pub struct CveEvidenceLocation {
    pub path: String,
    pub start_line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    pub symbol: String,
}

/// Manifest or lockfile origin of a dependency declaration (FR-036a Tier 1).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum DeclarationKind {
    Manifest,
    Lockfile,
}

/// Line-level location where a dependency is declared (FR-036a).
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct PackageDeclarationLocation {
    pub path: String,
    pub start_line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    pub kind: DeclarationKind,
}

/// Cap declaration SARIF locations per result (aligned with evidence cap).
pub const MAX_DECLARATIONS_PER_FINDING: usize = 10;

impl PackageDeclarationLocation {
    /// Build a declaration location; returns None when invariants fail.
    pub fn new(
        path: impl Into<String>,
        start_line: u32,
        end_line: Option<u32>,
        kind: DeclarationKind,
    ) -> Option<Self> {
        let path = path.into();
        if path.is_empty() || start_line == 0 {
            return None;
        }
        if let Some(end) = end_line
            && end < start_line
        {
            return None;
        }
        Some(Self {
            path,
            start_line,
            end_line,
            kind,
        })
    }
}

/// Dedupe key for declaration locations.
pub fn declaration_dedupe_key(
    loc: &PackageDeclarationLocation,
) -> (DeclarationKind, String, u32, Option<u32>) {
    (loc.kind, loc.path.clone(), loc.start_line, loc.end_line)
}

/// Sort declarations: manifest before lockfile, then path, then line.
pub fn sort_declarations(declarations: &mut [PackageDeclarationLocation]) {
    declarations.sort_by(|a, b| {
        let kind_ord = match (a.kind, b.kind) {
            (DeclarationKind::Manifest, DeclarationKind::Lockfile) => {
                std::cmp::Ordering::Less
            }
            (DeclarationKind::Lockfile, DeclarationKind::Manifest) => {
                std::cmp::Ordering::Greater
            }
            _ => std::cmp::Ordering::Equal,
        };
        kind_ord
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.end_line.cmp(&b.end_line))
    });
}

/// Dedupe and sort declaration locations in place.
pub fn dedupe_sort_declarations(
    declarations: &mut Vec<PackageDeclarationLocation>,
) {
    let mut seen = std::collections::HashSet::new();
    declarations.retain(|loc| seen.insert(declaration_dedupe_key(loc)));
    sort_declarations(declarations);
}

/// OSV advisory range type string for ECOSYSTEM ranges (FR-039, NFR-024).
pub const RANGE_TYPE_ECOSYSTEM: &str = "ECOSYSTEM";
/// OSV advisory range type string for SEMVER ranges (FR-039, NFR-024).
pub const RANGE_TYPE_SEMVER: &str = "SEMVER";
/// OSV advisory range type string for GIT ranges (FR-039, NFR-024).
pub const RANGE_TYPE_GIT: &str = "GIT";

/// OSV `affected[].ranges[].type` values we decode (FR-039).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AffectedRangeType {
    Ecosystem,
    Semver,
    Git,
}

impl AffectedRangeType {
    /// Stable wire/schema string (NFR-024).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ecosystem => RANGE_TYPE_ECOSYSTEM,
            Self::Semver => RANGE_TYPE_SEMVER,
            Self::Git => RANGE_TYPE_GIT,
        }
    }

    /// Parse an OSV range type string; unknown types return None.
    pub fn from_osv(s: &str) -> Option<Self> {
        match s {
            RANGE_TYPE_ECOSYSTEM => Some(Self::Ecosystem),
            RANGE_TYPE_SEMVER => Some(Self::Semver),
            RANGE_TYPE_GIT => Some(Self::Git),
            _ => None,
        }
    }
}

/// One OSV range event (`introduced` / `fixed` / `last_affected` / `limit`).
#[derive(
    Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize,
)]
pub struct AffectedEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
}

/// One advisory version range from a provider (FR-039).
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
pub struct AffectedRange {
    #[serde(rename = "type")]
    pub range_type: AffectedRangeType,
    pub events: Vec<AffectedEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CveRecord {
    pub id: String,
    /// Primary CVSS score (latest version available; FR-034).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f32>,
    /// CVSS version used for cvss_score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_version: Option<CvssVersion>,
    pub description: String,
    /// Reachability flag (FR-032). None means unknown; omit on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachable: Option<bool>,
    /// OSV advisory symbol hints when present (Tier C, best-available).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_symbols: Vec<String>,
    /// First-party source lines referencing advisory symbols (provider-gated).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<CveEvidenceLocation>,
    /// Symbol usage in first-party source: `used`, `not_found`, or `unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_usage: Option<String>,
    /// Provider advisory version ranges for this CVE (FR-039).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_ranges: Vec<AffectedRange>,
    /// CISA KEV listed flag (FR-048). None means unknown or not looked up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_kev: Option<bool>,
    /// FIRST EPSS score 0.0-1.0 (FR-048). None means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f32>,
    /// FIRST EPSS percentile 0.0-1.0 (FR-048). None means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f32>,
    /// Matching transparency / explain payload (roadmap W3-1).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "match"
    )]
    pub match_explain: Option<MatchExplain>,
}

#[derive(Debug, Default)]
pub struct DatabaseStats {
    pub cached_entries: usize,
    pub hits: usize,
    pub misses: usize,
    /// TTL in seconds used by this backend (if reported).
    pub cache_ttl_secs: Option<u64>,
}

/// Errors that can bubble up from any backend implementation.
#[derive(thiserror::Error, Debug)]
pub enum DatabaseError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    /// Storage/backend error with source preserved for verbose mode (NFR-018).
    #[error("Storage error: {message}")]
    Storage {
        message: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("{0}")]
    Other(String),

    /// Cache content does not match its seals (SEC-004 / SEC-005).
    #[error("{0}")]
    IntegrityViolation(String),
}

impl DatabaseError {
    /// Wrap an error while preserving its source chain (NFR-018).
    pub fn wrap<E: std::error::Error + Send + Sync + 'static>(e: E) -> Self {
        let message = e.to_string();
        DatabaseError::Storage {
            message,
            source: Box::new(e),
        }
    }
}

/// Trait for false-positive (ignore) database backends (FR-015).
/// Any backend (RedB, SQLite, etc.) must implement this contract so that
/// project_id-scoped filtering works consistently across implementations.
pub trait IgnoreDb: Send + Sync {
    /// Mark a CVE as false positive (no VEX triage metadata).
    fn mark(
        &self,
        cve_id: &str,
        comment: &str,
        project_id: Option<&str>,
    ) -> Result<(), DatabaseError> {
        self.mark_with_details(
            cve_id, comment, project_id, None, None, None, None, None,
        )
    }

    /// Mark a CVE as false positive with optional VEX triage metadata (FR-044)
    /// and optional expiry / path scope (W3-2).
    ///
    /// Implementers must persist `justification` / `status` / `detail` when
    /// provided and must not silently drop them. Re-mark with `None` for those
    /// fields should preserve prior triage values (see `FpEntry::from_mark`).
    /// `expires_at_secs` / `paths` follow the same preserve-on-None rule.
    #[allow(clippy::too_many_arguments)]
    fn mark_with_details(
        &self,
        cve_id: &str,
        comment: &str,
        project_id: Option<&str>,
        justification: Option<&str>,
        status: Option<&str>,
        detail: Option<&str>,
        expires_at_secs: Option<u64>,
        paths: Option<&[&str]>,
    ) -> Result<(), DatabaseError>;

    /// Remove a false-positive marking.
    fn unmark(&self, cve_id: &str) -> Result<(), DatabaseError>;

    /// Return true if the CVE is marked as false positive.
    fn is_marked(&self, cve_id: &str) -> Result<bool, DatabaseError>;

    /// Return CVE IDs marked as false positive for the given project.
    /// When `project_id` is None, returns only global FPs (entries with no project_id).
    /// When `project_id` is Some(x), returns global FPs plus FPs scoped to project x.
    fn marked_ids(
        &self,
        project_id: Option<&str>,
    ) -> Result<std::collections::HashSet<String>, DatabaseError> {
        Ok(self.marked_entries(project_id)?.into_keys().collect())
    }

    /// Return marked FP entries (including VEX triage fields) for the project.
    fn marked_entries(
        &self,
        project_id: Option<&str>,
    ) -> Result<std::collections::HashMap<String, crate::FpEntry>, DatabaseError>;
}

/// SEC-014: Returns Err if the file at path exists and is world-writable.
/// Call before opening a cache or ignore DB file. Group or other write bits
/// (0o022) indicate world-writable.
pub fn reject_world_writable_db(
    path: &std::path::Path,
) -> Result<(), DatabaseError> {
    if !path.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(DatabaseError::Io)?;
        let mode = meta.permissions().mode();
        if (mode & 0o022) != 0 {
            return Err(DatabaseError::Other(
                "Database file cannot be opened or is world-writable. \
                 Fix file permissions (e.g. chmod 0640) or use a different path."
                    .into(),
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Summary of a single cache entry (FR-035, OP-009).
/// When `raw_vulns` is `Some`, the entry includes the full CVE payload (e.g.
/// for `vlz db show --full`).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CacheEntryInfo {
    pub key: String,
    pub ttl_secs: u64,
    pub added_at_secs: u64,
    pub cve_count: usize,
    pub cve_ids: Vec<String>,
    /// Full raw OSV vuln list when requested (e.g. list_entries(full: true)).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_vulns: Option<Vec<serde_json::Value>>,
}

/// Selector for which cache entries to update TTL (OP-015).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtlSelector {
    /// Single entry by package key (e.g. "name::version").
    One(String),
    /// Multiple entries by explicit keys.
    Multiple(Vec<String>),
    /// All entries.
    All,
}

#[async_trait]
pub trait DatabaseBackend: Send + Sync {
    /// Initialise the backend (create files, run migrations, …).
    async fn init(&self) -> Result<(), DatabaseError>;

    /// Retrieve all cached CVE records for a package from the given provider, if present.
    async fn get(
        &self,
        pkg: &Package,
        provider_id: &str,
    ) -> Result<Option<Vec<CveRecord>>, DatabaseError>;

    /// Store freshly-fetched raw CVE vuln JSON for a package from the given provider
    /// (replaces any existing entry). If `ttl_override` is Some, that entry uses
    /// that TTL instead of the backend default.
    async fn put(
        &self,
        pkg: &Package,
        provider_id: &str,
        raw_vulns: &[serde_json::Value],
        ttl_override: Option<u64>,
    ) -> Result<(), DatabaseError>;

    /// Return simple statistics (used by `vlz db stats`).
    async fn stats(&self) -> Result<DatabaseStats, DatabaseError>;

    /// List cache entries with key, TTL, added_at, and summary (FR-035).
    /// If `full` is true, entries include full CVE payload in `raw_vulns`.
    /// Default returns empty list for backends that do not support listing.
    async fn list_entries(
        &self,
        full: bool,
    ) -> Result<Vec<CacheEntryInfo>, DatabaseError> {
        let _ = (self, full);
        Ok(vec![])
    }

    /// Update TTL for existing entries (OP-015). Default returns error for
    /// backends that do not support updates.
    async fn set_ttl(
        &self,
        _selector: TtlSelector,
        _new_ttl_secs: u64,
    ) -> Result<(), DatabaseError> {
        Err(DatabaseError::Other("set_ttl not supported".into()))
    }

    /// Retrieve cached raw vuln JSON for reachability Tier C (FR-032).
    /// Default returns `Ok(None)` when the backend cannot expose raw payloads.
    async fn get_raw_vulns(
        &self,
        pkg: &Package,
        provider_id: &str,
    ) -> Result<Option<Vec<serde_json::Value>>, DatabaseError> {
        let _ = (pkg, provider_id);
        Ok(None)
    }

    /// Verify integrity of the underlying storage.
    ///
    /// The default implementation simply returns `Ok(())`.  Concrete
    /// back‑ends may override it (e.g. SHA‑256, FIPS‑204).
    async fn verify_integrity(&self) -> Result<(), DatabaseError> {
        Ok(())
    }

    /// Seal algorithm checked by `verify_integrity` (shown by `vlz db verify`).
    fn integrity_label(&self) -> &'static str {
        INTEGRITY_LABEL_UNCHECKED
    }

    /// Seal entries that have no seal yet (`vlz db migrate`); returns how
    /// many were sealed. Entries whose seal mismatches must not be re-sealed.
    async fn backfill_seals(&self) -> Result<usize, DatabaseError> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_as_str_fr013() {
        assert_eq!(Severity::Critical.as_str(), "CRITICAL");
        assert_eq!(Severity::High.as_str(), "HIGH");
        assert_eq!(Severity::Medium.as_str(), "MEDIUM");
        assert_eq!(Severity::Low.as_str(), "LOW");
        assert_eq!(Severity::Unknown.as_str(), "UNKNOWN");
    }

    #[test]
    fn is_mal_id_accepts_osv_malicious_prefix() {
        assert!(is_mal_id("MAL-2025-6812"));
        assert!(is_mal_id("mal-2022-7441"));
        assert!(!is_mal_id("CVE-2025-6812"));
        assert!(!is_mal_id("MAL-25-1"));
        assert!(!is_mal_id("MAL-2025-"));
        assert!(!is_mal_id("GHSA-aaaa-bbbb-cccc"));
        assert_eq!(
            finding_class_for_id("MAL-2025-6812"),
            FindingClass::Malicious
        );
        assert_eq!(
            finding_class_for_id("CVE-2024-1708"),
            FindingClass::Vulnerability
        );
        assert_eq!(FindingClass::Malicious.as_str(), "malicious");
        assert_eq!(normalize_vuln_id("mal-2025-6812"), "MAL-2025-6812");
    }

    #[test]
    fn raw_matches_record_id_uses_aliases_and_cve_case() {
        let ghsa = serde_json::json!({
            "id": "GHSA-abcd-efgh-ijkl",
            "aliases": ["cve-2024-1708"],
        });
        assert!(raw_matches_record_id(&ghsa, "CVE-2024-1708"));
        assert!(raw_matches_record_id(&ghsa, "GHSA-abcd-efgh-ijkl"));
        assert!(!raw_matches_record_id(&ghsa, "CVE-2024-9999"));
        let cve = serde_json::json!({"id": "CVE-2024-1708"});
        assert!(raw_matches_record_id(&cve, "cve-2024-1708"));
        assert_eq!(normalize_vuln_id("cve-2024-1708"), "CVE-2024-1708");
        assert_eq!(normalize_vuln_id("GHSA-x"), "GHSA-x");
    }

    #[test]
    fn raw_matches_github_and_sonatype_identity_fields() {
        let github = serde_json::json!({
            "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
            "cve_id": "cve-2024-1708",
        });
        assert!(raw_matches_record_id(&github, "CVE-2024-1708"));
        assert!(raw_matches_record_id(&github, "GHSA-xxxx-yyyy-zzzz"));
        assert!(!raw_matches_record_id(&github, "CVE-2024-9999"));

        let github_empty_cve = serde_json::json!({
            "ghsa_id": "GHSA-only-id",
            "cve_id": "",
        });
        assert!(raw_matches_record_id(&github_empty_cve, "GHSA-only-id"));
        assert!(!raw_matches_record_id(&github_empty_cve, "CVE-2024-1708"));

        let sonatype = serde_json::json!({
            "id": "ossindex-uuid",
            "cve": "CVE-2024-5678",
        });
        assert!(raw_matches_record_id(&sonatype, "CVE-2024-5678"));
        assert!(raw_matches_record_id(&sonatype, "ossindex-uuid"));

        let related_only = serde_json::json!({
            "id": "GHSA-ffff-ffff-ffff",
            "related": ["CVE-2024-5555"],
        });
        assert!(!raw_matches_record_id(&related_only, "CVE-2024-5555"));
    }

    #[test]
    fn record_is_fp_marked_matches_pre_merge_alias_keys() {
        use std::collections::HashSet;

        let raw = serde_json::json!({
            "id": "GHSA-abcd-efgh-ijkl",
            "aliases": ["cve-2024-1708"],
        });
        let raws = vec![raw];
        let marked: HashSet<String> =
            ["GHSA-abcd-efgh-ijkl".into()].into_iter().collect();
        assert!(record_is_fp_marked("CVE-2024-1708", &raws, &marked));
        assert!(record_is_fp_marked("cve-2024-1708", &raws, &marked));
        assert!(!record_is_fp_marked("CVE-2024-9999", &raws, &marked));

        let marked_cve: HashSet<String> =
            ["cve-2024-1708".into()].into_iter().collect();
        assert!(record_is_fp_marked("CVE-2024-1708", &raws, &marked_cve));
    }

    #[test]
    fn matching_fp_entry_resolves_alias_mark_keys() {
        use std::collections::HashMap;

        let raw = serde_json::json!({
            "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
            "cve_id": "CVE-2024-1708",
        });
        let raws = vec![raw];
        let mut fp = HashMap::new();
        fp.insert(
            "GHSA-xxxx-yyyy-zzzz".into(),
            FpEntry {
                comment: "triaged".into(),
                timestamp_secs: 1,
                user: None,
                host: None,
                project_id: None,
                justification: Some("vulnerable_code_not_present".into()),
                status: Some("not_affected".into()),
                detail: Some("unused dep".into()),
                expires_at_secs: None,
                paths: Vec::new(),
            },
        );
        let entry = matching_fp_entry("CVE-2024-1708", &raws, &fp);
        assert!(entry.is_some());
        assert_eq!(entry.unwrap().detail.as_deref(), Some("unused dep"));
        assert!(matching_fp_entry("CVE-2024-9999", &raws, &fp).is_none());
    }

    #[test]
    fn package_construction_and_serde() {
        let p = Package {
            name: "foo".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: None,
            ..Default::default()
        };
        assert_eq!(p.name, "foo");
        assert_eq!(p.version, "1.0.0");
        let json = serde_json::to_string(&p).unwrap();
        let q: Package = serde_json::from_str(&json).unwrap();
        assert_eq!(p, q);
    }

    #[test]
    fn cve_record_construction_and_serde() {
        let c = CveRecord {
            id: "CVE-2023-1234".to_string(),
            cvss_score: Some(7.5),
            cvss_version: Some(CvssVersion::V3),
            description: "desc".to_string(),
            reachable: Some(false),
            advisory_symbols: Vec::new(),
            evidence: Vec::new(),
            symbol_usage: None,
            affected_ranges: Vec::new(),
            in_kev: Some(true),
            epss: Some(0.7),
            epss_percentile: Some(0.9),
            match_explain: None,
        };
        assert_eq!(c.id, "CVE-2023-1234");
        assert_eq!(c.cvss_score, Some(7.5));
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains("in_kev"));
        assert!(json.contains("epss"));
        let d: CveRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(c.id, d.id);
        assert_eq!(c.cvss_score, d.cvss_score);
        assert_eq!(d.in_kev, Some(true));
        assert_eq!(d.epss, Some(0.7));
        assert_eq!(d.epss_percentile, Some(0.9));
    }

    #[test]
    fn cve_record_old_rows_without_ranking_still_load() {
        let d: CveRecord = serde_json::from_str(
            r#"{"id":"CVE-2023-1234","cvss_score":7.5,"description":"desc"}"#,
        )
        .unwrap();
        assert_eq!(d.id, "CVE-2023-1234");
        assert!(d.in_kev.is_none());
        assert!(d.epss.is_none());
        assert!(d.epss_percentile.is_none());
        // Absent fields stay absent on the wire.
        let json = serde_json::to_string(&d).unwrap();
        assert!(!json.contains("in_kev"));
        assert!(!json.contains("epss"));
    }

    #[test]
    fn cve_record_omits_unknown_reachable_and_cvss() {
        let c = CveRecord {
            id: "CVE-2023-1234".to_string(),
            cvss_score: None,
            cvss_version: None,
            description: "desc".to_string(),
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
        let value = serde_json::to_value(&c).unwrap();
        let obj = value.as_object().unwrap();
        assert!(!obj.contains_key("reachable"));
        assert!(!obj.contains_key("cvss_score"));
        assert!(!obj.contains_key("cvss_version"));
        let loaded: CveRecord = serde_json::from_value(value).unwrap();
        assert!(loaded.reachable.is_none());
        assert!(loaded.cvss_score.is_none());
        assert!(loaded.cvss_version.is_none());
        let from_null: CveRecord = serde_json::from_str(
            r#"{"id":"CVE-2023-1234","description":"desc","reachable":null}"#,
        )
        .unwrap();
        assert!(from_null.reachable.is_none());
    }

    #[test]
    fn cvss_version_serde_roundtrip() {
        for v in [CvssVersion::V2, CvssVersion::V3, CvssVersion::V4] {
            let json = serde_json::to_string(&v).unwrap();
            let w: CvssVersion = serde_json::from_str(&json).unwrap();
            assert_eq!(v, w);
        }
    }

    #[test]
    fn database_stats_default() {
        let s = DatabaseStats::default();
        assert_eq!(s.cached_entries, 0);
        assert_eq!(s.hits, 0);
        assert_eq!(s.misses, 0);
        assert_eq!(s.cache_ttl_secs, None);
    }

    struct MockBackend;

    #[async_trait::async_trait]
    impl DatabaseBackend for MockBackend {
        async fn init(&self) -> Result<(), DatabaseError> {
            Ok(())
        }
        async fn get(
            &self,
            _pkg: &Package,
            _provider_id: &str,
        ) -> Result<Option<Vec<CveRecord>>, DatabaseError> {
            Ok(None)
        }
        async fn put(
            &self,
            _pkg: &Package,
            _provider_id: &str,
            _raw_vulns: &[serde_json::Value],
            _ttl_override: Option<u64>,
        ) -> Result<(), DatabaseError> {
            Ok(())
        }
        async fn stats(&self) -> Result<DatabaseStats, DatabaseError> {
            Ok(DatabaseStats::default())
        }
    }

    #[tokio::test]
    async fn mock_backend_init_get_put_stats() {
        let backend = MockBackend;
        let pkg = Package {
            name: "test-pkg".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: None,
            ..Default::default()
        };

        backend.init().await.unwrap();
        let got = backend.get(&pkg, "osv").await.unwrap();
        assert!(got.is_none());
        backend
            .put(
                &pkg,
                "osv",
                &[serde_json::json!({"id": "CVE-2024-0001"})],
                None,
            )
            .await
            .unwrap();
        let stats = backend.stats().await.unwrap();
        assert_eq!(stats.cached_entries, 0);
    }

    #[tokio::test]
    async fn database_backend_default_verify_integrity() {
        let backend = MockBackend;
        assert!(backend.verify_integrity().await.is_ok());
    }

    #[test]
    fn database_backend_default_integrity_label_is_unchecked() {
        assert_eq!(MockBackend.integrity_label(), INTEGRITY_LABEL_UNCHECKED);
    }

    #[tokio::test]
    async fn database_backend_default_backfill_seals_is_zero() {
        assert_eq!(MockBackend.backfill_seals().await.unwrap(), 0);
    }

    #[test]
    fn integrity_violation_displays_detail() {
        let e = DatabaseError::IntegrityViolation("2 mismatched".into());
        assert_eq!(e.to_string(), "2 mismatched");
    }

    #[tokio::test]
    async fn default_list_entries_returns_empty() {
        let backend = MockBackend;
        let entries = backend.list_entries(false).await.unwrap();
        assert!(entries.is_empty());
    }

    #[tokio::test]
    async fn default_set_ttl_returns_error() {
        let backend = MockBackend;
        let res = backend.set_ttl(TtlSelector::All, 3600).await;
        assert!(res.is_err());
        let err = res.unwrap_err();
        assert!(err.to_string().contains("not supported"));

        backend
            .set_ttl(TtlSelector::One("pkg::1.0".into()), 3600)
            .await
            .unwrap_err();
        backend
            .set_ttl(TtlSelector::Multiple(vec!["a".into(), "b".into()]), 3600)
            .await
            .unwrap_err();
    }

    /// Mock IgnoreDb for testing trait consumers (e.g. scan FP filtering).
    #[derive(Default)]
    struct MockIgnoreDb {
        entries: std::sync::RwLock<
            std::collections::HashMap<String, crate::FpEntry>,
        >,
    }

    impl super::IgnoreDb for MockIgnoreDb {
        fn mark(
            &self,
            cve_id: &str,
            comment: &str,
            project_id: Option<&str>,
        ) -> Result<(), DatabaseError> {
            self.mark_with_details(
                cve_id, comment, project_id, None, None, None, None, None,
            )
        }

        fn mark_with_details(
            &self,
            cve_id: &str,
            comment: &str,
            project_id: Option<&str>,
            justification: Option<&str>,
            status: Option<&str>,
            detail: Option<&str>,
            expires_at_secs: Option<u64>,
            paths: Option<&[&str]>,
        ) -> Result<(), DatabaseError> {
            let mut guard = self.entries.write().unwrap();
            let existing = guard.get(cve_id).cloned();
            guard.insert(
                cve_id.to_string(),
                crate::FpEntry::from_mark(
                    existing.as_ref(),
                    crate::FpMarkFields {
                        comment,
                        project_id,
                        justification,
                        status,
                        detail,
                        expires_at_secs,
                        paths,
                    },
                    crate::FpMarkMeta {
                        timestamp_secs: 0,
                        user: None,
                        host: None,
                    },
                ),
            );
            Ok(())
        }

        fn unmark(&self, cve_id: &str) -> Result<(), DatabaseError> {
            self.entries.write().unwrap().remove(cve_id);
            Ok(())
        }

        fn is_marked(&self, cve_id: &str) -> Result<bool, DatabaseError> {
            Ok(self.entries.read().unwrap().contains_key(cve_id))
        }

        fn marked_ids(
            &self,
            project_id: Option<&str>,
        ) -> Result<std::collections::HashSet<String>, DatabaseError> {
            Ok(self.marked_entries(project_id)?.into_keys().collect())
        }

        fn marked_entries(
            &self,
            project_id: Option<&str>,
        ) -> Result<
            std::collections::HashMap<String, crate::FpEntry>,
            DatabaseError,
        > {
            let guard = self.entries.read().unwrap();
            let map: std::collections::HashMap<String, crate::FpEntry> = guard
                .iter()
                .filter(|(_, entry)| match (&entry.project_id, project_id) {
                    (None, _) => true,
                    (Some(p), Some(sp)) => p == sp,
                    (Some(_), None) => false,
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            Ok(map)
        }
    }

    #[test]
    fn package_declaration_location_rejects_invalid_line() {
        assert!(
            super::PackageDeclarationLocation::new(
                "Cargo.toml",
                0,
                None,
                super::DeclarationKind::Manifest,
            )
            .is_none()
        );
    }

    #[test]
    fn dedupe_sort_declarations_orders_manifest_before_lockfile() {
        let mut decls = vec![
            super::PackageDeclarationLocation::new(
                "poetry.lock",
                10,
                None,
                super::DeclarationKind::Lockfile,
            )
            .unwrap(),
            super::PackageDeclarationLocation::new(
                "pyproject.toml",
                5,
                None,
                super::DeclarationKind::Manifest,
            )
            .unwrap(),
        ];
        super::dedupe_sort_declarations(&mut decls);
        assert_eq!(decls[0].kind, super::DeclarationKind::Manifest);
        assert_eq!(decls[1].kind, super::DeclarationKind::Lockfile);
    }

    #[test]
    fn ignore_db_trait_marked_ids_global_only_when_no_project() {
        let db = MockIgnoreDb::default();
        db.mark("CVE-A", "a", None).unwrap();
        db.mark("CVE-B", "b", Some("proj1")).unwrap();
        let ids = db.marked_ids(None).unwrap();
        assert_eq!(ids.len(), 1);
        assert!(ids.contains("CVE-A"));
    }

    #[test]
    fn ignore_db_trait_marked_ids_includes_global_and_scoped() {
        let db = MockIgnoreDb::default();
        db.mark("CVE-GLOBAL", "g", None).unwrap();
        db.mark("CVE-PROJ", "p", Some("myproj")).unwrap();
        let ids = db.marked_ids(Some("myproj")).unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains("CVE-GLOBAL"));
        assert!(ids.contains("CVE-PROJ"));
    }

    #[test]
    fn ignore_db_is_marked_and_unmark_round_trip() {
        let db = MockIgnoreDb::default();
        assert!(!db.is_marked("CVE-X").unwrap());
        db.mark("CVE-X", "comment", None).unwrap();
        assert!(db.is_marked("CVE-X").unwrap());
        db.unmark("CVE-X").unwrap();
        assert!(!db.is_marked("CVE-X").unwrap());
    }

    #[tokio::test]
    async fn database_backend_default_get_raw_vulns_returns_none() {
        let backend = MockBackend;
        let pkg = Package {
            name: "pkg".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: None,
            ..Default::default()
        };
        let raw = backend.get_raw_vulns(&pkg, "osv").await.unwrap();
        assert!(raw.is_none());
    }

    #[test]
    fn database_error_wrap_preserves_source_chain() {
        let io = std::io::Error::other("disk full");
        let wrapped = DatabaseError::wrap(io);
        assert!(wrapped.to_string().contains("disk full"));
        let source = std::error::Error::source(&wrapped)
            .expect("wrapped error must expose source");
        assert!(source.to_string().contains("disk full"));
    }

    #[test]
    fn reject_world_writable_db_missing_file_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent.redb");
        assert!(!path.exists());
        assert!(super::reject_world_writable_db(&path).is_ok());
    }

    #[test]
    fn reject_world_writable_db_safe_perms_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("safe.redb");
        std::fs::write(&path, "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &path,
                std::fs::Permissions::from_mode(0o640),
            )
            .unwrap();
        }
        assert!(super::reject_world_writable_db(&path).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn reject_world_writable_db_world_writable_err() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("worldwritable.redb");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        let res = super::reject_world_writable_db(&path);
        assert!(res.is_err());
        let err = res.unwrap_err();
        assert!(err.to_string().contains("world-writable"));
    }
}
