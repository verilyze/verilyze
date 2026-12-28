// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Read;
use std::path::{Path, PathBuf};

use thiserror::Error;
pub use vlz_cve_client::{
    DEFAULT_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS,
    DEFAULT_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS,
};

/// Format path for error output using ~ for home when applicable (NFR-018, SEC-020).
fn user_relative_path(path: &Path) -> String {
    let s = path.display().to_string();
    if let Some(home) = std::env::var_os("HOME") {
        let home_str = home.to_string_lossy();
        if !home_str.is_empty() && s.starts_with(&*home_str) {
            let rest = s[home_str.len()..].trim_start_matches('/');
            return if rest.is_empty() {
                "~".to_string()
            } else {
                format!("~/{}", rest)
            };
        }
    }
    s
}

/// Maximum allowed parallel queries (FR-012).
pub const MAX_PARALLEL_QUERIES: usize = 50;

/// Default `--scope-gate` value: count every finding (W6-1).
pub const DEFAULT_SCOPE_GATE: &str = "all";

/// `--scope-gate production`: development-only findings stay listed (W6-1).
pub const SCOPE_GATE_PRODUCTION: &str = "production";

/// Maximum allowed concurrent manifest resolutions (FR-012a).
pub const MAX_PARALLEL_RESOLUTIONS: usize = 32;

/// Fallback when CPU count is unavailable for default parallel resolutions.
const FALLBACK_PARALLEL_RESOLUTIONS: usize = 4;

/// Default concurrent manifest resolutions from CPU count, clamped to
/// [`MAX_PARALLEL_RESOLUTIONS`] (FR-012a).
pub fn default_parallel_resolutions() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(FALLBACK_PARALLEL_RESOLUTIONS)
        .clamp(1, MAX_PARALLEL_RESOLUTIONS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachabilityMode {
    Off,
    TierB,
    BestAvailable,
}

pub const DEFAULT_REACHABILITY_MODE: ReachabilityMode =
    ReachabilityMode::BestAvailable;

/// Per-CVSS-version severity threshold overrides (FR-013).
/// All fields are optional; when `None`, the corresponding default for that version is kept.
/// Used to carry both env-var and CLI overrides into `load()`.
#[derive(Debug, Clone, Default)]
pub struct SeverityOverrides {
    pub v2_critical: Option<f32>,
    pub v2_high: Option<f32>,
    pub v2_medium: Option<f32>,
    pub v2_low: Option<f32>,
    pub v3_critical: Option<f32>,
    pub v3_high: Option<f32>,
    pub v3_medium: Option<f32>,
    pub v3_low: Option<f32>,
    pub v4_critical: Option<f32>,
    pub v4_high: Option<f32>,
    pub v4_medium: Option<f32>,
    pub v4_low: Option<f32>,
}

/// Default parallel queries.
pub const DEFAULT_PARALLEL_QUERIES: usize = 10;

/// Default cache TTL in seconds (OP-009: 5 days).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 5 * 24 * 60 * 60;

/// Default directory names to skip during manifest discovery.
pub const DEFAULT_SCAN_EXCLUDE_DIRS: &[&str] = &[
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "target",
    "__pycache__",
    ".tox",
    ".eggs",
    "dist",
    "build",
    "site-packages",
    "vendor",
    ".bundle",
    ".dart_tool",
];

/// Default CVE provider when no CLI/env/file list is set (FR-019).
pub const DEFAULT_CVE_PROVIDER: &str = "osv";

/// Shared error text when `providers` / `VLZ_PROVIDERS` parses to no names.
pub const EMPTY_PROVIDERS_LIST_MESSAGE: &str = "providers list is empty";

/// Default backoff base in milliseconds (SEC-007).
pub const DEFAULT_BACKOFF_BASE_MS: u64 = 100;

/// Default backoff max in milliseconds.
pub const DEFAULT_BACKOFF_MAX_MS: u64 = 30_000;

/// Default max retries for transient errors (NFR-005, SEC-007).
pub const DEFAULT_MAX_RETRIES: u32 = 5;

/// Maximum CVE provider HTTPS connect timeout in seconds (CFG-008).
pub const MAX_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS: u64 = 3600;

/// Maximum CVE provider HTTPS total request timeout in seconds (CFG-008).
pub const MAX_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS: u64 = 86_400;

#[derive(Debug, Clone)]
pub struct EffectiveConfig {
    pub cache_db: Option<PathBuf>,
    pub ignore_db: Option<PathBuf>,
    pub parallel_queries: usize,
    /// Max concurrent manifest resolution subprocesses (FR-012a).
    pub parallel_resolutions: usize,
    pub cache_ttl_secs: u64,
    pub offline: bool,
    pub benchmark: bool,
    pub min_score: f32,
    pub min_count: usize,
    pub exit_code_on_cve: Option<u8>,
    /// Exit code when only false-positives are present (FR-016; default 0).
    pub fp_exit_code: Option<u8>,
    /// Project ID for false-positive scoping (FR-015); when set, only FPs marked for this project or globally apply.
    pub project_id: Option<String>,
    /// Per-language manifest regex patterns (FR-006); order = first match wins.
    pub language_regexes: Vec<(String, String)>,
    /// Python lock-file allowlist (Phase 2); empty = union all supported locks.
    pub python_lock_files: Vec<String>,
    /// Explicit SBOM inventory paths from `--from-sbom` (FR-038).
    pub from_sbom: Vec<PathBuf>,
    /// Explicit VEX ingest paths from `--from-vex` / `[vex] from_vex` (FR-049).
    pub from_vex: Vec<PathBuf>,
    /// Optional cosign bundle for VEX ingest verification (W4-4 / FR-049).
    /// CLI `--vex-cosign-bundle` only; sibling `{vex}.sigstore.json` is also tried.
    pub vex_cosign_bundle: Option<PathBuf>,
    /// Directory names to skip during manifest discovery.
    pub scan_exclude_dirs: Vec<String>,
    /// CVE providers to query (FR-019 / FR-019-EXT). Default `osv`.
    pub providers: Vec<String>,
    /// If true, exit 3 with hint when required package manager (e.g. pip) is not on PATH (FR-024).
    pub package_manager_required: bool,
    /// Do not remove ephemeral Python venv after scan (FR-023 debug).
    pub keep_ephemeral_venv: bool,
    /// Allow pip operations that may execute dependency build code (SEC-023).
    pub allow_dependency_code_execution: bool,
    /// When true, FR-022 transitive-resolution failures fall back to direct-only
    /// scan with FR-022a warning instead of exit 4 (FR-022, FR-022a).
    pub allow_direct_only_fallback: bool,
    /// Stop manifest processing on first blocking failure; skip CVE lookup (FR-037).
    pub fail_fast: bool,
    /// When true, `vlz lsp` offers writing Apply upgrade Code Actions (FR-043).
    /// Diagnostics and non-writing actions remain available when false.
    pub lsp_folder_trust: bool,
    /// Backoff base delay in milliseconds (NFR-005, SEC-007, OP-010).
    pub backoff_base_ms: u64,
    /// Backoff maximum delay in milliseconds.
    pub backoff_max_ms: u64,
    /// Maximum retries for transient errors.
    pub max_retries: u32,
    /// CVE provider HTTPS connect timeout in seconds (OP-010, CFG-005).
    pub provider_http_connect_timeout_secs: u64,
    /// CVE provider HTTPS total request timeout in seconds (OP-010).
    pub provider_http_request_timeout_secs: u64,
    /// PEM file of CRLs for Linux TLS revocation checking (SEC-024); `None` = default verifier.
    pub tls_crl_bundle: Option<PathBuf>,
    pub config_file: Option<PathBuf>,
    /// Configurable CVSS severity thresholds per version (FR-013).
    pub severity: vlz_report::SeverityConfig,
    pub reachability_mode: ReachabilityMode,
    /// When true, only `reachable: true` CVEs count toward exit 86 and SARIF
    /// results (FR-032). Plain/JSON keep the full finding list. Default false.
    pub exit_on_reachable: bool,
    /// `all` (default) or `production`. Production counts production, optional, and unknown.
    pub scope_gate: String,
    /// CycloneDX `specVersion` for scan and export-sbom (`1.6` or `1.7`;
    /// default `1.7`).
    pub cyclonedx_spec: String,
    /// Prior JSON report for the baseline gate (FR-050). Relative paths
    /// resolve against the current working directory.
    pub baseline: Option<PathBuf>,
    /// VEX generation settings (FR-044, FR-046).
    pub vex: vlz_report::VexConfig,
    /// When true, omit VEX analysis from reports (`--no-vex`).
    pub no_vex: bool,
    /// Exploitability ranking settings (FR-048, `[exploitability]`).
    pub exploitability: vlz_exploitability::ExploitabilityConfig,
    /// Force refresh of KEV/EPSS snapshots (FR-048).
    /// CLI-only transient (`--refresh-exploitability`); never from file/env.
    pub refresh_exploitability: bool,
}

impl Default for EffectiveConfig {
    fn default() -> Self {
        Self {
            cache_db: None,
            ignore_db: None,
            parallel_queries: 0,
            parallel_resolutions: 0,
            cache_ttl_secs: 0,
            offline: false,
            benchmark: false,
            min_score: 0.0,
            min_count: 0,
            exit_code_on_cve: None,
            fp_exit_code: None,
            project_id: None,
            language_regexes: Vec::new(),
            python_lock_files: Vec::new(),
            from_sbom: Vec::new(),
            from_vex: Vec::new(),
            vex_cosign_bundle: None,
            scan_exclude_dirs: DEFAULT_SCAN_EXCLUDE_DIRS
                .iter()
                .map(|v| (*v).to_string())
                .collect(),
            providers: vec![DEFAULT_CVE_PROVIDER.to_string()],
            package_manager_required: false,
            keep_ephemeral_venv: false,
            allow_dependency_code_execution: false,
            allow_direct_only_fallback: false,
            fail_fast: false,
            lsp_folder_trust: false,
            backoff_base_ms: 0,
            backoff_max_ms: 0,
            max_retries: 0,
            provider_http_connect_timeout_secs: 0,
            provider_http_request_timeout_secs: 0,
            tls_crl_bundle: None,
            config_file: None,
            severity: vlz_report::SeverityConfig::default(),
            reachability_mode: DEFAULT_REACHABILITY_MODE,
            exit_on_reachable: false,
            scope_gate: DEFAULT_SCOPE_GATE.to_string(),
            cyclonedx_spec: vlz_report::DEFAULT_CYCLONEDX_SPEC.to_string(),
            baseline: None,
            vex: vlz_report::VexConfig::default(),
            no_vex: false,
            exploitability: vlz_exploitability::ExploitabilityConfig::default(
            ),
            refresh_exploitability: false,
        }
    }
}

/// Parsed config file. Unknown top-level keys (e.g. [python] for language regexes) are
/// ignored here and extracted separately when extract_language_regexes is true.
#[derive(Debug, Default, serde::Deserialize)]
struct FileConfig {
    #[serde(rename = "cache_db")]
    cache_db: Option<String>,
    #[serde(rename = "ignore_db")]
    ignore_db: Option<String>,
    #[serde(rename = "parallel_queries")]
    parallel_queries: Option<u32>,
    #[serde(rename = "parallel_resolutions")]
    parallel_resolutions: Option<u32>,
    #[serde(rename = "cache_ttl_secs")]
    cache_ttl_secs: Option<u64>,
    #[serde(rename = "min_score")]
    min_score: Option<f32>,
    #[serde(rename = "min_count")]
    min_count: Option<usize>,
    #[serde(rename = "exit_code_on_cve")]
    exit_code_on_cve: Option<u8>,
    #[serde(rename = "fp_exit_code")]
    fp_exit_code: Option<u8>,
    #[serde(rename = "project_id")]
    project_id: Option<String>,
    #[serde(rename = "backoff_base_ms")]
    backoff_base_ms: Option<u64>,
    #[serde(rename = "backoff_max_ms")]
    backoff_max_ms: Option<u64>,
    #[serde(rename = "max_retries")]
    max_retries: Option<u32>,
    #[serde(rename = "provider_http_connect_timeout_secs")]
    provider_http_connect_timeout_secs: Option<u64>,
    #[serde(rename = "provider_http_request_timeout_secs")]
    provider_http_request_timeout_secs: Option<u64>,
    #[serde(rename = "tls_crl_bundle")]
    tls_crl_bundle: Option<String>,
    #[serde(rename = "scan_exclude_dirs")]
    scan_exclude_dirs: Option<Vec<String>>,
    #[serde(rename = "reachability_mode")]
    reachability_mode: Option<String>,
    #[serde(rename = "exit_on_reachable")]
    exit_on_reachable: Option<bool>,
    #[serde(rename = "scope_gate")]
    scope_gate: Option<String>,
    #[serde(rename = "cyclonedx_spec")]
    cyclonedx_spec: Option<String>,
    #[serde(rename = "baseline")]
    baseline: Option<String>,
    #[serde(rename = "keep_ephemeral_venv")]
    keep_ephemeral_venv: Option<bool>,
    #[serde(rename = "allow_dependency_code_execution")]
    allow_dependency_code_execution: Option<bool>,
    #[serde(rename = "allow_direct_only_fallback")]
    allow_direct_only_fallback: Option<bool>,
    #[serde(rename = "fail_fast")]
    fail_fast: Option<bool>,
    #[serde(rename = "lsp_folder_trust")]
    lsp_folder_trust: Option<bool>,
}

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("Invalid TOML in configuration file {path_display}: {message}")]
    InvalidToml {
        path: PathBuf,
        path_display: String,
        message: String,
    },

    #[error("Unknown configuration key '{key}' (from {origin})")]
    UnknownKey { key: String, origin: String },

    #[error("Parallel queries must be at most {max}; got {value}")]
    ParallelTooHigh { value: usize, max: usize },

    #[error("Parallel resolutions must be at most {max}; got {value}")]
    ParallelResolutionsTooHigh { value: usize, max: usize },

    #[error("Parallel resolutions must be at least {min}; got {value}")]
    ParallelResolutionsTooLow { value: usize, min: usize },

    #[error("Invalid CVE provider HTTP timeouts: {message}")]
    InvalidProviderHttpTimeouts { message: String },

    #[error("Invalid TLS CRL bundle path: {message}")]
    InvalidTlsCrlBundle { message: String },

    #[error("Invalid reachability mode '{value}' (from {origin})")]
    InvalidReachabilityMode { value: String, origin: String },

    #[error(
        "Invalid scope gate '{value}' (from {origin}); expected all or production"
    )]
    InvalidScopeGate { value: String, origin: String },

    #[error(
        "Invalid CycloneDX spec '{value}' (from {origin}); expected 1.6 or 1.7"
    )]
    InvalidCycloneDxSpec { value: String, origin: String },

    #[error("Invalid exploitability setting: {message}")]
    InvalidExploitability { message: String },

    #[error("Invalid vex setting: {message}")]
    InvalidVex { message: String },

    #[error("Invalid providers list: {message}")]
    InvalidProviders { message: String },

    #[error("Invalid python.lock_files: {message}")]
    InvalidPythonLockFiles { message: String },

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// Top-level keys that are known scalar/config entries (SEC-006: reject unknown keys).
const KNOWN_FILE_CONFIG_KEYS: &[&str] = &[
    "cache_db",
    "ignore_db",
    "parallel_queries",
    "parallel_resolutions",
    "cache_ttl_secs",
    "min_score",
    "min_count",
    "exit_code_on_cve",
    "fp_exit_code",
    "project_id",
    "backoff_base_ms",
    "backoff_max_ms",
    "max_retries",
    "provider_http_connect_timeout_secs",
    "provider_http_request_timeout_secs",
    "tls_crl_bundle",
    "scan_exclude_dirs",
    "providers",
    "reachability_mode",
    "exit_on_reachable",
    "scope_gate",
    "cyclonedx_spec",
    "baseline",
    "keep_ephemeral_venv",
    "allow_dependency_code_execution",
    "allow_direct_only_fallback",
    "fail_fast",
    "lsp_folder_trust",
];

/// Parse and validate raw TOML config content (SEC-006). Used for fuzzing (NFR-020).
/// Does not perform file I/O; uses a synthetic path for error messages.
pub fn parse_and_validate_toml(raw: &str) -> Result<(), ConfigError> {
    let path = Path::new("<fuzz>");
    let mut cfg = EffectiveConfig::default();
    apply_file_config(&mut cfg, raw, path, "fuzz", true)
}

/// Inner implementation of apply_file_config. Panics from the toml crate (e.g. on
/// malformed numbers like `0onccbttj`) are caught by apply_file_config and
/// converted to InvalidToml (SEC-017).
fn apply_file_config_inner(
    cfg: &mut EffectiveConfig,
    raw: &str,
    path: &Path,
    source: &str,
    extract_language_regexes: bool,
) -> Result<(), ConfigError> {
    let parsed: FileConfig =
        toml::from_str(raw).map_err(|e| ConfigError::InvalidToml {
            path: path.to_path_buf(),
            path_display: user_relative_path(path),
            message: e.to_string(),
        })?;
    // SEC-006: reject unknown keys. Allow only known scalars and [lang] tables.
    // Use toml::from_str (same as FileConfig) so we get the same parse behavior.
    if let Ok(value) = toml::from_str::<toml::Value>(raw)
        && let Some(t) = value.as_table()
    {
        for (key, val) in t.iter() {
            if KNOWN_FILE_CONFIG_KEYS.contains(&key.as_str()) {
                continue;
            }
            if val.is_table() {
                continue; // [lang] sections allowed
            }
            return Err(ConfigError::UnknownKey {
                key: key.clone(),
                origin: source.to_string(),
            });
        }
    }
    if let Some(p) = parsed.cache_db {
        cfg.cache_db = Some(PathBuf::from(p));
    }
    if let Some(p) = parsed.ignore_db {
        cfg.ignore_db = Some(PathBuf::from(p));
    }
    if let Some(n) = parsed.parallel_queries {
        cfg.parallel_queries = n as usize;
    }
    if let Some(n) = parsed.parallel_resolutions {
        cfg.parallel_resolutions = n as usize;
    }
    if let Some(n) = parsed.cache_ttl_secs {
        cfg.cache_ttl_secs = n;
    }
    if let Some(s) = parsed.min_score {
        cfg.min_score = s;
    }
    if let Some(n) = parsed.min_count {
        cfg.min_count = n;
    }
    if let Some(c) = parsed.exit_code_on_cve {
        cfg.exit_code_on_cve = Some(c);
    }
    if let Some(c) = parsed.fp_exit_code {
        cfg.fp_exit_code = Some(c);
    }
    if let Some(id) = parsed.project_id {
        cfg.project_id = Some(id);
    }
    if let Some(n) = parsed.backoff_base_ms {
        cfg.backoff_base_ms = n;
    }
    if let Some(n) = parsed.backoff_max_ms {
        cfg.backoff_max_ms = n;
    }
    if let Some(n) = parsed.max_retries {
        cfg.max_retries = n;
    }
    if let Some(n) = parsed.provider_http_connect_timeout_secs {
        cfg.provider_http_connect_timeout_secs = n;
    }
    if let Some(n) = parsed.provider_http_request_timeout_secs {
        cfg.provider_http_request_timeout_secs = n;
    }
    if let Some(p) = parsed.tls_crl_bundle {
        cfg.tls_crl_bundle = Some(PathBuf::from(p));
    }
    if let Some(dirs) = parsed.scan_exclude_dirs {
        cfg.scan_exclude_dirs = dirs;
    }
    extract_providers_toml(cfg, raw)?;
    if let Some(mode) = parsed.reachability_mode {
        cfg.reachability_mode = parse_reachability_mode(&mode, source)?;
    }
    if let Some(v) = parsed.exit_on_reachable {
        cfg.exit_on_reachable = v;
    }
    if let Some(gate) = parsed.scope_gate {
        cfg.scope_gate = parse_scope_gate(&gate, source)?;
    }
    if let Some(spec) = parsed.cyclonedx_spec {
        cfg.cyclonedx_spec = parse_cyclonedx_spec(&spec, source)?;
    }
    if let Some(p) = parsed.baseline {
        cfg.baseline = nonempty_path(&p);
    }
    if let Some(v) = parsed.keep_ephemeral_venv {
        cfg.keep_ephemeral_venv = v;
    }
    if let Some(v) = parsed.allow_dependency_code_execution {
        cfg.allow_dependency_code_execution = v;
    }
    if let Some(v) = parsed.allow_direct_only_fallback {
        cfg.allow_direct_only_fallback = v;
    }
    if let Some(v) = parsed.fail_fast {
        cfg.fail_fast = v;
    }
    if let Some(v) = parsed.lsp_folder_trust {
        cfg.lsp_folder_trust = v;
    }
    if extract_language_regexes {
        cfg.language_regexes.clear();
        if let Ok(value) = toml::from_str::<toml::Value>(raw)
            && let Some(t) = value.as_table()
        {
            for (lang, table) in t {
                if let Some(tbl) = table.as_table()
                    && let Some(r) = tbl.get("regex").and_then(|v| v.as_str())
                {
                    cfg.language_regexes.push((lang.clone(), r.to_string()));
                }
            }
        }
    }
    // FR-013: parse [severity.v2], [severity.v3], [severity.v4] sections.
    if let Ok(value) = toml::from_str::<toml::Value>(raw)
        && let Some(t) = value.as_table()
        && let Some(sev_val) = t.get("severity")
        && let Some(sev) = sev_val.as_table()
    {
        apply_toml_severity_table(sev, "v2", &mut cfg.severity.v2);
        apply_toml_severity_table(sev, "v3", &mut cfg.severity.v3);
        apply_toml_severity_table(sev, "v4", &mut cfg.severity.v4);
    }
    // FR-046: parse [vex] section.
    if let Ok(value) = toml::from_str::<toml::Value>(raw)
        && let Some(t) = value.as_table()
        && let Some(vex_val) = t.get("vex")
        && let Some(vex) = vex_val.as_table()
    {
        apply_toml_vex_table(vex, &mut cfg.vex, &mut cfg.from_vex, source)?;
    }
    // FR-048: parse [exploitability] section.
    if let Ok(value) = toml::from_str::<toml::Value>(raw)
        && let Some(t) = value.as_table()
        && let Some(exp_val) = t.get("exploitability")
        && let Some(exp) = exp_val.as_table()
    {
        apply_toml_exploitability_table(exp, &mut cfg.exploitability, source)?;
    }
    extract_python_lock_files(cfg, raw)?;
    Ok(())
}

const KNOWN_VEX_KEYS: &[&str] = &[
    "product_id",
    "author_name",
    "author_namespace",
    "reachability_not_affected",
    "from_vex",
    "allow_unsigned_vex",
];

fn toml_value_as_f64(value: &toml::Value) -> Option<f64> {
    value
        .as_float()
        .or_else(|| value.as_integer().map(|i| i as f64))
}

/// Known `[exploitability]` table keys (FR-048, SEC-006).
const KNOWN_EXPLOITABILITY_KEYS: &[&str] = &[
    "enabled",
    "min_epss",
    "exit_on_kev",
    "kev_file",
    "epss_file",
    "ttl_secs",
];

/// Parse the `[exploitability]` TOML table (FR-048, SEC-006).
fn apply_toml_exploitability_table(
    table: &toml::map::Map<String, toml::Value>,
    exploitability: &mut vlz_exploitability::ExploitabilityConfig,
    source: &str,
) -> Result<(), ConfigError> {
    for key in table.keys() {
        if !KNOWN_EXPLOITABILITY_KEYS.contains(&key.as_str()) {
            return Err(ConfigError::UnknownKey {
                key: format!("exploitability.{key}"),
                origin: source.to_string(),
            });
        }
    }
    if let Some(v) = table.get("enabled").and_then(|v| v.as_bool()) {
        exploitability.enabled = v;
    }
    if let Some(v) = table.get("min_epss") {
        let Some(n) = toml_value_as_f64(v) else {
            return Err(ConfigError::InvalidExploitability {
                message: format!("min_epss must be a number (from {source})"),
            });
        };
        let v = n as f32;
        if !vlz_exploitability::min_epss_in_range(v) {
            return Err(ConfigError::InvalidExploitability {
                message: format!(
                    "min_epss must be 0.0-1.0 (from {source}); got {v}"
                ),
            });
        }
        exploitability.min_epss = Some(v);
    }
    if let Some(v) = table.get("exit_on_kev").and_then(|v| v.as_bool()) {
        exploitability.exit_on_kev = v;
    }
    if let Some(v) = table.get("kev_file").and_then(|v| v.as_str()) {
        exploitability.kev_file =
            vlz_report::nonempty_optional_id(Some(v.to_string()))
                .map(std::path::PathBuf::from);
    }
    if let Some(v) = table.get("epss_file").and_then(|v| v.as_str()) {
        exploitability.epss_file =
            vlz_report::nonempty_optional_id(Some(v.to_string()))
                .map(std::path::PathBuf::from);
    }
    if let Some(v) = table.get("ttl_secs").and_then(|v| v.as_integer())
        && v >= 0
    {
        exploitability.ttl_secs = v as u64;
    }
    Ok(())
}

fn parse_from_vex_toml_value(
    value: &toml::Value,
    source: &str,
) -> Result<Vec<PathBuf>, ConfigError> {
    let paths: Vec<PathBuf> = match value {
        toml::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, entry) in arr.iter().enumerate() {
                let Some(s) = entry.as_str() else {
                    return Err(ConfigError::InvalidVex {
                        message: format!(
                            "from_vex[{idx}] must be a path string (from {source})"
                        ),
                    });
                };
                out.push(PathBuf::from(s));
            }
            out
        }
        toml::Value::String(s) => {
            parse_csv_list(s).into_iter().map(PathBuf::from).collect()
        }
        _ => {
            return Err(ConfigError::InvalidVex {
                message: format!(
                    "from_vex must be a string or array of paths (from {source})"
                ),
            });
        }
    };
    Ok(paths)
}

fn apply_toml_vex_table(
    table: &toml::map::Map<String, toml::Value>,
    vex: &mut vlz_report::VexConfig,
    from_vex: &mut Vec<PathBuf>,
    source: &str,
) -> Result<(), ConfigError> {
    for key in table.keys() {
        if !KNOWN_VEX_KEYS.contains(&key.as_str()) {
            return Err(ConfigError::UnknownKey {
                key: format!("vex.{key}"),
                origin: source.to_string(),
            });
        }
    }
    if let Some(v) = table.get("product_id").and_then(|v| v.as_str()) {
        vex.product_id = vlz_report::nonempty_optional_id(Some(v.to_string()));
    }
    if let Some(v) = table.get("author_name").and_then(|v| v.as_str()) {
        let trimmed = v.trim();
        vex.author_name = if trimmed.is_empty() {
            vlz_report::DEFAULT_VEX_AUTHOR_NAME.to_string()
        } else {
            trimmed.to_string()
        };
    }
    if let Some(v) = table.get("author_namespace").and_then(|v| v.as_str()) {
        vex.author_namespace =
            vlz_report::nonempty_optional_id(Some(v.to_string()));
    }
    if let Some(v) = table
        .get("reachability_not_affected")
        .and_then(|v| v.as_bool())
    {
        vex.reachability_not_affected = v;
    }
    if let Some(v) = table.get("from_vex") {
        *from_vex = parse_from_vex_toml_value(v, source)?;
    }
    if let Some(v) = table.get("allow_unsigned_vex").and_then(|v| v.as_bool())
    {
        vex.allow_unsigned_vex = v;
    }
    Ok(())
}

#[cfg(feature = "python")]
fn parse_python_lock_files_toml_value(
    value: &toml::Value,
) -> Result<Vec<String>, ConfigError> {
    let raw: Vec<String> = match value {
        toml::Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        toml::Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect(),
        _ => {
            return Err(ConfigError::InvalidPythonLockFiles {
                message: "python.lock_files must be an array or comma-separated string"
                    .to_string(),
            });
        }
    };
    vlz_python::normalize_lock_file_allowlist(&raw)
        .map_err(|message| ConfigError::InvalidPythonLockFiles { message })
}

#[cfg(not(feature = "python"))]
fn parse_python_lock_files_toml_value(
    _value: &toml::Value,
) -> Result<Vec<String>, ConfigError> {
    Ok(Vec::new())
}

fn extract_python_lock_files(
    cfg: &mut EffectiveConfig,
    raw: &str,
) -> Result<(), ConfigError> {
    let Ok(value) = toml::from_str::<toml::Value>(raw) else {
        return Ok(());
    };
    let Some(python) = value.get("python").and_then(|v| v.as_table()) else {
        return Ok(());
    };
    let Some(lock_files) = python.get("lock_files") else {
        return Ok(());
    };
    cfg.python_lock_files = parse_python_lock_files_toml_value(lock_files)?;
    Ok(())
}

fn parse_providers_toml_value(
    value: &toml::Value,
) -> Result<Vec<String>, ConfigError> {
    let raw: Vec<String> = match value {
        toml::Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        toml::Value::String(s) => parse_csv_list(s),
        _ => {
            return Err(ConfigError::InvalidProviders {
                message:
                    "providers must be an array or comma-separated string"
                        .to_string(),
            });
        }
    };
    if raw.is_empty() {
        return Err(ConfigError::InvalidProviders {
            message: EMPTY_PROVIDERS_LIST_MESSAGE.to_string(),
        });
    }
    Ok(raw)
}

fn extract_providers_toml(
    cfg: &mut EffectiveConfig,
    raw: &str,
) -> Result<(), ConfigError> {
    let Ok(value) = toml::from_str::<toml::Value>(raw) else {
        return Ok(());
    };
    let Some(table) = value.as_table() else {
        return Ok(());
    };
    let Some(providers) = table.get("providers") else {
        return Ok(());
    };
    cfg.providers = parse_providers_toml_value(providers)?;
    Ok(())
}

fn validate_python_lock_files(
    cfg: &mut EffectiveConfig,
) -> Result<(), ConfigError> {
    if cfg.python_lock_files.is_empty() {
        return Ok(());
    }
    #[cfg(feature = "python")]
    {
        cfg.python_lock_files =
            vlz_python::normalize_lock_file_allowlist(&cfg.python_lock_files)
                .map_err(|message| ConfigError::InvalidPythonLockFiles {
                    message,
                })?;
    }
    Ok(())
}

/// Apply TOML severity sub-table (e.g. `[severity.v3]`) to the given thresholds (FR-013).
fn apply_toml_severity_table(
    sev: &toml::Table,
    version_key: &str,
    thresholds: &mut vlz_report::SeverityThresholds,
) {
    if let Some(tbl) = sev.get(version_key).and_then(|v| v.as_table()) {
        if let Some(v) = tbl.get("critical_min").and_then(|v| v.as_float()) {
            thresholds.critical_min = v as f32;
        }
        if let Some(v) = tbl.get("high_min").and_then(|v| v.as_float()) {
            thresholds.high_min = v as f32;
        }
        if let Some(v) = tbl.get("medium_min").and_then(|v| v.as_float()) {
            thresholds.medium_min = v as f32;
        }
        if let Some(v) = tbl.get("low_min").and_then(|v| v.as_float()) {
            thresholds.low_min = v as f32;
        }
    }
}

/// Parse `cyclonedx_spec` (`1.6` or `1.7`) after trim.
pub fn parse_cyclonedx_spec(
    value: &str,
    origin: &str,
) -> Result<String, ConfigError> {
    vlz_report::parse_cyclonedx_spec(value)
        .map(str::to_string)
        .map_err(|err| ConfigError::InvalidCycloneDxSpec {
            value: err.value,
            origin: origin.to_string(),
        })
}

/// Parse `scope_gate` (`all` or `production`).
pub fn parse_scope_gate(
    value: &str,
    origin: &str,
) -> Result<String, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "all" => Ok(DEFAULT_SCOPE_GATE.to_string()),
        "production" => Ok(SCOPE_GATE_PRODUCTION.to_string()),
        _ => Err(ConfigError::InvalidScopeGate {
            value: value.to_string(),
            origin: origin.to_string(),
        }),
    }
}

pub fn parse_reachability_mode(
    value: &str,
    origin: &str,
) -> Result<ReachabilityMode, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(ReachabilityMode::Off),
        "tier-b" => Ok(ReachabilityMode::TierB),
        "best-available" => Ok(ReachabilityMode::BestAvailable),
        _ => Err(ConfigError::InvalidReachabilityMode {
            value: value.to_string(),
            origin: origin.to_string(),
        }),
    }
}

/// When true, also extract [lang].regex into language_regexes (only from user config).
/// Catches panics from the toml crate (e.g. malformed numbers) and converts to
/// InvalidToml (SEC-017: user-friendly error instead of crash).
fn apply_file_config(
    cfg: &mut EffectiveConfig,
    raw: &str,
    path: &Path,
    source: &str,
    extract_language_regexes: bool,
) -> Result<(), ConfigError> {
    let path_buf = path.to_path_buf();
    let path_display = user_relative_path(path);
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        apply_file_config_inner(
            cfg,
            raw,
            path,
            source,
            extract_language_regexes,
        )
    })) {
        Ok(r) => r,
        Err(_) => Err(ConfigError::InvalidToml {
            path: path_buf,
            path_display,
            message: "invalid input caused parser error".to_string(),
        }),
    }
}

fn load_file_opt(path: &Path) -> Result<Option<String>, ConfigError> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ConfigError::Io(e)),
    }
}

/// System-wide config path (CFG-002).
fn system_config_path() -> PathBuf {
    #[cfg(any(test, feature = "testing"))]
    {
        if let Some(path) =
            MOCK_SYSTEM_CONFIG_PATH.with(|c| c.borrow().clone())
        {
            return path;
        }
    }
    PathBuf::from("/etc/verilyze.conf")
}

/// Per-user config path (CFG-003).
fn user_config_path() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".config")
        })
        .join("verilyze")
        .join("verilyze.conf")
}

/// Default cache DB path (OP-002 privileged, OP-003 non-privileged).
pub fn default_cache_path() -> PathBuf {
    if is_privileged() {
        PathBuf::from("/var/cache/verilyze/vlz-cache.redb")
    } else {
        cache_home().join("verilyze").join("vlz-cache.redb")
    }
}

/// Default ignore (false-positive) DB path (OP-002, OP-003).
pub fn default_ignore_path() -> PathBuf {
    if is_privileged() {
        // Single string (like default_cache_path) so Windows join does not
        // insert `\` into the privileged Unix path used in tests and docs.
        PathBuf::from(format!(
            "/var/lib/verilyze/{}",
            vlz_db::DEFAULT_IGNORE_FILE_NAME
        ))
    } else {
        data_home()
            .join("verilyze")
            .join(vlz_db::DEFAULT_IGNORE_FILE_NAME)
    }
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    static MOCK_PRIVILEGED: std::cell::RefCell<Option<bool>> =
        const { std::cell::RefCell::new(None) };
    static MOCK_SYSTEM_CONFIG_PATH: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Set mock privileged state for tests. Call with Some(true) to simulate root,
/// Some(false) to force non-root, None to use real implementation.
#[cfg(any(test, feature = "testing"))]
pub fn set_mock_privileged(value: Option<bool>) {
    MOCK_PRIVILEGED.with(|c| *c.borrow_mut() = value);
}

/// Override system config path for tests (`None` restores `/etc/verilyze.conf`).
#[cfg(any(test, feature = "testing"))]
pub fn set_mock_system_config_path(value: Option<PathBuf>) {
    MOCK_SYSTEM_CONFIG_PATH.with(|c| *c.borrow_mut() = value);
}

fn is_privileged() -> bool {
    #[cfg(any(test, feature = "testing"))]
    {
        if let Some(v) = MOCK_PRIVILEGED.with(|c| *c.borrow()) {
            return v;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
            for line in s.lines() {
                if let Some(stripped) = line.strip_prefix("Uid:") {
                    let mut fields = stripped.split_whitespace();
                    let _real = fields.next();
                    let effective =
                        fields.next().and_then(|s| s.parse::<u32>().ok());
                    return effective == Some(0);
                }
            }
        }
        false
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    return false;
    #[cfg(not(unix))]
    return false;
}

fn cache_home() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".cache")
        })
}

fn data_home() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".local")
                .join("share")
        })
}

/// Resolve a secure temp base from explicit inputs (testable without mutating
/// process env). Prefers `xdg_runtime_dir`, then `tmpdir`, then `fallback`.
pub fn secure_temp_base_from(
    xdg_runtime_dir: Option<PathBuf>,
    tmpdir: Option<PathBuf>,
    fallback: PathBuf,
) -> PathBuf {
    xdg_runtime_dir.or(tmpdir).unwrap_or(fallback)
}

/// Base directory for security-sensitive temporary data (e.g. ephemeral venvs).
/// Prefers XDG_RUNTIME_DIR (per-user, not world-writable), then TMPDIR, then
/// std::env::temp_dir(). Use with tempfile::tempdir_in() for atomic creation.
pub fn secure_temp_base() -> PathBuf {
    secure_temp_base_from(
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        std::env::var_os("TMPDIR").map(PathBuf::from),
        std::env::temp_dir(),
    )
}

fn validate_provider_http_timeouts(
    connect_secs: u64,
    request_secs: u64,
) -> Result<(), ConfigError> {
    if connect_secs < 1 {
        return Err(ConfigError::InvalidProviderHttpTimeouts {
            message: format!(
                "provider_http_connect_timeout_secs must be at least 1; got {}",
                connect_secs
            ),
        });
    }
    if request_secs < 1 {
        return Err(ConfigError::InvalidProviderHttpTimeouts {
            message: format!(
                "provider_http_request_timeout_secs must be at least 1; got {}",
                request_secs
            ),
        });
    }
    if connect_secs > MAX_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS {
        return Err(ConfigError::InvalidProviderHttpTimeouts {
            message: format!(
                "provider_http_connect_timeout_secs must be at most {}; got {}",
                MAX_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS, connect_secs
            ),
        });
    }
    if request_secs > MAX_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS {
        return Err(ConfigError::InvalidProviderHttpTimeouts {
            message: format!(
                "provider_http_request_timeout_secs must be at most {}; got {}",
                MAX_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS, request_secs
            ),
        });
    }
    if request_secs < connect_secs {
        return Err(ConfigError::InvalidProviderHttpTimeouts {
            message: format!(
                "provider_http_request_timeout_secs ({}) must be >= provider_http_connect_timeout_secs ({})",
                request_secs, connect_secs
            ),
        });
    }
    Ok(())
}

fn validate_tls_crl_bundle_readable(path: &Path) -> Result<(), ConfigError> {
    let meta = std::fs::metadata(path).map_err(|e| {
        ConfigError::InvalidTlsCrlBundle {
            message: format!("{}: {}", user_relative_path(path), e),
        }
    })?;
    if !meta.is_file() {
        return Err(ConfigError::InvalidTlsCrlBundle {
            message: format!(
                "{} is not a regular file",
                user_relative_path(path)
            ),
        });
    }
    let mut f = std::fs::File::open(path).map_err(|e| {
        ConfigError::InvalidTlsCrlBundle {
            message: format!("{}: {}", user_relative_path(path), e),
        }
    })?;
    let mut buf = [0_u8; 1];
    f.read_exact(&mut buf)
        .map_err(|e| ConfigError::InvalidTlsCrlBundle {
            message: format!("{}: {}", user_relative_path(path), e),
        })?;
    Ok(())
}

/// Build effective config: defaults, then system file, user file, -c file, env, CLI.
/// Validates parallel_queries <= MAX_PARALLEL_QUERIES (FR-012) and
/// parallel_resolutions <= MAX_PARALLEL_RESOLUTIONS (FR-012a).
#[allow(clippy::too_many_arguments)]
pub fn load(
    config_file_override: Option<&str>,
    env_parallel: Option<usize>,
    env_parallel_resolutions: Option<usize>,
    env_cache_db: Option<PathBuf>,
    env_ignore_db: Option<PathBuf>,
    env_cache_ttl_secs: Option<u64>,
    env_min_score: Option<f32>,
    env_min_count: Option<usize>,
    env_exit_code_on_cve: Option<u8>,
    env_fp_exit_code: Option<u8>,
    env_project_id: Option<String>,
    env_backoff_base_ms: Option<u64>,
    env_backoff_max_ms: Option<u64>,
    env_max_retries: Option<u32>,
    env_provider_http_connect_timeout_secs: Option<u64>,
    env_provider_http_request_timeout_secs: Option<u64>,
    env_tls_crl_bundle: Option<PathBuf>,
    cli_parallel: Option<usize>,
    cli_parallel_resolutions: Option<usize>,
    cli_cache_db: Option<&str>,
    cli_ignore_db: Option<&str>,
    cli_cache_ttl_secs: Option<u64>,
    cli_offline: bool,
    cli_benchmark: bool,
    cli_min_score: Option<f32>,
    cli_min_count: Option<usize>,
    cli_exit_code_on_cve: Option<u8>,
    cli_fp_exit_code: Option<u8>,
    cli_project_id: Option<String>,
    cli_package_manager_required: bool,
    cli_backoff_base_ms: Option<u64>,
    cli_backoff_max_ms: Option<u64>,
    cli_max_retries: Option<u32>,
    cli_provider_http_connect_timeout_secs: Option<u64>,
    cli_provider_http_request_timeout_secs: Option<u64>,
    cli_tls_crl_bundle: Option<String>,
    // FR-013, CFG-005: severity threshold overrides from environment variables.
    env_severity: SeverityOverrides,
    // FR-013, CFG-006: severity threshold overrides from CLI flags; takes precedence over env.
    cli_severity: SeverityOverrides,
) -> Result<EffectiveConfig, ConfigError> {
    load_with_reachability_overrides(
        config_file_override,
        env_parallel,
        env_parallel_resolutions,
        env_cache_db,
        env_ignore_db,
        env_cache_ttl_secs,
        env_min_score,
        env_min_count,
        env_exit_code_on_cve,
        env_fp_exit_code,
        env_project_id,
        env_backoff_base_ms,
        env_backoff_max_ms,
        env_max_retries,
        env_provider_http_connect_timeout_secs,
        env_provider_http_request_timeout_secs,
        env_tls_crl_bundle,
        cli_parallel,
        cli_parallel_resolutions,
        cli_cache_db,
        cli_ignore_db,
        cli_cache_ttl_secs,
        cli_offline,
        cli_benchmark,
        cli_min_score,
        cli_min_count,
        cli_exit_code_on_cve,
        cli_fp_exit_code,
        cli_project_id,
        cli_package_manager_required,
        cli_backoff_base_ms,
        cli_backoff_max_ms,
        cli_max_retries,
        cli_provider_http_connect_timeout_secs,
        cli_provider_http_request_timeout_secs,
        cli_tls_crl_bundle,
        None,
        None,
        false,
        false,
        false,
        false,
        env_severity,
        cli_severity,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn load_with_reachability_overrides(
    config_file_override: Option<&str>,
    env_parallel: Option<usize>,
    env_parallel_resolutions: Option<usize>,
    env_cache_db: Option<PathBuf>,
    env_ignore_db: Option<PathBuf>,
    env_cache_ttl_secs: Option<u64>,
    env_min_score: Option<f32>,
    env_min_count: Option<usize>,
    env_exit_code_on_cve: Option<u8>,
    env_fp_exit_code: Option<u8>,
    env_project_id: Option<String>,
    env_backoff_base_ms: Option<u64>,
    env_backoff_max_ms: Option<u64>,
    env_max_retries: Option<u32>,
    env_provider_http_connect_timeout_secs: Option<u64>,
    env_provider_http_request_timeout_secs: Option<u64>,
    env_tls_crl_bundle: Option<PathBuf>,
    cli_parallel: Option<usize>,
    cli_parallel_resolutions: Option<usize>,
    cli_cache_db: Option<&str>,
    cli_ignore_db: Option<&str>,
    cli_cache_ttl_secs: Option<u64>,
    cli_offline: bool,
    cli_benchmark: bool,
    cli_min_score: Option<f32>,
    cli_min_count: Option<usize>,
    cli_exit_code_on_cve: Option<u8>,
    cli_fp_exit_code: Option<u8>,
    cli_project_id: Option<String>,
    cli_package_manager_required: bool,
    cli_backoff_base_ms: Option<u64>,
    cli_backoff_max_ms: Option<u64>,
    cli_max_retries: Option<u32>,
    cli_provider_http_connect_timeout_secs: Option<u64>,
    cli_provider_http_request_timeout_secs: Option<u64>,
    cli_tls_crl_bundle: Option<String>,
    env_reachability_mode: Option<ReachabilityMode>,
    cli_reachability_mode: Option<ReachabilityMode>,
    cli_keep_ephemeral_venv: bool,
    cli_allow_dependency_code_execution: bool,
    cli_allow_direct_only_fallback: bool,
    cli_fail_fast: bool,
    // FR-013, CFG-005: severity threshold overrides from environment variables.
    env_severity: SeverityOverrides,
    // FR-013, CFG-006: severity threshold overrides from CLI flags; takes precedence over env.
    cli_severity: SeverityOverrides,
) -> Result<EffectiveConfig, ConfigError> {
    let mut cfg = EffectiveConfig {
        parallel_queries: DEFAULT_PARALLEL_QUERIES,
        parallel_resolutions: default_parallel_resolutions(),
        cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
        backoff_base_ms: DEFAULT_BACKOFF_BASE_MS,
        backoff_max_ms: DEFAULT_BACKOFF_MAX_MS,
        max_retries: DEFAULT_MAX_RETRIES,
        provider_http_connect_timeout_secs:
            DEFAULT_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS,
        provider_http_request_timeout_secs:
            DEFAULT_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS,
        ..Default::default()
    };

    // 1) System config
    let sys_path = system_config_path();
    if let Ok(Some(ref raw)) = load_file_opt(&sys_path) {
        apply_file_config(&mut cfg, raw.as_str(), &sys_path, "system", false)?;
    }

    // 2) User config, or -c file if supplied (same precedence level)
    let user_path = user_config_path();
    let path_to_load = config_file_override
        .map(PathBuf::from)
        .unwrap_or_else(|| user_path.clone());
    if let Ok(Some(ref raw)) = load_file_opt(&path_to_load) {
        apply_file_config(
            &mut cfg,
            raw.as_str(),
            &path_to_load,
            "user",
            true,
        )?;
    }
    cfg.config_file = config_file_override.map(PathBuf::from);

    // 4) Environment (VLZ_*)
    if let Some(n) = env_parallel {
        cfg.parallel_queries = n;
    }
    if let Some(n) = env_parallel_resolutions {
        cfg.parallel_resolutions = n;
    }
    if let Some(p) = env_cache_db {
        cfg.cache_db = Some(p);
    }
    if let Some(p) = env_ignore_db {
        cfg.ignore_db = Some(p);
    }
    if let Some(n) = env_cache_ttl_secs {
        cfg.cache_ttl_secs = n;
    }
    if let Some(s) = env_min_score {
        cfg.min_score = s;
    }
    if let Some(n) = env_min_count {
        cfg.min_count = n;
    }
    if let Some(c) = env_exit_code_on_cve {
        cfg.exit_code_on_cve = Some(c);
    }
    if let Some(c) = env_fp_exit_code {
        cfg.fp_exit_code = Some(c);
    }
    if let Some(id) = env_project_id {
        cfg.project_id = Some(id);
    }
    if let Some(n) = env_backoff_base_ms {
        cfg.backoff_base_ms = n;
    }
    if let Some(n) = env_backoff_max_ms {
        cfg.backoff_max_ms = n;
    }
    if let Some(n) = env_max_retries {
        cfg.max_retries = n;
    }
    if let Some(n) = env_provider_http_connect_timeout_secs {
        cfg.provider_http_connect_timeout_secs = n;
    }
    if let Some(n) = env_provider_http_request_timeout_secs {
        cfg.provider_http_request_timeout_secs = n;
    }
    if let Some(p) = env_tls_crl_bundle {
        cfg.tls_crl_bundle = Some(p);
    }
    if let Some(dirs) = env_scan_exclude_dirs() {
        cfg.scan_exclude_dirs = dirs;
    }
    if let Some(names) = env_providers() {
        if names.is_empty() {
            return Err(ConfigError::InvalidProviders {
                message: EMPTY_PROVIDERS_LIST_MESSAGE.to_string(),
            });
        }
        cfg.providers = names;
    }
    #[cfg(feature = "python")]
    if let Some(files) = env_python_lock_files() {
        cfg.python_lock_files = files;
    }
    if let Some(mode) = env_reachability_mode {
        cfg.reachability_mode = mode;
    }
    if let Some(v) = env_exit_on_reachable() {
        cfg.exit_on_reachable = v;
    }
    if let Some(gate) = env_scope_gate()? {
        cfg.scope_gate = gate;
    }
    if let Some(spec) = env_cyclonedx_spec()? {
        cfg.cyclonedx_spec = spec;
    }
    if let Some(p) = env_baseline() {
        cfg.baseline = Some(p);
    }
    if let Some(v) = env_keep_ephemeral_venv() {
        cfg.keep_ephemeral_venv = v;
    }
    if let Some(v) = env_allow_dependency_code_execution() {
        cfg.allow_dependency_code_execution = v;
    }
    if let Some(v) = env_allow_direct_only_fallback() {
        cfg.allow_direct_only_fallback = v;
    }
    if let Some(v) = env_fail_fast() {
        cfg.fail_fast = v;
    }
    if let Some(v) = env_lsp_folder_trust() {
        cfg.lsp_folder_trust = v;
    }
    apply_env_vex_overrides(&mut cfg.vex, &mut cfg.from_vex);
    apply_env_exploitability_overrides(&mut cfg.exploitability)?;

    // 5) CLI
    if let Some(n) = cli_parallel {
        cfg.parallel_queries = n;
    }
    if let Some(n) = cli_parallel_resolutions {
        cfg.parallel_resolutions = n;
    }
    if let Some(p) = cli_cache_db {
        cfg.cache_db = Some(PathBuf::from(p));
    }
    if let Some(p) = cli_ignore_db {
        cfg.ignore_db = Some(PathBuf::from(p));
    }
    if let Some(n) = cli_cache_ttl_secs {
        cfg.cache_ttl_secs = n;
    }
    cfg.offline = cli_offline;
    cfg.benchmark = cli_benchmark;
    if let Some(s) = cli_min_score {
        cfg.min_score = s;
    }
    if let Some(n) = cli_min_count {
        cfg.min_count = n;
    }
    if let Some(c) = cli_exit_code_on_cve {
        cfg.exit_code_on_cve = Some(c);
    }
    if let Some(c) = cli_fp_exit_code {
        cfg.fp_exit_code = Some(c);
    }
    if let Some(id) = cli_project_id {
        cfg.project_id = Some(id);
    }
    cfg.package_manager_required = cli_package_manager_required;
    if let Some(n) = cli_backoff_base_ms {
        cfg.backoff_base_ms = n;
    }
    if let Some(n) = cli_backoff_max_ms {
        cfg.backoff_max_ms = n;
    }
    if let Some(n) = cli_max_retries {
        cfg.max_retries = n;
    }
    if let Some(n) = cli_provider_http_connect_timeout_secs {
        cfg.provider_http_connect_timeout_secs = n;
    }
    if let Some(n) = cli_provider_http_request_timeout_secs {
        cfg.provider_http_request_timeout_secs = n;
    }
    if let Some(p) = cli_tls_crl_bundle {
        cfg.tls_crl_bundle = Some(PathBuf::from(p));
    }
    if let Some(mode) = cli_reachability_mode {
        cfg.reachability_mode = mode;
    }
    if cli_keep_ephemeral_venv {
        cfg.keep_ephemeral_venv = true;
    }
    if cli_allow_dependency_code_execution {
        cfg.allow_dependency_code_execution = true;
    }
    if cli_allow_direct_only_fallback {
        cfg.allow_direct_only_fallback = true;
    }
    if cli_fail_fast {
        cfg.fail_fast = true;
    }

    validate_provider_http_timeouts(
        cfg.provider_http_connect_timeout_secs,
        cfg.provider_http_request_timeout_secs,
    )?;

    if let Some(ref p) = cfg.tls_crl_bundle {
        validate_tls_crl_bundle_readable(p)?;
    }

    if cfg.parallel_queries > MAX_PARALLEL_QUERIES {
        return Err(ConfigError::ParallelTooHigh {
            value: cfg.parallel_queries,
            max: MAX_PARALLEL_QUERIES,
        });
    }

    if cfg.parallel_resolutions > MAX_PARALLEL_RESOLUTIONS {
        return Err(ConfigError::ParallelResolutionsTooHigh {
            value: cfg.parallel_resolutions,
            max: MAX_PARALLEL_RESOLUTIONS,
        });
    }

    if cfg.parallel_resolutions < 1 {
        return Err(ConfigError::ParallelResolutionsTooLow {
            value: cfg.parallel_resolutions,
            min: 1,
        });
    }

    // FR-013: apply severity threshold overrides (env first, then CLI).
    apply_severity_overrides(&mut cfg.severity, &env_severity);
    apply_severity_overrides(&mut cfg.severity, &cli_severity);

    validate_python_lock_files(&mut cfg)?;

    Ok(cfg)
}

/// Read VLZ_* environment variables for config (CFG-005).
pub fn env_parallel() -> Option<usize> {
    std::env::var("VLZ_PARALLEL_QUERIES")
        .ok()
        .and_then(|s| s.parse().ok())
}

pub fn env_parallel_resolutions() -> Option<usize> {
    std::env::var("VLZ_PARALLEL_RESOLUTIONS")
        .ok()
        .and_then(|s| s.parse().ok())
}

pub fn env_cache_db() -> Option<PathBuf> {
    std::env::var("VLZ_CACHE_DB").ok().map(PathBuf::from)
}

pub fn env_ignore_db() -> Option<PathBuf> {
    std::env::var("VLZ_IGNORE_DB").ok().map(PathBuf::from)
}

/// Read VLZ_CACHE_TTL_SECS (OP-011, CFG-005).
pub fn env_cache_ttl_secs() -> Option<u64> {
    std::env::var("VLZ_CACHE_TTL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
}

pub fn env_min_score() -> Option<f32> {
    std::env::var("VLZ_MIN_SCORE")
        .ok()
        .and_then(|s| s.parse().ok())
}

pub fn env_min_count() -> Option<usize> {
    std::env::var("VLZ_MIN_COUNT")
        .ok()
        .and_then(|s| s.parse().ok())
}

pub fn env_exit_code_on_cve() -> Option<u8> {
    std::env::var("VLZ_EXIT_CODE_ON_CVE")
        .ok()
        .and_then(|s| s.parse().ok())
}

pub fn env_fp_exit_code() -> Option<u8> {
    std::env::var("VLZ_FP_EXIT_CODE")
        .ok()
        .and_then(|s| s.parse().ok())
}

/// Read VLZ_PROJECT_ID (FR-015, CFG-005); scopes false-positive filtering.
pub fn env_project_id() -> Option<String> {
    std::env::var("VLZ_PROJECT_ID").ok()
}

/// Apply `VLZ_VEX_*` / `VLZ_FROM_VEX` / `VLZ_ALLOW_UNSIGNED_VEX` overrides
/// (FR-046, FR-049, CFG-005).
pub fn apply_env_vex_overrides(
    vex: &mut vlz_report::VexConfig,
    from_vex: &mut Vec<PathBuf>,
) {
    if let Ok(v) = std::env::var("VLZ_VEX_PRODUCT_ID") {
        vex.product_id = vlz_report::nonempty_optional_id(Some(v));
    }
    if let Ok(v) = std::env::var("VLZ_VEX_AUTHOR_NAME") {
        let trimmed = v.trim();
        vex.author_name = if trimmed.is_empty() {
            vlz_report::DEFAULT_VEX_AUTHOR_NAME.to_string()
        } else {
            trimmed.to_string()
        };
    }
    if let Ok(v) = std::env::var("VLZ_VEX_AUTHOR_NAMESPACE") {
        vex.author_namespace = vlz_report::nonempty_optional_id(Some(v));
    }
    if let Ok(v) = std::env::var("VLZ_VEX_REACHABILITY_NOT_AFFECTED") {
        let lower = v.to_ascii_lowercase();
        if matches!(lower.as_str(), "1" | "true" | "yes" | "on") {
            vex.reachability_not_affected = true;
        } else if matches!(lower.as_str(), "0" | "false" | "no" | "off") {
            vex.reachability_not_affected = false;
        }
    }
    if let Ok(v) = std::env::var("VLZ_FROM_VEX") {
        *from_vex =
            parse_csv_list(&v).into_iter().map(PathBuf::from).collect();
    }
    if let Ok(v) = std::env::var("VLZ_ALLOW_UNSIGNED_VEX") {
        let lower = v.to_ascii_lowercase();
        if matches!(lower.as_str(), "1" | "true" | "yes" | "on") {
            vex.allow_unsigned_vex = true;
        } else if matches!(lower.as_str(), "0" | "false" | "no" | "off") {
            vex.allow_unsigned_vex = false;
        }
    }
}

fn parse_exploitability_min_epss_env_value(
    trimmed: &str,
) -> Result<Option<f32>, ConfigError> {
    if trimmed.is_empty() {
        return Ok(None);
    }
    let n = trimmed.parse::<f64>().map_err(|_| {
        ConfigError::InvalidExploitability {
            message: format!(
                "VLZ_EXPLOITABILITY_MIN_EPSS is not a number: {trimmed}"
            ),
        }
    })?;
    let f = n as f32;
    if !vlz_exploitability::min_epss_in_range(f) {
        return Err(ConfigError::InvalidExploitability {
            message: format!(
                "VLZ_EXPLOITABILITY_MIN_EPSS must be 0.0-1.0; got {f}"
            ),
        });
    }
    Ok(Some(f))
}

/// Apply `VLZ_EXPLOITABILITY_*` environment overrides (FR-048, CFG-005).
pub fn apply_env_exploitability_overrides(
    exploitability: &mut vlz_exploitability::ExploitabilityConfig,
) -> Result<(), ConfigError> {
    if let Ok(v) = std::env::var("VLZ_EXPLOITABILITY_ENABLED") {
        let lower = v.to_ascii_lowercase();
        if matches!(lower.as_str(), "1" | "true" | "yes" | "on") {
            exploitability.enabled = true;
        } else if matches!(lower.as_str(), "0" | "false" | "no" | "off") {
            exploitability.enabled = false;
        }
    }
    if let Ok(v) = std::env::var("VLZ_EXPLOITABILITY_MIN_EPSS")
        && let Some(f) = parse_exploitability_min_epss_env_value(v.trim())?
    {
        exploitability.min_epss = Some(f);
    }
    if let Ok(v) = std::env::var("VLZ_EXPLOITABILITY_EXIT_ON_KEV") {
        let lower = v.to_ascii_lowercase();
        if matches!(lower.as_str(), "1" | "true" | "yes" | "on") {
            exploitability.exit_on_kev = true;
        } else if matches!(lower.as_str(), "0" | "false" | "no" | "off") {
            exploitability.exit_on_kev = false;
        }
    }
    if let Ok(v) = std::env::var("VLZ_EXPLOITABILITY_KEV_FILE") {
        exploitability.kev_file = vlz_report::nonempty_optional_id(Some(v))
            .map(std::path::PathBuf::from);
    }
    if let Ok(v) = std::env::var("VLZ_EXPLOITABILITY_EPSS_FILE") {
        exploitability.epss_file = vlz_report::nonempty_optional_id(Some(v))
            .map(std::path::PathBuf::from);
    }
    if let Ok(v) = std::env::var("VLZ_EXPLOITABILITY_TTL_SECS")
        && let Ok(n) = v.trim().parse::<u64>()
    {
        exploitability.ttl_secs = n;
    }
    Ok(())
}

/// Read VLZ_BACKOFF_BASE_MS (OP-010, CFG-005).
pub fn env_backoff_base_ms() -> Option<u64> {
    std::env::var("VLZ_BACKOFF_BASE_MS")
        .ok()
        .and_then(|s| s.parse().ok())
}

/// Read VLZ_BACKOFF_MAX_MS (OP-010, CFG-005).
pub fn env_backoff_max_ms() -> Option<u64> {
    std::env::var("VLZ_BACKOFF_MAX_MS")
        .ok()
        .and_then(|s| s.parse().ok())
}

/// Read VLZ_MAX_RETRIES (OP-010, CFG-005).
pub fn env_max_retries() -> Option<u32> {
    std::env::var("VLZ_MAX_RETRIES")
        .ok()
        .and_then(|s| s.parse().ok())
}

/// Read `VLZ_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS` (OP-010, CFG-005).
pub fn env_provider_http_connect_timeout_secs() -> Option<u64> {
    std::env::var("VLZ_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
}

/// Read `VLZ_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS` (OP-010, CFG-005).
pub fn env_provider_http_request_timeout_secs() -> Option<u64> {
    std::env::var("VLZ_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
}

/// Read `VLZ_TLS_CRL_BUNDLE` (SEC-024, CFG-005): PEM CRL bundle path (Linux only).
pub fn env_tls_crl_bundle() -> Option<PathBuf> {
    std::env::var_os("VLZ_TLS_CRL_BUNDLE").map(PathBuf::from)
}

/// Read `VLZ_REACHABILITY_MODE`.
pub fn env_reachability_mode() -> Option<ReachabilityMode> {
    std::env::var("VLZ_REACHABILITY_MODE")
        .ok()
        .and_then(|v| parse_reachability_mode(&v, "environment").ok())
}

/// Split a comma-separated list; trim and drop empty tokens.
pub fn parse_csv_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Read `VLZ_SCAN_EXCLUDE_DIRS` as comma-separated directory names.
pub fn env_scan_exclude_dirs() -> Option<Vec<String>> {
    std::env::var("VLZ_SCAN_EXCLUDE_DIRS")
        .ok()
        .map(|raw| parse_csv_list(&raw))
}

/// Read `VLZ_PROVIDERS` as comma-separated CVE provider names (FR-019-EXT).
pub fn env_providers() -> Option<Vec<String>> {
    std::env::var("VLZ_PROVIDERS")
        .ok()
        .map(|raw| parse_csv_list(&raw))
}

/// Read `VLZ_PYTHON_LOCK_FILES` as comma-separated lock file basenames.
#[cfg(feature = "python")]
pub fn env_python_lock_files() -> Option<Vec<String>> {
    std::env::var(vlz_python::PYTHON_LOCK_FILES_ENV)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
}

fn parse_env_bool_var(name: &str) -> Option<bool> {
    std::env::var(name).ok().map(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Read `VLZ_EXIT_ON_REACHABLE` (FR-032 CI gate).
/// Accepts `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`.
pub fn env_exit_on_reachable() -> Option<bool> {
    let Ok(v) = std::env::var("VLZ_EXIT_ON_REACHABLE") else {
        return None;
    };
    let lower = v.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "1" | "true" | "yes" | "on") {
        Some(true)
    } else if matches!(lower.as_str(), "0" | "false" | "no" | "off") {
        Some(false)
    } else {
        None
    }
}

/// `VLZ_CYCLONEDX_SPEC` (`1.6` or `1.7`). Invalid values fail closed.
pub fn env_cyclonedx_spec() -> Result<Option<String>, ConfigError> {
    let Ok(v) = std::env::var("VLZ_CYCLONEDX_SPEC") else {
        return Ok(None);
    };
    if v.trim().is_empty() {
        return Ok(None);
    }
    parse_cyclonedx_spec(&v, "VLZ_CYCLONEDX_SPEC").map(Some)
}

/// `VLZ_SCOPE_GATE` (`all` or `production`). Invalid values fail closed.
pub fn env_scope_gate() -> Result<Option<String>, ConfigError> {
    let Ok(v) = std::env::var("VLZ_SCOPE_GATE") else {
        return Ok(None);
    };
    if v.trim().is_empty() {
        return Ok(None);
    }
    parse_scope_gate(&v, "VLZ_SCOPE_GATE").map(Some)
}

/// `Some(path)` unless `raw` is empty or whitespace (FR-050 `baseline`).
fn nonempty_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

/// Read `VLZ_BASELINE` (FR-050). Empty values are ignored.
pub fn env_baseline() -> Option<PathBuf> {
    std::env::var("VLZ_BASELINE")
        .ok()
        .and_then(|v| nonempty_path(&v))
}

/// Read `VLZ_KEEP_EPHEMERAL_VENV` (FR-023 debug).
pub fn env_keep_ephemeral_venv() -> Option<bool> {
    parse_env_bool_var("VLZ_KEEP_EPHEMERAL_VENV")
}

/// Read `VLZ_ALLOW_DEPENDENCY_CODE_EXECUTION` (SEC-023).
pub fn env_allow_dependency_code_execution() -> Option<bool> {
    parse_env_bool_var("VLZ_ALLOW_DEPENDENCY_CODE_EXECUTION")
}

/// Read `VLZ_ALLOW_DIRECT_ONLY_FALLBACK` (FR-022, FR-022a).
pub fn env_allow_direct_only_fallback() -> Option<bool> {
    parse_env_bool_var("VLZ_ALLOW_DIRECT_ONLY_FALLBACK")
}

/// Read `VLZ_FAIL_FAST` (FR-037).
pub fn env_fail_fast() -> Option<bool> {
    parse_env_bool_var("VLZ_FAIL_FAST")
}

/// FR-043 / CFG-005: folder trust for writing LSP apply Code Actions.
pub fn env_lsp_folder_trust() -> Option<bool> {
    parse_env_bool_var("VLZ_LSP_FOLDER_TRUST")
}

/// Read all VLZ_SEVERITY_* env vars and return a `SeverityOverrides` (FR-013, CFG-005).
pub fn env_severity_overrides() -> SeverityOverrides {
    fn read_f32(name: &str) -> Option<f32> {
        std::env::var(name).ok().and_then(|s| s.parse().ok())
    }
    SeverityOverrides {
        v2_critical: read_f32("VLZ_SEVERITY_V2_CRITICAL_MIN"),
        v2_high: read_f32("VLZ_SEVERITY_V2_HIGH_MIN"),
        v2_medium: read_f32("VLZ_SEVERITY_V2_MEDIUM_MIN"),
        v2_low: read_f32("VLZ_SEVERITY_V2_LOW_MIN"),
        v3_critical: read_f32("VLZ_SEVERITY_V3_CRITICAL_MIN"),
        v3_high: read_f32("VLZ_SEVERITY_V3_HIGH_MIN"),
        v3_medium: read_f32("VLZ_SEVERITY_V3_MEDIUM_MIN"),
        v3_low: read_f32("VLZ_SEVERITY_V3_LOW_MIN"),
        v4_critical: read_f32("VLZ_SEVERITY_V4_CRITICAL_MIN"),
        v4_high: read_f32("VLZ_SEVERITY_V4_HIGH_MIN"),
        v4_medium: read_f32("VLZ_SEVERITY_V4_MEDIUM_MIN"),
        v4_low: read_f32("VLZ_SEVERITY_V4_LOW_MIN"),
    }
}

/// Apply a `SeverityOverrides` to a `SeverityConfig` (FR-013).
/// Each `Some` value overwrites the corresponding threshold; `None` keeps the existing value.
pub fn apply_severity_overrides(
    config: &mut vlz_report::SeverityConfig,
    overrides: &SeverityOverrides,
) {
    macro_rules! apply {
        ($field:expr, $opt:expr) => {
            if let Some(v) = $opt {
                $field = v;
            }
        };
    }
    apply!(config.v2.critical_min, overrides.v2_critical);
    apply!(config.v2.high_min, overrides.v2_high);
    apply!(config.v2.medium_min, overrides.v2_medium);
    apply!(config.v2.low_min, overrides.v2_low);
    apply!(config.v3.critical_min, overrides.v3_critical);
    apply!(config.v3.high_min, overrides.v3_high);
    apply!(config.v3.medium_min, overrides.v3_medium);
    apply!(config.v3.low_min, overrides.v3_low);
    apply!(config.v4.critical_min, overrides.v4_critical);
    apply!(config.v4.high_min, overrides.v4_high);
    apply!(config.v4.medium_min, overrides.v4_medium);
    apply!(config.v4.low_min, overrides.v4_low);
}

/// Set a config key (e.g. python.regex) in the given config file path (FR-006).
fn set_config_key_in_path(
    path: &Path,
    key: &str,
    value: &str,
) -> Result<(), ConfigError> {
    // Always create parents (idempotent). Avoid exists()-then-create races that
    // can yield Io(NotFound) under parallel lib tests on Linux CI.
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let raw = load_file_opt(path)?.unwrap_or_else(String::new);
    // toml 1.0: Value::FromStr parses single values; use Table for documents.
    let mut root: toml::Table = if raw.trim().is_empty() {
        toml::Table::new()
    } else {
        toml::from_str(&raw).map_err(|e: toml::de::Error| {
            ConfigError::InvalidToml {
                path: path.to_path_buf(),
                path_display: user_relative_path(path),
                message: e.to_string(),
            }
        })?
    };
    let parts: Vec<&str> = key.splitn(2, '.').collect();
    if parts.len() != 2 {
        return Err(ConfigError::UnknownKey {
            key: key.to_string(),
            origin: "config set".to_string(),
        });
    }
    let (table_key, sub_key) = (parts[0], parts[1]);
    let entry = root
        .entry(table_key.to_string())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let inner =
        entry
            .as_table_mut()
            .ok_or_else(|| ConfigError::UnknownKey {
                key: key.to_string(),
                origin: "config set".to_string(),
            })?;
    if table_key == "python" && sub_key == "lock_files" {
        let entries: Vec<toml::Value> = value
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(|part| toml::Value::String(part.to_string()))
            .collect();
        inner.insert(sub_key.to_string(), toml::Value::Array(entries));
    } else {
        inner.insert(
            sub_key.to_string(),
            toml::Value::String(value.to_string()),
        );
    }
    let out = toml::to_string_pretty(&root).map_err(|e| {
        ConfigError::InvalidToml {
            path: path.to_path_buf(),
            path_display: user_relative_path(path),
            message: e.to_string(),
        }
    })?;
    std::fs::write(path, out)?;
    Ok(())
}

/// Set a config key (e.g. python.regex) in the user config file (FR-006).
pub fn set_config_key(key: &str, value: &str) -> Result<(), ConfigError> {
    let path = user_config_path();
    set_config_key_in_path(&path, key, value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stable base for test tempdirs (ignores process `TMPDIR`).
    ///
    /// Intentionally mirrors the remediator test helper: there is no shared
    /// test crate, and `vlz-remediate` cannot depend on `vlz`.
    fn stable_test_temp_base() -> PathBuf {
        #[cfg(unix)]
        {
            PathBuf::from("/tmp")
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir()
        }
    }

    fn test_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("vlz-config-")
            .tempdir_in(stable_test_temp_base())
            .expect("create isolated test tempdir")
    }

    /// Isolate `load` from host `/etc/verilyze.conf` and `VLZ_SCAN_EXCLUDE_DIRS`.
    ///
    /// Does not override `XDG_CONFIG_HOME` so callers can still pin a user
    /// config directory. Prefer [`with_isolated_load_env_empty_xdg`] when the
    /// test must also ignore the real user config.
    fn with_isolated_load_env<R>(f: impl FnOnce() -> R) -> R {
        let dir = test_tempdir();
        let absent_system = dir.path().join("absent-system-verilyze.conf");
        set_mock_system_config_path(Some(absent_system));
        let _clear = ClearSystemConfigMock;
        temp_env::with_vars(
            [
                ("VLZ_SCAN_EXCLUDE_DIRS", None::<&str>),
                ("VLZ_PROVIDERS", None::<&str>),
            ],
            f,
        )
    }

    /// Like [`with_isolated_load_env`], and also pin empty `XDG_CONFIG_HOME`.
    fn with_isolated_load_env_empty_xdg<R>(f: impl FnOnce() -> R) -> R {
        let dir = test_tempdir();
        let xdg = dir.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let xdg_str = xdg.to_string_lossy().into_owned();
        let absent_system = dir.path().join("absent-system-verilyze.conf");
        set_mock_system_config_path(Some(absent_system));
        let _clear = ClearSystemConfigMock;
        temp_env::with_vars(
            [
                ("VLZ_SCAN_EXCLUDE_DIRS", None::<&str>),
                ("VLZ_PROVIDERS", None::<&str>),
                ("XDG_CONFIG_HOME", Some(xdg_str.as_str())),
            ],
            f,
        )
    }

    struct ClearSystemConfigMock;

    impl Drop for ClearSystemConfigMock {
        fn drop(&mut self) {
            set_mock_system_config_path(None);
        }
    }

    /// Invoke [`load`] with defaults except optional parallel overrides.
    fn load_parallel_test(
        config_file: Option<&str>,
        env_parallel: Option<usize>,
        env_parallel_resolutions: Option<usize>,
        cli_parallel: Option<usize>,
        cli_parallel_resolutions: Option<usize>,
    ) -> Result<EffectiveConfig, ConfigError> {
        with_isolated_load_env(|| {
            load(
                config_file,
                env_parallel,
                env_parallel_resolutions,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                cli_parallel,
                cli_parallel_resolutions,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                SeverityOverrides::default(),
                SeverityOverrides::default(),
            )
        })
    }

    fn load_no_severity(config_file: Option<&str>) -> EffectiveConfig {
        load_parallel_test(config_file, None, None, None, None).unwrap()
    }

    #[test]
    fn load_defaults_when_no_files() {
        with_isolated_load_env_empty_xdg(|| {
            let cfg = load_no_severity(None);
            assert_eq!(cfg.parallel_queries, DEFAULT_PARALLEL_QUERIES);
            assert_eq!(
                cfg.parallel_resolutions,
                default_parallel_resolutions()
            );
            assert_eq!(cfg.cache_ttl_secs, DEFAULT_CACHE_TTL_SECS);
            assert_eq!(cfg.backoff_base_ms, DEFAULT_BACKOFF_BASE_MS);
            assert_eq!(cfg.max_retries, DEFAULT_MAX_RETRIES);
            assert_eq!(
                cfg.provider_http_connect_timeout_secs,
                DEFAULT_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS
            );
            assert_eq!(
                cfg.provider_http_request_timeout_secs,
                DEFAULT_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS
            );
        });
    }

    #[test]
    fn mock_system_config_path_loads_file() {
        let dir = test_tempdir();
        let sys = dir.path().join("system.conf");
        std::fs::write(&sys, "parallel_queries = 11\n").unwrap();
        let xdg = dir.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let xdg_str = xdg.to_string_lossy().into_owned();
        set_mock_system_config_path(Some(sys));
        let _clear = ClearSystemConfigMock;
        temp_env::with_vars(
            [
                ("VLZ_SCAN_EXCLUDE_DIRS", None::<&str>),
                ("VLZ_PROVIDERS", None::<&str>),
                ("XDG_CONFIG_HOME", Some(xdg_str.as_str())),
            ],
            || {
                let cfg = load(
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Default::default(),
                    Default::default(),
                )
                .unwrap();
                assert_eq!(cfg.parallel_queries, 11);
            },
        );
    }

    #[test]
    fn mock_system_config_path_none_restores_default() {
        set_mock_system_config_path(Some(PathBuf::from("/tmp/custom.conf")));
        assert_eq!(system_config_path(), PathBuf::from("/tmp/custom.conf"));
        set_mock_system_config_path(None);
        assert_eq!(system_config_path(), PathBuf::from("/etc/verilyze.conf"));
    }

    #[test]
    fn load_rejects_missing_tls_crl_bundle_sec021() {
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let conf = dir.path().join("verilyze.conf");
            std::fs::write(
                &conf,
                "tls_crl_bundle = \"/no/such/crl-bundle.pem\"\n",
            )
            .unwrap();
            let path_str = conf.to_string_lossy().into_owned();
            let r = load(
                Some(path_str.as_str()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                Default::default(),
                Default::default(),
            );
            assert!(matches!(r, Err(ConfigError::InvalidTlsCrlBundle { .. })));
        });
    }

    #[test]
    fn load_parallel_too_high_fr012() {
        let r = load_parallel_test(None, None, None, Some(51), None);
        assert!(matches!(
            r,
            Err(ConfigError::ParallelTooHigh { value: 51, max: 50 })
        ));
    }

    #[test]
    fn load_parallel_resolutions_too_high_fr012a() {
        let r = load_parallel_test(None, None, Some(33), None, None);
        assert!(matches!(
            r,
            Err(ConfigError::ParallelResolutionsTooHigh {
                value: 33,
                max: 32
            })
        ));
    }

    #[test]
    fn load_parallel_resolutions_zero_rejected_fr012a() {
        let r = load_parallel_test(None, None, Some(0), None, None);
        assert!(matches!(
            r,
            Err(ConfigError::ParallelResolutionsTooLow { value: 0, min: 1 })
        ));
        let r = load_parallel_test(None, None, None, None, Some(0));
        assert!(matches!(
            r,
            Err(ConfigError::ParallelResolutionsTooLow { value: 0, min: 1 })
        ));
    }

    #[test]
    fn parse_and_validate_toml_malformed_number_returns_error_sec017() {
        // Input that triggers toml_parser panic (e.g. "0onccbttj" after =).
        // SEC-017: we must return error, not panic.
        let r = parse_and_validate_toml(
            "min_score =0onccbttj_secs = 8\nmin_count = 33333333333333333333333333",
        );
        assert!(r.is_err());
    }

    #[test]
    fn parse_and_validate_toml_malformed_fuzz_inputs_returns_error_sec017() {
        // Additional fuzz crash inputs - must return error, not panic.
        let inputs = [
            r#"min__count =[3
 pu =...........................ex = "^requirements\\.txt$""#,
            r#"cs = 0b = " ==[ps = 20"#,
            r#"parallel_queries = 100000000000000"#,
            r#"min_count = 33333333333333333333333333"#,
        ];
        for input in inputs {
            let r = parse_and_validate_toml(input);
            assert!(r.is_err(), "input should error: {:?}", input);
        }
    }

    #[test]
    fn set_config_key_invalid_key_returns_unknown_key() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze").join("verilyze.conf");
        let r = set_config_key_in_path(&config_path, "nodot", "value");
        assert!(r.is_err());
        assert!(matches!(r.unwrap_err(), ConfigError::UnknownKey { .. }));
    }

    #[test]
    fn default_cache_path_under_xdg_cache_home() {
        let dir = test_tempdir();
        let path_str = dir.path().to_string_lossy().into_owned();
        set_mock_privileged(Some(false));
        temp_env::with_var("XDG_CACHE_HOME", Some(path_str.as_str()), || {
            let p = default_cache_path();
            assert!(p.to_string_lossy().contains(path_str.as_str()));
            assert!(p.ends_with("vlz-cache.redb"));
        });
        set_mock_privileged(None);
    }

    #[test]
    fn default_ignore_path_under_xdg_data_home() {
        let dir = test_tempdir();
        let path_str = dir.path().to_string_lossy().into_owned();
        set_mock_privileged(Some(false));
        temp_env::with_var("XDG_DATA_HOME", Some(path_str.as_str()), || {
            let p = default_ignore_path();
            assert!(p.to_string_lossy().contains(path_str.as_str()));
            assert!(p.ends_with("vlz-ignore.json"));
        });
        set_mock_privileged(None);
    }

    #[test]
    fn default_cache_path_privileged_uses_var_cache() {
        set_mock_privileged(Some(true));
        let p = default_cache_path();
        set_mock_privileged(None);
        assert_eq!(p.to_string_lossy(), "/var/cache/verilyze/vlz-cache.redb");
    }

    #[test]
    fn default_ignore_path_privileged_uses_var_lib() {
        set_mock_privileged(Some(true));
        let p = default_ignore_path();
        set_mock_privileged(None);
        assert_eq!(p.to_string_lossy(), "/var/lib/verilyze/vlz-ignore.json");
    }

    #[test]
    fn env_vars_read_correctly() {
        temp_env::with_vars(
            [
                ("VLZ_PARALLEL_QUERIES", Some("7")),
                ("VLZ_CACHE_DB", Some("/tmp/cache.redb")),
                ("VLZ_IGNORE_DB", Some("/tmp/ignore.redb")),
                ("VLZ_CACHE_TTL_SECS", Some("100")),
                ("VLZ_MIN_SCORE", Some("5.5")),
                ("VLZ_MIN_COUNT", Some("3")),
                ("VLZ_EXIT_CODE_ON_CVE", Some("86")),
                ("VLZ_FP_EXIT_CODE", Some("0")),
            ],
            || {
                assert_eq!(env_parallel(), Some(7));
                assert_eq!(
                    env_cache_db().as_ref().and_then(|p| p.to_str()),
                    Some("/tmp/cache.redb")
                );
                assert_eq!(
                    env_ignore_db().as_ref().and_then(|p| p.to_str()),
                    Some("/tmp/ignore.redb")
                );
                assert_eq!(env_cache_ttl_secs(), Some(100));
                assert_eq!(env_min_score(), Some(5.5));
                assert_eq!(env_min_count(), Some(3));
                assert_eq!(env_exit_code_on_cve(), Some(86));
                assert_eq!(env_fp_exit_code(), Some(0));
            },
        );
    }

    #[test]
    fn default_scan_exclude_dirs_include_common_vendor_dirs() {
        let cfg = EffectiveConfig::default();
        for dir in DEFAULT_SCAN_EXCLUDE_DIRS {
            assert!(
                cfg.scan_exclude_dirs.contains(&dir.to_string()),
                "missing default exclude dir: {dir}"
            );
        }
    }

    #[test]
    fn env_scan_exclude_dirs_parses_csv() {
        temp_env::with_var(
            "VLZ_SCAN_EXCLUDE_DIRS",
            Some(".git, node_modules ,target"),
            || {
                assert_eq!(
                    env_scan_exclude_dirs(),
                    Some(vec![
                        ".git".to_string(),
                        "node_modules".to_string(),
                        "target".to_string()
                    ])
                );
            },
        );
    }

    #[test]
    fn env_providers_parses_csv() {
        temp_env::with_var("VLZ_PROVIDERS", Some(" osv, nvd ,"), || {
            assert_eq!(
                env_providers(),
                Some(vec!["osv".to_string(), "nvd".to_string()])
            );
        });
    }

    #[test]
    fn env_vars_unset_return_none() {
        temp_env::with_vars(
            [
                ("VLZ_PARALLEL_QUERIES", None::<&str>),
                ("VLZ_CACHE_TTL_SECS", None::<&str>),
            ],
            || {
                assert_eq!(env_parallel(), None);
                assert_eq!(env_cache_ttl_secs(), None);
            },
        );
    }

    #[test]
    fn user_relative_path_home_tilde() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let path_str = f.path().to_string_lossy().into_owned();
        temp_env::with_var("HOME", Some(path_str.as_str()), || {
            std::fs::write(f.path(), "invalid {{{").unwrap();
            let r = load(
                Some(f.path().to_str().unwrap()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                Default::default(),
                Default::default(),
            );
            assert!(r.is_err());
            let err = r.unwrap_err();
            assert!(err.to_string().contains("~"));
        });
    }

    #[test]
    fn user_relative_path_home_tilde_with_rest() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze").join("verilyze.conf");
        std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        std::fs::write(&config_path, "invalid {{{").unwrap();
        let home_str = dir.path().to_string_lossy().into_owned();
        temp_env::with_var("HOME", Some(home_str.as_str()), || {
            let r = load(
                Some(config_path.to_str().unwrap()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                Default::default(),
                Default::default(),
            );
            assert!(r.is_err());
            let err = r.unwrap_err();
            assert!(err.to_string().contains("~/"));
        });
    }

    #[test]
    fn user_relative_path_no_home_uses_full_path() {
        let dir = test_tempdir();
        let config_path = dir.path().join("vlz.conf");
        std::fs::write(&config_path, "invalid {{{").unwrap();
        temp_env::with_var("HOME", None::<&str>, || {
            let r = load(
                Some(config_path.to_str().unwrap()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                Default::default(),
                Default::default(),
            );
            assert!(r.is_err());
            let err = r.unwrap_err();
            assert!(err.to_string().contains(config_path.to_str().unwrap()));
        });
    }

    #[test]
    fn apply_file_config_all_fields_from_file() {
        with_isolated_load_env_empty_xdg(|| {
            let dir = test_tempdir();
            let config_path = dir.path().join("vlz.conf");
            let toml = r#"
cache_db = "/tmp/cache.redb"
ignore_db = "/tmp/ignore.redb"
parallel_queries = 5
cache_ttl_secs = 100
min_score = 7.5
min_count = 2
exit_code_on_cve = 86
fp_exit_code = 0
backoff_base_ms = 50
backoff_max_ms = 5000
max_retries = 3
scan_exclude_dirs = [".git", "target"]
[python]
regex = "^req\\.txt$"
"#;
            std::fs::write(&config_path, toml).unwrap();
            let path_str = config_path.to_string_lossy().into_owned();
            let cfg = load(
                Some(&path_str),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                Default::default(),
                Default::default(),
            )
            .unwrap();
            assert_eq!(
                cfg.cache_db.as_ref().unwrap().to_str(),
                Some("/tmp/cache.redb")
            );
            assert_eq!(
                cfg.ignore_db.as_ref().unwrap().to_str(),
                Some("/tmp/ignore.redb")
            );
            assert_eq!(cfg.parallel_queries, 5);
            assert_eq!(cfg.cache_ttl_secs, 100);
            assert_eq!(cfg.min_score, 7.5);
            assert_eq!(cfg.min_count, 2);
            assert_eq!(cfg.exit_code_on_cve, Some(86));
            assert_eq!(cfg.fp_exit_code, Some(0));
            assert_eq!(cfg.backoff_base_ms, 50);
            assert_eq!(cfg.backoff_max_ms, 5000);
            assert_eq!(cfg.max_retries, 3);
            assert_eq!(
                cfg.scan_exclude_dirs,
                vec![".git".to_string(), "target".to_string()]
            );
            assert_eq!(
                cfg.language_regexes,
                vec![("python".to_string(), "^req\\.txt$".to_string())]
            );
        });
    }

    #[test]
    fn apply_file_config_unknown_scalar_key_returns_error() {
        let r = parse_and_validate_toml("unknown_key = 1");
        assert!(r.is_err());
        assert!(matches!(r.unwrap_err(), ConfigError::UnknownKey { .. }));
    }

    #[test]
    fn providers_toml_array_and_csv_parse() {
        with_isolated_load_env_empty_xdg(|| {
            let dir = test_tempdir();
            let array_path = dir.path().join("providers-array.conf");
            std::fs::write(&array_path, "providers = [\"osv\"]\n").unwrap();
            let array_str = array_path.to_string_lossy().into_owned();
            let cfg = load_no_severity(Some(&array_str));
            assert_eq!(cfg.providers, vec!["osv".to_string()]);

            let csv_path = dir.path().join("providers-csv.conf");
            std::fs::write(&csv_path, "providers = \"osv, nvd\"\n").unwrap();
            let csv_str = csv_path.to_string_lossy().into_owned();
            let cfg = load_no_severity(Some(&csv_str));
            assert_eq!(
                cfg.providers,
                vec!["osv".to_string(), "nvd".to_string()]
            );
        });
    }

    #[test]
    fn providers_empty_list_is_error() {
        let r = parse_and_validate_toml("providers = []");
        assert!(matches!(r, Err(ConfigError::InvalidProviders { .. })));
    }

    #[test]
    fn env_providers_empty_list_is_error() {
        let dir = test_tempdir();
        let xdg = dir.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let xdg_str = xdg.to_string_lossy().into_owned();
        let absent_system = dir.path().join("absent-system-verilyze.conf");
        set_mock_system_config_path(Some(absent_system));
        let _clear = ClearSystemConfigMock;
        for raw in ["", " , , "] {
            temp_env::with_vars(
                [
                    ("VLZ_SCAN_EXCLUDE_DIRS", None::<&str>),
                    ("VLZ_PROVIDERS", Some(raw)),
                    ("XDG_CONFIG_HOME", Some(xdg_str.as_str())),
                ],
                || {
                    let r = load(
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        false,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        SeverityOverrides::default(),
                        SeverityOverrides::default(),
                    );
                    match r {
                        Err(ConfigError::InvalidProviders { message }) => {
                            assert_eq!(message, EMPTY_PROVIDERS_LIST_MESSAGE);
                        }
                        other => panic!(
                            "expected empty providers error for {raw:?}, got {other:?}"
                        ),
                    }
                },
            );
        }
    }

    #[test]
    fn env_providers_override_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("providers.conf");
        std::fs::write(&config_path, "providers = [\"osv\"]\n").unwrap();
        let path_str = config_path.to_string_lossy().into_owned();
        let xdg = dir.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let xdg_str = xdg.to_string_lossy().into_owned();
        let absent_system = dir.path().join("absent-system-verilyze.conf");
        set_mock_system_config_path(Some(absent_system));
        let _clear = ClearSystemConfigMock;
        temp_env::with_vars(
            [
                ("VLZ_SCAN_EXCLUDE_DIRS", None::<&str>),
                ("VLZ_PROVIDERS", Some("nvd")),
                ("XDG_CONFIG_HOME", Some(xdg_str.as_str())),
            ],
            || {
                let cfg = load(
                    Some(&path_str),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    SeverityOverrides::default(),
                    SeverityOverrides::default(),
                )
                .unwrap();
                assert_eq!(cfg.providers, vec!["nvd".to_string()]);
            },
        );
    }

    #[test]
    fn vex_table_parses_and_rejects_unknown_keys() {
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let config_path = dir.path().join("vex.conf");
            std::fs::write(
                &config_path,
                r#"
[vex]
product_id = "pkg:generic/app@1"
author_name = "Acme"
author_namespace = "https://acme.example"
reachability_not_affected = true
"#,
            )
            .unwrap();
            let path_str = config_path.to_string_lossy().into_owned();
            let cfg = load_no_severity(Some(&path_str));
            assert_eq!(
                cfg.vex.product_id.as_deref(),
                Some("pkg:generic/app@1")
            );
            assert_eq!(cfg.vex.author_name, "Acme");
            assert_eq!(
                cfg.vex.author_namespace.as_deref(),
                Some("https://acme.example")
            );
            assert!(cfg.vex.reachability_not_affected);
            assert!(cfg.vex.allow_unsigned_vex);
            assert!(cfg.from_vex.is_empty());
        });
        let r = parse_and_validate_toml("[vex]\nunknown_vex_key = 1\n");
        assert!(r.is_err());
        match r.unwrap_err() {
            ConfigError::UnknownKey { key, .. } => {
                assert_eq!(key, "vex.unknown_vex_key");
            }
            other => panic!("expected UnknownKey, got {other}"),
        }
    }

    #[test]
    fn vex_table_parses_from_vex_and_allow_unsigned() {
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let config_path = dir.path().join("vex_ingest.conf");
            std::fs::write(
                &config_path,
                r#"
[vex]
from_vex = ["a.openvex.json", "b.cdx.json"]
allow_unsigned_vex = false
"#,
            )
            .unwrap();
            let path_str = config_path.to_string_lossy().into_owned();
            let cfg = load_no_severity(Some(&path_str));
            assert_eq!(
                cfg.from_vex,
                vec![
                    PathBuf::from("a.openvex.json"),
                    PathBuf::from("b.cdx.json")
                ]
            );
            assert!(!cfg.vex.allow_unsigned_vex);
        });
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let config_path = dir.path().join("vex_ingest_str.conf");
            std::fs::write(
                &config_path,
                r#"
[vex]
from_vex = "one.json, two.json"
"#,
            )
            .unwrap();
            let path_str = config_path.to_string_lossy().into_owned();
            let cfg = load_no_severity(Some(&path_str));
            assert_eq!(
                cfg.from_vex,
                vec![PathBuf::from("one.json"), PathBuf::from("two.json")]
            );
            assert!(cfg.vex.allow_unsigned_vex);
        });
        let r = parse_and_validate_toml("[vex]\nfrom_vex = 1\n");
        assert!(r.is_err());
        assert!(matches!(r.unwrap_err(), ConfigError::InvalidVex { .. }));
        let r =
            parse_and_validate_toml("[vex]\nfrom_vex = [\"ok.json\", 2]\n");
        assert!(r.is_err());
        let err = r.unwrap_err();
        assert!(matches!(err, ConfigError::InvalidVex { .. }));
        assert!(
            err.to_string()
                .contains("from_vex[1] must be a path string"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn env_from_vex_and_allow_unsigned_override() {
        with_isolated_load_env(|| {
            temp_env::with_vars(
                [
                    ("VLZ_FROM_VEX", Some("/tmp/a.json,/tmp/b.json")),
                    ("VLZ_ALLOW_UNSIGNED_VEX", Some("false")),
                ],
                || {
                    let mut vex = vlz_report::VexConfig::default();
                    let mut from_vex = Vec::new();
                    apply_env_vex_overrides(&mut vex, &mut from_vex);
                    assert_eq!(
                        from_vex,
                        vec![
                            PathBuf::from("/tmp/a.json"),
                            PathBuf::from("/tmp/b.json")
                        ]
                    );
                    assert!(!vex.allow_unsigned_vex);
                },
            );
        });
    }

    #[test]
    fn exploitability_table_parses_and_rejects_unknown_keys() {
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let config_path = dir.path().join("exploitability.conf");
            std::fs::write(
                &config_path,
                r#"
[exploitability]
enabled = true
min_epss = 0.7
exit_on_kev = true
ttl_secs = 3600
"#,
            )
            .unwrap();
            let path_str = config_path.to_string_lossy().into_owned();
            let cfg = load_no_severity(Some(&path_str));
            assert!(cfg.exploitability.enabled);
            assert_eq!(cfg.exploitability.min_epss, Some(0.7));
            assert!(cfg.exploitability.exit_on_kev);
            assert_eq!(cfg.exploitability.ttl_secs, 3600);
            assert!(cfg.exploitability.kev_file.is_none());
        });
        let r = parse_and_validate_toml(
            "[exploitability]\nunknown_exploitability_key = 1\n",
        );
        assert!(r.is_err());
        match r.unwrap_err() {
            ConfigError::UnknownKey { key, .. } => {
                assert_eq!(key, "exploitability.unknown_exploitability_key");
            }
            other => panic!("expected UnknownKey, got {other}"),
        }
    }

    #[test]
    fn exploitability_defaults_when_table_absent() {
        with_isolated_load_env(|| {
            let cfg = load_no_severity(None);
            assert!(cfg.exploitability.enabled);
            assert!(cfg.exploitability.min_epss.is_none());
            assert!(!cfg.exploitability.exit_on_kev);
            assert_eq!(
                cfg.exploitability.ttl_secs,
                vlz_exploitability::DEFAULT_EXPLOITABILITY_TTL_SECS
            );
        });
    }

    #[test]
    fn exploitability_rejects_out_of_range_min_epss() {
        let r = parse_and_validate_toml("[exploitability]\nmin_epss = 1.5\n");
        assert!(r.is_err());
        assert!(matches!(
            r.unwrap_err(),
            ConfigError::InvalidExploitability { .. }
        ));
        let r = parse_and_validate_toml("[exploitability]\nmin_epss = -0.1\n");
        assert!(r.is_err());
    }

    #[test]
    fn exploitability_accepts_integer_min_epss() {
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let config_path = dir.path().join("exploitability.conf");
            std::fs::write(&config_path, "[exploitability]\nmin_epss = 1\n")
                .unwrap();
            let path_str = config_path.to_string_lossy().into_owned();
            let cfg = load_no_severity(Some(&path_str));
            assert_eq!(cfg.exploitability.min_epss, Some(1.0));
        });
    }

    #[test]
    fn exploitability_env_rejects_invalid_min_epss() {
        let err = parse_exploitability_min_epss_env_value("1.5");
        assert!(matches!(
            err,
            Err(ConfigError::InvalidExploitability { .. })
        ));
        let err = parse_exploitability_min_epss_env_value("not-a-number");
        assert!(matches!(
            err,
            Err(ConfigError::InvalidExploitability { .. })
        ));
    }

    #[test]
    fn exploitability_env_overrides_apply() {
        with_isolated_load_env(|| {
            temp_env::with_vars(
                [
                    ("VLZ_EXPLOITABILITY_ENABLED", Some("false")),
                    ("VLZ_EXPLOITABILITY_MIN_EPSS", Some("0.8")),
                    ("VLZ_EXPLOITABILITY_EXIT_ON_KEV", Some("true")),
                    ("VLZ_EXPLOITABILITY_TTL_SECS", Some("123")),
                ],
                || {
                    let cfg = load_no_severity(None);
                    assert!(!cfg.exploitability.enabled);
                    assert_eq!(cfg.exploitability.min_epss, Some(0.8));
                    assert!(cfg.exploitability.exit_on_kev);
                    assert_eq!(cfg.exploitability.ttl_secs, 123);
                },
            );
        });
    }

    #[test]
    fn vex_blank_product_id_and_flat_keys_rejected() {
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let config_path = dir.path().join("vex_blank.conf");
            std::fs::write(
                &config_path,
                "[vex]\nproduct_id = \"  \"\nauthor_namespace = \"\"\n",
            )
            .unwrap();
            let path_str = config_path.to_string_lossy().into_owned();
            let cfg = load_no_severity(Some(&path_str));
            assert!(cfg.vex.product_id.is_none());
            assert!(cfg.vex.author_namespace.is_none());
        });
        let flat = parse_and_validate_toml("vex_product_id = \"x\"\n");
        assert!(flat.is_err());
        assert!(matches!(flat.unwrap_err(), ConfigError::UnknownKey { .. }));
        let flat = parse_and_validate_toml("exploitability_enabled = false\n");
        assert!(flat.is_err());
        assert!(matches!(flat.unwrap_err(), ConfigError::UnknownKey { .. }));
    }

    #[test]
    fn load_config_file_override_uses_given_path() {
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let config_path = dir.path().join("custom.conf");
            std::fs::write(&config_path, "parallel_queries = 3").unwrap();
            let path_str = config_path.to_string_lossy().into_owned();
            let cfg = load(
                Some(&path_str),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                Default::default(),
                Default::default(),
            )
            .unwrap();
            assert_eq!(cfg.parallel_queries, 3);
            assert_eq!(cfg.config_file.as_ref().unwrap(), &config_path);
        });
    }

    #[test]
    fn load_env_overrides_applied() {
        let cfg = load(
            None,
            Some(7),
            None,
            Some(PathBuf::from("/env/cache.redb")),
            Some(PathBuf::from("/env/ignore.redb")),
            Some(200),
            Some(6.0),
            Some(4),
            Some(90),
            Some(1),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            Default::default(),
            Default::default(),
        )
        .unwrap();
        assert_eq!(cfg.parallel_queries, 7);
        assert_eq!(
            cfg.cache_db.as_ref().unwrap().to_str(),
            Some("/env/cache.redb")
        );
        assert_eq!(
            cfg.ignore_db.as_ref().unwrap().to_str(),
            Some("/env/ignore.redb")
        );
        assert_eq!(cfg.cache_ttl_secs, 200);
        assert_eq!(cfg.min_score, 6.0);
        assert_eq!(cfg.min_count, 4);
        assert_eq!(cfg.exit_code_on_cve, Some(90));
        assert_eq!(cfg.fp_exit_code, Some(1));
    }

    #[test]
    fn load_cli_overrides_applied() {
        let cfg = load(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(8),
            None,
            Some("/cli/cache.redb"),
            Some("/cli/ignore.redb"),
            Some(300),
            true,
            true,
            Some(5.0),
            Some(6),
            Some(88),
            Some(2),
            Some("myproj".to_string()),
            true,
            None,
            None,
            None,
            None,
            None,
            None,
            Default::default(),
            Default::default(),
        )
        .unwrap();
        assert_eq!(cfg.parallel_queries, 8);
        assert_eq!(
            cfg.cache_db.as_ref().unwrap().to_str(),
            Some("/cli/cache.redb")
        );
        assert_eq!(
            cfg.ignore_db.as_ref().unwrap().to_str(),
            Some("/cli/ignore.redb")
        );
        assert_eq!(cfg.cache_ttl_secs, 300);
        assert!(cfg.offline);
        assert!(cfg.benchmark);
        assert_eq!(cfg.min_score, 5.0);
        assert_eq!(cfg.min_count, 6);
        assert_eq!(cfg.exit_code_on_cve, Some(88));
        assert_eq!(cfg.fp_exit_code, Some(2));
        assert_eq!(cfg.project_id, Some("myproj".to_string()));
        assert!(cfg.package_manager_required);
    }

    #[test]
    fn load_backoff_config_from_env() {
        temp_env::with_vars(
            [
                ("VLZ_BACKOFF_BASE_MS", Some("200")),
                ("VLZ_BACKOFF_MAX_MS", Some("10000")),
                ("VLZ_MAX_RETRIES", Some("7")),
            ],
            || {
                let cfg = load(
                    None,
                    env_parallel(),
                    None,
                    env_cache_db(),
                    env_ignore_db(),
                    env_cache_ttl_secs(),
                    env_min_score(),
                    env_min_count(),
                    env_exit_code_on_cve(),
                    env_fp_exit_code(),
                    env_project_id(),
                    env_backoff_base_ms(),
                    env_backoff_max_ms(),
                    env_max_retries(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Default::default(),
                    Default::default(),
                )
                .unwrap();
                assert_eq!(cfg.backoff_base_ms, 200);
                assert_eq!(cfg.backoff_max_ms, 10000);
                assert_eq!(cfg.max_retries, 7);
            },
        );
    }

    #[test]
    fn load_backoff_config_cli_overrides() {
        let cfg = load(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            // env_project_id
            Some(150),
            Some(8000),
            Some(4),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            None,
            None,
            None,
            None,
            None,
            false,
            Some(250),
            Some(15000),
            Some(6),
            None,
            None,
            None,
            Default::default(),
            Default::default(),
        )
        .unwrap();
        assert_eq!(cfg.backoff_base_ms, 250);
        assert_eq!(cfg.backoff_max_ms, 15000);
        assert_eq!(cfg.max_retries, 6);
    }

    #[test]
    fn load_provider_http_from_file() {
        with_isolated_load_env(|| {
            let dir = test_tempdir();
            let path = dir.path().join("vlz.conf");
            std::fs::write(
                &path,
                "provider_http_connect_timeout_secs = 25\nprovider_http_request_timeout_secs = 90\n",
            )
            .unwrap();
            let path_str = path.to_string_lossy().into_owned();
            let cfg = load(
                Some(path_str.as_str()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                Default::default(),
                Default::default(),
            )
            .unwrap();
            assert_eq!(cfg.provider_http_connect_timeout_secs, 25);
            assert_eq!(cfg.provider_http_request_timeout_secs, 90);
        });
    }

    #[test]
    fn load_provider_http_env_overrides_file() {
        let dir = test_tempdir();
        let path = dir.path().join("vlz.conf");
        std::fs::write(
            &path,
            "provider_http_connect_timeout_secs = 10\nprovider_http_request_timeout_secs = 200\n",
        )
        .unwrap();
        let path_str = path.to_string_lossy().into_owned();
        temp_env::with_vars(
            [
                ("VLZ_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS", Some("44")),
                ("VLZ_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS", Some("300")),
            ],
            || {
                let cfg = load(
                    Some(path_str.as_str()),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    env_provider_http_connect_timeout_secs(),
                    env_provider_http_request_timeout_secs(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Default::default(),
                    Default::default(),
                )
                .unwrap();
                assert_eq!(cfg.provider_http_connect_timeout_secs, 44);
                assert_eq!(cfg.provider_http_request_timeout_secs, 300);
            },
        );
    }

    #[test]
    fn load_provider_http_cli_overrides_file_and_env() {
        let dir = test_tempdir();
        let path = dir.path().join("vlz.conf");
        std::fs::write(
            &path,
            "provider_http_connect_timeout_secs = 10\nprovider_http_request_timeout_secs = 100\n",
        )
        .unwrap();
        let path_str = path.to_string_lossy().into_owned();
        temp_env::with_vars(
            [
                ("VLZ_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS", Some("30")),
                ("VLZ_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS", Some("150")),
            ],
            || {
                let cfg = load(
                    Some(path_str.as_str()),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    env_provider_http_connect_timeout_secs(),
                    env_provider_http_request_timeout_secs(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    Some(50),
                    Some(250),
                    None,
                    Default::default(),
                    Default::default(),
                )
                .unwrap();
                assert_eq!(cfg.provider_http_connect_timeout_secs, 50);
                assert_eq!(cfg.provider_http_request_timeout_secs, 250);
            },
        );
    }

    #[test]
    fn load_provider_http_zero_connect_fails_cfg008() {
        let r = load(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            Some(0),
            Some(60),
            None,
            Default::default(),
            Default::default(),
        );
        assert!(matches!(
            r,
            Err(ConfigError::InvalidProviderHttpTimeouts { .. })
        ));
    }

    #[test]
    fn load_provider_http_request_below_connect_fails_cfg008() {
        let r = load(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            Some(120),
            Some(30),
            None,
            Default::default(),
            Default::default(),
        );
        assert!(matches!(
            r,
            Err(ConfigError::InvalidProviderHttpTimeouts { .. })
        ));
    }

    #[test]
    fn set_config_key_config_path_is_directory_returns_io_error() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::create_dir(&config_path).unwrap();
        let r = set_config_key_in_path(&config_path, "python.regex", "x");
        assert!(r.is_err());
        assert!(matches!(r.unwrap_err(), ConfigError::Io(_)));
    }

    #[test]
    fn user_config_path_xdg_overrides_home() {
        let dir = test_tempdir();
        let xdg = dir.path().join("xdg-config");
        std::fs::create_dir_all(xdg.join("verilyze")).unwrap();
        std::fs::write(
            xdg.join("verilyze").join("verilyze.conf"),
            "parallel_queries = 10",
        )
        .unwrap();
        temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(xdg.to_str().unwrap())),
                ("HOME", Some("/nonexistent")),
            ],
            || {
                let cfg = load(
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Default::default(),
                    Default::default(),
                )
                .unwrap();
                assert_eq!(cfg.parallel_queries, 10);
            },
        );
    }

    #[test]
    fn user_config_path_home_fallback() {
        let dir = test_tempdir();
        let home = dir.path().join("home");
        std::fs::create_dir_all(home.join(".config").join("verilyze"))
            .unwrap();
        std::fs::write(
            home.join(".config").join("verilyze").join("verilyze.conf"),
            "parallel_queries = 42",
        )
        .unwrap();
        temp_env::with_var("XDG_CONFIG_HOME", None::<&str>, || {
            temp_env::with_var("HOME", Some(home.to_str().unwrap()), || {
                let cfg = load(
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Default::default(),
                    Default::default(),
                )
                .unwrap();
                assert_eq!(cfg.parallel_queries, 42);
            });
        });
    }

    #[test]
    fn cache_home_fallback_when_no_xdg() {
        set_mock_privileged(Some(false));
        temp_env::with_vars(
            [
                ("XDG_CACHE_HOME", None::<&str>),
                ("HOME", Some("/fake/home")),
            ],
            || {
                let p = default_cache_path();
                assert!(p.to_string_lossy().contains(".cache"));
            },
        );
        set_mock_privileged(None);
    }

    #[test]
    fn cache_home_fallback_when_no_xdg_and_no_home() {
        set_mock_privileged(Some(false));
        temp_env::with_vars(
            [("XDG_CACHE_HOME", None::<&str>), ("HOME", None::<&str>)],
            || {
                let p = default_cache_path();
                assert!(p.to_string_lossy().contains(".cache"));
            },
        );
        set_mock_privileged(None);
    }

    #[test]
    fn data_home_fallback_when_no_xdg() {
        set_mock_privileged(Some(false));
        temp_env::with_vars(
            [
                ("XDG_DATA_HOME", None::<&str>),
                ("HOME", Some("/fake/home")),
            ],
            || {
                let p = default_ignore_path();
                assert!(p.to_string_lossy().contains(".local"));
            },
        );
        set_mock_privileged(None);
    }

    #[test]
    fn secure_temp_base_from_prefers_xdg_runtime_dir() {
        let xdg = PathBuf::from("/run/user/1000");
        let tmp = PathBuf::from("/var/tmp");
        let fallback = PathBuf::from("/fallback");
        assert_eq!(
            secure_temp_base_from(Some(xdg.clone()), Some(tmp), fallback),
            xdg
        );
    }

    #[test]
    fn secure_temp_base_from_falls_back_to_tmpdir_when_no_xdg() {
        let tmp = PathBuf::from("/var/tmp");
        let fallback = PathBuf::from("/fallback");
        assert_eq!(
            secure_temp_base_from(None, Some(tmp.clone()), fallback),
            tmp
        );
    }

    #[test]
    fn secure_temp_base_from_falls_back_when_no_xdg_or_tmpdir() {
        let fallback = PathBuf::from("/fallback");
        assert_eq!(
            secure_temp_base_from(None, None, fallback.clone()),
            fallback
        );
    }

    #[test]
    fn secure_temp_base_returns_non_empty_path() {
        let p = secure_temp_base();
        assert!(!p.as_os_str().is_empty());
    }

    #[test]
    fn data_home_fallback_when_no_xdg_and_no_home() {
        set_mock_privileged(Some(false));
        temp_env::with_vars(
            [("XDG_DATA_HOME", None::<&str>), ("HOME", None::<&str>)],
            || {
                let p = default_ignore_path();
                assert!(p.to_string_lossy().contains(".local"));
            },
        );
        set_mock_privileged(None);
    }

    #[test]
    fn set_config_key_invalid_existing_toml_returns_error() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "invalid toml {{{").unwrap();
        let r = set_config_key_in_path(&config_path, "python.regex", "x");
        assert!(r.is_err());
        assert!(matches!(r.unwrap_err(), ConfigError::InvalidToml { .. }));
    }

    #[test]
    fn set_config_key_create_parent_dirs() {
        let dir = test_tempdir();
        let config_path = dir
            .path()
            .join("new")
            .join("path")
            .join("verilyze")
            .join("verilyze.conf");
        let r = set_config_key_in_path(&config_path, "python.regex", "^test$");
        assert!(r.is_ok(), "{r:?}");
        assert!(config_path.exists());
        let content = std::fs::read_to_string(&config_path).unwrap();
        assert!(content.contains("^test$"));
    }

    #[test]
    fn set_config_key_value_not_table_returns_error() {
        let dir = test_tempdir();
        let config_path = dir
            .path()
            .join("xdg")
            .join("verilyze")
            .join("verilyze.conf");
        std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        std::fs::write(&config_path, "python = 42").unwrap();
        let r = set_config_key_in_path(&config_path, "python.regex", "x");
        assert!(r.is_err());
        assert!(matches!(r.unwrap_err(), ConfigError::UnknownKey { .. }));
    }

    // FR-013: severity threshold configuration tests

    #[test]
    fn severity_defaults_match_vlz_report_defaults() {
        // EffectiveConfig.severity defaults must match SeverityConfig::default().
        // Use an empty temp dir for XDG_CONFIG_HOME to avoid picking up the real user config.
        let dir = test_tempdir();
        temp_env::with_var(
            "XDG_CONFIG_HOME",
            Some(dir.path().to_str().unwrap()),
            || {
                let cfg = load_no_severity(None);
                assert_eq!(cfg.severity.v3.critical_min, 9.0);
                assert_eq!(cfg.severity.v3.high_min, 7.0);
                assert_eq!(cfg.severity.v3.medium_min, 4.0);
                assert_eq!(cfg.severity.v3.low_min, 0.1);
            },
        );
    }

    #[test]
    fn severity_v3_critical_min_from_config_file() {
        let dir = test_tempdir();
        let config_dir = dir.path().join("xdg").join("verilyze");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("verilyze.conf"),
            "[severity.v3]\ncritical_min = 8.5\n",
        )
        .unwrap();
        temp_env::with_var(
            "XDG_CONFIG_HOME",
            Some(dir.path().join("xdg").to_str().unwrap()),
            || {
                let cfg = load_no_severity(None);
                assert_eq!(cfg.severity.v3.critical_min, 8.5);
                // other thresholds unchanged
                assert_eq!(cfg.severity.v3.high_min, 7.0);
            },
        );
    }

    #[test]
    fn severity_env_var_overrides_config_file() {
        let dir = test_tempdir();
        let config_dir = dir.path().join("xdg").join("verilyze");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("verilyze.conf"),
            "[severity.v3]\ncritical_min = 8.5\n",
        )
        .unwrap();
        temp_env::with_vars(
            [
                (
                    "XDG_CONFIG_HOME",
                    Some(dir.path().join("xdg").to_str().unwrap()),
                ),
                ("VLZ_SEVERITY_V3_CRITICAL_MIN", Some("8.0")),
            ],
            || {
                let env_sev = env_severity_overrides();
                let cfg = load_with_severity(
                    None,
                    env_sev,
                    SeverityOverrides::default(),
                );
                assert_eq!(cfg.severity.v3.critical_min, 8.0);
            },
        );
    }

    #[test]
    fn severity_cli_overrides_env_and_file() {
        let dir = test_tempdir();
        temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(dir.path().to_str().unwrap())),
                ("VLZ_SEVERITY_V3_HIGH_MIN", Some("6.5")),
            ],
            || {
                let env_sev = env_severity_overrides();
                let cli_sev = SeverityOverrides {
                    v3_high: Some(6.0),
                    ..Default::default()
                };
                let cfg = load_with_severity(None, env_sev, cli_sev);
                assert_eq!(cfg.severity.v3.high_min, 6.0);
            },
        );
    }

    #[test]
    fn severity_v2_v4_independently_configurable() {
        let dir = test_tempdir();
        let config_dir = dir.path().join("xdg").join("verilyze");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("verilyze.conf"),
            "[severity.v2]\ncritical_min = 10.0\n[severity.v4]\nhigh_min = 6.5\n",
        )
        .unwrap();
        temp_env::with_var(
            "XDG_CONFIG_HOME",
            Some(dir.path().join("xdg").to_str().unwrap()),
            || {
                let cfg = load_no_severity(None);
                assert_eq!(cfg.severity.v2.critical_min, 10.0);
                assert_eq!(cfg.severity.v4.high_min, 6.5);
                // v3 unchanged
                assert_eq!(cfg.severity.v3.critical_min, 9.0);
            },
        );
    }

    /// Helper: call load() with given severity overrides.
    fn load_with_severity(
        config_file: Option<&str>,
        env_sev: SeverityOverrides,
        cli_sev: SeverityOverrides,
    ) -> EffectiveConfig {
        load_parallel_test(config_file, None, None, None, None)
            .map(|mut cfg| {
                apply_severity_overrides(&mut cfg.severity, &env_sev);
                apply_severity_overrides(&mut cfg.severity, &cli_sev);
                cfg
            })
            .unwrap()
    }

    #[test]
    fn reachability_mode_default_is_best_available() {
        let cfg = load_with_reachability(None, None, None, None);
        assert_eq!(cfg.reachability_mode, ReachabilityMode::BestAvailable);
    }

    #[test]
    fn reachability_mode_from_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "reachability_mode = \"off\"\n")
            .expect("write config");
        let cfg = load_with_reachability(
            Some(config_path.to_str().expect("path utf-8")),
            None,
            None,
            None,
        );
        assert_eq!(cfg.reachability_mode, ReachabilityMode::Off);
    }

    #[test]
    fn reachability_mode_env_overrides_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(
            &config_path,
            "reachability_mode = \"best-available\"\n",
        )
        .expect("write config");
        temp_env::with_var("VLZ_REACHABILITY_MODE", Some("off"), || {
            let cfg = load_with_reachability(
                Some(config_path.to_str().expect("path utf-8")),
                env_reachability_mode(),
                None,
                None,
            );
            assert_eq!(cfg.reachability_mode, ReachabilityMode::Off);
        });
    }

    #[test]
    fn reachability_mode_cli_overrides_env_and_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "reachability_mode = \"off\"\n")
            .expect("write config");
        temp_env::with_var(
            "VLZ_REACHABILITY_MODE",
            Some("best-available"),
            || {
                let cfg = load_with_reachability(
                    Some(config_path.to_str().expect("path utf-8")),
                    env_reachability_mode(),
                    Some(ReachabilityMode::BestAvailable),
                    None,
                );
                assert_eq!(
                    cfg.reachability_mode,
                    ReachabilityMode::BestAvailable
                );
            },
        );
    }

    #[test]
    fn reachability_mode_invalid_env_value_returns_none() {
        temp_env::with_var("VLZ_REACHABILITY_MODE", Some("invalid"), || {
            assert_eq!(env_reachability_mode(), None);
        });
    }

    #[test]
    fn exit_on_reachable_default_is_false() {
        let cfg = load_with_reachability(None, None, None, None);
        assert!(!cfg.exit_on_reachable);
    }

    #[test]
    fn exit_on_reachable_from_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "exit_on_reachable = true\n")
            .expect("write config");
        let cfg = load_with_reachability(
            Some(config_path.to_str().expect("path utf-8")),
            None,
            None,
            None,
        );
        assert!(cfg.exit_on_reachable);
    }

    #[test]
    fn exit_on_reachable_env_overrides_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "exit_on_reachable = false\n")
            .expect("write config");
        temp_env::with_var("VLZ_EXIT_ON_REACHABLE", Some("1"), || {
            let cfg = load_with_reachability(
                Some(config_path.to_str().expect("path utf-8")),
                None,
                None,
                None,
            );
            assert!(cfg.exit_on_reachable);
        });
    }

    #[test]
    fn env_exit_on_reachable_parses_truthy_and_falsy() {
        temp_env::with_var("VLZ_EXIT_ON_REACHABLE", Some("yes"), || {
            assert_eq!(env_exit_on_reachable(), Some(true));
        });
        temp_env::with_var("VLZ_EXIT_ON_REACHABLE", Some("off"), || {
            assert_eq!(env_exit_on_reachable(), Some(false));
        });
        temp_env::with_var("VLZ_EXIT_ON_REACHABLE", Some("maybe"), || {
            assert_eq!(env_exit_on_reachable(), None);
        });
    }

    #[test]
    fn scope_gate_default_is_all() {
        temp_env::with_var_unset("VLZ_SCOPE_GATE", || {
            let cfg = load_with_reachability(None, None, None, None);
            assert_eq!(cfg.scope_gate, DEFAULT_SCOPE_GATE);
        });
    }

    #[test]
    fn scope_gate_from_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "scope_gate = \"production\"\n")
            .expect("write config");
        let cfg = load_with_reachability(
            Some(config_path.to_str().expect("path utf-8")),
            None,
            None,
            None,
        );
        assert_eq!(cfg.scope_gate, SCOPE_GATE_PRODUCTION);
    }

    #[test]
    fn scope_gate_env_overrides_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "scope_gate = \"all\"\n")
            .expect("write config");
        temp_env::with_var("VLZ_SCOPE_GATE", Some("production"), || {
            let cfg = load_with_reachability(
                Some(config_path.to_str().expect("path utf-8")),
                None,
                None,
                None,
            );
            assert_eq!(cfg.scope_gate, SCOPE_GATE_PRODUCTION);
        });
    }

    #[test]
    fn scope_gate_invalid_file_value_returns_error() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "scope_gate = \"dev\"\n")
            .expect("write config");
        let result = load_parallel_test(
            Some(config_path.to_str().expect("path utf-8")),
            None,
            None,
            None,
            None,
        );
        assert!(matches!(result, Err(ConfigError::InvalidScopeGate { .. })));
    }

    #[test]
    fn env_scope_gate_invalid_returns_error() {
        temp_env::with_var("VLZ_SCOPE_GATE", Some("dev"), || {
            assert!(matches!(
                env_scope_gate(),
                Err(ConfigError::InvalidScopeGate { .. })
            ));
        });
    }

    #[test]
    fn cyclonedx_spec_default_is_1_7() {
        temp_env::with_var_unset("VLZ_CYCLONEDX_SPEC", || {
            let cfg = load_with_reachability(None, None, None, None);
            assert_eq!(cfg.cyclonedx_spec, vlz_report::DEFAULT_CYCLONEDX_SPEC);
        });
    }

    #[test]
    fn cyclonedx_spec_from_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(
            &config_path,
            format!(
                "cyclonedx_spec = \"{}\"\n",
                vlz_report::CYCLONEDX_SPEC_1_6
            ),
        )
        .expect("write config");
        let cfg = load_with_reachability(
            Some(config_path.to_str().expect("path utf-8")),
            None,
            None,
            None,
        );
        assert_eq!(cfg.cyclonedx_spec, vlz_report::CYCLONEDX_SPEC_1_6);
    }

    #[test]
    fn cyclonedx_spec_env_overrides_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "cyclonedx_spec = \"1.7\"\n")
            .expect("write config");
        temp_env::with_var(
            "VLZ_CYCLONEDX_SPEC",
            Some(vlz_report::CYCLONEDX_SPEC_1_6),
            || {
                let cfg = load_with_reachability(
                    Some(config_path.to_str().expect("path utf-8")),
                    None,
                    None,
                    None,
                );
                assert_eq!(cfg.cyclonedx_spec, vlz_report::CYCLONEDX_SPEC_1_6);
            },
        );
    }

    #[test]
    fn cyclonedx_spec_invalid_file_value_returns_error() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "cyclonedx_spec = \"1.8\"\n")
            .expect("write config");
        let result = load_parallel_test(
            Some(config_path.to_str().expect("path utf-8")),
            None,
            None,
            None,
            None,
        );
        assert!(matches!(
            result,
            Err(ConfigError::InvalidCycloneDxSpec { .. })
        ));
    }

    #[test]
    fn env_cyclonedx_spec_invalid_returns_error() {
        temp_env::with_var("VLZ_CYCLONEDX_SPEC", Some("1.7.2"), || {
            assert!(matches!(
                env_cyclonedx_spec(),
                Err(ConfigError::InvalidCycloneDxSpec { .. })
            ));
        });
    }

    #[test]
    fn baseline_default_is_none_fr050() {
        temp_env::with_var_unset("VLZ_BASELINE", || {
            let cfg = load_with_reachability(None, None, None, None);
            assert!(cfg.baseline.is_none());
        });
    }

    #[test]
    fn baseline_from_config_file_fr050() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "baseline = \"base.json\"\n")
            .expect("write config");
        temp_env::with_var_unset("VLZ_BASELINE", || {
            let cfg = load_with_reachability(
                Some(config_path.to_str().expect("path utf-8")),
                None,
                None,
                None,
            );
            assert_eq!(cfg.baseline, Some(PathBuf::from("base.json")));
        });
    }

    #[test]
    fn baseline_empty_config_value_is_unset_fr050() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "baseline = \"\"\n")
            .expect("write config");
        temp_env::with_var_unset("VLZ_BASELINE", || {
            let cfg = load_with_reachability(
                Some(config_path.to_str().expect("path utf-8")),
                None,
                None,
                None,
            );
            assert!(cfg.baseline.is_none());
        });
    }

    #[test]
    fn baseline_env_overrides_config_file_fr050() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "baseline = \"file.json\"\n")
            .expect("write config");
        temp_env::with_var("VLZ_BASELINE", Some("env.json"), || {
            let cfg = load_with_reachability(
                Some(config_path.to_str().expect("path utf-8")),
                None,
                None,
                None,
            );
            assert_eq!(cfg.baseline, Some(PathBuf::from("env.json")));
        });
    }

    #[test]
    fn env_baseline_ignores_empty_fr050() {
        temp_env::with_var("VLZ_BASELINE", Some("  "), || {
            assert_eq!(env_baseline(), None);
        });
        temp_env::with_var("VLZ_BASELINE", Some("b.json"), || {
            assert_eq!(env_baseline(), Some(PathBuf::from("b.json")));
        });
    }

    #[test]
    fn reachability_mode_invalid_file_value_returns_error() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "reachability_mode = \"bad\"\n")
            .expect("write config");
        let result = load_with_reachability_overrides(
            Some(config_path.to_str().expect("path utf-8")),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            false,
            false,
            Default::default(),
            Default::default(),
        );
        assert!(matches!(
            result,
            Err(ConfigError::InvalidReachabilityMode { .. })
        ));
    }

    fn load_with_reachability(
        config_file: Option<&str>,
        env_mode: Option<ReachabilityMode>,
        cli_mode: Option<ReachabilityMode>,
        env_sev: Option<SeverityOverrides>,
    ) -> EffectiveConfig {
        with_isolated_load_env(|| {
            load_with_reachability_overrides(
                config_file,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                env_mode,
                cli_mode,
                false,
                false,
                false,
                false,
                env_sev.unwrap_or_default(),
                Default::default(),
            )
            .expect("load config")
        })
    }

    fn load_with_direct_only_fallback(
        config_file: Option<&str>,
        env_fallback: Option<bool>,
        cli_fallback: bool,
    ) -> EffectiveConfig {
        with_isolated_load_env(|| {
            temp_env::with_var(
                "VLZ_ALLOW_DIRECT_ONLY_FALLBACK",
                env_fallback.map(|v| if v { "1" } else { "0" }),
                || {
                    load_with_reachability_overrides(
                        config_file,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        false,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        false,
                        cli_fallback,
                        false,
                        Default::default(),
                        Default::default(),
                    )
                    .expect("load config")
                },
            )
        })
    }

    #[test]
    fn allow_direct_only_fallback_defaults_false() {
        let cfg = load_no_severity(None);
        assert!(!cfg.allow_direct_only_fallback);
    }

    #[test]
    fn allow_direct_only_fallback_from_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "allow_direct_only_fallback = true\n")
            .unwrap();
        let cfg = load_with_direct_only_fallback(
            Some(config_path.to_str().expect("path utf-8")),
            None,
            false,
        );
        assert!(cfg.allow_direct_only_fallback);
    }

    #[test]
    fn allow_direct_only_fallback_env_overrides_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "allow_direct_only_fallback = true\n")
            .unwrap();
        let cfg = load_with_direct_only_fallback(
            Some(config_path.to_str().expect("path utf-8")),
            Some(false),
            false,
        );
        assert!(!cfg.allow_direct_only_fallback);
    }

    #[test]
    fn allow_direct_only_fallback_cli_overrides_env() {
        let cfg = load_with_direct_only_fallback(None, Some(false), true);
        assert!(cfg.allow_direct_only_fallback);
    }

    fn load_with_lsp_folder_trust(
        config_file: Option<&str>,
        env_trust: Option<bool>,
    ) -> EffectiveConfig {
        with_isolated_load_env(|| {
            temp_env::with_var(
                "VLZ_LSP_FOLDER_TRUST",
                env_trust.map(|v| if v { "1" } else { "0" }),
                || {
                    load_with_reachability_overrides(
                        config_file,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        false,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        false,
                        false,
                        false,
                        Default::default(),
                        Default::default(),
                    )
                    .expect("load config")
                },
            )
        })
    }

    #[test]
    fn lsp_folder_trust_defaults_false() {
        let cfg = load_no_severity(None);
        assert!(!cfg.lsp_folder_trust);
    }

    #[test]
    fn lsp_folder_trust_from_config_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "lsp_folder_trust = true\n").unwrap();
        let cfg = load_with_lsp_folder_trust(
            Some(config_path.to_str().expect("path utf-8")),
            None,
        );
        assert!(cfg.lsp_folder_trust);
    }

    #[test]
    fn lsp_folder_trust_env_overrides_file() {
        let dir = test_tempdir();
        let config_path = dir.path().join("verilyze.conf");
        std::fs::write(&config_path, "lsp_folder_trust = false\n").unwrap();
        let cfg = load_with_lsp_folder_trust(
            Some(config_path.to_str().expect("path utf-8")),
            Some(true),
        );
        assert!(cfg.lsp_folder_trust);
    }
}
