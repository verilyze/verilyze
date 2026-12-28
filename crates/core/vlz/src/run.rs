// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::benchmark_metrics::BenchmarkMetrics;
use anyhow::{Context, Result, anyhow};
#[cfg(feature = "completions")]
use clap::CommandFactory as _;
use log::{LevelFilter, error, info};
use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

use crate::cache_warm::{
    CacheWarmOptions, OFFLINE_CACHE_MISS_MESSAGE, warm_cache_for_packages,
};
use crate::cli::{Cli, Commands, FpCommands};
use crate::exit_code::{
    self, DEFAULT_CVE_EXIT_CODE, EXIT_INTERNAL_ERROR, EXIT_MISCONFIGURATION,
    EXIT_MISSING_PACKAGE_MANAGER, EXIT_OFFLINE_CACHE_MISS,
    EXIT_RESOLUTION_FAILED, EXIT_SUCCESS, ExitSignals,
    emit_cve_threshold_exit_if_selected,
};
use crate::package_resolve::resolve_packages_for_path;

/// Write all bytes to `w`; propagates I/O errors (e.g. BrokenPipe).
/// Used by write_stdout and by tests with a buffer.
pub fn write_all_to<W: Write>(w: &mut W, s: &str) -> std::io::Result<()> {
    w.write_all(s.as_bytes())?;
    w.flush()?;
    Ok(())
}

/// True if the error chain contains an I/O BrokenPipe.
pub fn is_broken_pipe(e: &anyhow::Error) -> bool {
    for cause in e.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::BrokenPipe
        {
            return true;
        }
    }
    false
}

/// Handle write failure: exit 0 on BrokenPipe, panic otherwise.
fn handle_stdout_write_error(e: std::io::Error) -> ! {
    if e.kind() == std::io::ErrorKind::BrokenPipe {
        std::process::exit(EXIT_SUCCESS);
    }
    panic!("failed printing to stdout: {}", e);
}

/// CycloneDX reporter for an already-validated spec (`1.6` or `1.7`).
fn cyclonedx_reporter(spec: &str) -> Box<dyn vlz_report::Reporter> {
    Box::new(
        vlz_report::CycloneDxReporter::with_spec(spec)
            .expect("cyclonedx spec already validated"),
    )
}

/// Write to stdout; exit 0 on broken pipe (e.g. `| less` then `q`).
/// Use for all user-facing stdout so every command handles piped output safely.
pub fn write_stdout(s: &str) {
    let mut out = std::io::stdout().lock();
    if let Err(e) = write_all_to(&mut out, s) {
        handle_stdout_write_error(e);
    }
}

/// Emit a user-facing diagnostic line to stderr (FR-022a, NFR-013).
pub fn user_warning(line: &str) {
    eprintln!("{line}");
}

/// Load the `--baseline` report before any network work (FR-050). `Err`
/// carries the user-facing message; callers exit 2 (fail closed).
fn load_baseline_index(
    path: Option<&std::path::Path>,
) -> std::result::Result<Option<vlz_report::BaselineIndex>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let bytes = std::fs::read(path).map_err(|e| {
        format!("Error: cannot read baseline {}: {e}", path.display())
    })?;
    vlz_report::BaselineIndex::from_report_json(&bytes)
        .map(Some)
        .map_err(|e| format!("Error: baseline {}: {e}", path.display()))
}

/// Cosign sidecar basename suffix for VEX authenticity (W4-4).
pub const VEX_COSIGN_BUNDLE_SUFFIX: &str = ".sigstore.json";

/// Attempt cosign verify when unsigned VEX is disallowed (W4-4 / FR-049).
///
/// Uses `--vex-cosign-bundle` when set, otherwise a sibling
/// `{vex}.sigstore.json`. Returns whether verification succeeded.
fn verify_vex_cosign_sidecar(
    vex_path: &std::path::Path,
    allow_unsigned: bool,
    explicit_bundle: Option<&std::path::Path>,
    warnings: &mut Vec<String>,
) -> bool {
    if allow_unsigned {
        return false;
    }
    let Some(bundle_path) =
        crate::cosign_verify::resolve_cosign_bundle(vex_path, explicit_bundle)
    else {
        let expected = crate::cosign_verify::sibling_cosign_bundle(vex_path);
        warnings.push(format!(
            "VEX ingest {}: no cosign bundle at {} (allow_unsigned_vex is false)",
            vex_path.display(),
            expected.display()
        ));
        return false;
    };
    match crate::cosign_verify::verify_blob_with_bundle(vex_path, &bundle_path)
    {
        Ok(()) => true,
        Err(e) => {
            warnings.push(format!(
                "VEX ingest {}: cosign verify failed: {e}",
                vex_path.display()
            ));
            false
        }
    }
}

/// Whether a marked FP/VEX key should suppress this finding (W3-2 / FR-049).
///
/// Ignore-DB entries honor path scope. VEX-only keys remain path-unscoped.
/// Marked without an ignore entry and without a VEX-only key does not suppress
/// (keeps scan and fix paths aligned).
fn fp_mark_suppresses_finding(
    cve_id: &str,
    raw: &[serde_json::Value],
    marked_fp: &std::collections::HashSet<String>,
    fp_entries: &std::collections::HashMap<String, vlz_db::FpEntry>,
    vex_only_keys: &std::collections::HashSet<String>,
    pkg_paths: &[std::path::PathBuf],
    scan_root: &std::path::Path,
) -> bool {
    if !vlz_db::record_is_fp_marked(cve_id, raw, marked_fp) {
        return false;
    }
    if let Some(entry) = vlz_db::matching_fp_entry(cve_id, raw, fp_entries) {
        return vlz_db::fp_entry_applies_to_paths_under_root(
            &entry,
            pkg_paths,
            Some(scan_root),
        );
    }
    vex_only_keys.iter().any(|k| {
        vlz_db::record_is_fp_marked(
            cve_id,
            raw,
            &std::collections::HashSet::from([k.clone()]),
        )
    })
}

/// Format a remediator apply failure for stderr (FR-041).
///
/// Includes package-manager stderr when the error is [`RemediationError::CommandFailed`].
pub fn format_remediation_apply_failure(
    package_name: &str,
    err: &vlz_remediate::RemediationError,
) -> String {
    format!("Remediation apply failed for {package_name}: {err}")
}

/// Log a remediator apply failure to stderr (CLI `vlz fix` and LSP Apply).
pub fn log_remediation_apply_failure(
    package_name: &str,
    err: &vlz_remediate::RemediationError,
) {
    eprintln!("{}", format_remediation_apply_failure(package_name, err));
}

/// True if cache entry key matches pattern (exact substring or prefix when pattern ends with *).
/// Used by `db set-ttl --pattern`.
pub fn entry_key_matches_pattern(key: &str, pattern: &str) -> bool {
    key.contains(pattern)
        || pattern
            .strip_suffix('*')
            .map(|prefix| key.starts_with(prefix))
            .unwrap_or(false)
}

/// Return the CVE lookup result for benchmark mode: always empty, bypassing cache and network.
/// FR-029: benchmark disables cache and network so that only the scan/parse/resolve pipeline
/// is timed without I/O interference.
pub fn benchmark_lookup_result(
    pkg: &vlz_db::Package,
) -> (vlz_db::Package, Vec<vlz_db::CveRecord>) {
    (pkg.clone(), vec![])
}

/// Apply scan CLI ranking flags onto exploitability config (FR-048).
/// Returns an error message when `min_epss` is outside 0.0-1.0.
pub fn apply_scan_exploitability_flags(
    exploitability: &mut vlz_exploitability::ExploitabilityConfig,
    no_exploitability: bool,
    min_epss: Option<f32>,
    exit_on_kev: bool,
    kev_file: Option<String>,
    epss_file: Option<String>,
) -> Result<(), String> {
    if no_exploitability {
        exploitability.enabled = false;
    }
    if let Some(v) = min_epss {
        if !vlz_exploitability::min_epss_in_range(v) {
            return Err(format!("Invalid --min-epss {v}: must be 0.0-1.0"));
        }
        exploitability.min_epss = Some(v);
    }
    if exit_on_kev {
        exploitability.exit_on_kev = true;
    }
    if let Some(path) = kev_file {
        exploitability.kev_file = vlz_report::nonempty_optional_id(Some(path))
            .map(std::path::PathBuf::from);
    }
    if let Some(path) = epss_file {
        exploitability.epss_file =
            vlz_report::nonempty_optional_id(Some(path))
                .map(std::path::PathBuf::from);
    }
    Ok(())
}

/// LSP diagnostic message for one CVE (FR-042, FR-048 ranking suffix).
pub fn lsp_cve_message(
    id: &str,
    title: &str,
    ranges: &str,
    ranking_markers: &str,
) -> String {
    if ranges.is_empty() {
        format!("{id}: {title}{ranking_markers}")
    } else {
        format!("{id}: {title} [{ranges}]{ranking_markers}")
    }
}

/// True if CVE meets min_score threshold (FR-014). When cvss_score is None, passes only if min_score <= 0.
pub fn cve_meets_score_threshold(
    cvss_score: Option<f32>,
    min_score: f32,
) -> bool {
    cvss_score
        .map(|s| s >= min_score)
        .unwrap_or(min_score <= 0.0)
}

/// Compute scan exit code from CVE count meeting threshold (FR-014, FR-010).
pub fn compute_scan_exit_code(
    meeting_threshold: usize,
    min_count: usize,
    exit_code_on_cve: Option<u8>,
) -> i32 {
    if exit_code::cve_threshold_met(meeting_threshold, min_count) {
        exit_code_on_cve.unwrap_or(DEFAULT_CVE_EXIT_CODE) as i32
    } else {
        EXIT_SUCCESS
    }
}

/// Map verbosity count (number of `-v` flags) to log level.
pub fn log_level_from_verbosity_count(count: usize) -> LevelFilter {
    match count {
        0 => LevelFilter::Warn,
        1 => LevelFilter::Info,
        2 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    }
}

#[cfg_attr(not(feature = "perf-instrumentation"), allow(dead_code))]
fn tier_b_metrics_line(
    elapsed_ms: u128,
    enum_calls: u64,
    files_enumerated: u64,
    read_attempts: u64,
    read_successes: u64,
) -> Option<String> {
    #[cfg(feature = "perf-instrumentation")]
    {
        Some(format!(
            "Tier-B reachability finished in {} ms (enum_calls={}, files_enumerated={}, read_attempts={}, read_successes={})",
            elapsed_ms,
            enum_calls,
            files_enumerated,
            read_attempts,
            read_successes
        ))
    }
    #[cfg(not(feature = "perf-instrumentation"))]
    {
        let _ = (
            elapsed_ms,
            enum_calls,
            files_enumerated,
            read_attempts,
            read_successes,
        );
        None
    }
}

fn should_apply_tier_b(mode: crate::config::ReachabilityMode) -> bool {
    match mode {
        crate::config::ReachabilityMode::Off => false,
        crate::config::ReachabilityMode::TierB
        | crate::config::ReachabilityMode::BestAvailable => true,
    }
}

fn should_apply_tier_c(mode: crate::config::ReachabilityMode) -> bool {
    matches!(mode, crate::config::ReachabilityMode::BestAvailable)
}

fn apply_reachability_pipeline(
    mode: crate::config::ReachabilityMode,
    root_path: &std::path::Path,
    exclude_dirs: &std::collections::HashSet<String>,
    findings: &mut [(vlz_db::Package, Vec<vlz_db::CveRecord>)],
    pkg_contexts: &std::collections::HashMap<
        vlz_db::Package,
        vlz_reachability::PackageContext,
    >,
    raw_vulns_by_package: &std::collections::HashMap<
        vlz_db::Package,
        Vec<serde_json::Value>,
    >,
) {
    if should_apply_tier_b(mode) {
        #[cfg(feature = "perf-instrumentation")]
        vlz_reachability::reset_tier_b_counters();
        #[cfg(feature = "perf-instrumentation")]
        let tier_b_started_at = Instant::now();
        {
            let reachability_analyzers =
                crate::registry::reachability_analyzers()
                    .lock()
                    .expect("REACHABILITY_ANALYZERS lock poisoned");
            vlz_reachability::apply_tier_b_to_findings(
                root_path,
                exclude_dirs,
                findings,
                pkg_contexts,
                &reachability_analyzers,
            );
        }
        #[cfg(feature = "perf-instrumentation")]
        {
            let (enum_calls, files_enumerated, read_attempts, read_successes) =
                vlz_reachability::snapshot_tier_b_counters();
            if let Some(line) = tier_b_metrics_line(
                tier_b_started_at.elapsed().as_millis(),
                enum_calls,
                files_enumerated,
                read_attempts,
                read_successes,
            ) {
                info!("{}", line);
            }
        }
    }

    if should_apply_tier_c(mode) {
        let reachability_analyzers = crate::registry::reachability_analyzers()
            .lock()
            .expect("REACHABILITY_ANALYZERS lock poisoned");
        vlz_reachability::apply_tier_c_to_findings(
            root_path,
            exclude_dirs,
            findings,
            pkg_contexts,
            &reachability_analyzers,
            raw_vulns_by_package,
        );
    }

    #[cfg(any(
        feature = "python-tier-d",
        feature = "rust-tier-d",
        feature = "go-tier-d",
        feature = "javascript-tier-d",
        feature = "java-tier-d",
        feature = "ruby-tier-d",
        feature = "php-tier-d",
        feature = "dotnet-tier-d",
        feature = "dart-tier-d"
    ))]
    if should_apply_tier_c(mode) {
        let reachability_analyzers = crate::registry::reachability_analyzers()
            .lock()
            .expect("REACHABILITY_ANALYZERS lock poisoned");
        vlz_reachability::apply_tier_d_to_findings(
            root_path,
            exclude_dirs,
            findings,
            pkg_contexts,
            &reachability_analyzers,
            raw_vulns_by_package,
        );
    }
}

async fn select_provider_impl(
    provider: Option<String>,
    providers_list: Option<String>,
    effective: &crate::config::EffectiveConfig,
) -> Result<Vec<vlz_cve_client::SharedCveProvider>> {
    {
        let prov = crate::registry::providers()
            .lock()
            .expect("PROVIDERS lock poisoned");
        if prov.is_empty() {
            error!("No CveProvider plug-in registered");
            return Err(anyhow!("No CveProvider plug-in registered"));
        }
    }
    let mut cfg = effective.clone();
    crate::providers::apply_cli_providers(
        &mut cfg,
        provider.as_deref(),
        providers_list.as_deref(),
    )?;
    crate::providers::select_providers(&cfg.providers, &cfg)
}

fn provider_fetch_cause_log_lines(
    verbosity: u8,
    causes: &[(String, String)],
) -> Vec<String> {
    if verbosity == 0 {
        return Vec::new();
    }
    causes
        .iter()
        .map(|(name, cause)| {
            format!("Unable to fetch CVE data from {name}: {cause}")
        })
        .collect()
}

fn emit_provider_fetch_diagnostics(
    provider_fetch_failed: bool,
    failed_providers: &[String],
    failed_causes: &[(String, String)],
    verbosity: u8,
) {
    if !failed_providers.is_empty() {
        eprintln!(
            "Unable to fetch CVE data from provider(s): {}. Run with -v for details.",
            failed_providers.join(", ")
        );
    } else if provider_fetch_failed {
        eprintln!(
            "Unable to fetch CVE data from provider. Run with -v for details."
        );
    }
    for line in provider_fetch_cause_log_lines(verbosity, failed_causes) {
        log::error!("{line}");
    }
}

/// MOD-009, DOC-013: Show man page via `vlz help` or `vlz help <subcommand>`.
/// When docs feature is disabled, prints error and returns 2.
fn run_help(_subcommand: Option<&str>) -> Result<i32> {
    #[cfg(not(feature = "docs"))]
    {
        eprintln!(
            "Error: vlz was built without documentation. To rebuild with \
             documentation, run `cargo build`, or find the documentation online \
             at {}.",
            crate::cli::DOCS_ONLINE_URL
        );
        return Ok(EXIT_MISCONFIGURATION);
    }

    #[cfg(feature = "docs")]
    {
        const MAN_VLZ: &str =
            include_str!(concat!(env!("OUT_DIR"), "/embedded_vlz.1"));
        let mut tmp = tempfile::Builder::new()
            .suffix(".1")
            .tempfile()
            .context("Creating temp file for man page")?;
        std::io::Write::write_all(&mut tmp, MAN_VLZ.as_bytes())
            .context("Writing man page to temp file")?;
        tmp.as_file().sync_all().context("Syncing temp file")?;
        let path = tmp.path();
        let status = std::process::Command::new("man")
            .args(["-l", path.to_str().unwrap_or_default()])
            .status();
        match status {
            Ok(s) if s.success() => Ok(EXIT_SUCCESS),
            Ok(s) => Ok(s.code().unwrap_or(1)),
            Err(e) => {
                eprintln!(
                    "Error: could not run 'man' to display documentation: {}. \
                     Try 'man vlz' if installed via package manager, or see {}.",
                    e,
                    crate::cli::DOCS_ONLINE_URL
                );
                Ok(EXIT_MISCONFIGURATION)
            }
        }
    }
}

/// Core entry point: runs the requested command and returns the exit code.
/// Caller is responsible for initialising the logger and for calling `process::exit(code)`.
pub async fn run(args: Cli) -> Result<i32> {
    // FR-028: generate-completions needs no config or DB; handle early.
    #[cfg(feature = "completions")]
    if let Commands::GenerateCompletions { shell } = &args.cmd {
        let mut cmd = Cli::command();
        let mut buf = Vec::new();
        clap_complete::generate(*shell, &mut cmd, "vlz", &mut buf);
        let filtered =
            crate::completion::filter_completion_output(*shell, &buf);
        std::io::stdout()
            .write_all(&filtered)
            .map_err(|e| anyhow::anyhow!("write completions: {e}"))?;
        return Ok(0);
    }

    // MOD-009, DOC-013: help shows man page; handle early (no config or DB).
    if let Commands::Help { subcommand } = &args.cmd {
        return run_help(subcommand.as_deref());
    }

    // Resolve CLI cache TTL, cache DB path, and project_id from subcommand.
    let (
        cli_cache_ttl_secs,
        cli_cache_db,
        cli_ignore_db,
        cli_project_id,
        cli_reachability_mode_raw,
    ) = match &args.cmd {
        Commands::Db { cache_ttl_secs, .. } => {
            (*cache_ttl_secs, None, None, None, None)
        }
        Commands::Scan {
            cache_ttl_secs,
            cache_db,
            ignore_db,
            project_id,
            reachability_mode,
            ..
        } => (
            *cache_ttl_secs,
            cache_db.clone(),
            ignore_db.clone(),
            project_id.clone(),
            reachability_mode.clone(),
        ),
        Commands::Preload {
            cache_ttl_secs,
            cache_db,
            ..
        } => (*cache_ttl_secs, cache_db.clone(), None, None, None),
        Commands::Fp { .. } => (None, None, None, None, None),
        _ => (None, None, None, None, None),
    };

    let cli_reachability_mode = cli_reachability_mode_raw
        .as_deref()
        .map(|mode| {
            crate::config::parse_reachability_mode(mode, "command line")
        })
        .transpose()
        .map_err(|e| {
            error!("{}", e);
            anyhow!(e)
        })?;

    let (
        cli_provider_http_connect_timeout_secs,
        cli_provider_http_request_timeout_secs,
        cli_tls_crl_bundle,
    ) = match &args.cmd {
        Commands::Scan {
            provider_http_connect_timeout_secs,
            provider_http_request_timeout_secs,
            tls_crl_bundle,
            ..
        }
        | Commands::Preload {
            provider_http_connect_timeout_secs,
            provider_http_request_timeout_secs,
            tls_crl_bundle,
            ..
        } => (
            *provider_http_connect_timeout_secs,
            *provider_http_request_timeout_secs,
            tls_crl_bundle.clone(),
        ),
        _ => (None, None, None),
    };

    // Load config from files + env + CLI for DB paths and TTL.
    let early_cfg = crate::config::load_with_reachability_overrides(
        args.config.as_deref(),
        crate::config::env_parallel(),
        crate::config::env_parallel_resolutions(),
        crate::config::env_cache_db(),
        crate::config::env_ignore_db(),
        crate::config::env_cache_ttl_secs(),
        crate::config::env_min_score(),
        crate::config::env_min_count(),
        crate::config::env_exit_code_on_cve(),
        crate::config::env_fp_exit_code(),
        crate::config::env_project_id(),
        crate::config::env_backoff_base_ms(),
        crate::config::env_backoff_max_ms(),
        crate::config::env_max_retries(),
        crate::config::env_provider_http_connect_timeout_secs(),
        crate::config::env_provider_http_request_timeout_secs(),
        crate::config::env_tls_crl_bundle(),
        None,
        None,
        cli_cache_db.as_deref(),
        cli_ignore_db.as_deref(),
        cli_cache_ttl_secs,
        false,
        false,
        None,
        None,
        None,
        None,
        cli_project_id,
        false,
        None,
        None,
        None,
        cli_provider_http_connect_timeout_secs,
        cli_provider_http_request_timeout_secs,
        cli_tls_crl_bundle,
        crate::config::env_reachability_mode(),
        cli_reachability_mode,
        false,
        false,
        false,
        false,
        crate::config::env_severity_overrides(),
        crate::config::SeverityOverrides::default(),
    )
    .map_err(|e| {
        error!("{}", e);
        anyhow!(e)
    })?;

    #[cfg(feature = "redb")]
    let cache_path = early_cfg
        .cache_db
        .clone()
        .unwrap_or_else(crate::config::default_cache_path);

    // -----------------------------------------------------------------
    // 3) Initialise plug-ins (they register themselves via the macro)
    // -----------------------------------------------------------------
    #[cfg(feature = "redb")]
    {
        if let Some(parent) = cache_path.parent()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)
                .context("Creating cache directory")?;
        }
        crate::registry::ensure_default_db_backend_with_path(
            cache_path,
            early_cfg.cache_ttl_secs,
        )
        .map_err(|e| {
            error!("Failed to open cache database: {}", e);
            anyhow!("Failed to open cache database: {}", e)
        })?;
        if args.verbose > 0 {
            info!("Cache TTL: {} s", early_cfg.cache_ttl_secs);
        }
    }
    #[cfg(all(feature = "mem", not(feature = "redb")))]
    {
        if early_cfg.cache_db.is_some() {
            error!(
                "cache_db / --cache-db / VLZ_CACHE_DB is not supported when \
                 vlz is built with the mem CVE cache backend (ephemeral \
                 in-process cache only)."
            );
            return Ok(2);
        }
        crate::registry::ensure_default_db_backend_mem(
            early_cfg.cache_ttl_secs,
        )
        .map_err(|e| {
            error!("Failed to initialise mem cache: {}", e);
            anyhow!("Failed to initialise mem cache: {}", e)
        })?;
        if args.verbose > 0 {
            info!(
                "Using in-memory CVE cache (TTL {} s; not persisted)",
                early_cfg.cache_ttl_secs
            );
        }
    }
    crate::registry::ensure_default_manifest_finder();
    crate::registry::ensure_default_parser();
    crate::registry::ensure_default_resolver();
    crate::registry::ensure_default_reachability_analyzer();
    crate::registry::ensure_default_cve_provider(&early_cfg);
    crate::registry::ensure_default_reporter();
    crate::registry::ensure_default_integrity_checker();
    crate::registry::ensure_default_remediator();

    let db_backend = {
        let mut backends = crate::registry::db_backends()
            .lock()
            .expect("DB_BACKENDS lock poisoned");
        if backends.is_empty() {
            error!("No DatabaseBackend implementation was registered.");
            return Err(anyhow!(
                "No DatabaseBackend implementation was registered."
            ));
        }
        let backend: Box<dyn vlz_db::DatabaseBackend + Send + Sync + 'static> =
            backends.remove(0);
        Arc::new(backend)
    };

    db_backend
        .init()
        .await
        .context("Failed to initialise DB backend")?;

    // -----------------------------------------------------------------
    // 4) Dispatch sub-command
    // -----------------------------------------------------------------
    match args.cmd {
        Commands::Scan {
            root,
            format,
            output,
            report,
            provider,
            providers,
            parallel: cli_parallel,
            parallel_resolutions: cli_parallel_resolutions,
            cache_db: cli_cache_db,
            ignore_db: cli_ignore_db,
            cache_ttl_secs: cli_cache_ttl_secs,
            offline,
            benchmark,
            min_score: cli_min_score,
            min_count: cli_min_count,
            exit_code: cli_exit_code,
            baseline: cli_baseline,
            fp_exit_code: cli_fp_exit_code,
            project_id: cli_project_id,
            package_manager_required,
            keep_ephemeral_venv,
            allow_dependency_code_execution,
            allow_direct_only_fallback,
            fail_fast,
            backoff_base: cli_backoff_base,
            backoff_max: cli_backoff_max,
            max_retries: cli_max_retries,
            provider_http_connect_timeout_secs: cli_provider_http_connect_scan,
            provider_http_request_timeout_secs: cli_provider_http_request_scan,
            tls_crl_bundle: cli_tls_crl_bundle_scan,
            reachability_mode: _cli_reachability_mode_scan,
            exit_on_reachable,
            scope_gate: cli_scope_gate,
            cyclonedx_spec: cli_cyclonedx_spec,
            scan_exclude_dir: cli_scan_exclude_dir_scan,
            lock_file: cli_lock_files_scan,
            from_sbom: cli_from_sbom_scan,
            from_vex: cli_from_vex_scan,
            severity_v2_critical_min,
            severity_v2_high_min,
            severity_v2_medium_min,
            severity_v2_low_min,
            severity_v3_critical_min,
            severity_v3_high_min,
            severity_v3_medium_min,
            severity_v3_low_min,
            severity_v4_critical_min,
            severity_v4_high_min,
            severity_v4_medium_min,
            severity_v4_low_min,
            no_vex,
            vex_product_id,
            vex_author_name,
            vex_author_namespace,
            vex_reachability_not_affected,
            allow_unsigned_vex,
            vex_cosign_bundle,
            no_exploitability,
            min_epss,
            exit_on_kev,
            kev_file,
            epss_file,
            refresh_exploitability,
        } => {
            let cli_severity = crate::config::SeverityOverrides {
                v2_critical: severity_v2_critical_min,
                v2_high: severity_v2_high_min,
                v2_medium: severity_v2_medium_min,
                v2_low: severity_v2_low_min,
                v3_critical: severity_v3_critical_min,
                v3_high: severity_v3_high_min,
                v3_medium: severity_v3_medium_min,
                v3_low: severity_v3_low_min,
                v4_critical: severity_v4_critical_min,
                v4_high: severity_v4_high_min,
                v4_medium: severity_v4_medium_min,
                v4_low: severity_v4_low_min,
            };
            let mut effective =
                crate::config::load_with_reachability_overrides(
                    args.config.as_deref(),
                    crate::config::env_parallel(),
                    crate::config::env_parallel_resolutions(),
                    crate::config::env_cache_db(),
                    crate::config::env_ignore_db(),
                    crate::config::env_cache_ttl_secs(),
                    crate::config::env_min_score(),
                    crate::config::env_min_count(),
                    crate::config::env_exit_code_on_cve(),
                    crate::config::env_fp_exit_code(),
                    crate::config::env_project_id(),
                    crate::config::env_backoff_base_ms(),
                    crate::config::env_backoff_max_ms(),
                    crate::config::env_max_retries(),
                    crate::config::env_provider_http_connect_timeout_secs(),
                    crate::config::env_provider_http_request_timeout_secs(),
                    crate::config::env_tls_crl_bundle(),
                    cli_parallel,
                    cli_parallel_resolutions,
                    cli_cache_db.as_deref(),
                    cli_ignore_db.as_deref(),
                    cli_cache_ttl_secs,
                    offline,
                    benchmark,
                    cli_min_score,
                    cli_min_count,
                    cli_exit_code,
                    cli_fp_exit_code,
                    cli_project_id,
                    package_manager_required,
                    cli_backoff_base,
                    cli_backoff_max,
                    cli_max_retries,
                    cli_provider_http_connect_scan,
                    cli_provider_http_request_scan,
                    cli_tls_crl_bundle_scan,
                    crate::config::env_reachability_mode(),
                    cli_reachability_mode,
                    keep_ephemeral_venv,
                    allow_dependency_code_execution,
                    allow_direct_only_fallback,
                    fail_fast,
                    crate::config::env_severity_overrides(),
                    cli_severity,
                )
                .map_err(|e| {
                    error!("{}", e);
                    anyhow!(e)
                })?;
            if !cli_scan_exclude_dir_scan.is_empty() {
                effective.scan_exclude_dirs = cli_scan_exclude_dir_scan;
            }
            #[cfg(feature = "python")]
            if !cli_lock_files_scan.is_empty() {
                effective.python_lock_files =
                    vlz_python::normalize_lock_file_allowlist(
                        &cli_lock_files_scan,
                    )
                    .map_err(|message| {
                        error!("{}", message);
                        anyhow!(message)
                    })?;
            }
            #[cfg(feature = "sbom")]
            if !cli_from_sbom_scan.is_empty() {
                effective.from_sbom = cli_from_sbom_scan
                    .into_iter()
                    .map(std::path::PathBuf::from)
                    .collect();
            }
            #[cfg(not(feature = "sbom"))]
            if !cli_from_sbom_scan.is_empty() {
                error!(
                    "--from-sbom requires a build with the sbom feature enabled"
                );
                return Ok(2);
            }
            if !cli_from_vex_scan.is_empty() {
                effective.from_vex = cli_from_vex_scan
                    .into_iter()
                    .map(std::path::PathBuf::from)
                    .collect();
            }
            if let Some(id) = vex_product_id {
                effective.vex.product_id =
                    vlz_report::nonempty_optional_id(Some(id));
            }
            if let Some(name) = vex_author_name {
                let trimmed = name.trim();
                effective.vex.author_name = if trimmed.is_empty() {
                    vlz_report::DEFAULT_VEX_AUTHOR_NAME.to_string()
                } else {
                    trimmed.to_string()
                };
            }
            if let Some(ns) = vex_author_namespace {
                effective.vex.author_namespace =
                    vlz_report::nonempty_optional_id(Some(ns));
            }
            if let Some(v) = vex_reachability_not_affected {
                effective.vex.reachability_not_affected = v;
            }
            if let Some(v) = allow_unsigned_vex {
                effective.vex.allow_unsigned_vex = v;
            }
            if let Some(bundle) = vex_cosign_bundle {
                effective.vex_cosign_bundle =
                    Some(std::path::PathBuf::from(bundle));
            }
            if let Err(message) = apply_scan_exploitability_flags(
                &mut effective.exploitability,
                no_exploitability,
                min_epss,
                exit_on_kev,
                kev_file,
                epss_file,
            ) {
                error!("{message}");
                return Ok(EXIT_MISCONFIGURATION);
            }
            if exit_on_reachable {
                effective.exit_on_reachable = true;
            }
            if let Some(gate) = cli_scope_gate {
                match crate::config::parse_scope_gate(&gate, "--scope-gate") {
                    Ok(parsed) => effective.scope_gate = parsed,
                    Err(err) => {
                        error!("{err}");
                        return Ok(EXIT_MISCONFIGURATION);
                    }
                }
            }
            if let Some(spec) = cli_cyclonedx_spec {
                match crate::config::parse_cyclonedx_spec(
                    &spec,
                    "--cyclonedx-spec",
                ) {
                    Ok(parsed) => effective.cyclonedx_spec = parsed,
                    Err(err) => {
                        error!("{err}");
                        return Ok(EXIT_MISCONFIGURATION);
                    }
                }
            }
            if let Some(path) = cli_baseline {
                effective.baseline = Some(std::path::PathBuf::from(path));
            }
            effective.refresh_exploitability = refresh_exploitability;
            effective.no_vex = no_vex;
            effective.vex.normalize_optional_ids();
            let openvex_requested = format.eq_ignore_ascii_case("openvex")
                || report.iter().any(|spec| {
                    spec.split_once(':').is_some_and(|(fmt, _)| {
                        fmt.trim().eq_ignore_ascii_case("openvex")
                    })
                });
            if openvex_requested
                && effective
                    .vex
                    .effective_product_id(effective.project_id.as_deref())
                    .is_none()
            {
                error!(
                    "OpenVEX requires --vex-product-id, --project-id, or [vex].product_id"
                );
                return Ok(EXIT_MISCONFIGURATION);
            }
            let code = run_scan(
                root,
                format,
                output,
                report,
                provider,
                providers,
                effective,
                args.verbose,
                db_backend,
            )
            .await?;
            Ok(code)
        }

        Commands::Fix {
            root,
            format,
            output,
            dry_run,
            provider,
            providers,
            offline,
        } => {
            let effective = crate::config::load_with_reachability_overrides(
                args.config.as_deref(),
                crate::config::env_parallel(),
                crate::config::env_parallel_resolutions(),
                crate::config::env_cache_db(),
                crate::config::env_ignore_db(),
                crate::config::env_cache_ttl_secs(),
                crate::config::env_min_score(),
                crate::config::env_min_count(),
                crate::config::env_exit_code_on_cve(),
                crate::config::env_fp_exit_code(),
                crate::config::env_project_id(),
                crate::config::env_backoff_base_ms(),
                crate::config::env_backoff_max_ms(),
                crate::config::env_max_retries(),
                crate::config::env_provider_http_connect_timeout_secs(),
                crate::config::env_provider_http_request_timeout_secs(),
                crate::config::env_tls_crl_bundle(),
                None,
                None,
                None,
                None,
                None,
                offline,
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
                crate::config::env_reachability_mode(),
                None,
                false,
                false,
                false,
                false,
                crate::config::env_severity_overrides(),
                crate::config::SeverityOverrides::default(),
            )
            .map_err(|e| {
                error!("{}", e);
                anyhow!(e)
            })?;

            run_fix(
                root,
                format,
                output,
                dry_run,
                provider,
                providers,
                effective,
                args.verbose,
                db_backend,
                offline,
            )
            .await
        }

        Commands::Languages => {
            let finders = crate::registry::finders()
                .lock()
                .expect("FINDERS lock poisoned");
            let mut languages: Vec<String> = finders
                .iter()
                .map(|f| f.language_name().to_string())
                .collect();
            languages.sort();
            languages.dedup();
            for lang in languages {
                write_stdout(&format!("{}\n", lang));
            }
            Ok(0)
        }

        Commands::Config { list, example, set } => {
            let should_list = list || (set.is_none() && !example);
            if example {
                let cfg = crate::config::load(
                    args.config.as_deref(),
                    crate::config::env_parallel(),
                    crate::config::env_parallel_resolutions(),
                    crate::config::env_cache_db(),
                    crate::config::env_ignore_db(),
                    crate::config::env_cache_ttl_secs(),
                    crate::config::env_min_score(),
                    crate::config::env_min_count(),
                    crate::config::env_exit_code_on_cve(),
                    crate::config::env_fp_exit_code(),
                    crate::config::env_project_id(),
                    crate::config::env_backoff_base_ms(),
                    crate::config::env_backoff_max_ms(),
                    crate::config::env_max_retries(),
                    crate::config::env_provider_http_connect_timeout_secs(),
                    crate::config::env_provider_http_request_timeout_secs(),
                    crate::config::env_tls_crl_bundle(),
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
                    crate::config::env_severity_overrides(),
                    crate::config::SeverityOverrides::default(),
                )
                .unwrap_or_default();
                let content = crate::config_example::generate_example(&cfg);
                write_stdout(&content);
                return Ok(0);
            }
            if let Some(pair) = set {
                let (key, value) = match crate::cli::parse_config_set_arg(
                    pair.as_str(),
                ) {
                    Some((k, v)) => (k, v),
                    None => {
                        error!(
                            "Invalid --set argument; use KEY=VALUE (e.g. python.regex=\"^requirements\\.txt$\")"
                        );
                        return Err(anyhow!(
                            "Invalid --set argument; use KEY=VALUE"
                        ));
                    }
                };
                if let Err(e) = crate::config::set_config_key(key, value) {
                    error!("{}", e);
                    return Err(e.into());
                }
                write_stdout(&format!("Set {} = {}\n", key, value));
            }
            if should_list {
                let cfg = crate::config::load(
                    args.config.as_deref(),
                    crate::config::env_parallel(),
                    crate::config::env_parallel_resolutions(),
                    crate::config::env_cache_db(),
                    crate::config::env_ignore_db(),
                    crate::config::env_cache_ttl_secs(),
                    crate::config::env_min_score(),
                    crate::config::env_min_count(),
                    crate::config::env_exit_code_on_cve(),
                    crate::config::env_fp_exit_code(),
                    crate::config::env_project_id(),
                    crate::config::env_backoff_base_ms(),
                    crate::config::env_backoff_max_ms(),
                    crate::config::env_max_retries(),
                    crate::config::env_provider_http_connect_timeout_secs(),
                    crate::config::env_provider_http_request_timeout_secs(),
                    crate::config::env_tls_crl_bundle(),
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
                    crate::config::env_severity_overrides(),
                    crate::config::SeverityOverrides::default(),
                )
                .unwrap_or_default();
                // DOC-003: config --list shows effective values (what vlz actually uses).
                let cache_db = cfg
                    .cache_db
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| {
                        crate::config::default_cache_path()
                            .display()
                            .to_string()
                    });
                let ignore_db = cfg
                    .ignore_db
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| {
                        crate::config::default_ignore_path()
                            .display()
                            .to_string()
                    });
                write_stdout(&format!("cache_db = {}\n", cache_db));
                write_stdout(&format!("ignore_db = {}\n", ignore_db));
                write_stdout(&format!(
                    "parallel_queries = {}\n",
                    cfg.parallel_queries
                ));
                write_stdout(&format!(
                    "parallel_resolutions = {}\n",
                    cfg.parallel_resolutions
                ));
                write_stdout(&format!(
                    "scan_exclude_dirs = {}\n",
                    cfg.scan_exclude_dirs.join(",")
                ));
                write_stdout(&format!(
                    "providers = {}\n",
                    cfg.providers.join(",")
                ));
                let reachability_mode = match cfg.reachability_mode {
                    crate::config::ReachabilityMode::Off => "off",
                    crate::config::ReachabilityMode::TierB => "tier-b",
                    crate::config::ReachabilityMode::BestAvailable => {
                        "best-available"
                    }
                };
                write_stdout(&format!(
                    "reachability_mode = {}\n",
                    reachability_mode
                ));
                write_stdout(&format!(
                    "exit_on_reachable = {}\n",
                    cfg.exit_on_reachable
                ));
                write_stdout(&format!("scope_gate = {}\n", cfg.scope_gate));
                write_stdout(&format!(
                    "cyclonedx_spec = {}\n",
                    cfg.cyclonedx_spec
                ));
                write_stdout(&format!(
                    "baseline = {}\n",
                    cfg.baseline
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                ));
                write_stdout(&format!(
                    "cache_ttl_secs = {}\n",
                    cfg.cache_ttl_secs
                ));
                write_stdout(&format!("min_score = {}\n", cfg.min_score));
                write_stdout(&format!("min_count = {}\n", cfg.min_count));
                write_stdout(&format!(
                    "exit_code_on_cve = {}\n",
                    cfg.exit_code_on_cve.unwrap_or(86)
                ));
                write_stdout(&format!(
                    "fp_exit_code = {}\n",
                    cfg.fp_exit_code.unwrap_or(0)
                ));
                let project_id = cfg.project_id.as_deref().unwrap_or("");
                write_stdout(&format!("project_id = {}\n", project_id));
                write_stdout(&format!(
                    "backoff_base_ms = {}\n",
                    cfg.backoff_base_ms
                ));
                write_stdout(&format!(
                    "backoff_max_ms = {}\n",
                    cfg.backoff_max_ms
                ));
                write_stdout(&format!("max_retries = {}\n", cfg.max_retries));
                write_stdout(&format!(
                    "provider_http_connect_timeout_secs = {}\n",
                    cfg.provider_http_connect_timeout_secs
                ));
                write_stdout(&format!(
                    "provider_http_request_timeout_secs = {}\n",
                    cfg.provider_http_request_timeout_secs
                ));
                let tls_crl = cfg
                    .tls_crl_bundle
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                write_stdout(&format!("tls_crl_bundle = {}\n", tls_crl));
                write_stdout(&format!(
                    "keep_ephemeral_venv = {}\n",
                    cfg.keep_ephemeral_venv
                ));
                write_stdout(&format!(
                    "allow_dependency_code_execution = {}\n",
                    cfg.allow_dependency_code_execution
                ));
                write_stdout(&format!(
                    "allow_direct_only_fallback = {}\n",
                    cfg.allow_direct_only_fallback
                ));
                write_stdout(&format!("fail_fast = {}\n", cfg.fail_fast));
                write_stdout(&format!(
                    "lsp_folder_trust = {}\n",
                    cfg.lsp_folder_trust
                ));
                write_stdout(&format!(
                    "vex_product_id = {}\n",
                    cfg.vex.product_id.as_deref().unwrap_or("")
                ));
                write_stdout(&format!(
                    "vex_author_name = {}\n",
                    cfg.vex.author_name
                ));
                write_stdout(&format!(
                    "vex_author_namespace = {}\n",
                    cfg.vex.author_namespace.as_deref().unwrap_or("")
                ));
                write_stdout(&format!(
                    "vex_reachability_not_affected = {}\n",
                    cfg.vex.reachability_not_affected
                ));
                write_stdout(&format!(
                    "vex_from_vex = {}\n",
                    cfg.from_vex
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
                write_stdout(&format!(
                    "vex_allow_unsigned_vex = {}\n",
                    cfg.vex.allow_unsigned_vex
                ));
                write_stdout(&format!(
                    "exploitability_enabled = {}\n",
                    cfg.exploitability.enabled
                ));
                write_stdout(&format!(
                    "exploitability_min_epss = {}\n",
                    cfg.exploitability
                        .min_epss
                        .map(|v| v.to_string())
                        .unwrap_or_default()
                ));
                write_stdout(&format!(
                    "exploitability_exit_on_kev = {}\n",
                    cfg.exploitability.exit_on_kev
                ));
                write_stdout(&format!(
                    "exploitability_kev_file = {}\n",
                    cfg.exploitability
                        .kev_file
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                ));
                write_stdout(&format!(
                    "exploitability_epss_file = {}\n",
                    cfg.exploitability
                        .epss_file
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                ));
                write_stdout(&format!(
                    "exploitability_ttl_secs = {}\n",
                    cfg.exploitability.ttl_secs
                ));
                write_stdout(&format!(
                    "severity_v2_critical_min = {}\n",
                    cfg.severity.v2.critical_min
                ));
                write_stdout(&format!(
                    "severity_v2_high_min = {}\n",
                    cfg.severity.v2.high_min
                ));
                write_stdout(&format!(
                    "severity_v2_medium_min = {}\n",
                    cfg.severity.v2.medium_min
                ));
                write_stdout(&format!(
                    "severity_v2_low_min = {}\n",
                    cfg.severity.v2.low_min
                ));
                write_stdout(&format!(
                    "severity_v3_critical_min = {}\n",
                    cfg.severity.v3.critical_min
                ));
                write_stdout(&format!(
                    "severity_v3_high_min = {}\n",
                    cfg.severity.v3.high_min
                ));
                write_stdout(&format!(
                    "severity_v3_medium_min = {}\n",
                    cfg.severity.v3.medium_min
                ));
                write_stdout(&format!(
                    "severity_v3_low_min = {}\n",
                    cfg.severity.v3.low_min
                ));
                write_stdout(&format!(
                    "severity_v4_critical_min = {}\n",
                    cfg.severity.v4.critical_min
                ));
                write_stdout(&format!(
                    "severity_v4_high_min = {}\n",
                    cfg.severity.v4.high_min
                ));
                write_stdout(&format!(
                    "severity_v4_medium_min = {}\n",
                    cfg.severity.v4.medium_min
                ));
                write_stdout(&format!(
                    "severity_v4_low_min = {}\n",
                    cfg.severity.v4.low_min
                ));
                for (lang, re) in &cfg.language_regexes {
                    write_stdout(&format!("{}.regex = {}\n", lang, re));
                }
                if !cfg.python_lock_files.is_empty() {
                    write_stdout(&format!(
                        "python.lock_files = {}\n",
                        cfg.python_lock_files.join(",")
                    ));
                }
            }
            Ok(0)
        }

        Commands::Db { sub, .. } => match sub {
            crate::cli::DbCommands::ListProviders => {
                let providers = crate::registry::providers()
                    .lock()
                    .expect("PROVIDERS lock poisoned");
                for p in providers.iter() {
                    write_stdout(&format!("{}\n", p.name()));
                }
                Ok(0)
            }
            crate::cli::DbCommands::Stats => {
                let stats = db_backend.stats().await?;
                write_stdout(&format!(
                    "Cache entries: {}, hits: {}, misses: {}\n",
                    stats.cached_entries, stats.hits, stats.misses
                ));
                Ok(0)
            }
            crate::cli::DbCommands::Verify => {
                let checker = {
                    let mut c = crate::registry::integrity_checkers()
                        .lock()
                        .expect("INTEGRITY_CHECKERS lock poisoned");
                    if c.is_empty() {
                        None
                    } else {
                        Some(c.remove(0))
                    }
                };
                if let Some(c) = checker {
                    if let Err(e) =
                        c.verify(db_backend.as_ref().as_ref()).await
                    {
                        error!("{}", e);
                        return Ok(EXIT_INTERNAL_ERROR); // FR-033
                    }
                    crate::registry::integrity_checkers()
                        .lock()
                        .expect("INTEGRITY_CHECKERS lock poisoned")
                        .insert(0, c);
                } else if let Err(e) = db_backend.verify_integrity().await {
                    error!("{}", e);
                    return Ok(EXIT_INTERNAL_ERROR); // FR-033
                }
                write_stdout(&format!(
                    "{}\n",
                    vlz_integrity::integrity_ok_message(
                        db_backend.integrity_label()
                    )
                )); // FR-033, SEC-004, SEC-005
                Ok(0)
            }
            crate::cli::DbCommands::Migrate => {
                let sealed = match db_backend.backfill_seals().await {
                    Ok(n) => n,
                    Err(e) => {
                        error!("{}", e);
                        return Ok(EXIT_INTERNAL_ERROR);
                    }
                };
                write_stdout(&format!(
                    "{}\n",
                    vlz_integrity::seals_backfilled_message(sealed)
                ));
                Ok(0)
            }
            crate::cli::DbCommands::Show { format, full } => {
                let entries = db_backend.list_entries(full).await?;
                if format.as_deref() == Some("json") {
                    write_stdout(
                        &serde_json::to_string_pretty(&entries).unwrap(),
                    );
                    write_stdout("\n");
                } else {
                    for e in &entries {
                        write_stdout(&format!(
                            "{}  ttl={}s  added_at={}  cve_count={}  \
                             cve_ids={:?}\n",
                            e.key,
                            e.ttl_secs,
                            e.added_at_secs,
                            e.cve_count,
                            e.cve_ids
                        ));
                        if let Some(ref raw) = e.raw_vulns {
                            write_stdout(
                                &serde_json::to_string_pretty(raw).unwrap(),
                            );
                            write_stdout("\n");
                        }
                    }
                    if entries.is_empty() {
                        write_stdout("(no cache entries)\n");
                    }
                }
                Ok(0)
            }
            crate::cli::DbCommands::Import {
                path,
                sha256,
                cosign_bundle,
            } => {
                use std::path::Path;
                use vlz_db::{
                    importable_entries, parse_corpus_json, verify_sha256,
                };

                let path = Path::new(&path);
                if let Some(ref bundle) = cosign_bundle {
                    crate::cosign_verify::verify_blob_with_bundle(
                        path,
                        Path::new(bundle),
                    )
                    .map_err(|e| {
                        error!("{}", e);
                        anyhow!(e)
                    })?;
                }
                let bytes = std::fs::read(path).map_err(|e| {
                    error!("Failed to read corpus {}: {}", path.display(), e);
                    anyhow!("Failed to read corpus {}: {}", path.display(), e)
                })?;
                if let Some(ref expected) = sha256 {
                    verify_sha256(&bytes, expected).map_err(|e| {
                        error!("{}", e);
                        anyhow!(e)
                    })?;
                }
                let doc = parse_corpus_json(&bytes).map_err(|e| {
                    error!("{}", e);
                    anyhow!(e)
                })?;
                let entries = importable_entries(&doc).map_err(|e| {
                    error!("{}", e);
                    anyhow!(e)
                })?;
                let mut imported = 0usize;
                for entry in entries {
                    db_backend
                        .put(
                            &entry.package,
                            &entry.provider_id,
                            &entry.raw_vulns,
                            Some(entry.ttl_secs),
                        )
                        .await
                        .map_err(|e| {
                            error!("corpus import put failed: {}", e);
                            anyhow!(e)
                        })?;
                    imported += 1;
                }
                write_stdout(&format!(
                    "Imported {imported} cache entr{}\n",
                    if imported == 1 { "y" } else { "ies" }
                ));
                Ok(0)
            }
            crate::cli::DbCommands::SetTtl {
                secs,
                entry,
                all,
                pattern,
                entries: entries_arg,
            } => {
                use vlz_db::TtlSelector;
                let selector = if let Some(k) = entry {
                    TtlSelector::One(k)
                } else if all {
                    TtlSelector::All
                } else if let Some(p) = pattern {
                    TtlSelector::Multiple(
                        db_backend
                            .list_entries(false)
                            .await?
                            .into_iter()
                            .filter(|e| entry_key_matches_pattern(&e.key, &p))
                            .map(|e| e.key)
                            .collect(),
                    )
                } else if let Some(keys) = entries_arg {
                    TtlSelector::Multiple(
                        keys.split(',')
                            .map(|s| s.trim().to_string())
                            .collect(),
                    )
                } else {
                    error!(
                        "set-ttl requires one of: --entry KEY, --all, --pattern PATTERN, --entries KEY1,KEY2"
                    );
                    return Err(anyhow!(
                        "set-ttl requires one of: --entry, --all, --pattern, --entries"
                    ));
                };
                db_backend.set_ttl(selector, secs).await.map_err(|e| {
                    error!("set_ttl failed: {}", e);
                    anyhow!(e)
                })?;
                write_stdout("TTL updated.\n");
                Ok(0)
            }
        },

        Commands::Fp { sub } => {
            let ignore_path = early_cfg
                .ignore_db
                .clone()
                .unwrap_or_else(crate::config::default_ignore_path);
            let fp_db =
                crate::registry::open_ignore_db(ignore_path).map_err(|e| {
                    error!("Failed to open ignore database: {}", e);
                    anyhow!("Failed to open ignore database: {}", e)
                })?;
            match sub {
                FpCommands::Mark {
                    cve_id,
                    comment,
                    project_id,
                    justification,
                    status,
                    expires_at,
                    paths,
                } => {
                    let status = status.or_else(|| {
                        justification.as_ref().map(|_| {
                            vlz_report::DEFAULT_FP_VEX_STATUS.to_string()
                        })
                    });
                    let path_refs: Vec<&str> = paths
                        .iter()
                        .map(String::as_str)
                        .filter(|p| !p.is_empty())
                        .collect();
                    let paths_arg = if path_refs.is_empty() {
                        None
                    } else {
                        Some(path_refs.as_slice())
                    };
                    fp_db
                        .mark_with_details(
                            &cve_id,
                            &comment,
                            project_id.as_deref(),
                            justification.as_deref(),
                            status.as_deref(),
                            None,
                            expires_at,
                            paths_arg,
                        )
                        .map_err(|e| {
                            error!("Failed to mark false positive: {}", e);
                            anyhow!(e)
                        })?;
                    write_stdout(&format!(
                        "Marked {} as false positive\n",
                        cve_id
                    ));
                }
                FpCommands::Unmark { cve_id } => {
                    fp_db.unmark(&cve_id).map_err(|e| {
                        error!("Failed to unmark: {}", e);
                        anyhow!(e)
                    })?;
                    write_stdout(&format!("Unmarked {}\n", cve_id));
                }
            }
            Ok(0)
        }

        Commands::Preload {
            root,
            provider,
            providers,
            parallel: cli_parallel,
            parallel_resolutions: cli_parallel_resolutions,
            cache_db: cli_cache_db_preload,
            scan_exclude_dir: cli_scan_exclude_dir_preload,
            lock_file: cli_lock_files_preload,
            from_sbom: cli_from_sbom_preload,
            cache_ttl_secs: cli_cache_ttl_secs_preload,
            offline,
            package_manager_required,
            keep_ephemeral_venv,
            allow_dependency_code_execution,
            allow_direct_only_fallback,
            fail_fast,
            backoff_base: cli_backoff_base,
            backoff_max: cli_backoff_max,
            max_retries: cli_max_retries,
            provider_http_connect_timeout_secs:
                cli_provider_http_connect_preload,
            provider_http_request_timeout_secs:
                cli_provider_http_request_preload,
            tls_crl_bundle: cli_tls_crl_bundle_preload,
        } => {
            let mut effective =
                crate::config::load_with_reachability_overrides(
                    args.config.as_deref(),
                    crate::config::env_parallel(),
                    crate::config::env_parallel_resolutions(),
                    crate::config::env_cache_db(),
                    None,
                    crate::config::env_cache_ttl_secs(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    crate::config::env_backoff_base_ms(),
                    crate::config::env_backoff_max_ms(),
                    crate::config::env_max_retries(),
                    crate::config::env_provider_http_connect_timeout_secs(),
                    crate::config::env_provider_http_request_timeout_secs(),
                    crate::config::env_tls_crl_bundle(),
                    cli_parallel,
                    cli_parallel_resolutions,
                    cli_cache_db_preload.as_deref(),
                    None,
                    cli_cache_ttl_secs_preload,
                    offline,
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    package_manager_required,
                    cli_backoff_base,
                    cli_backoff_max,
                    cli_max_retries,
                    cli_provider_http_connect_preload,
                    cli_provider_http_request_preload,
                    cli_tls_crl_bundle_preload,
                    None,
                    None,
                    keep_ephemeral_venv,
                    allow_dependency_code_execution,
                    allow_direct_only_fallback,
                    fail_fast,
                    crate::config::env_severity_overrides(),
                    crate::config::SeverityOverrides::default(),
                )
                .map_err(|e| {
                    error!("{}", e);
                    anyhow!(e)
                })?;
            if !cli_scan_exclude_dir_preload.is_empty() {
                effective.scan_exclude_dirs = cli_scan_exclude_dir_preload;
            }
            #[cfg(feature = "python")]
            if !cli_lock_files_preload.is_empty() {
                effective.python_lock_files =
                    vlz_python::normalize_lock_file_allowlist(
                        &cli_lock_files_preload,
                    )
                    .map_err(|message| {
                        error!("{}", message);
                        anyhow!(message)
                    })?;
            }
            #[cfg(feature = "sbom")]
            if !cli_from_sbom_preload.is_empty() {
                effective.from_sbom = cli_from_sbom_preload
                    .into_iter()
                    .map(std::path::PathBuf::from)
                    .collect();
            }
            #[cfg(not(feature = "sbom"))]
            if !cli_from_sbom_preload.is_empty() {
                error!(
                    "--from-sbom requires a build with the sbom feature enabled"
                );
                return Ok(2);
            }
            run_preload(
                root,
                provider,
                providers,
                effective,
                args.verbose,
                db_backend,
            )
            .await
        }

        Commands::ExportSbom {
            root,
            format,
            output,
            parallel_resolutions: cli_parallel_resolutions,
            scan_exclude_dir: cli_scan_exclude_dir,
            lock_file: cli_lock_files,
            from_sbom: cli_from_sbom,
            offline,
            package_manager_required,
            keep_ephemeral_venv,
            allow_dependency_code_execution,
            allow_direct_only_fallback,
            fail_fast,
            project_id: cli_project_id,
            cyclonedx_spec: cli_cyclonedx_spec,
        } => {
            let mut effective =
                crate::config::load_with_reachability_overrides(
                    args.config.as_deref(),
                    crate::config::env_parallel(),
                    crate::config::env_parallel_resolutions(),
                    crate::config::env_cache_db(),
                    None,
                    crate::config::env_cache_ttl_secs(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    crate::config::env_backoff_base_ms(),
                    crate::config::env_backoff_max_ms(),
                    crate::config::env_max_retries(),
                    crate::config::env_provider_http_connect_timeout_secs(),
                    crate::config::env_provider_http_request_timeout_secs(),
                    crate::config::env_tls_crl_bundle(),
                    None,
                    cli_parallel_resolutions,
                    None,
                    None,
                    None,
                    offline,
                    false,
                    None,
                    None,
                    None,
                    None,
                    cli_project_id,
                    package_manager_required,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    keep_ephemeral_venv,
                    allow_dependency_code_execution,
                    allow_direct_only_fallback,
                    fail_fast,
                    crate::config::env_severity_overrides(),
                    crate::config::SeverityOverrides::default(),
                )
                .map_err(|e| {
                    error!("{}", e);
                    anyhow!(e)
                })?;
            if !cli_scan_exclude_dir.is_empty() {
                effective.scan_exclude_dirs = cli_scan_exclude_dir;
            }
            #[cfg(feature = "python")]
            if !cli_lock_files.is_empty() {
                effective.python_lock_files =
                    vlz_python::normalize_lock_file_allowlist(&cli_lock_files)
                        .map_err(|message| {
                            error!("{}", message);
                            anyhow!(message)
                        })?;
            }
            #[cfg(feature = "sbom")]
            if !cli_from_sbom.is_empty() {
                effective.from_sbom = cli_from_sbom
                    .into_iter()
                    .map(std::path::PathBuf::from)
                    .collect();
            }
            #[cfg(not(feature = "sbom"))]
            if !cli_from_sbom.is_empty() {
                error!(
                    "--from-sbom requires a build with the sbom feature enabled"
                );
                return Ok(2);
            }
            if let Some(spec) = cli_cyclonedx_spec {
                match crate::config::parse_cyclonedx_spec(
                    &spec,
                    "--cyclonedx-spec",
                ) {
                    Ok(parsed) => effective.cyclonedx_spec = parsed,
                    Err(err) => {
                        error!("{err}");
                        return Ok(EXIT_MISCONFIGURATION);
                    }
                }
            }
            let _ = db_backend;
            run_export_sbom(root, format, output, effective, args.verbose)
                .await
        }

        #[cfg(feature = "lsp")]
        Commands::Lsp { folder_trust } => {
            let mut cfg = early_cfg;
            if folder_trust {
                cfg.lsp_folder_trust = true;
            }
            run_lsp(cfg, db_backend).await
        }

        #[cfg(not(feature = "lsp"))]
        Commands::Lsp { .. } => {
            error!(
                "vlz was built without Language Server support. Rebuild with \
                 `--features lsp`."
            );
            Ok(EXIT_MISCONFIGURATION)
        }

        Commands::Help { .. } => {
            // Handled at start of run(); unreachable here
            unreachable!("help returns early")
        }

        #[cfg(feature = "completions")]
        Commands::GenerateCompletions { .. } => {
            // Handled at start of run(); unreachable here
            unreachable!("generate-completions returns early")
        }
    }
}

/// MOD-008 / HC-2: resolve inventory and emit CycloneDX/SPDX without CVE matching.
async fn run_export_sbom(
    root: Option<String>,
    format: String,
    output: Option<String>,
    effective: crate::config::EffectiveConfig,
    verbosity: u8,
) -> Result<i32> {
    let resolved = resolve_packages_for_path(root, &effective).await?;
    if resolved.package_manager_missing {
        return Ok(EXIT_MISSING_PACKAGE_MANAGER);
    }

    let reporter: Box<dyn vlz_report::Reporter> =
        if format.eq_ignore_ascii_case("spdx") {
            Box::new(vlz_report::SpdxReporter::new())
        } else {
            cyclonedx_reporter(&effective.cyclonedx_spec)
        };

    let report_data = vlz_report::ReportData {
        findings: Vec::new(),
        suppressed_findings: Vec::new(),
        fp_entries: std::collections::HashMap::new(),
        vex_config: vlz_report::VexConfig::default(),
        emit_vex: false,
        all_packages: Some(resolved.packages_to_check),
        project_id: effective.project_id.clone(),
        root_path: Some(resolved.root_path.clone()),
        manifest_coverage: resolved.manifest_coverage.clone(),
        offline_cache_miss: false,
        provider_fetch_failed: false,
        raw_vulns_by_package: std::collections::HashMap::new(),
        baseline: None,
        resolved_graph: resolved.resolved_graph,
    };

    if let Some(path) = output.as_deref() {
        reporter
            .render_to_path(&report_data, std::path::Path::new(path))
            .await
            .context("Failed while writing the SBOM")?;
    } else {
        reporter
            .render(&report_data)
            .await
            .context("Failed while rendering the SBOM")?;
    }

    crate::scan::emit_direct_only_diagnostics(
        &resolved.manifest_coverage,
        Some(resolved.root_path.as_path()),
        verbosity,
    );
    crate::scan::emit_manifest_failure_diagnostics(
        &resolved.manifest_coverage,
        Some(resolved.root_path.as_path()),
        verbosity,
    );

    let blocking = crate::scan::count_blocking_manifest_failures(
        &resolved.manifest_coverage,
    );
    Ok(exit_code::pick_exit_code(&ExitSignals::resolution_only(
        blocking,
    )))
}

/// FR-021: resolve manifests and warm the CVE cache without reporting.
async fn run_preload(
    root: Option<String>,
    provider: Option<String>,
    providers_list: Option<String>,
    effective: crate::config::EffectiveConfig,
    verbosity: u8,
    db_backend: Arc<Box<dyn vlz_db::DatabaseBackend + Send + Sync + 'static>>,
) -> Result<i32> {
    let provider_impl =
        select_provider_impl(provider, providers_list, &effective).await?;
    let resolved = resolve_packages_for_path(root, &effective).await?;
    if resolved.package_manager_missing {
        return Ok(EXIT_MISSING_PACKAGE_MANAGER);
    }

    let blocking = crate::scan::count_blocking_manifest_failures(
        &resolved.manifest_coverage,
    );
    if resolved.skip_cve_phase {
        crate::scan::emit_direct_only_diagnostics(
            &resolved.manifest_coverage,
            Some(&resolved.root_path),
            verbosity,
        );
        crate::scan::emit_manifest_failure_diagnostics(
            &resolved.manifest_coverage,
            Some(&resolved.root_path),
            verbosity,
        );
        return Ok(exit_code::pick_exit_code(&ExitSignals::resolution_only(
            blocking,
        )));
    }

    let parallel = if effective.parallel_queries == 0 {
        crate::config::DEFAULT_PARALLEL_QUERIES
    } else {
        effective.parallel_queries
    };
    let warm = warm_cache_for_packages(
        &resolved.packages_to_check,
        db_backend,
        provider_impl,
        &CacheWarmOptions {
            parallel,
            offline: effective.offline,
            benchmark: false,
        },
    )
    .await?;

    // FR-048: warm ranking snapshots when online and enabled.
    if effective.exploitability.enabled && !effective.offline {
        let cache_db = effective
            .cache_db
            .clone()
            .unwrap_or_else(crate::config::default_cache_path);
        let ranking_ids = crate::exploitability::distinct_cve_ids(
            &warm.findings,
            &warm.raw_vulns_by_package,
        );
        crate::exploitability::load_ranking_data(
            &effective.exploitability,
            &cache_db,
            effective.offline,
            false,
            effective.refresh_exploitability,
            &ranking_ids,
            std::time::Duration::from_secs(
                effective.provider_http_connect_timeout_secs,
            ),
            std::time::Duration::from_secs(
                effective.provider_http_request_timeout_secs,
            ),
            effective.tls_crl_bundle.as_deref(),
            None,
        )
        .await;
    }

    write_stdout(&format!(
        "Preloaded {} package(s): {} cache hit(s), {} fetched, {} with CVE data.\n",
        warm.summary.packages_checked,
        warm.summary.cache_hits,
        warm.summary.fetched,
        warm.findings.iter().filter(|(_, r)| !r.is_empty()).count(),
    ));

    crate::scan::emit_direct_only_diagnostics(
        &resolved.manifest_coverage,
        Some(&resolved.root_path),
        verbosity,
    );
    crate::scan::emit_manifest_failure_diagnostics(
        &resolved.manifest_coverage,
        Some(&resolved.root_path),
        verbosity,
    );
    if warm.summary.offline_cache_miss {
        eprintln!("{}", OFFLINE_CACHE_MISS_MESSAGE);
    }
    emit_provider_fetch_diagnostics(
        warm.summary.provider_fetch_failed,
        &warm.failed_providers,
        &warm.failed_provider_causes,
        verbosity,
    );

    Ok(exit_code::pick_exit_code(&ExitSignals::for_scan_end(
        blocking,
        warm.summary.provider_fetch_failed,
        warm.summary.offline_cache_miss,
        0,
        effective.min_count,
        effective.exit_code_on_cve,
        false,
        0,
        effective.fp_exit_code,
    )))
}

/// Read-only scan adapter for `vlz lsp` (FR-042 / FR-043).
#[cfg(feature = "lsp")]
struct LspScanService {
    effective: crate::config::EffectiveConfig,
    db_backend: Arc<Box<dyn vlz_db::DatabaseBackend + Send + Sync + 'static>>,
    runtime: tokio::runtime::Handle,
}

#[cfg(feature = "lsp")]
impl vlz_lsp::ScanService for LspScanService {
    fn scan(
        &self,
        root: Option<&std::path::Path>,
        _changed: Option<&std::path::Path>,
    ) -> vlz_lsp::ScanResult {
        let Some(root) = root else {
            return vlz_lsp::ScanResult::default();
        };
        let Ok(report_file) = tempfile::NamedTempFile::new() else {
            error!("Unable to create temporary LSP report file");
            return vlz_lsp::ScanResult {
                diagnostics: Vec::new(),
                scan_ok: false,
            };
        };
        let Some(output) = report_file.path().to_str().map(str::to_owned)
        else {
            error!("Temporary LSP report path is not valid UTF-8");
            return vlz_lsp::ScanResult {
                diagnostics: Vec::new(),
                scan_ok: false,
            };
        };
        let mut effective = self.effective.clone();
        // FR-043: read-only editor diagnostics never execute project code.
        effective.allow_dependency_code_execution = false;
        let report_root = root.to_path_buf();
        let root = root.to_string_lossy().into_owned();
        let result = self.runtime.block_on(run_scan(
            Some(root),
            "json".to_string(),
            Some(output),
            Vec::new(),
            None,
            None,
            effective,
            0,
            self.db_backend.clone(),
        ));
        if let Err(err) = result {
            error!("LSP scan failed: {err}");
            return vlz_lsp::ScanResult {
                diagnostics: Vec::new(),
                scan_ok: false,
            };
        }
        lsp_diagnostics_from_report(report_file.path(), &report_root)
    }

    fn apply_upgrade(
        &self,
        root: Option<&std::path::Path>,
        request: &vlz_lsp::ApplyUpgradeRequest,
    ) -> Result<(), String> {
        let Some(root) = root else {
            return Err("Apply upgrade requires a workspace root".to_string());
        };
        apply_upgrade_request(
            root,
            request,
            self.effective.allow_dependency_code_execution,
            self.effective.offline,
        )
        .map_err(|err| err.to_string())
    }
}

/// Shared remediator apply for CLI `vlz fix` and LSP Apply upgrade (FR-043).
#[cfg(feature = "lsp")]
pub fn apply_upgrade_request(
    scan_root: &std::path::Path,
    request: &vlz_lsp::ApplyUpgradeRequest,
    allow_dependency_code_execution: bool,
    offline: bool,
) -> Result<(), vlz_remediate::RemediationError> {
    let strategy = match request.apply_strategy.as_str() {
        "npm" => vlz_remediate::ApplyStrategy::Npm,
        "cargo" => vlz_remediate::ApplyStrategy::Cargo,
        "python" => vlz_remediate::ApplyStrategy::Python,
        "yarn" => vlz_remediate::ApplyStrategy::Yarn,
        "pnpm" => vlz_remediate::ApplyStrategy::Pnpm,
        "bun" => vlz_remediate::ApplyStrategy::Bun,
        "go" => vlz_remediate::ApplyStrategy::Go,
        "ruby_gems" => vlz_remediate::ApplyStrategy::RubyGems,
        "gradle" => vlz_remediate::ApplyStrategy::Gradle,
        "maven" => vlz_remediate::ApplyStrategy::Maven,
        "composer" => vlz_remediate::ApplyStrategy::Composer,
        "nuget" => vlz_remediate::ApplyStrategy::Nuget,
        "dart" => vlz_remediate::ApplyStrategy::Dart,
        _ => {
            return Err(
                vlz_remediate::RemediationError::UnsupportedLockLayout(
                    format!(
                        "apply_strategy {} is unavailable",
                        request.apply_strategy
                    ),
                ),
            );
        }
    };
    let dependency_kind = match request.dependency_kind.as_str() {
        "direct" => vlz_remediate::DependencyKind::Direct,
        "transitive" => vlz_remediate::DependencyKind::Transitive,
        _ => vlz_remediate::DependencyKind::Unknown,
    };
    let declarations: Vec<vlz_db::PackageDeclarationLocation> = request
        .declarations
        .iter()
        .filter_map(|d| {
            let kind = match d.kind.as_str() {
                "manifest" => vlz_db::DeclarationKind::Manifest,
                "lockfile" => vlz_db::DeclarationKind::Lockfile,
                _ => return None,
            };
            vlz_db::PackageDeclarationLocation::new(
                d.path.clone(),
                d.start_line,
                None,
                kind,
            )
        })
        .collect();
    crate::registry::ensure_default_remediator();
    let remediator_registry = crate::registry::remediators()
        .lock()
        .expect("REMEDIATORS lock poisoned");
    let rem = remediator_registry
        .iter()
        .find(|r| r.strategy() == strategy)
        .ok_or_else(|| {
            vlz_remediate::RemediationError::UnsupportedLockLayout(format!(
                "no remediator registered for {}",
                request.apply_strategy
            ))
        })?;
    let ctx = vlz_remediate::RemediationContext {
        scan_root,
        declarations: &declarations,
        package_name: &request.package_name,
        target_version: &request.target_version,
        dependency_kind,
        allow_dependency_code_execution,
        offline,
    };
    rem.apply(&ctx).inspect_err(|err| {
        log_remediation_apply_failure(&request.package_name, err);
    })
}

/// Map the JSON report's declaration lines to LSP diagnostics.
#[cfg(feature = "lsp")]
fn lsp_diagnostics_from_report(
    path: &std::path::Path,
    root: &std::path::Path,
) -> vlz_lsp::ScanResult {
    #[derive(serde::Deserialize)]
    struct Report {
        findings: Vec<Finding>,
    }
    #[derive(serde::Deserialize)]
    struct Finding {
        package: Package,
        declarations: Vec<Declaration>,
        upgrade_plan: UpgradePlan,
        cves: Vec<Cve>,
    }
    #[derive(serde::Deserialize)]
    struct Package {
        name: String,
    }
    #[derive(serde::Deserialize)]
    struct Declaration {
        path: String,
        start_line: u32,
        kind: String,
    }
    #[derive(serde::Deserialize)]
    struct UpgradePlan {
        minimal_fixed_version: String,
        apply_strategy: String,
        dependency_kind: String,
    }
    #[derive(serde::Deserialize)]
    struct Cve {
        id: String,
        #[serde(default)]
        affected_ranges: Vec<serde_json::Value>,
        #[serde(default)]
        in_kev: Option<bool>,
        #[serde(default)]
        epss: Option<f32>,
    }

    let Ok(contents) = std::fs::read_to_string(path) else {
        error!("Unable to read temporary LSP report");
        return vlz_lsp::ScanResult::default();
    };
    let Ok(report) = serde_json::from_str::<Report>(&contents) else {
        error!("Unable to parse temporary LSP report");
        return vlz_lsp::ScanResult {
            diagnostics: Vec::new(),
            scan_ok: false,
        };
    };
    let diagnostics = report
        .findings
        .into_iter()
        .flat_map(|finding| {
            let apply = if finding.upgrade_plan.apply_strategy != "unavailable"
            {
                Some(vlz_lsp::ApplyUpgradeRequest {
                    package_name: finding.package.name.clone(),
                    target_version: finding
                        .upgrade_plan
                        .minimal_fixed_version
                        .clone(),
                    apply_strategy: finding
                        .upgrade_plan
                        .apply_strategy
                        .clone(),
                    dependency_kind: finding
                        .upgrade_plan
                        .dependency_kind
                        .clone(),
                    declarations: finding
                        .declarations
                        .iter()
                        .map(|d| vlz_lsp::ApplyDeclaration {
                            path: d.path.clone(),
                            start_line: d.start_line,
                            kind: d.kind.clone(),
                        })
                        .collect(),
                })
            } else {
                None
            };
            let title = format!(
                "upgrade to {} ({})",
                finding.upgrade_plan.minimal_fixed_version,
                finding.upgrade_plan.apply_strategy,
            );
            finding
                .declarations
                .into_iter()
                .flat_map(move |declaration| {
                    let Some(uri) = vlz_lsp::file_uri_for_path(
                        &root.join(&declaration.path),
                    ) else {
                        return Vec::new();
                    };
                    let apply = apply.clone();
                    finding
                        .cves
                        .iter()
                        .map(|cve| {
                            let ranges =
                                compact_ranges_from_json(&cve.affected_ranges);
                            let ranking =
                                vlz_report::format_exploitability_markers_for(
                                    cve.in_kev, cve.epss,
                                );
                            let message = lsp_cve_message(
                                &cve.id, &title, &ranges, &ranking,
                            );
                            vlz_lsp::ScanDiagnostic {
                                uri: uri.clone(),
                                line: declaration.start_line.saturating_sub(1),
                                code: cve.id.clone(),
                                message,
                                apply: apply.clone(),
                            }
                        })
                        .collect::<Vec<_>>()
                })
        })
        .collect();
    vlz_lsp::ScanResult {
        diagnostics,
        scan_ok: true,
    }
}

/// Compact FR-039 range summary for LSP diagnostic text (DOC-014 / FR-042).
#[cfg(feature = "lsp")]
fn compact_ranges_from_json(ranges: &[serde_json::Value]) -> String {
    ranges
        .iter()
        .filter_map(|range| {
            let range_type =
                range.get("range_type").and_then(|v| v.as_str())?;
            let events = range.get("events")?.as_array()?;
            let mut parts = Vec::new();
            for event in events {
                if let Some(v) =
                    event.get("introduced").and_then(|v| v.as_str())
                {
                    parts.push(format!("introduced:{v}"));
                }
                if let Some(v) = event.get("fixed").and_then(|v| v.as_str()) {
                    parts.push(format!("fixed:{v}"));
                }
                if let Some(v) =
                    event.get("last_affected").and_then(|v| v.as_str())
                {
                    parts.push(format!("last_affected:{v}"));
                }
            }
            if parts.is_empty() {
                None
            } else {
                Some(format!("{range_type} {}", parts.join(" ")))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(feature = "lsp")]
async fn run_lsp(
    effective: crate::config::EffectiveConfig,
    db_backend: Arc<Box<dyn vlz_db::DatabaseBackend + Send + Sync + 'static>>,
) -> Result<i32> {
    let folder_trust = effective.lsp_folder_trust;
    // Preserve the user's SEC-023 scripts gate for trusted apply. Diagnostics
    // still force the gate off inside LspScanService::scan.
    let service = LspScanService {
        effective,
        db_backend,
        runtime: tokio::runtime::Handle::current(),
    };
    tokio::task::spawn_blocking(move || {
        vlz_lsp::run_stdio(Box::new(service), folder_trust)
    })
    .await
    .context("LSP server task failed")?
    .context("LSP server failed")?;
    Ok(EXIT_SUCCESS)
}

fn report_graph_fields(
    graph: &vlz_manifest_parser::ResolvedGraph,
    pkg: &vlz_db::Package,
) -> (Option<String>, Vec<Vec<vlz_report::DependencyPathHop>>) {
    let view = graph.view_for(pkg);
    let scope = match view.scope {
        vlz_manifest_parser::DependencyScope::Unknown => None,
        other => Some(other.as_str().to_string()),
    };
    let dependency_paths = view
        .dependency_paths
        .into_iter()
        .map(|path| {
            path.into_iter()
                .map(|hop| vlz_report::DependencyPathHop {
                    name: hop.name,
                    version: hop.version,
                    ecosystem: hop.ecosystem,
                })
                .collect()
        })
        .collect();
    (scope, dependency_paths)
}

fn apply_graph_dependency_kind(
    graph: &vlz_manifest_parser::ResolvedGraph,
    pkg: &vlz_db::Package,
    plan: &mut vlz_remediate::UpgradePlan,
) {
    if graph.roots.is_empty() {
        return;
    }
    let is_root = graph.roots.iter().any(|root| {
        vlz_manifest_parser::packages_equivalent(&root.package, pkg)
    });
    if is_root {
        plan.dependency_kind = vlz_remediate::DependencyKind::Direct;
        return;
    }
    let view = graph.view_for(pkg);
    if view.dependency_paths.iter().any(|path| path.len() > 1) {
        plan.dependency_kind = vlz_remediate::DependencyKind::Transitive;
    }
}

fn findings_meeting_scope_gate(
    findings: &[(vlz_db::Package, Vec<vlz_db::CveRecord>)],
    graph: &vlz_manifest_parser::ResolvedGraph,
    scope_gate: &str,
) -> Vec<(vlz_db::Package, Vec<vlz_db::CveRecord>)> {
    if scope_gate != crate::config::SCOPE_GATE_PRODUCTION {
        return findings.to_vec();
    }
    findings
        .iter()
        .filter(|(pkg, _)| {
            graph.view_for(pkg).scope.counts_toward_production_gate()
        })
        .cloned()
        .collect()
}

/// Runs the scan pipeline; returns the exit code to use (0, 1, 3, 4, 86, etc.).
#[allow(clippy::too_many_arguments)]
async fn run_scan(
    root: Option<String>,
    format: String,
    output: Option<String>,
    report: Vec<String>,
    provider: Option<String>,
    providers_list: Option<String>,
    effective: crate::config::EffectiveConfig,
    verbosity: u8,
    db_backend: Arc<Box<dyn vlz_db::DatabaseBackend + Send + Sync + 'static>>,
) -> Result<i32> {
    let benchmark_start = effective.benchmark.then(Instant::now);

    let baseline_index =
        match load_baseline_index(effective.baseline.as_deref()) {
            Ok(index) => index,
            Err(message) => {
                user_warning(&message);
                return Ok(EXIT_MISCONFIGURATION);
            }
        };

    let provider_impl =
        select_provider_impl(provider, providers_list, &effective).await?;
    let resolved = resolve_packages_for_path(root, &effective).await?;
    if resolved.package_manager_missing {
        return Ok(EXIT_MISSING_PACKAGE_MANAGER);
    }
    let root_path = resolved.root_path;
    let exclude_dirs = resolved.exclude_dirs;
    let packages_with_manifests = resolved.packages_with_manifests;
    let pkg_declarations = resolved.pkg_declarations;
    let pkg_contexts = resolved.pkg_contexts;
    let packages_to_check = resolved.packages_to_check;
    let manifest_coverage = resolved.manifest_coverage;
    let skip_cve_phase = resolved.skip_cve_phase;
    let resolved_graph = resolved.resolved_graph;

    let reporter: Box<dyn vlz_report::Reporter> =
        if format.eq_ignore_ascii_case("json") {
            Box::new(vlz_report::JsonReporter::new())
        } else if format.eq_ignore_ascii_case("sarif") {
            Box::new(vlz_report::SarifReporter::new())
        } else if format.eq_ignore_ascii_case("cyclonedx") {
            cyclonedx_reporter(&effective.cyclonedx_spec)
        } else if format.eq_ignore_ascii_case("spdx") {
            Box::new(vlz_report::SpdxReporter::new())
        } else if format.eq_ignore_ascii_case("openvex") {
            Box::new(vlz_report::OpenVexReporter::new())
        } else if format.eq_ignore_ascii_case("markdown") {
            Box::new(vlz_report::MarkdownReporter::new())
        } else if format.eq_ignore_ascii_case("gitlab") {
            Box::new(vlz_report::GitlabReporter::with_version(env!(
                "CARGO_PKG_VERSION"
            )))
        } else {
            let mut r = crate::registry::reporters()
                .lock()
                .expect("REPORTERS lock poisoned");
            if r.is_empty() {
                error!("No Reporter plug-in registered");
                return Err(anyhow!("No Reporter plug-in registered"));
            }
            r.remove(0)
        };

    // -----------------------------------------------------------------
    // c) Adjust mode flags (offline / benchmark)
    // -----------------------------------------------------------------
    let effective_parallel = if effective.benchmark {
        1
    } else {
        effective.parallel_queries
    };

    let mut pkg_to_manifests: std::collections::HashMap<
        vlz_db::Package,
        std::collections::HashSet<std::path::PathBuf>,
    > = std::collections::HashMap::new();
    for (pkg, path, _) in &packages_with_manifests {
        pkg_to_manifests
            .entry(pkg.clone())
            .or_default()
            .insert(path.clone());
    }

    let mut offline_cache_miss = false;
    let mut provider_fetch_failed = false;
    let mut failed_providers = Vec::new();
    let mut failed_provider_causes = Vec::new();
    let mut findings = Vec::new();
    let mut raw_vulns_by_package = std::collections::HashMap::new();

    if !skip_cve_phase {
        let warm = warm_cache_for_packages(
            &packages_to_check,
            db_backend.clone(),
            provider_impl.clone(),
            &CacheWarmOptions {
                parallel: effective_parallel,
                offline: effective.offline,
                benchmark: effective.benchmark,
            },
        )
        .await?;
        offline_cache_miss = warm.summary.offline_cache_miss;
        provider_fetch_failed = warm.summary.provider_fetch_failed;
        failed_providers = warm.failed_providers;
        failed_provider_causes = warm.failed_provider_causes;
        findings = warm.findings;
        raw_vulns_by_package = warm.raw_vulns_by_package;
    }

    // -----------------------------------------------------------------
    // g2) Apply false-positive filter (FR-015, FR-016)
    // -----------------------------------------------------------------
    let ignore_path = effective
        .ignore_db
        .clone()
        .unwrap_or_else(crate::config::default_ignore_path);
    let fp_entries: std::collections::HashMap<String, vlz_db::FpEntry> =
        match crate::registry::open_ignore_db(ignore_path) {
            Ok(db) => match db.marked_entries(effective.project_id.as_deref())
            {
                Ok(entries) => entries,
                Err(e) => {
                    error!("Failed to read ignore database: {}", e);
                    return Ok(EXIT_MISCONFIGURATION);
                }
            },
            Err(e) => {
                error!("Failed to open ignore database: {}", e);
                return Ok(EXIT_MISCONFIGURATION);
            }
        };
    let mut marked_fp: std::collections::HashSet<String> =
        fp_entries.keys().cloned().collect();
    // FR-049: merge ephemeral VEX ingest suppressions with ignore-db marks.
    // VEX keys are path-unscoped (apply to all manifests for the vuln id).
    let mut vex_only_keys: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    if !effective.from_vex.is_empty() {
        let mut ingest_warnings = Vec::new();
        let mut ingested_keys = std::collections::HashSet::new();
        // Explicit `--vex-cosign-bundle` applies only when a single VEX file
        // is configured; multi-file ingest uses per-file sibling bundles.
        let explicit_bundle = if effective.from_vex.len() == 1 {
            effective.vex_cosign_bundle.as_deref()
        } else {
            if effective.vex_cosign_bundle.is_some() {
                ingest_warnings.push(
                    "--vex-cosign-bundle ignored for multi-file --from-vex; \
                     using sibling *.sigstore.json per file"
                        .to_string(),
                );
            }
            None
        };
        for path in &effective.from_vex {
            let signature_verified = verify_vex_cosign_sidecar(
                path,
                effective.vex.allow_unsigned_vex,
                explicit_bundle,
                &mut ingest_warnings,
            );
            let policy = vlz_report::VexIngestPolicy {
                allow_unsigned: effective.vex.allow_unsigned_vex,
                signature_verified,
                product_id: effective.vex.product_id.clone(),
            };
            match vlz_report::parse_vex_ingest_file(path, &policy) {
                Ok(parsed) => {
                    ingest_warnings.extend(parsed.warnings);
                    let keys = vlz_report::suppress_vuln_ids(
                        &parsed.statements,
                        &policy,
                        &mut ingest_warnings,
                    );
                    ingested_keys.extend(keys);
                }
                Err(e) => {
                    error!("{}", e);
                    return Ok(EXIT_MISCONFIGURATION);
                }
            }
        }
        for w in &ingest_warnings {
            user_warning(w);
        }
        vex_only_keys =
            ingested_keys.difference(&marked_fp).cloned().collect();
        marked_fp = vlz_report::merge_suppress_keys(&marked_fp, ingested_keys);
    }
    let had_any_cves_before_fp_filter =
        findings.iter().map(|(_, r)| r.len()).sum::<usize>() > 0;
    let mut suppressed_raw: Vec<(vlz_db::Package, Vec<vlz_db::CveRecord>)> =
        Vec::new();
    let mut findings: Vec<(vlz_db::Package, Vec<vlz_db::CveRecord>)> =
        findings
            .into_iter()
            .filter_map(|(pkg, recs)| {
                let raw = raw_vulns_by_package
                    .get(&pkg)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                let pkg_paths: Vec<std::path::PathBuf> = pkg_contexts
                    .get(&pkg)
                    .map(|ctx| ctx.manifest_paths.clone())
                    .unwrap_or_default();
                let mut kept = Vec::new();
                let mut suppressed = Vec::new();
                for cve in recs {
                    if fp_mark_suppresses_finding(
                        &cve.id,
                        raw,
                        &marked_fp,
                        &fp_entries,
                        &vex_only_keys,
                        &pkg_paths,
                        &root_path,
                    ) {
                        suppressed.push(cve);
                    } else {
                        kept.push(cve);
                    }
                }
                if !suppressed.is_empty() {
                    suppressed_raw.push((pkg.clone(), suppressed));
                }
                if kept.is_empty() {
                    None
                } else {
                    Some((pkg, kept))
                }
            })
            .collect();

    apply_reachability_pipeline(
        effective.reachability_mode,
        &root_path,
        &exclude_dirs,
        &mut findings,
        &pkg_contexts,
        &raw_vulns_by_package,
    );

    // -----------------------------------------------------------------
    // g3) Attach exploitability ranking (FR-048): KEV/EPSS, then sort.
    // Ranking never suppresses; FP rows were already split out above.
    // -----------------------------------------------------------------
    if effective.exploitability.enabled
        && !effective.benchmark
        && !findings.is_empty()
    {
        let cache_db = effective
            .cache_db
            .clone()
            .unwrap_or_else(crate::config::default_cache_path);
        let ranking_ids = crate::exploitability::distinct_cve_ids(
            &findings,
            &raw_vulns_by_package,
        );
        let ranking = crate::exploitability::load_ranking_data(
            &effective.exploitability,
            &cache_db,
            effective.offline,
            effective.benchmark,
            effective.refresh_exploitability,
            &ranking_ids,
            std::time::Duration::from_secs(
                effective.provider_http_connect_timeout_secs,
            ),
            std::time::Duration::from_secs(
                effective.provider_http_request_timeout_secs,
            ),
            effective.tls_crl_bundle.as_deref(),
            None,
        )
        .await;
        crate::exploitability::attach_ranking_to_findings(
            &mut findings,
            &raw_vulns_by_package,
            &ranking,
        );
        crate::exploitability::sort_ranked_findings(&mut findings);
    }

    let real_cve_count: usize = findings.iter().map(|(_, r)| r.len()).sum();

    // -----------------------------------------------------------------
    // h) Apply threshold logic (FR-014, FR-010, FR-048) and decide exit code
    // -----------------------------------------------------------------
    // FR-050: CVSS / EPSS counts use only CVEs absent from the baseline; the
    // KEV exit below keeps the full list so "known" never hides exploitation.
    let baseline_marks = baseline_index.as_ref().map(|index| {
        vlz_report::BaselineMarks::from_findings(
            index,
            &findings,
            &raw_vulns_by_package,
        )
    });
    let exit_findings = crate::exploitability::findings_new_vs_baseline(
        &findings,
        baseline_marks.as_ref(),
    );
    let baseline_counts = baseline_marks.as_ref().map(|marks| {
        let new_cves: usize = exit_findings.iter().map(|(_, r)| r.len()).sum();
        (new_cves, marks.known_count())
    });
    let gated_exit_findings = findings_meeting_scope_gate(
        &exit_findings,
        &resolved_graph,
        &effective.scope_gate,
    );
    let meeting_threshold: usize =
        crate::exploitability::count_threshold_union_meeting_gated(
            &gated_exit_findings,
            effective.min_score,
            effective.exploitability.min_epss,
            effective.exit_on_reachable,
        );
    let epss_matching: usize = gated_exit_findings
        .iter()
        .flat_map(|(_, recs)| recs.iter())
        .filter(|cve| {
            crate::exploitability::cve_passes_reachability_exit_gate(
                cve.reachable,
                effective.exit_on_reachable,
            ) && vlz_exploitability::cve_meets_epss_threshold(
                cve.epss,
                effective.exploitability.min_epss,
            )
        })
        .count();
    let kev_exit_triggered: bool = effective.exploitability.enabled
        && crate::exploitability::any_kev_exit_gated(
            &findings,
            effective.exploitability.exit_on_kev,
            effective.exit_on_reachable,
        );
    let total_cves: usize = findings.iter().map(|(_, r)| r.len()).sum();
    info!(
        "Total CVEs discovered: {}, meeting threshold (score>={}): {}",
        total_cves, effective.min_score, meeting_threshold
    );

    // -----------------------------------------------------------------
    // i) Resolve severity (FR-013) and render the report (FR-007, FR-008, FR-009)
    // -----------------------------------------------------------------
    // FR-013: use configurable severity thresholds from effective config.
    let severity_config = effective.severity.clone();
    let report_findings: Vec<vlz_report::Finding> = findings
        .into_iter()
        .map(|(pkg, recs)| {
            let mut manifest_paths: Vec<std::path::PathBuf> = pkg_to_manifests
                .get(&pkg)
                .map(|s| {
                    s.iter()
                        .map(|p| {
                            p.strip_prefix(&root_path)
                                .map(|r| r.to_path_buf())
                                .unwrap_or_else(|_| p.clone())
                        })
                        .collect()
                })
                .unwrap_or_default();
            manifest_paths.sort();
            let mut declarations =
                pkg_declarations.get(&pkg).cloned().unwrap_or_default();
            for decl in &mut declarations {
                let path = std::path::Path::new(&decl.path);
                decl.path = path
                    .strip_prefix(&root_path)
                    .map(|r| r.display().to_string())
                    .unwrap_or_else(|_| decl.path.clone());
            }
            vlz_db::dedupe_sort_declarations(&mut declarations);
            let mut upgrade_plan = vlz_remediate::plan_upgrade_for_finding(
                &pkg,
                &declarations,
                &recs,
            );
            apply_graph_dependency_kind(
                &resolved_graph,
                &pkg,
                &mut upgrade_plan,
            );
            let (scope, dependency_paths) =
                report_graph_fields(&resolved_graph, &pkg);
            let with_severity: Vec<_> = recs
                .into_iter()
                .map(|cve| {
                    let severity = vlz_report::resolve_severity(
                        cve.cvss_score,
                        cve.cvss_version,
                        &severity_config,
                    );
                    (cve, severity)
                })
                .collect();
            vlz_report::Finding {
                package: pkg,
                manifest_paths,
                declarations,
                upgrade_plan,
                cves: with_severity,
                scope,
                dependency_paths,
            }
        })
        .collect();
    let mut vex_config = effective.vex.clone();
    if vex_config.product_id.is_none() {
        vex_config.product_id =
            vlz_report::nonempty_optional_id(effective.project_id.clone());
    }
    vex_config.normalize_optional_ids();
    let suppressed_findings: Vec<vlz_report::Finding> = suppressed_raw
        .into_iter()
        .map(|(pkg, recs)| {
            let mut manifest_paths: Vec<std::path::PathBuf> = pkg_to_manifests
                .get(&pkg)
                .map(|s| {
                    s.iter()
                        .map(|p| {
                            p.strip_prefix(&root_path)
                                .map(|r| r.to_path_buf())
                                .unwrap_or_else(|_| p.clone())
                        })
                        .collect()
                })
                .unwrap_or_default();
            manifest_paths.sort();
            let mut declarations =
                pkg_declarations.get(&pkg).cloned().unwrap_or_default();
            for decl in &mut declarations {
                let path = std::path::Path::new(&decl.path);
                decl.path = path
                    .strip_prefix(&root_path)
                    .map(|r| r.display().to_string())
                    .unwrap_or_else(|_| decl.path.clone());
            }
            vlz_db::dedupe_sort_declarations(&mut declarations);
            let mut upgrade_plan = vlz_remediate::plan_upgrade_for_finding(
                &pkg,
                &declarations,
                &recs,
            );
            apply_graph_dependency_kind(
                &resolved_graph,
                &pkg,
                &mut upgrade_plan,
            );
            let (scope, dependency_paths) =
                report_graph_fields(&resolved_graph, &pkg);
            let with_severity: Vec<_> = recs
                .into_iter()
                .map(|cve| {
                    let severity = vlz_report::resolve_severity(
                        cve.cvss_score,
                        cve.cvss_version,
                        &severity_config,
                    );
                    (cve, severity)
                })
                .collect();
            vlz_report::Finding {
                package: pkg,
                manifest_paths,
                declarations,
                upgrade_plan,
                cves: with_severity,
                scope,
                dependency_paths,
            }
        })
        .collect();
    let report_data = vlz_report::ReportData {
        findings: report_findings,
        suppressed_findings,
        fp_entries,
        vex_config,
        emit_vex: !effective.no_vex,
        all_packages: Some(packages_to_check),
        project_id: effective.project_id.clone(),
        root_path: Some(root_path.clone()),
        manifest_coverage,
        offline_cache_miss,
        provider_fetch_failed,
        raw_vulns_by_package,
        baseline: baseline_marks,
        resolved_graph: resolved_graph.clone(),
    };
    // FR-032: SARIF primary format uses reachability-filtered findings only.
    let primary_is_sarif = format.eq_ignore_ascii_case("sarif");
    let sarif_report_data = if primary_is_sarif
        || report.iter().any(|spec| {
            spec.split_once(':').is_some_and(|(fmt, _)| {
                fmt.trim().eq_ignore_ascii_case("sarif")
            })
        }) {
        let filtered =
            crate::exploitability::filter_findings_for_reachability_sarif(
                &report_data.findings,
                effective.exit_on_reachable,
            );
        Some(report_data.with_findings(filtered))
    } else {
        None
    };
    let primary_report = if primary_is_sarif {
        sarif_report_data.as_ref().unwrap_or(&report_data)
    } else {
        &report_data
    };
    if let Some(path) = output.as_deref() {
        reporter
            .render_to_path(primary_report, std::path::Path::new(path))
            .await
            .context("Failed while writing the primary report")?;
    } else {
        reporter
            .render(primary_report)
            .await
            .context("Failed while rendering the report")?;
    }

    crate::scan::emit_direct_only_diagnostics(
        &report_data.manifest_coverage,
        Some(root_path.as_path()),
        verbosity,
    );
    crate::scan::emit_manifest_failure_diagnostics(
        &report_data.manifest_coverage,
        Some(root_path.as_path()),
        verbosity,
    );
    if offline_cache_miss {
        eprintln!(
            "CVE not found in cache, and unable to lookup CVE due to `--offline` argument."
        );
    }
    emit_provider_fetch_diagnostics(
        provider_fetch_failed,
        &failed_providers,
        &failed_provider_causes,
        verbosity,
    );

    let manifest_blocking = crate::scan::count_blocking_manifest_failures(
        &report_data.manifest_coverage,
    );
    let mut exit_signals = ExitSignals::for_scan_end(
        manifest_blocking,
        provider_fetch_failed,
        offline_cache_miss,
        meeting_threshold,
        effective.min_count,
        effective.exit_code_on_cve,
        had_any_cves_before_fp_filter,
        real_cve_count,
        effective.fp_exit_code,
    );
    // FR-048: any single KEV-listed CVE exits independent of min_count.
    if kev_exit_triggered {
        exit_signals.cve_threshold_met = true;
        exit_signals.cve_exit_code =
            effective.exit_code_on_cve.unwrap_or(DEFAULT_CVE_EXIT_CODE) as i32;
    }
    let exit_code = exit_code::pick_exit_code(&exit_signals);
    emit_cve_threshold_exit_if_selected(
        &exit_signals,
        exit_code,
        meeting_threshold,
        effective.min_score,
        effective.min_count,
    );
    if let Some(note) = exit_code::baseline_exit_note_if_selected(
        &exit_signals,
        exit_code,
        baseline_counts,
    ) {
        user_warning(&note);
    }
    if exit_signals.cve_threshold_met
        && (kev_exit_triggered || epss_matching > 0)
    {
        let mut triggers = Vec::new();
        if kev_exit_triggered {
            triggers.push("KEV-listed CVE present".to_string());
        }
        if epss_matching > 0 {
            triggers.push(format!(
                "{epss_matching} CVE(s) with EPSS >= {}",
                effective.exploitability.min_epss.unwrap_or(0.0),
            ));
        }
        eprintln!(
            "Exploitability ranking triggered CVE exit: {}.",
            triggers.join("; ")
        );
    }

    // -----------------------------------------------------------------
    // j) Emit optional secondary files (FR-008 --report / --summary-file)
    // -----------------------------------------------------------------
    for spec in report {
        let parts: Vec<_> = spec.splitn(2, ':').collect();
        if parts.len() != 2 {
            error!(
                "Malformed --report argument (alias --summary-file): {}",
                spec
            );
            continue;
        }
        let (fmt, path) = (parts[0].trim().to_lowercase(), parts[1].trim());
        let path = std::path::Path::new(path);
        let reporter: Box<dyn vlz_report::Reporter> = match fmt.as_str() {
            "html" => Box::new(vlz_report::HtmlReporter::new()),
            "json" => Box::new(vlz_report::JsonReporter::new()),
            "sarif" => Box::new(vlz_report::SarifReporter::new()),
            "cyclonedx" => cyclonedx_reporter(&effective.cyclonedx_spec),
            "spdx" => Box::new(vlz_report::SpdxReporter::new()),
            "openvex" => Box::new(vlz_report::OpenVexReporter::new()),
            "markdown" => Box::new(vlz_report::MarkdownReporter::new()),
            "gitlab" => Box::new(vlz_report::GitlabReporter::with_version(
                env!("CARGO_PKG_VERSION"),
            )),
            "plain" | "text" => Box::new(vlz_report::DefaultReporter::new()),
            _ => {
                error!(
                    "Unknown summary format '{}'; use html, json, sarif, cyclonedx, spdx, openvex, markdown, gitlab, or plain",
                    fmt
                );
                continue;
            }
        };
        // FR-032: --report sarif: uses reachability-filtered findings only.
        let data_for_report = if fmt == "sarif" {
            sarif_report_data.as_ref().unwrap_or(&report_data)
        } else {
            &report_data
        };
        if let Err(e) = reporter.render_to_path(data_for_report, path).await {
            error!(
                "Failed to write {} report to {}: {}",
                fmt,
                path.display(),
                e
            );
        } else {
            info!("Wrote {} report to {}", fmt, path.display());
        }
    }

    // -----------------------------------------------------------------
    // k) Benchmark mode handling (FR-029)
    // -----------------------------------------------------------------
    if effective.benchmark {
        let start =
            benchmark_start.expect("benchmark_start set when benchmark");
        let metrics = BenchmarkMetrics::from_start(start);
        write_stdout(&format!("{}\n", metrics.to_json_line()));
    }

    // -----------------------------------------------------------------
    // l) Persist cache stats then return exit code
    // -----------------------------------------------------------------
    let _ = db_backend.stats().await;
    Ok(exit_code)
}

struct ScanFixOutcome {
    root_path: std::path::PathBuf,
    pkg_declarations: std::collections::HashMap<
        vlz_db::Package,
        Vec<vlz_db::PackageDeclarationLocation>,
    >,
    /// Packages discovered only via SBOM entry points (FR-041: never apply).
    sbom_only_packages: std::collections::HashSet<vlz_db::Package>,
    findings: Vec<(vlz_db::Package, Vec<vlz_db::CveRecord>)>,
    exit_code: i32,
    resolved_graph: vlz_manifest_parser::ResolvedGraph,
}

/// Packages whose only discovery language is SBOM (FR-041 never-apply).
fn sbom_only_packages_from_manifests(
    packages_with_manifests: &[(
        vlz_db::Package,
        std::path::PathBuf,
        String,
    )],
) -> std::collections::HashSet<vlz_db::Package> {
    #[cfg(feature = "sbom")]
    let sbom_lang = vlz_sbom::SBOM_LANGUAGE_NAME;
    #[cfg(not(feature = "sbom"))]
    let sbom_lang = "sbom";

    let mut by_pkg: std::collections::HashMap<
        vlz_db::Package,
        std::collections::HashSet<String>,
    > = std::collections::HashMap::new();
    for (pkg, _, language) in packages_with_manifests {
        by_pkg
            .entry(pkg.clone())
            .or_default()
            .insert(language.clone());
    }
    by_pkg
        .into_iter()
        .filter(|(_, langs)| langs.len() == 1 && langs.contains(sbom_lang))
        .map(|(pkg, _)| pkg)
        .collect()
}

/// Scan for fix plans and compute the scan exit code precedence (FR-010).
///
/// This intentionally does not render full scan reports. `vlz fix` only
/// needs findings, declarations, and the exit-code decision signals.
async fn scan_findings_for_fix(
    root: Option<String>,
    effective: &crate::config::EffectiveConfig,
    provider_impl: Vec<vlz_cve_client::SharedCveProvider>,
    db_backend: Arc<Box<dyn vlz_db::DatabaseBackend + Send + Sync + 'static>>,
    verbosity: u8,
) -> Result<ScanFixOutcome> {
    let resolved = resolve_packages_for_path(root, effective).await?;
    if resolved.package_manager_missing {
        return Ok(ScanFixOutcome {
            root_path: resolved.root_path,
            pkg_declarations: Default::default(),
            sbom_only_packages: Default::default(),
            findings: vec![],
            exit_code: EXIT_MISSING_PACKAGE_MANAGER,
            resolved_graph: Default::default(),
        });
    }

    let root_path = resolved.root_path;
    let exclude_dirs = resolved.exclude_dirs;
    let pkg_declarations = resolved.pkg_declarations;
    let pkg_contexts = resolved.pkg_contexts;
    let packages_to_check = resolved.packages_to_check;
    let resolved_graph = resolved.resolved_graph;
    let manifest_coverage = resolved.manifest_coverage;
    let skip_cve_phase = resolved.skip_cve_phase;
    let sbom_only_packages =
        sbom_only_packages_from_manifests(&resolved.packages_with_manifests);

    let effective_parallel = if effective.benchmark {
        1
    } else {
        effective.parallel_queries
    };

    let mut offline_cache_miss = false;
    let mut provider_fetch_failed = false;
    let mut findings: Vec<(vlz_db::Package, Vec<vlz_db::CveRecord>)> =
        Vec::new();
    let mut raw_vulns_by_package = std::collections::HashMap::new();

    if !skip_cve_phase {
        let warm = warm_cache_for_packages(
            &packages_to_check,
            db_backend,
            provider_impl,
            &CacheWarmOptions {
                parallel: effective_parallel,
                offline: effective.offline,
                benchmark: effective.benchmark,
            },
        )
        .await?;
        offline_cache_miss = warm.summary.offline_cache_miss;
        provider_fetch_failed = warm.summary.provider_fetch_failed;
        findings = warm.findings;
        raw_vulns_by_package = warm.raw_vulns_by_package;
        emit_provider_fetch_diagnostics(
            provider_fetch_failed,
            &warm.failed_providers,
            &warm.failed_provider_causes,
            verbosity,
        );
    }

    // Apply false-positive filter (FR-015, FR-049).
    let ignore_path = effective
        .ignore_db
        .clone()
        .unwrap_or_else(crate::config::default_ignore_path);
    let fp_entries: std::collections::HashMap<String, vlz_db::FpEntry> =
        match crate::registry::open_ignore_db(ignore_path) {
            Ok(db) => match db.marked_entries(effective.project_id.as_deref())
            {
                Ok(entries) => entries,
                Err(e) => {
                    error!("Failed to read ignore database: {}", e);
                    return Ok(ScanFixOutcome {
                        root_path,
                        pkg_declarations,
                        sbom_only_packages,
                        findings: vec![],
                        exit_code: EXIT_MISCONFIGURATION,
                        resolved_graph: Default::default(),
                    });
                }
            },
            Err(e) => {
                error!("Failed to open ignore database: {}", e);
                return Ok(ScanFixOutcome {
                    root_path,
                    pkg_declarations,
                    sbom_only_packages,
                    findings: vec![],
                    exit_code: EXIT_MISCONFIGURATION,
                    resolved_graph: Default::default(),
                });
            }
        };
    let mut marked_fp: std::collections::HashSet<String> =
        fp_entries.keys().cloned().collect();
    let mut vex_only_keys: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    if !effective.from_vex.is_empty() {
        let mut ingest_warnings = Vec::new();
        let mut ingested_keys = std::collections::HashSet::new();
        // Explicit `--vex-cosign-bundle` applies only when a single VEX file
        // is configured; multi-file ingest uses per-file sibling bundles.
        let explicit_bundle = if effective.from_vex.len() == 1 {
            effective.vex_cosign_bundle.as_deref()
        } else {
            if effective.vex_cosign_bundle.is_some() {
                ingest_warnings.push(
                    "--vex-cosign-bundle ignored for multi-file --from-vex; \
                     using sibling *.sigstore.json per file"
                        .to_string(),
                );
            }
            None
        };
        for path in &effective.from_vex {
            let signature_verified = verify_vex_cosign_sidecar(
                path,
                effective.vex.allow_unsigned_vex,
                explicit_bundle,
                &mut ingest_warnings,
            );
            let policy = vlz_report::VexIngestPolicy {
                allow_unsigned: effective.vex.allow_unsigned_vex,
                signature_verified,
                product_id: effective.vex.product_id.clone(),
            };
            match vlz_report::parse_vex_ingest_file(path, &policy) {
                Ok(parsed) => {
                    ingest_warnings.extend(parsed.warnings);
                    let keys = vlz_report::suppress_vuln_ids(
                        &parsed.statements,
                        &policy,
                        &mut ingest_warnings,
                    );
                    ingested_keys.extend(keys);
                }
                Err(e) => {
                    error!("{}", e);
                    return Ok(ScanFixOutcome {
                        root_path,
                        pkg_declarations,
                        sbom_only_packages,
                        findings: vec![],
                        exit_code: EXIT_MISCONFIGURATION,
                        resolved_graph: Default::default(),
                    });
                }
            }
        }
        for w in &ingest_warnings {
            user_warning(w);
        }
        vex_only_keys =
            ingested_keys.difference(&marked_fp).cloned().collect();
        marked_fp = vlz_report::merge_suppress_keys(&marked_fp, ingested_keys);
    }
    let had_any_cves_before_fp_filter =
        findings.iter().map(|(_, r)| r.len()).sum::<usize>() > 0;
    findings = findings
        .into_iter()
        .map(|(pkg, recs)| {
            let raw = raw_vulns_by_package
                .get(&pkg)
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let pkg_paths: Vec<std::path::PathBuf> = pkg_contexts
                .get(&pkg)
                .map(|ctx| ctx.manifest_paths.clone())
                .unwrap_or_default();
            let kept: Vec<_> = recs
                .into_iter()
                .filter(|cve| {
                    !fp_mark_suppresses_finding(
                        &cve.id,
                        raw,
                        &marked_fp,
                        &fp_entries,
                        &vex_only_keys,
                        &pkg_paths,
                        &root_path,
                    )
                })
                .collect();
            (pkg, kept)
        })
        .filter(|(_, recs)| !recs.is_empty())
        .collect();

    // -----------------------------------------------------------------
    // Tier analysis (FR-032 / FR-033).
    // -----------------------------------------------------------------
    apply_reachability_pipeline(
        effective.reachability_mode,
        &root_path,
        &exclude_dirs,
        &mut findings,
        &pkg_contexts,
        &raw_vulns_by_package,
    );

    let real_cve_count: usize = findings.iter().map(|(_, r)| r.len()).sum();

    // Apply threshold logic (FR-014, FR-010, FR-032) and decide scan exit code.
    let gated_findings = findings_meeting_scope_gate(
        &findings,
        &resolved_graph,
        &effective.scope_gate,
    );
    let meeting_threshold: usize =
        crate::exploitability::count_threshold_union_meeting_gated(
            &gated_findings,
            effective.min_score,
            effective.exploitability.min_epss,
            effective.exit_on_reachable,
        );

    let manifest_blocking =
        crate::scan::count_blocking_manifest_failures(&manifest_coverage);
    let exit_signals = ExitSignals::for_scan_end(
        manifest_blocking,
        provider_fetch_failed,
        offline_cache_miss,
        meeting_threshold,
        effective.min_count,
        effective.exit_code_on_cve,
        had_any_cves_before_fp_filter,
        real_cve_count,
        effective.fp_exit_code,
    );
    let exit_code = exit_code::pick_exit_code(&exit_signals);
    // Do not emit CVE-threshold exit messaging here: `run_fix` may remap the
    // scan exit (FR-041 dry-run / apply). Only the final process exit path
    // (main scan) should explain a CVE threshold exit.

    Ok(ScanFixOutcome {
        root_path,
        pkg_declarations,
        sbom_only_packages,
        findings,
        exit_code,
        resolved_graph,
    })
}

/// Apply remediations (FR-041).
#[allow(clippy::too_many_arguments)]
async fn run_fix(
    root: Option<String>,
    format: String,
    output: Option<String>,
    dry_run: bool,
    provider: Option<String>,
    providers_list: Option<String>,
    effective: crate::config::EffectiveConfig,
    verbosity: u8,
    db_backend: Arc<Box<dyn vlz_db::DatabaseBackend + Send + Sync + 'static>>,
    offline: bool,
) -> Result<i32> {
    let provider_impl =
        select_provider_impl(provider, providers_list, &effective).await?;

    let first_scan = scan_findings_for_fix(
        root.clone(),
        &effective,
        provider_impl.clone(),
        db_backend.clone(),
        verbosity,
    )
    .await?;
    let ScanFixOutcome {
        root_path: scan_root_path,
        pkg_declarations,
        sbom_only_packages,
        findings,
        exit_code: first_exit_code,
        resolved_graph,
    } = first_scan;

    // Compute upgrade plans for output and apply (planner owns apply_strategy).
    #[derive(Clone)]
    struct FixPlanEntry {
        package: vlz_db::Package,
        declarations: Vec<vlz_db::PackageDeclarationLocation>,
        upgrade_plan: vlz_remediate::UpgradePlan,
        /// FR-041: SBOM-only findings never apply (explicit, not only unavailable).
        sbom_only: bool,
        preview: Option<vlz_remediate::RemediationPreview>,
    }

    let mut plan_entries: Vec<FixPlanEntry> = Vec::new();
    let mut skipped_unavailable: usize = 0;
    let mut skipped_sbom: usize = 0;

    crate::registry::ensure_default_remediator();
    {
        let remediator_registry = crate::registry::remediators()
            .lock()
            .expect("REMEDIATORS lock poisoned");

        for (pkg, recs) in findings {
            let declarations =
                pkg_declarations.get(&pkg).cloned().unwrap_or_default();
            let mut upgrade_plan = vlz_remediate::plan_upgrade_for_finding(
                &pkg,
                &declarations,
                &recs,
            );
            apply_graph_dependency_kind(
                &resolved_graph,
                &pkg,
                &mut upgrade_plan,
            );
            let sbom_only = sbom_only_packages.contains(&pkg);
            if sbom_only {
                upgrade_plan.apply_strategy =
                    vlz_remediate::ApplyStrategy::Unavailable;
                skipped_sbom += 1;
            } else if matches!(
                upgrade_plan.apply_strategy,
                vlz_remediate::ApplyStrategy::Unavailable
            ) {
                skipped_unavailable += 1;
            }

            // Preview failures must not silently omit files/argv while still
            // advertising an applicable strategy (FR-041 dry-run fidelity).
            let preview = if matches!(
                upgrade_plan.apply_strategy,
                vlz_remediate::ApplyStrategy::Unavailable
            ) {
                None
            } else {
                match remediator_registry
                    .iter()
                    .find(|r| r.strategy() == upgrade_plan.apply_strategy)
                {
                    None => {
                        eprintln!(
                            "No remediator registered for strategy {}; marking {} unavailable.",
                            upgrade_plan.apply_strategy.as_str(),
                            pkg.name
                        );
                        upgrade_plan.apply_strategy =
                            vlz_remediate::ApplyStrategy::Unavailable;
                        skipped_unavailable += 1;
                        None
                    }
                    Some(rem) => {
                        let ctx = vlz_remediate::RemediationContext {
                            scan_root: &scan_root_path,
                            declarations: &declarations,
                            package_name: &pkg.name,
                            target_version: &upgrade_plan
                                .minimal_fixed_version,
                            dependency_kind: upgrade_plan.dependency_kind,
                            allow_dependency_code_execution: effective
                                .allow_dependency_code_execution,
                            offline,
                        };
                        match rem.preview(&ctx) {
                            Ok(preview) => Some(preview),
                            Err(err) => {
                                eprintln!(
                                    "Remediation preview failed for {} ({}): {}; marking unavailable.",
                                    pkg.name,
                                    upgrade_plan.apply_strategy.as_str(),
                                    err
                                );
                                upgrade_plan.apply_strategy =
                                    vlz_remediate::ApplyStrategy::Unavailable;
                                skipped_unavailable += 1;
                                None
                            }
                        }
                    }
                }
            };

            plan_entries.push(FixPlanEntry {
                package: pkg,
                declarations,
                upgrade_plan,
                sbom_only,
                preview,
            });
        }
    }

    // -----------------------------------------------------------------
    // Emit plan output. Detailed files/argv preview is dry-run only so
    // apply stdout stays compact for scripts (FR-041).
    // Explicit `--format diff` selects a unified-diff recipe (NFR-013).
    // -----------------------------------------------------------------
    let output_body = if format.eq_ignore_ascii_case("json") {
        let findings: Vec<serde_json::Value> = plan_entries
            .iter()
            .map(|e| {
                let mut obj = serde_json::json!({
                    "package": e.package,
                    "upgrade_plan": e.upgrade_plan,
                    "sbom_only": e.sbom_only,
                });
                if dry_run && let Some(preview) = &e.preview {
                    obj["preview"] = serde_json::json!({
                        "strategy": preview.strategy.as_str(),
                        "workdir": preview.workdir,
                        "files": preview.files,
                        "argv": preview.argv,
                    });
                }
                obj
            })
            .collect();
        serde_json::json!({ "findings": findings })
    } else if format.eq_ignore_ascii_case("diff") {
        let diff_entries: Vec<crate::fix_diff::FixDiffEntry<'_>> =
            plan_entries
                .iter()
                .map(|e| crate::fix_diff::FixDiffEntry {
                    package: &e.package,
                    upgrade_plan: &e.upgrade_plan,
                    preview: e.preview.as_ref(),
                    sbom_only: e.sbom_only,
                })
                .collect();
        serde_json::Value::String(crate::fix_diff::format_fix_diff_recipe(
            &diff_entries,
            &scan_root_path,
        ))
    } else {
        let mut lines = String::new();
        if plan_entries.is_empty() {
            lines.push_str("No upgrade plan entries produced.\n");
        } else {
            for e in &plan_entries {
                let compact =
                    vlz_report::format_upgrade_plan_compact(&e.upgrade_plan);
                let strategy_name = e.upgrade_plan.apply_strategy.as_str();
                lines.push_str(&format!(
                    "{}@{}: {} [{}]\n",
                    e.package.name, e.package.version, compact, strategy_name
                ));
                if dry_run {
                    if let Some(preview) = &e.preview {
                        lines.push_str(&format!(
                            "  files: {}\n",
                            preview
                                .files
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                        lines.push_str(&format!(
                            "  argv: {}\n",
                            preview.argv.join(" ")
                        ));
                    } else if e.sbom_only {
                        lines.push_str(
                            "  (SBOM entry point: dry-run only; never apply)\n",
                        );
                    }
                }
            }
        }
        serde_json::Value::String(lines)
    };

    if let Some(path) = output.as_deref() {
        if format.eq_ignore_ascii_case("json") {
            std::fs::write(path, serde_json::to_string_pretty(&output_body)?)
                .context("Writing fix JSON output")?;
        } else if let Some(s) = output_body.as_str() {
            std::fs::write(path, s).context("Writing fix output")?;
        }
    } else if format.eq_ignore_ascii_case("json") {
        write_stdout(&format!(
            "{}\n",
            serde_json::to_string_pretty(&output_body)?
        ));
    } else if let Some(s) = output_body.as_str() {
        write_stdout(s);
    }

    // -----------------------------------------------------------------
    // Dry-run exit codes (FR-010 / FR-041): preview only; CVE hits are not
    // exit 86. Unavailable strategies stay in the plan and do not force
    // exit 4.
    // -----------------------------------------------------------------
    let cve_exit_code: i32 =
        effective.exit_code_on_cve.unwrap_or(DEFAULT_CVE_EXIT_CODE) as i32;
    if dry_run {
        if first_exit_code == EXIT_SUCCESS || first_exit_code == cve_exit_code
        {
            return Ok(EXIT_SUCCESS);
        }
        return Ok(first_exit_code);
    }

    // -----------------------------------------------------------------
    // Apply mode: stop on hard scan errors except CVE threshold.
    // -----------------------------------------------------------------
    if first_exit_code != EXIT_SUCCESS && first_exit_code != cve_exit_code {
        return Ok(first_exit_code);
    }

    if skipped_sbom > 0 {
        eprintln!(
            "Skipping {skipped_sbom} SBOM-sourced finding(s) (FR-041: SBOM entry points never apply)."
        );
    }
    if skipped_unavailable > 0 {
        eprintln!(
            "Skipping {skipped_unavailable} finding(s) with apply_strategy=unavailable (no remediator for that lock/ecosystem)."
        );
    }

    // Apply only strategies that are available. Fail-fast: first remediator
    // error stops the batch (earlier successful writes are not rolled back).
    // Dispatch from the remediator registry (MOD-011), not a hard-coded match.
    let apply_exit = {
        let remediator_registry = crate::registry::remediators()
            .lock()
            .expect("REMEDIATORS lock poisoned");
        let mut early_exit: Option<i32> = None;
        for e in &plan_entries {
            if e.sbom_only {
                continue;
            }
            if matches!(
                e.upgrade_plan.apply_strategy,
                vlz_remediate::ApplyStrategy::Unavailable
            ) {
                continue;
            }

            let ctx = vlz_remediate::RemediationContext {
                scan_root: &scan_root_path,
                declarations: &e.declarations,
                package_name: &e.package.name,
                target_version: &e.upgrade_plan.minimal_fixed_version,
                dependency_kind: e.upgrade_plan.dependency_kind,
                allow_dependency_code_execution: effective
                    .allow_dependency_code_execution,
                offline,
            };

            let map_remediation_err =
                |err: vlz_remediate::RemediationError| match err {
                    vlz_remediate::RemediationError::OfflineBlocked => {
                        EXIT_OFFLINE_CACHE_MISS
                    }
                    vlz_remediate::RemediationError::MissingPackageManager(
                        _,
                    ) => EXIT_MISSING_PACKAGE_MANAGER,
                    vlz_remediate::RemediationError::TargetVersionUnknown
                    | vlz_remediate::RemediationError::UnsupportedLockLayout(
                        _,
                    )
                    | vlz_remediate::RemediationError::InvalidOperand(_)
                    | vlz_remediate::RemediationError::CommandFailed {
                        ..
                    }
                    | vlz_remediate::RemediationError::Io(_) => {
                        EXIT_RESOLUTION_FAILED
                    }
                };

            let Some(rem) = remediator_registry
                .iter()
                .find(|r| r.strategy() == e.upgrade_plan.apply_strategy)
            else {
                eprintln!(
                    "No registered remediator for strategy {}; failing closed on {}",
                    e.upgrade_plan.apply_strategy.as_str(),
                    e.package.name
                );
                early_exit = Some(EXIT_RESOLUTION_FAILED);
                break;
            };
            if let Err(err) = rem.apply(&ctx) {
                log_remediation_apply_failure(&e.package.name, &err);
                early_exit = Some(map_remediation_err(err));
                break;
            }
        }
        early_exit
    };
    if let Some(code) = apply_exit {
        return Ok(code);
    }

    // Re-scan after apply to decide if CVEs remain (FR-041). Exit codes follow
    // the post-apply scan (FR-010); unavailable skips do not force exit 4.
    let after_scan = scan_findings_for_fix(
        root,
        &effective,
        provider_impl,
        db_backend,
        verbosity,
    )
    .await?;
    Ok(after_scan.exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn write_all_to_writes_bytes() {
        let mut buf = Vec::new();
        let r = write_all_to(&mut buf, "hello\n");
        assert!(r.is_ok());
        assert_eq!(buf, b"hello\n");
    }

    #[test]
    fn write_all_to_empty_string() {
        let mut buf = Vec::new();
        let r = write_all_to(&mut buf, "");
        assert!(r.is_ok());
        assert!(buf.is_empty());
    }

    #[test]
    fn write_all_to_broken_pipe_propagates_error() {
        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut w = BrokenPipeWriter;
        let r = write_all_to(&mut w, "x");
        assert!(r.is_err());
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn write_all_to_flush_error_propagates() {
        struct FlushFailsWriter;
        impl Write for FlushFailsWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "flush failed",
                ))
            }
        }
        let mut w = FlushFailsWriter;
        let r = write_all_to(&mut w, "x");
        assert!(r.is_err());
        assert_eq!(
            r.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn log_level_from_verbosity_count_zero_is_warn() {
        assert_eq!(log_level_from_verbosity_count(0), log::LevelFilter::Warn);
    }

    #[test]
    fn provider_fetch_cause_logs_only_when_verbose() {
        let causes = vec![("nvd".to_string(), "timed out".to_string())];
        assert!(provider_fetch_cause_log_lines(0, &causes).is_empty());
        let verbose = provider_fetch_cause_log_lines(1, &causes);
        assert_eq!(verbose.len(), 1);
        assert!(verbose[0].contains("nvd"));
        assert!(verbose[0].contains("timed out"));
    }

    #[test]
    fn log_level_from_verbosity_count_one_is_info() {
        assert_eq!(log_level_from_verbosity_count(1), log::LevelFilter::Info);
    }

    #[test]
    fn log_level_from_verbosity_count_two_is_debug() {
        assert_eq!(log_level_from_verbosity_count(2), log::LevelFilter::Debug);
    }

    #[test]
    fn log_level_from_verbosity_count_three_or_more_is_trace() {
        assert_eq!(log_level_from_verbosity_count(3), log::LevelFilter::Trace);
        assert_eq!(
            log_level_from_verbosity_count(100),
            log::LevelFilter::Trace
        );
    }

    #[test]
    fn is_broken_pipe_detects_io_error() {
        let e: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken pipe")
                .into();
        assert!(is_broken_pipe(&e));
    }

    #[test]
    fn is_broken_pipe_ignores_other_errors() {
        let e: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::NotFound, "not found")
                .into();
        assert!(!is_broken_pipe(&e));
    }

    #[test]
    fn is_broken_pipe_ignores_non_io_error() {
        let e: anyhow::Error = anyhow::anyhow!("some other error");
        assert!(!is_broken_pipe(&e));
    }

    #[test]
    #[should_panic(expected = "failed printing to stdout")]
    fn handle_stdout_write_error_panics_on_non_broken_pipe() {
        handle_stdout_write_error(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied",
        ));
    }

    #[test]
    fn cve_meets_score_threshold_with_score() {
        assert!(cve_meets_score_threshold(Some(7.0), 5.0));
        assert!(cve_meets_score_threshold(Some(5.0), 5.0));
        assert!(!cve_meets_score_threshold(Some(3.0), 5.0));
    }

    #[test]
    fn cve_meets_score_threshold_none() {
        assert!(cve_meets_score_threshold(None, 0.0));
        assert!(cve_meets_score_threshold(None, -1.0));
        assert!(!cve_meets_score_threshold(None, 1.0));
    }

    #[test]
    fn scan_exploitability_flags_apply() {
        let mut cfg = vlz_exploitability::ExploitabilityConfig::default();
        apply_scan_exploitability_flags(
            &mut cfg,
            false,
            Some(0.7),
            true,
            Some("/tmp/kev.json".to_string()),
            None,
        )
        .unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.min_epss, Some(0.7));
        assert!(cfg.exit_on_kev);
        assert_eq!(
            cfg.kev_file,
            Some(std::path::PathBuf::from("/tmp/kev.json"))
        );
        assert!(cfg.epss_file.is_none());
    }

    #[test]
    fn scan_exploitability_no_flag_disables() {
        let mut cfg = vlz_exploitability::ExploitabilityConfig::default();
        apply_scan_exploitability_flags(
            &mut cfg, true, None, false, None, None,
        )
        .unwrap();
        assert!(!cfg.enabled);
    }

    #[test]
    fn lsp_cve_message_appends_ranking_markers() {
        assert_eq!(
            lsp_cve_message("CVE-2024-1", "upgrade to 2 (direct)", "", ""),
            "CVE-2024-1: upgrade to 2 (direct)"
        );
        assert_eq!(
            lsp_cve_message(
                "CVE-2024-1",
                "upgrade to 2 (direct)",
                "ECOSYSTEM",
                ""
            ),
            "CVE-2024-1: upgrade to 2 (direct) [ECOSYSTEM]"
        );
        assert_eq!(
            lsp_cve_message(
                "CVE-2024-1",
                "upgrade to 2 (direct)",
                "",
                " KEV EPSS=0.93"
            ),
            "CVE-2024-1: upgrade to 2 (direct) KEV EPSS=0.93"
        );
    }

    #[test]
    fn scan_exploitability_rejects_out_of_range_min_epss() {
        let mut cfg = vlz_exploitability::ExploitabilityConfig::default();
        assert!(
            apply_scan_exploitability_flags(
                &mut cfg,
                false,
                Some(1.5),
                false,
                None,
                None
            )
            .is_err()
        );
        assert!(cfg.min_epss.is_none());
    }

    #[test]
    fn entry_key_matches_pattern_substring() {
        assert!(entry_key_matches_pattern("foo::1.0", "foo"));
        assert!(entry_key_matches_pattern("pkg::2.0", "2"));
        assert!(!entry_key_matches_pattern("foo::1.0", "bar"));
    }

    #[test]
    fn entry_key_matches_pattern_wildcard() {
        assert!(entry_key_matches_pattern("foo::1.0", "foo*"));
        assert!(entry_key_matches_pattern("foobar", "foo*"));
        assert!(!entry_key_matches_pattern("xfoo", "foo*"));
        assert!(entry_key_matches_pattern("pkg", "pkg*"));
    }

    #[test]
    fn sbom_only_packages_from_manifests_skips_mixed_sources() {
        let sbom_pkg = vlz_db::Package {
            name: "left-pad".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: Some(vlz_db::NPM_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let npm_pkg = vlz_db::Package {
            name: "right-pad".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: Some(vlz_db::NPM_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let mixed = vlz_db::Package {
            name: "shared".to_string(),
            version: "1.0.0".to_string(),
            ecosystem: Some(vlz_db::NPM_ECOSYSTEM.to_string()),
            ..Default::default()
        };
        let rows = vec![
            (
                sbom_pkg.clone(),
                std::path::PathBuf::from("bom.json"),
                "sbom".to_string(),
            ),
            (
                npm_pkg.clone(),
                std::path::PathBuf::from("package-lock.json"),
                "javascript".to_string(),
            ),
            (
                mixed.clone(),
                std::path::PathBuf::from("bom.json"),
                "sbom".to_string(),
            ),
            (
                mixed.clone(),
                std::path::PathBuf::from("package-lock.json"),
                "javascript".to_string(),
            ),
        ];
        let only = sbom_only_packages_from_manifests(&rows);
        assert!(only.contains(&sbom_pkg));
        assert!(!only.contains(&npm_pkg));
        assert!(!only.contains(&mixed));
    }

    #[test]
    fn compute_scan_exit_code_no_trigger() {
        assert_eq!(compute_scan_exit_code(0, 1, Some(99)), 0);
        assert_eq!(compute_scan_exit_code(0, 0, Some(86)), 0);
    }

    #[test]
    fn compute_scan_exit_code_trigger_default() {
        assert_eq!(compute_scan_exit_code(1, 0, None), 86);
        assert_eq!(compute_scan_exit_code(5, 3, None), 86);
    }

    #[test]
    fn compute_scan_exit_code_trigger_custom() {
        assert_eq!(compute_scan_exit_code(1, 0, Some(99)), 99);
        assert_eq!(compute_scan_exit_code(2, 2, Some(1)), 1);
    }

    #[test]
    fn benchmark_lookup_result_returns_empty_cves() {
        // FR-029: benchmark mode skips cache and network; result is always empty.
        let pkg = vlz_db::Package {
            name: "mylib".to_string(),
            version: "1.2.3".to_string(),
            ecosystem: None,
            ..Default::default()
        };
        let (out_pkg, cves) = benchmark_lookup_result(&pkg);
        assert_eq!(out_pkg.name, pkg.name);
        assert_eq!(out_pkg.version, pkg.version);
        assert!(cves.is_empty());
    }

    #[cfg(feature = "perf-instrumentation")]
    #[test]
    fn tier_b_metrics_line_present_when_feature_enabled() {
        let line = tier_b_metrics_line(12, 3, 4, 5, 6).expect("metrics line");
        assert!(line.contains("12 ms"));
        assert!(line.contains("enum_calls=3"));
        assert!(line.contains("files_enumerated=4"));
        assert!(line.contains("read_attempts=5"));
        assert!(line.contains("read_successes=6"));
    }

    #[cfg(not(feature = "perf-instrumentation"))]
    #[test]
    fn tier_b_metrics_line_absent_when_feature_disabled() {
        assert!(tier_b_metrics_line(12, 3, 4, 5, 6).is_none());
    }

    #[test]
    fn should_apply_tier_b_depends_on_mode() {
        assert!(!should_apply_tier_b(crate::config::ReachabilityMode::Off));
        assert!(should_apply_tier_b(crate::config::ReachabilityMode::TierB));
        assert!(should_apply_tier_b(
            crate::config::ReachabilityMode::BestAvailable
        ));
    }

    #[test]
    fn should_apply_tier_c_only_for_best_available() {
        assert!(!should_apply_tier_c(crate::config::ReachabilityMode::Off));
        assert!(!should_apply_tier_c(crate::config::ReachabilityMode::TierB));
        assert!(should_apply_tier_c(
            crate::config::ReachabilityMode::BestAvailable
        ));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn select_provider_impl_cli_none_uses_effective_providers() {
        let _guard = crate::registry::lock_registry_for_test();
        crate::registry::clear_providers();
        crate::registry::register(crate::registry::Plugin::CveProvider(
            Box::new(crate::mocks::FailingCveProvider::new()),
        ));
        crate::registry::register(crate::registry::Plugin::CveProvider(
            Box::new(crate::mocks::OsvMockCveProvider),
        ));
        let effective = crate::config::EffectiveConfig {
            providers: vec!["failing".to_string()],
            ..crate::config::EffectiveConfig::default()
        };
        let selected = select_provider_impl(None, None, &effective)
            .await
            .expect("select");
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].name(), "failing");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn select_provider_impl_empty_registry_errors() {
        let _guard = crate::registry::lock_registry_for_test();
        crate::registry::clear_providers();
        let effective = crate::config::EffectiveConfig::default();
        let err = match select_provider_impl(None, None, &effective).await {
            Ok(_) => panic!("empty providers must error"),
            Err(e) => e,
        };
        assert!(
            err.to_string()
                .contains("No CveProvider plug-in registered"),
            "got: {err}"
        );
    }

    #[cfg(feature = "lsp")]
    #[test]
    fn apply_upgrade_request_rejects_unknown_strategy() {
        let dir = tempfile::tempdir().unwrap();
        let err = apply_upgrade_request(
            dir.path(),
            &vlz_lsp::ApplyUpgradeRequest {
                package_name: "left-pad".to_string(),
                target_version: "2.0.0".to_string(),
                apply_strategy: "unavailable".to_string(),
                dependency_kind: "direct".to_string(),
                declarations: vec![],
            },
            false,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unavailable"));
    }

    #[test]
    fn format_remediation_apply_failure_includes_package_and_error() {
        let err = vlz_remediate::RemediationError::CommandFailed {
            strategy: "cargo".to_string(),
            message: "failed to select package".to_string(),
        };
        let line = format_remediation_apply_failure("rand", &err);
        assert!(
            line.contains("rand") && line.contains("failed to select package"),
            "expected package and PM stderr in message: {line}"
        );
        assert!(
            line.starts_with("Remediation apply failed for rand:"),
            "expected stable prefix: {line}"
        );
    }

    #[cfg(feature = "lsp")]
    #[test]
    fn apply_upgrade_request_offline_blocks_npm() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package-lock.json"), "{}\n").unwrap();
        std::fs::write(root.join("package.json"), "{\"name\":\"app\"}\n")
            .unwrap();
        crate::registry::ensure_default_remediator();
        let err = apply_upgrade_request(
            root,
            &vlz_lsp::ApplyUpgradeRequest {
                package_name: "left-pad".to_string(),
                target_version: "2.0.0".to_string(),
                apply_strategy: "npm".to_string(),
                dependency_kind: "direct".to_string(),
                declarations: vec![vlz_lsp::ApplyDeclaration {
                    path: "package-lock.json".to_string(),
                    start_line: 1,
                    kind: "lockfile".to_string(),
                }],
            },
            false,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            vlz_remediate::RemediationError::OfflineBlocked
        ));
    }

    #[cfg(feature = "lsp")]
    #[test]
    fn apply_upgrade_request_routes_dart() {
        crate::registry::ensure_default_remediator();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pubspec.lock"), "packages: {}\n")
            .unwrap();
        std::fs::write(dir.path().join("pubspec.yaml"), "name: app\n")
            .unwrap();
        let err = apply_upgrade_request(
            dir.path(),
            &vlz_lsp::ApplyUpgradeRequest {
                package_name: "http".to_string(),
                target_version: "1.2.2".to_string(),
                apply_strategy: "dart".to_string(),
                dependency_kind: "direct".to_string(),
                declarations: vec![vlz_lsp::ApplyDeclaration {
                    path: "pubspec.lock".to_string(),
                    start_line: 1,
                    kind: "lockfile".to_string(),
                }],
            },
            true,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            vlz_remediate::RemediationError::OfflineBlocked
        ));
    }

    #[test]
    fn apply_upgrade_request_routes_go_gradle_rubygems_maven() {
        crate::registry::ensure_default_remediator();
        let decl = |path: &str, kind: &str| vlz_lsp::ApplyDeclaration {
            path: path.to_string(),
            start_line: 1,
            kind: kind.to_string(),
        };

        // Go arm: offline blocks before any binary check.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module example\n").unwrap();
        let err = apply_upgrade_request(
            dir.path(),
            &vlz_lsp::ApplyUpgradeRequest {
                package_name: "github.com/example/mod".to_string(),
                target_version: "1.2.4".to_string(),
                apply_strategy: "go".to_string(),
                dependency_kind: "direct".to_string(),
                declarations: vec![decl("go.mod", "manifest")],
            },
            false,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            vlz_remediate::RemediationError::OfflineBlocked
        ));

        // RubyGems and Gradle arms route to the gated remediators. Offline
        // apply blocks before any binary check, so this is hermetic
        // regardless of installed PMs (without the new arms these strings
        // would hit the unknown-strategy fallback instead). The SEC-023
        // gate itself is covered by remediator unit tests with stub
        // binaries.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Gemfile.lock"), "GEM\n").unwrap();
        std::fs::write(dir.path().join("Gemfile"), "source rubygems\n")
            .unwrap();
        let err = apply_upgrade_request(
            dir.path(),
            &vlz_lsp::ApplyUpgradeRequest {
                package_name: "rails".to_string(),
                target_version: "7.0.8".to_string(),
                apply_strategy: "ruby_gems".to_string(),
                dependency_kind: "direct".to_string(),
                declarations: vec![decl("Gemfile.lock", "lockfile")],
            },
            true,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            vlz_remediate::RemediationError::OfflineBlocked
        ));

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("gradle.lockfile"), "empty=\n")
            .unwrap();
        std::fs::write(dir.path().join("build.gradle"), "plugins {}\n")
            .unwrap();
        let err = apply_upgrade_request(
            dir.path(),
            &vlz_lsp::ApplyUpgradeRequest {
                package_name: "com.example:lib".to_string(),
                target_version: "2.0.1".to_string(),
                apply_strategy: "gradle".to_string(),
                dependency_kind: "direct".to_string(),
                declarations: vec![decl("gradle.lockfile", "lockfile")],
            },
            true,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            vlz_remediate::RemediationError::OfflineBlocked
        ));

        // Maven arm: local pom edit applies even offline through the shared
        // LSP path.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("pom.xml"),
            "<project>\n  <dependencies>\n    <dependency>\n      <groupId>com.example</groupId>\n      <artifactId>lib</artifactId>\n      <version>1.0</version>\n    </dependency>\n  </dependencies>\n</project>\n",
        )
        .unwrap();
        apply_upgrade_request(
            dir.path(),
            &vlz_lsp::ApplyUpgradeRequest {
                package_name: "com.example:lib".to_string(),
                target_version: "2.0.1".to_string(),
                apply_strategy: "maven".to_string(),
                dependency_kind: "direct".to_string(),
                declarations: vec![decl("pom.xml", "manifest")],
            },
            false,
            true,
        )
        .expect("maven LSP apply edits pom offline");
        let updated =
            std::fs::read_to_string(dir.path().join("pom.xml")).unwrap();
        assert!(updated.contains("<version>2.0.1</version>"));
    }
}
