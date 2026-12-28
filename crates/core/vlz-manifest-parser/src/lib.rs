// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

#![deny(unsafe_code)]

mod declarations;
mod graph;
mod line_scan;

use async_trait::async_trait;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub use declarations::{
    CachedResolution, ParsedDependency, build_package_declarations,
    declarations_for_resolved_package, index_manifest_declarations,
    lock_declaration, lock_declarations_from_parsed,
    manifest_declarations_for_packages, manifest_merge_key,
    merge_declaration_maps, parsed_to_declaration,
    resolve_declarations_for_packages,
};
pub use graph::{
    DependencyEdge, DependencyScope, GraphRoot, MAX_DEPENDENCY_PATHS,
    PackageGraphView, PathHop, ResolvedGraph, VLZ_SBOM_SUBJECT_BOM_REF,
    VLZ_SBOM_SUBJECT_SPDX_ID, VLZ_SCOPE_COMMENT_PREFIX, VLZ_SCOPE_PROPERTY,
    classify_package, match_root_to_resolved, packages_equivalent,
    resolve_roots,
};
pub use line_scan::{
    LockStanza, scan_toml_lock_stanzas, scan_toml_section_deps,
};

#[derive(thiserror::Error, Debug)]
pub enum ParserError {
    #[error("Parse error: {0}")]
    Parse(String),

    /// IO error when reading manifest; source preserved for verbose mode (NFR-018).
    #[error("IO error reading manifest")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Other(String),
}

#[derive(thiserror::Error, Debug)]
pub enum ResolverError {
    #[error("Resolve error: {0}")]
    Resolve(String),

    /// Transitive resolution failed after a nested resolver step (NFR-018).
    #[error("Resolve error: {message}")]
    ResolveWithCause {
        message: String,
        #[source]
        cause: Box<ResolverError>,
    },

    /// IO or subprocess error during resolution; source preserved (NFR-018).
    #[error("IO error during resolution")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Other(String),
}

/// Read a manifest or lock file as UTF-8, refusing files above `max_bytes`.
///
/// `label` names the file family in the error (for example `"Dart pubspec"`).
pub async fn read_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, ParserError> {
    if tokio::fs::metadata(path).await?.len() > max_bytes {
        return Err(ParserError::Parse(format!(
            "{label} file exceeds {max_bytes} byte limit"
        )));
    }
    Ok(tokio::fs::read_to_string(path).await?)
}

/// Scan-time context passed to resolvers (FR-022, FR-023, SEC-023).
#[derive(Debug, Clone, Default)]
pub struct ResolveContext {
    /// Do not remove ephemeral venv after the scan (FR-023 debug).
    pub keep_ephemeral_venv: bool,
    /// Skip pip resolution entirely (`--offline` or `--benchmark` mode).
    pub skip_pip_resolution: bool,
    /// True when `--benchmark` is active (for FR-022a warning reason text).
    pub benchmark_mode: bool,
    /// Allow pip operations that may execute local project or dependency build code.
    /// Secure default: false (SEC-023).
    pub allow_dependency_code_execution: bool,
    /// When true, FR-022 transitive-resolution failures fall back to direct-only
    /// scan with FR-022a warning instead of exit 4 (FR-022, FR-022a).
    pub allow_direct_only_fallback: bool,
    /// When non-empty, only discover/merge listed Python lock file basenames.
    pub python_lock_files: Vec<String>,
    /// Scan root used to bound parent lock-file walks (JS monorepos).
    /// When set, resolvers must not use locks outside this tree.
    pub scan_root: Option<PathBuf>,
}

/// Whether resolution produced a full transitive tree or direct deps only (FR-022a).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResolutionDepth {
    #[default]
    Transitive,
    DirectOnly,
}

/// Result of dependency resolution including depth metadata for FR-022a warnings.
#[derive(Debug, Clone, Default)]
pub struct ResolveResult {
    pub packages: Vec<vlz_db::Package>,
    pub depth: ResolutionDepth,
    /// Set when `depth == DirectOnly` (e.g. `"offline mode"`).
    pub direct_only_reason: Option<&'static str>,
    /// When non-empty, FR-036 attribution uses these paths per package instead of
    /// the discovered entry point path (e.g. adjacent lock file sources).
    pub package_source_paths: HashMap<vlz_db::Package, Vec<PathBuf>>,
    /// Line-level declaration locations per resolved package (FR-036a Tier 1).
    pub package_declarations:
        HashMap<vlz_db::Package, Vec<vlz_db::PackageDeclarationLocation>>,
    /// Lock files merged during adjacent resolution; used for multi-lock warnings.
    pub resolved_lock_paths: Vec<PathBuf>,
    /// Retained lock graph for finding scope and dependency paths (W6-1).
    pub graph: ResolvedGraph,
}

/// Shown after the manifest path and reason in FR-022a direct-only warnings (NFR-024).
pub const DIRECT_ONLY_WARNING_REMEDIATION: &str =
    "Add an adjacent lock file for transitive coverage.";

/// Documentation pointer appended to every direct-only warning (NFR-024).
pub const DIRECT_ONLY_WARNING_DOC_HINT: &str = "See `man vlz` or docs/FAQ.md.";

/// Direct-only reason when `--offline` is active (FR-022a).
pub const DIRECT_ONLY_REASON_OFFLINE: &str = "offline mode";

/// Direct-only reason when `--benchmark` is active (FR-022a).
pub const DIRECT_ONLY_REASON_BENCHMARK: &str = "benchmark mode";

/// Direct-only reason when transitive resolution could not be performed.
pub const DIRECT_ONLY_REASON_UNAVAILABLE: &str =
    "transitive resolution unavailable";

/// FR-022 exit-4 message (exact shared string, NFR-024).
pub const FR_022_TRANSITIVE_ERROR_MESSAGE: &str = "Unable to detect transitive dependencies. Add an adjacent lock file, use --allow-dependency-code-execution for full resolution in a trusted environment, or pass --allow-direct-only-fallback to scan direct dependencies only.";

/// Direct-only reason when `allow_direct_only_fallback` is enabled (FR-022a).
pub const DIRECT_ONLY_REASON_FALLBACK_ON_FAILURE: &str =
    "transitive resolution failed; direct-only fallback enabled";

/// Build FR-022 resolver error for mandatory transitive resolution failure.
pub fn fr022_transitive_error() -> ResolverError {
    ResolverError::Resolve(FR_022_TRANSITIVE_ERROR_MESSAGE.to_string())
}

/// FR-022 error with nested cause for verbose diagnostics (NFR-018).
pub fn fr022_transitive_error_with_cause(
    cause: ResolverError,
) -> ResolverError {
    ResolverError::ResolveWithCause {
        message: FR_022_TRANSITIVE_ERROR_MESSAGE.to_string(),
        cause: Box::new(cause),
    }
}

/// Exit 4 unless `allow_direct_only_fallback` permits direct-only scan (FR-022, FR-022a).
pub fn require_transitive_or_fallback(
    graph: &DependencyGraph,
    ctx: &ResolveContext,
    cause: Option<ResolverError>,
) -> Result<ResolveResult, ResolverError> {
    if ctx.allow_direct_only_fallback && !graph.packages.is_empty() {
        Ok(direct_only_result_from_graph(
            graph,
            DIRECT_ONLY_REASON_FALLBACK_ON_FAILURE,
        ))
    } else if let Some(cause) = cause {
        Err(fr022_transitive_error_with_cause(cause))
    } else {
        Err(fr022_transitive_error())
    }
}

/// FR-022a reason when `--offline` or `--benchmark` skips package-manager resolution.
pub fn skip_package_manager_reason(
    ctx: &ResolveContext,
) -> Option<&'static str> {
    if !ctx.skip_pip_resolution {
        return None;
    }
    if ctx.benchmark_mode {
        Some(DIRECT_ONLY_REASON_BENCHMARK)
    } else {
        Some(DIRECT_ONLY_REASON_OFFLINE)
    }
}

/// Build a direct-only `ResolveResult` with FR-022a metadata.
pub fn direct_only_result(
    packages: Vec<vlz_db::Package>,
    reason: &'static str,
) -> ResolveResult {
    direct_only_result_with_declarations(packages, reason, HashMap::new())
}

/// Direct-only result with optional declaration metadata.
pub fn direct_only_result_with_declarations(
    packages: Vec<vlz_db::Package>,
    reason: &'static str,
    package_declarations: HashMap<
        vlz_db::Package,
        Vec<vlz_db::PackageDeclarationLocation>,
    >,
) -> ResolveResult {
    ResolveResult {
        packages,
        depth: ResolutionDepth::DirectOnly,
        direct_only_reason: Some(reason),
        package_declarations,
        ..Default::default()
    }
}

/// Direct-only result preserving manifest declarations from the graph.
pub fn direct_only_result_from_graph(
    graph: &DependencyGraph,
    reason: &'static str,
) -> ResolveResult {
    let package_declarations = manifest_declarations_for_packages(
        &graph.parsed_dependencies,
        &graph.packages,
    );
    let mut result = direct_only_result_with_declarations(
        graph.packages.clone(),
        reason,
        package_declarations,
    );
    result.graph.roots = resolve_roots(&graph.roots, &result.packages);
    result.graph.edges = graph.edges.clone();
    result
}

/// Attach parse-time roots and lock edges to a resolution result (W6-1).
pub fn with_resolved_graph(
    mut result: ResolveResult,
    parse_graph: &DependencyGraph,
    edges: Vec<DependencyEdge>,
    warnings: Vec<String>,
) -> ResolveResult {
    let mut roots = parse_graph.roots.clone();
    if !result.graph.roots.is_empty() {
        roots.extend(result.graph.roots.iter().cloned());
    }
    result.graph.roots = resolve_roots(&roots, &result.packages);
    if !edges.is_empty() {
        result.graph.edges = edges;
    } else if result.graph.edges.is_empty() {
        result.graph.edges = parse_graph.edges.clone();
    }
    result.graph.warnings.extend(warnings);
    let mut hints = parse_graph.scope_hints.clone();
    hints.extend(result.graph.scope_hints.iter().cloned());
    result.graph.scope_hints = resolve_roots(&hints, &result.packages);
    result
}

/// Format an FR-022a direct-only warning for stderr (OP-018).
pub fn format_direct_only_warning(
    manifest_display: &str,
    reason: &str,
) -> String {
    format!(
        "vlz warning: Only direct dependencies were scanned for {manifest_display} ({reason}). {DIRECT_ONLY_WARNING_REMEDIATION} {DIRECT_ONLY_WARNING_DOC_HINT}"
    )
}

/// Multi-lock diagnostic warning (not FR-022a direct-only).
pub fn format_multi_lock_warning(
    dir_display: &str,
    lock_names: &[String],
) -> String {
    format!(
        "vlz warning: Multiple lock files in {dir_display} were scanned and packages merged: {}. Keep one canonical lock file for clarity. {DIRECT_ONLY_WARNING_DOC_HINT}",
        lock_names.join(", ")
    )
}

/// Very small representation of a dependency graph – enough for the
/// skeleton.  Real implementation will likely use petgraph or a custom
/// DAG structure.
#[derive(Debug, Default, Clone)]
pub struct DependencyGraph {
    pub packages: Vec<vlz_db::Package>,

    /// Parsed dependencies with declaration line metadata (FR-036a Tier 1).
    pub parsed_dependencies: Vec<ParsedDependency>,

    /// Path to the manifest file; used by Resolver for lock file discovery (FR-022).
    pub manifest_path: Option<PathBuf>,

    /// Direct dependency roots with prod / dev / optional scope (W6-1).
    pub roots: Vec<GraphRoot>,

    /// Parent -> child edges known at parse time (W6-1).
    pub edges: Vec<DependencyEdge>,

    /// Parse-time scopes that must not invent dependency paths (W6-2).
    pub scope_hints: Vec<GraphRoot>,
}

/// Trait for parsing a manifest file into a dependency graph.
#[async_trait]
pub trait Parser: Send + Sync {
    /// Stable language identifier for registry deduplication (NFR-007).
    fn language_name(&self) -> &'static str;

    /// Parse a single manifest file.
    async fn parse(
        &self,
        manifest: &Path,
    ) -> Result<DependencyGraph, ParserError>;
}

/// Resolves a dependency graph to a full list of packages (e.g. transitive deps).
/// Language plugins may use lock files or package managers to resolve transitive deps (FR-022).
#[async_trait]
pub trait Resolver: Send + Sync {
    /// Resolve the dependency graph to a flat list of packages.
    async fn resolve(
        &self,
        graph: &DependencyGraph,
        ctx: &ResolveContext,
    ) -> Result<ResolveResult, ResolverError>;

    /// Whether the package manager for this language is available on PATH (FR-024).
    /// When `--package-manager-required` is set, the scan exits with code 3 if this
    /// returns false for a language with discovered manifests that would invoke the
    /// package manager (see [`Self::manifest_needs_package_manager`]).
    fn package_manager_available(&self) -> bool;

    /// OS-specific hint when the package manager is missing (FR-024).
    fn package_manager_hint(&self) -> &'static str;

    /// Whether the package manager required for `manifest_path` is available
    /// (FR-024). Default delegates to [`Self::package_manager_available`].
    /// Languages with multiple PM binaries (e.g. Maven vs Gradle) override this.
    fn package_manager_available_for_manifest(
        &self,
        _manifest_path: &Path,
    ) -> bool {
        self.package_manager_available()
    }

    /// OS-specific hint when the PM for `manifest_path` is missing (FR-024).
    /// Default delegates to [`Self::package_manager_hint`].
    fn package_manager_hint_for_manifest(
        &self,
        _manifest_path: &Path,
    ) -> &'static str {
        self.package_manager_hint()
    }

    /// Whether resolving `manifest_path` would require invoking the package manager
    /// binary (FR-024). Default `true`. Resolvers that can satisfy resolution
    /// entirely from an adjacent or embedded lock file override this to return
    /// `false` when such a lock is present.
    fn manifest_needs_package_manager(
        &self,
        _manifest_path: &Path,
        _ctx: &ResolveContext,
    ) -> bool {
        true
    }

    /// Stable language identifier for registry deduplication (NFR-007).
    fn language_name(&self) -> &'static str;
}

/// Max wait for `pm --version` PATH probes (FR-024). Hung binaries must not
/// stall scans or the NFR-001 benchmark gate. JVM tools (`mvn --version`,
/// `gradle --version`) commonly take several seconds on a cold start, so
/// this is well above 1.5s.
pub const PACKAGE_MANAGER_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Run `bin args` and return whether it exited 0 within
/// [`PACKAGE_MANAGER_PROBE_TIMEOUT`].
pub fn package_manager_command_ok(bin: &str, args: &[&str]) -> bool {
    package_manager_command_ok_timed(bin, args, PACKAGE_MANAGER_PROBE_TIMEOUT)
}

/// Like [`package_manager_command_ok`] with an explicit timeout.
pub fn package_manager_command_ok_timed(
    bin: &str,
    args: &[&str],
    timeout: Duration,
) -> bool {
    let mut child = match Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return false,
    };
    let deadline = Instant::now() + timeout;
    let finished_ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status.success()),
            Ok(None) => {
                if Instant::now() >= deadline {
                    break None;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };
    match finished_ok {
        Some(ok) => ok,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_manager_probe_timeout_covers_cold_jvm_version() {
        assert!(
            PACKAGE_MANAGER_PROBE_TIMEOUT >= Duration::from_secs(15),
            "gradle/mvn --version often exceeds 1.5s on a cold JVM"
        );
    }

    #[cfg(unix)]
    #[test]
    fn package_manager_command_ok_times_out_on_slow_binary() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        let path = std::env::temp_dir()
            .join(format!("vlz-pm-probe-{}.sh", std::process::id()));
        std::fs::write(&path, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755))
            .unwrap();
        let start = Instant::now();
        let ok = package_manager_command_ok_timed(
            path.to_str().expect("utf-8 path"),
            &[],
            Duration::from_millis(200),
        );
        let _ = std::fs::remove_file(&path);
        assert!(!ok);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "probe must kill a hung binary"
        );
    }

    #[test]
    fn skip_package_manager_reason_offline() {
        let ctx = ResolveContext {
            skip_pip_resolution: true,
            benchmark_mode: false,
            ..Default::default()
        };
        assert_eq!(
            skip_package_manager_reason(&ctx),
            Some(DIRECT_ONLY_REASON_OFFLINE)
        );
    }

    #[test]
    fn skip_package_manager_reason_benchmark() {
        let ctx = ResolveContext {
            skip_pip_resolution: true,
            benchmark_mode: true,
            ..Default::default()
        };
        assert_eq!(
            skip_package_manager_reason(&ctx),
            Some(DIRECT_ONLY_REASON_BENCHMARK)
        );
    }

    #[test]
    fn skip_package_manager_reason_normal_scan() {
        let ctx = ResolveContext::default();
        assert_eq!(skip_package_manager_reason(&ctx), None);
    }

    #[test]
    fn direct_only_result_sets_depth_and_reason() {
        let packages = vec![vlz_db::Package {
            name: "foo".to_string(),
            version: "1.0".to_string(),
            ecosystem: None,
            ..Default::default()
        }];
        let result =
            direct_only_result(packages.clone(), DIRECT_ONLY_REASON_OFFLINE);
        assert_eq!(result.packages, packages);
        assert_eq!(result.depth, ResolutionDepth::DirectOnly);
        assert_eq!(
            result.direct_only_reason,
            Some(DIRECT_ONLY_REASON_OFFLINE)
        );
    }

    fn sample_graph() -> DependencyGraph {
        DependencyGraph {
            packages: vec![vlz_db::Package {
                name: "foo".to_string(),
                version: "1.0".to_string(),
                ecosystem: None,
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: None,
            ..Default::default()
        }
    }

    #[test]
    fn require_transitive_or_fallback_exits_fr022() {
        let graph = sample_graph();
        let ctx = ResolveContext::default();
        let err =
            require_transitive_or_fallback(&graph, &ctx, None).unwrap_err();
        assert!(
            err.to_string().contains(FR_022_TRANSITIVE_ERROR_MESSAGE),
            "got: {err}"
        );
    }

    #[test]
    fn require_transitive_or_fallback_with_cause_chains() {
        let graph = sample_graph();
        let ctx = ResolveContext::default();
        let inner = ResolverError::Resolve("cargo failed".to_string());
        let err = require_transitive_or_fallback(&graph, &ctx, Some(inner))
            .unwrap_err();
        assert!(err.to_string().contains(FR_022_TRANSITIVE_ERROR_MESSAGE));
    }

    #[test]
    fn require_transitive_or_fallback_allows_direct_only_when_flag_set() {
        let graph = sample_graph();
        let ctx = ResolveContext {
            allow_direct_only_fallback: true,
            ..Default::default()
        };
        let result =
            require_transitive_or_fallback(&graph, &ctx, None).unwrap();
        assert_eq!(result.depth, ResolutionDepth::DirectOnly);
        assert_eq!(
            result.direct_only_reason,
            Some(DIRECT_ONLY_REASON_FALLBACK_ON_FAILURE)
        );
    }

    #[tokio::test]
    async fn read_capped_returns_content_within_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ok.txt");
        std::fs::write(&path, "hello").unwrap();
        let text = read_capped(&path, 5, "Example").await.unwrap();
        assert_eq!(text, "hello");
    }

    #[tokio::test]
    async fn read_capped_rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.txt");
        std::fs::write(&path, "hello!").unwrap();
        let err = read_capped(&path, 5, "Example").await.unwrap_err();
        assert!(matches!(err, ParserError::Parse(_)));
        assert!(err.to_string().contains("Example"));
        assert!(err.to_string().contains("5 byte limit"));
    }

    #[tokio::test]
    async fn read_capped_missing_file_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("none");
        let err = read_capped(&path, 5, "Example").await.unwrap_err();
        assert!(matches!(err, ParserError::Io(_)));
    }

    #[test]
    fn require_transitive_or_fallback_empty_graph_still_exits_fr022() {
        let graph = DependencyGraph::default();
        let ctx = ResolveContext {
            allow_direct_only_fallback: true,
            ..Default::default()
        };
        let err =
            require_transitive_or_fallback(&graph, &ctx, None).unwrap_err();
        assert!(err.to_string().contains(FR_022_TRANSITIVE_ERROR_MESSAGE));
    }

    #[test]
    fn with_resolved_graph_merges_parse_scope_hints() {
        let hint_pkg = vlz_db::Package {
            name: "spring-core".to_string(),
            version: "5.0.5".to_string(),
            ecosystem: Some("Maven".to_string()),
            ..Default::default()
        };
        let parse_graph = DependencyGraph {
            packages: vec![hint_pkg.clone()],
            scope_hints: vec![GraphRoot {
                package: hint_pkg.clone(),
                scope: DependencyScope::Production,
            }],
            ..Default::default()
        };
        let resolved = ResolveResult {
            packages: vec![hint_pkg.clone()],
            depth: ResolutionDepth::Transitive,
            ..Default::default()
        };
        let merged = with_resolved_graph(
            resolved,
            &parse_graph,
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(merged.graph.scope_hints.len(), 1);
        assert_eq!(
            merged.graph.scope_hints[0].scope,
            DependencyScope::Production
        );
        let view = merged.graph.view_for(&hint_pkg);
        assert_eq!(view.scope, DependencyScope::Production);
        assert!(
            view.dependency_paths.is_empty(),
            "scope hints must not invent paths"
        );
    }
}
