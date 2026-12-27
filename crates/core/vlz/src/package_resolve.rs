// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, anyhow};
use log::{error, info, warn};
use tokio::sync::Semaphore;
use vlz_db::Package;
use vlz_manifest_finder::ManifestFinder;
use vlz_manifest_parser::{
    Parser, ResolveContext, Resolver, with_resolved_graph,
};
use vlz_reachability::PackageContext;
use vlz_report::ManifestCoverageEntry;

use crate::cache_warm::deduplicate_packages;
use crate::config::EffectiveConfig;
use crate::scan::ManifestTaskOutcome;

fn normalized_exclude_dir_names(entries: &[String]) -> HashSet<String> {
    entries
        .iter()
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn should_skip_dir(path: &Path, exclude: &HashSet<String>) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| exclude.contains(name))
        .unwrap_or(false)
}

fn path_intersects_excluded_dir(
    path: &Path,
    exclude: &HashSet<String>,
) -> bool {
    if exclude.is_empty() {
        return false;
    }
    path.components().any(|component| {
        if let std::path::Component::Normal(name) = component {
            name.to_str().is_some_and(|n| exclude.contains(n))
        } else {
            false
        }
    })
}

fn filter_manifests_in_excluded_dirs(
    manifests: Vec<PathBuf>,
    exclude: &HashSet<String>,
) -> Vec<PathBuf> {
    if exclude.is_empty() {
        return manifests;
    }
    manifests
        .into_iter()
        .filter(|path| !path_intersects_excluded_dir(path, exclude))
        .collect()
}

type ManifestDiscoveryResult =
    (HashMap<String, Vec<PathBuf>>, Vec<(PathBuf, Vec<String>)>);

fn discover_manifests_one_pass(
    root: &Path,
    exclude_dirs: &HashSet<String>,
    #[cfg(feature = "python")] lock_file_allowlist: &[String],
) -> std::io::Result<ManifestDiscoveryResult> {
    let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
    #[cfg(feature = "java")]
    let mut java_manifests: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "java")]
    let mut java_locks: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "python")]
    let mut python_manifests: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "python")]
    let mut python_locks: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "python")]
    let mut python_lock_dirs: HashSet<PathBuf> = HashSet::new();
    #[cfg(feature = "dotnet")]
    let mut dotnet_manifests: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "dotnet")]
    let mut dotnet_locks: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "dart")]
    let mut dart_manifests: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "dart")]
    let mut dart_locks: Vec<PathBuf> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                let path = entry.path();
                if !should_skip_dir(&path, exclude_dirs) {
                    stack.push(path);
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            #[cfg(feature = "python")]
            {
                if vlz_python::PYTHON_MANIFEST_NAMES.contains(&name) {
                    python_manifests.push(entry.path());
                    continue;
                }
                if vlz_python::is_python_lock_file(name) {
                    if let Some(parent) = entry.path().parent() {
                        python_lock_dirs.insert(parent.to_path_buf());
                    }
                    if vlz_python::lock_name_matches_allowlist(
                        name,
                        lock_file_allowlist,
                    ) {
                        python_locks.push(entry.path());
                    }
                    continue;
                }
            }
            #[cfg(feature = "rust")]
            if name == vlz_rust::RUST_MANIFEST_NAME
                || name == vlz_rust::RUST_LOCK_FILE_NAME
            {
                out.entry("rust".to_string())
                    .or_default()
                    .push(entry.path());
                continue;
            }
            #[cfg(feature = "go")]
            if name == vlz_go::GO_MANIFEST_NAME {
                out.entry("go".to_string()).or_default().push(entry.path());
                continue;
            }
            #[cfg(feature = "javascript")]
            if name == vlz_javascript::JS_MANIFEST_NAME
                || vlz_javascript::is_js_lock_file(name)
            {
                out.entry("javascript".to_string())
                    .or_default()
                    .push(entry.path());
                continue;
            }
            #[cfg(feature = "ruby")]
            if vlz_ruby::is_ruby_manifest_name(name) {
                out.entry("ruby".to_string())
                    .or_default()
                    .push(entry.path());
                continue;
            }
            #[cfg(feature = "php")]
            if vlz_php::is_php_manifest_name(name) {
                out.entry("php".to_string()).or_default().push(entry.path());
                continue;
            }
            #[cfg(feature = "dotnet")]
            {
                if vlz_dotnet::is_dotnet_manifest_name(name)
                    || vlz_dotnet::is_packages_config_name(name)
                {
                    dotnet_manifests.push(entry.path());
                    continue;
                }
                if vlz_dotnet::is_packages_lock_json(name) {
                    dotnet_locks.push(entry.path());
                    continue;
                }
            }
            #[cfg(feature = "dart")]
            {
                if vlz_dart::is_dart_manifest_name(name) {
                    dart_manifests.push(entry.path());
                    continue;
                }
                if vlz_dart::is_dart_lock_file(name) {
                    dart_locks.push(entry.path());
                    continue;
                }
            }
            #[cfg(feature = "sbom")]
            if vlz_sbom::is_sbom_basename(name) {
                out.entry("sbom".to_string())
                    .or_default()
                    .push(entry.path());
                continue;
            }
            #[cfg(feature = "java")]
            {
                if vlz_java::JAVA_MANIFEST_NAMES.contains(&name) {
                    java_manifests.push(entry.path());
                    continue;
                }
                if vlz_java::is_java_lock_file(name) {
                    java_locks.push(entry.path());
                    continue;
                }
                if name == "libs.versions.toml"
                    && entry
                        .path()
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str())
                        == Some("gradle")
                {
                    java_manifests.push(entry.path());
                }
            }
        }
    }
    #[cfg(feature = "python")]
    {
        if !lock_file_allowlist.is_empty() {
            for dir in &python_lock_dirs {
                vlz_python::verify_lock_allowlist_for_dir(
                    dir,
                    lock_file_allowlist,
                )
                .map_err(|message| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        message,
                    )
                })?;
            }
        }
        let orphans =
            vlz_python::filter_orphan_locks(&python_manifests, &python_locks);
        python_manifests.extend(orphans);
        python_manifests.sort();
        python_manifests.dedup();
        out.insert("python".to_string(), python_manifests);
    }
    #[cfg(feature = "java")]
    {
        let orphans =
            vlz_java::filter_orphan_locks(&java_manifests, &java_locks);
        java_manifests.extend(orphans);
        java_manifests.sort();
        java_manifests.dedup();
        out.insert("java".to_string(), java_manifests);
    }
    #[cfg(feature = "dotnet")]
    {
        let orphans =
            vlz_dotnet::filter_orphan_locks(&dotnet_manifests, &dotnet_locks);
        dotnet_manifests.extend(orphans);
        dotnet_manifests.sort();
        dotnet_manifests.dedup();
        out.insert("dotnet".to_string(), dotnet_manifests);
    }
    #[cfg(feature = "dart")]
    {
        let orphans =
            vlz_dart::filter_orphan_locks(&dart_manifests, &dart_locks);
        dart_manifests.extend(orphans);
        dart_manifests.sort();
        dart_manifests.dedup();
        out.insert("dart".to_string(), dart_manifests);
    }
    for manifests in out.values_mut() {
        manifests.sort();
    }
    #[cfg(feature = "python")]
    let orphan_multi_lock_warnings =
        vlz_python::orphan_multi_lock_warning_dirs(
            out.get("python").map_or(&[][..], |v| v.as_slice()),
            &python_locks,
        );
    #[cfg(not(feature = "python"))]
    let orphan_multi_lock_warnings = Vec::new();
    Ok((out, orphan_multi_lock_warnings))
}

/// Output of manifest discovery, parse, and resolve for a scan root.
#[derive(Debug)]
pub struct ResolvePackagesOutput {
    pub root_path: PathBuf,
    pub exclude_dirs: HashSet<String>,
    pub packages_with_manifests: Vec<(Package, PathBuf, String)>,
    pub pkg_declarations:
        HashMap<Package, Vec<vlz_db::PackageDeclarationLocation>>,
    pub pkg_contexts: HashMap<Package, PackageContext>,
    pub packages_to_check: Vec<Package>,
    pub manifest_coverage: Vec<ManifestCoverageEntry>,
    pub skip_cve_phase: bool,
    pub package_manager_missing: bool,
    /// Merged lock graph across resolved manifests (W6-1).
    pub resolved_graph: vlz_manifest_parser::ResolvedGraph,
}

/// Whether cross-language resolution may run concurrently.
fn parallel_languages_enabled(effective: &EffectiveConfig, n: usize) -> bool {
    !effective.fail_fast && !effective.benchmark && n > 1
}

/// FR-024: language and manifest count when a required package manager is missing.
struct MissingPackageManager {
    language: String,
    hint: &'static str,
    manifest_count: usize,
}

fn format_missing_package_manager_message(
    missing: &MissingPackageManager,
) -> String {
    format!(
        "Required package manager not found on PATH for {} ({} manifest(s) requiring it). {}",
        missing.language, missing.manifest_count, missing.hint
    )
}

fn package_manager_missing_output(
    root_path: PathBuf,
    missing: &MissingPackageManager,
) -> ResolvePackagesOutput {
    eprintln!("{}", format_missing_package_manager_message(missing));
    ResolvePackagesOutput {
        root_path,
        exclude_dirs: HashSet::new(),
        packages_with_manifests: Vec::new(),
        pkg_declarations: HashMap::new(),
        pkg_contexts: HashMap::new(),
        packages_to_check: Vec::new(),
        manifest_coverage: Vec::new(),
        skip_cve_phase: false,
        package_manager_missing: true,
        resolved_graph: vlz_manifest_parser::ResolvedGraph::default(),
    }
}

/// Per-language discovery + resolve result before ordered aggregation.
struct LanguagePhaseResult {
    outcomes: Vec<ManifestTaskOutcome>,
    deferred_messages: Vec<String>,
    missing_package_manager: Option<MissingPackageManager>,
}

/// Parse and resolve manifests for one language under a shared resolution semaphore.
async fn resolve_language_manifests(
    language: String,
    manifests: Vec<PathBuf>,
    parser: &dyn Parser,
    resolver: &dyn Resolver,
    resolve_ctx: &ResolveContext,
    resolution_semaphore: Arc<Semaphore>,
) -> Vec<ManifestTaskOutcome> {
    let tasks: Vec<_> = manifests
        .into_iter()
        .map(|mf| {
            let language = language.clone();
            let ctx = resolve_ctx.clone();
            let resolution_sem = resolution_semaphore.clone();
            async move {
                match parser.parse(&mf).await {
                    Ok(graph) => {
                        let _permit = resolution_sem.acquire().await;
                        match resolver.resolve(&graph, &ctx).await {
                            Ok(resolved) => {
                                let resolved = with_resolved_graph(
                                    resolved,
                                    &graph,
                                    Vec::new(),
                                    Vec::new(),
                                );
                                ManifestTaskOutcome::Success {
                                    resolved: Box::new(resolved),
                                    manifest_path: mf,
                                    language,
                                }
                            }
                            Err(error) => ManifestTaskOutcome::ResolveFailed {
                                manifest_path: mf,
                                language,
                                error,
                            },
                        }
                    }
                    Err(error) => ManifestTaskOutcome::ParseFailed {
                        manifest_path: mf,
                        language,
                        error,
                    },
                }
            }
        })
        .collect();
    let mut outcomes = futures::future::join_all(tasks).await;
    outcomes.sort_by(|a, b| a.manifest_path().cmp(b.manifest_path()));
    outcomes
}

async fn discover_manifests_for_language(
    language: &str,
    root_path: &Path,
    finder: &dyn ManifestFinder,
    effective: &EffectiveConfig,
    precomputed: Option<Vec<PathBuf>>,
    scan_exclude_dirs: &HashSet<String>,
) -> Result<(Vec<PathBuf>, Vec<String>)> {
    let mut deferred_messages = Vec::new();
    let used_finder_discovery = precomputed.is_none();
    let mut manifests = if let Some(paths) = precomputed {
        paths
    } else if language == "python" {
        #[cfg(feature = "python")]
        {
            if effective.language_regexes.is_empty() {
                vlz_python::PythonManifestFinder::new()
                    .with_lock_file_allowlist(
                        effective.python_lock_files.clone(),
                    )
                    .find(root_path)
                    .await
                    .context("Failed during manifest discovery")?
            } else {
                finder
                    .find(root_path)
                    .await
                    .context("Failed during manifest discovery")?
            }
        }
        #[cfg(not(feature = "python"))]
        Vec::new()
    } else {
        finder
            .find(root_path)
            .await
            .context("Failed during manifest discovery")?
    };
    manifests =
        filter_manifests_in_excluded_dirs(manifests, scan_exclude_dirs);
    manifests.sort();
    #[cfg(feature = "python")]
    if language == "python" && used_finder_discovery {
        let lock_paths: Vec<PathBuf> = manifests
            .iter()
            .filter(|p| vlz_python::manifest_is_lock_file(p))
            .cloned()
            .collect();
        let manifest_paths: Vec<PathBuf> = manifests
            .iter()
            .filter(|p| !vlz_python::manifest_is_lock_file(p))
            .cloned()
            .collect();
        for (dir, lock_names) in vlz_python::orphan_multi_lock_warning_dirs(
            &manifest_paths,
            &lock_paths,
        ) {
            deferred_messages.push(
                vlz_manifest_parser::format_multi_lock_warning(
                    &dir.display().to_string(),
                    &lock_names,
                ),
            );
        }
    }
    #[cfg(not(feature = "python"))]
    let _ = used_finder_discovery;
    Ok((manifests, deferred_messages))
}

struct LanguagePhaseArgs<'a> {
    language: String,
    precomputed: Option<Vec<PathBuf>>,
    root_path: &'a Path,
    finder: &'a dyn ManifestFinder,
    parser: &'a dyn Parser,
    resolver: &'a dyn Resolver,
    effective: &'a EffectiveConfig,
    resolve_ctx: &'a ResolveContext,
    resolution_semaphore: Arc<Semaphore>,
    scan_exclude_dirs: &'a HashSet<String>,
}

async fn run_language_phase(
    args: LanguagePhaseArgs<'_>,
) -> Result<LanguagePhaseResult> {
    let LanguagePhaseArgs {
        language,
        precomputed,
        root_path,
        finder,
        parser,
        resolver,
        effective,
        resolve_ctx,
        resolution_semaphore,
        scan_exclude_dirs,
    } = args;
    let language_discovery_started_at = Instant::now();
    let (manifests, deferred_messages) = discover_manifests_for_language(
        &language,
        root_path,
        finder,
        effective,
        precomputed,
        scan_exclude_dirs,
    )
    .await?;
    let discovery_ms = language_discovery_started_at.elapsed().as_millis();
    info!(
        "Found {} manifest(s) for {} in {} ms",
        manifests.len(),
        language,
        discovery_ms
    );
    let manifest_count = manifests.len();
    if manifest_count == 0 {
        return Ok(LanguagePhaseResult {
            outcomes: Vec::new(),
            deferred_messages,
            missing_package_manager: None,
        });
    }
    // Log "Resolving N ... manifest(s)" using the count of actual manifests,
    // excluding lock files from the progress signal. Lock files can still be
    // included in `manifests` for dependency resolution (e.g. lock-only
    // projects), but they should not affect the user-facing progress count.
    let resolving_manifest_count = {
        #[cfg(feature = "rust")]
        {
            if language == "rust" {
                manifests
                    .iter()
                    .filter(|p| {
                        p.file_name().is_some_and(|name| {
                            name == std::ffi::OsStr::new(
                                vlz_rust::RUST_MANIFEST_NAME,
                            )
                        })
                    })
                    .count()
            } else {
                manifest_count
            }
        }
        #[cfg(not(feature = "rust"))]
        {
            manifest_count
        }
    };
    if resolving_manifest_count > 1 {
        info!(
            "Resolving {resolving_manifest_count} {language} manifest(s)..."
        );
    }
    let missing_package_manager = if effective.package_manager_required
        && !resolve_ctx.skip_pip_resolution
    {
        let pm_dependent: Vec<&PathBuf> = manifests
            .iter()
            .filter(|mf| {
                resolver.manifest_needs_package_manager(mf, resolve_ctx)
            })
            .collect();
        let missing_pm_manifests: Vec<&PathBuf> = pm_dependent
            .iter()
            .copied()
            .filter(|mf| !resolver.package_manager_available_for_manifest(mf))
            .collect();
        missing_pm_manifests
            .first()
            .map(|first| MissingPackageManager {
                language: language.clone(),
                hint: resolver.package_manager_hint_for_manifest(first),
                manifest_count: missing_pm_manifests.len(),
            })
    } else {
        None
    };
    let outcomes = if missing_package_manager.is_some() {
        Vec::new()
    } else {
        resolve_language_manifests(
            language,
            manifests,
            parser,
            resolver,
            resolve_ctx,
            resolution_semaphore,
        )
        .await
    };
    Ok(LanguagePhaseResult {
        outcomes,
        deferred_messages,
        missing_package_manager,
    })
}

#[allow(clippy::too_many_arguments)]
fn finish_resolve_output(
    root_path: PathBuf,
    exclude_dirs: HashSet<String>,
    packages_with_manifests: Vec<(Package, PathBuf, String)>,
    pkg_declarations: HashMap<
        Package,
        Vec<vlz_db::PackageDeclarationLocation>,
    >,
    manifest_coverage: Vec<ManifestCoverageEntry>,
    skip_cve_phase: bool,
    resolved_graph: vlz_manifest_parser::ResolvedGraph,
    discovery_started_at: Instant,
) -> ResolvePackagesOutput {
    info!(
        "Manifest discovery finished in {} ms",
        discovery_started_at.elapsed().as_millis()
    );
    info!(
        "Discovered {} package entries",
        packages_with_manifests.len()
    );

    let mut pkg_contexts: HashMap<Package, PackageContext> = HashMap::new();
    for (pkg, path, language) in &packages_with_manifests {
        let entry = pkg_contexts.entry(pkg.clone()).or_default();
        entry.languages.insert(language.clone());
        entry.manifest_paths.push(path.clone());
    }
    let all_packages: Vec<Package> = packages_with_manifests
        .iter()
        .map(|(p, _, _)| p.clone())
        .collect();
    let packages_to_check = deduplicate_packages(&all_packages);
    info!(
        "Checking {} unique packages for CVEs",
        packages_to_check.len()
    );

    ResolvePackagesOutput {
        root_path,
        exclude_dirs,
        packages_with_manifests,
        pkg_declarations,
        pkg_contexts,
        packages_to_check,
        manifest_coverage,
        skip_cve_phase,
        package_manager_missing: false,
        resolved_graph,
    }
}

/// Mutable aggregation state for folding per-language outcomes.
struct OutcomeSink<'a> {
    effective: &'a EffectiveConfig,
    packages_with_manifests: &'a mut Vec<(Package, PathBuf, String)>,
    pkg_declarations:
        &'a mut HashMap<Package, Vec<vlz_db::PackageDeclarationLocation>>,
    multi_lock_warned: &'a mut HashSet<PathBuf>,
    manifest_coverage: &'a mut Vec<ManifestCoverageEntry>,
    resolved_graph: &'a mut vlz_manifest_parser::ResolvedGraph,
    graph_warned: &'a mut HashSet<String>,
}

/// Fold outcomes into coverage / packages; returns true if fail_fast tripped.
fn apply_language_outcomes(
    outcomes: Vec<ManifestTaskOutcome>,
    sink: &mut OutcomeSink<'_>,
) -> bool {
    let mut fail_fast_tripped = false;
    for outcome in outcomes {
        match outcome {
            ManifestTaskOutcome::Success {
                resolved,
                manifest_path,
                language,
            } => {
                let resolved = *resolved;
                sink.manifest_coverage.push(
                    crate::scan::coverage_entry_success(
                        manifest_path.clone(),
                        language.clone(),
                        &resolved,
                    ),
                );
                if resolved.resolved_lock_paths.len() > 1
                    && let Some(dir) = manifest_path.parent()
                    && sink.multi_lock_warned.insert(dir.to_path_buf())
                {
                    let lock_names: Vec<String> = resolved
                        .resolved_lock_paths
                        .iter()
                        .filter_map(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .map(str::to_string)
                        })
                        .collect();
                    eprintln!(
                        "{}",
                        vlz_manifest_parser::format_multi_lock_warning(
                            &dir.display().to_string(),
                            &lock_names,
                        )
                    );
                }
                vlz_manifest_parser::merge_declaration_maps(
                    sink.pkg_declarations,
                    resolved.package_declarations,
                );
                for warning in &resolved.graph.warnings {
                    if sink.graph_warned.insert(warning.clone()) {
                        eprintln!("vlz warning: {warning}");
                    }
                }
                sink.resolved_graph.merge_from(&resolved.graph);
                for pkg in resolved.packages {
                    if let Some(sources) =
                        resolved.package_source_paths.get(&pkg)
                    {
                        for path in sources {
                            sink.packages_with_manifests.push((
                                pkg.clone(),
                                path.clone(),
                                language.clone(),
                            ));
                        }
                    } else {
                        sink.packages_with_manifests.push((
                            pkg,
                            manifest_path.clone(),
                            language.clone(),
                        ));
                    }
                }
            }
            ManifestTaskOutcome::ParseFailed {
                manifest_path,
                language,
                error,
            } => {
                sink.manifest_coverage.push(
                    crate::scan::coverage_entry_parse_failure(
                        manifest_path.clone(),
                        language,
                        &error,
                    ),
                );
                if sink.effective.fail_fast {
                    fail_fast_tripped = true;
                    break;
                }
            }
            ManifestTaskOutcome::ResolveFailed {
                manifest_path,
                language,
                error,
            } => {
                sink.manifest_coverage.push(
                    crate::scan::coverage_entry_resolution_failure(
                        manifest_path.clone(),
                        language,
                        &error,
                    ),
                );
                if sink.effective.fail_fast {
                    fail_fast_tripped = true;
                    break;
                }
            }
        }
    }
    fail_fast_tripped
}

/// Normalize a scan root to an absolute, preferably canonical, path.
///
/// Relative CLI roots (e.g. `vlz fix bpf-example` from a parent directory)
/// must not flow into discovery as-is: `read_dir` would emit paths like
/// `bpf-example/Cargo.lock`, and remediator `scan_root.join(decl)` would
/// double-join. Absolute/canonical roots keep declaration paths absolute so
/// remediator confinement (`resolve_lock_workdir_under_root`) works from any
/// process CWD. Does not resolve declaration paths against process CWD.
fn normalize_scan_root(root_path: PathBuf) -> Result<PathBuf> {
    if let Ok(canonical) = std::fs::canonicalize(&root_path) {
        return Ok(canonical);
    }
    let absolute = if root_path.is_absolute() {
        root_path
    } else {
        std::env::current_dir()
            .context("Unable to obtain current directory")?
            .join(root_path)
    };
    std::fs::canonicalize(&absolute).with_context(|| {
        format!(
            "Scan root does not exist or is inaccessible: {}",
            absolute.display()
        )
    })
}

/// Discover manifests under `root`, parse, and resolve dependencies.
pub async fn resolve_packages_for_path(
    root: Option<String>,
    effective: &EffectiveConfig,
) -> Result<ResolvePackagesOutput> {
    let root_path = match root {
        Some(p) => PathBuf::from(p),
        None => std::env::current_dir()
            .context("Unable to obtain current directory")?,
    };
    let root_path = normalize_scan_root(root_path)?;
    info!("Scanning root: {}", root_path.display());

    let mut finders = Vec::new();
    let mut parsers = Vec::new();
    let mut resolvers = Vec::new();
    let mut swapped_registries = false;

    if effective.language_regexes.is_empty() {
        swapped_registries = true;
        std::mem::swap(
            &mut *crate::registry::finders().lock().unwrap(),
            &mut finders,
        );
        std::mem::swap(
            &mut *crate::registry::parsers().lock().unwrap(),
            &mut parsers,
        );
        std::mem::swap(
            &mut *crate::registry::resolvers().lock().unwrap(),
            &mut resolvers,
        );
    } else {
        let patterns: Vec<String> = effective
            .language_regexes
            .iter()
            .map(|(_, r)| r.clone())
            .collect();
        let first_lang =
            effective.language_regexes.first().map(|(l, _)| l.as_str());
        #[cfg(feature = "python")]
        if first_lang != Some("rust")
            && first_lang != Some("go")
            && first_lang != Some("javascript")
            && first_lang != Some("java")
            && first_lang != Some("ruby")
            && first_lang != Some("php")
            && first_lang != Some("dotnet")
            && first_lang != Some("dart")
            && first_lang != Some("sbom")
        {
            match vlz_python::PythonManifestFinder::with_patterns(
                patterns.clone(),
            ) {
                Ok(f) => finders.push(Box::new(f.with_lock_file_allowlist(
                    effective.python_lock_files.clone(),
                ))),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "rust")]
        if first_lang == Some("rust")
            || (finders.is_empty()
                && first_lang != Some("go")
                && first_lang != Some("javascript")
                && first_lang != Some("java")
                && first_lang != Some("ruby")
                && first_lang != Some("php")
                && first_lang != Some("dotnet")
                && first_lang != Some("dart")
                && first_lang != Some("sbom"))
        {
            match vlz_rust::RustManifestFinder::with_patterns(patterns.clone())
            {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "go")]
        if first_lang == Some("go")
            || (finders.is_empty()
                && first_lang != Some("javascript")
                && first_lang != Some("java")
                && first_lang != Some("ruby")
                && first_lang != Some("php")
                && first_lang != Some("dotnet")
                && first_lang != Some("dart")
                && first_lang != Some("sbom"))
        {
            match vlz_go::GoManifestFinder::with_patterns(patterns.clone()) {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "javascript")]
        if first_lang == Some("javascript")
            || (finders.is_empty()
                && first_lang != Some("java")
                && first_lang != Some("ruby")
                && first_lang != Some("php")
                && first_lang != Some("dotnet")
                && first_lang != Some("dart")
                && first_lang != Some("sbom"))
        {
            match vlz_javascript::JsManifestFinder::with_patterns(
                patterns.clone(),
            ) {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "java")]
        if first_lang == Some("java")
            || (finders.is_empty()
                && first_lang != Some("ruby")
                && first_lang != Some("php")
                && first_lang != Some("dotnet")
                && first_lang != Some("dart")
                && first_lang != Some("sbom"))
        {
            match vlz_java::JavaManifestFinder::with_patterns(patterns.clone())
            {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "ruby")]
        if first_lang == Some("ruby")
            || (finders.is_empty()
                && first_lang != Some("php")
                && first_lang != Some("dotnet")
                && first_lang != Some("dart")
                && first_lang != Some("sbom"))
        {
            match vlz_ruby::RubyManifestFinder::with_patterns(patterns.clone())
            {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "php")]
        if first_lang == Some("php")
            || (finders.is_empty()
                && first_lang != Some("dotnet")
                && first_lang != Some("dart")
                && first_lang != Some("sbom"))
        {
            match vlz_php::PhpManifestFinder::with_patterns(patterns.clone()) {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "dotnet")]
        if first_lang == Some("dotnet")
            || (finders.is_empty()
                && first_lang != Some("dart")
                && first_lang != Some("sbom"))
        {
            match vlz_dotnet::DotnetManifestFinder::with_patterns(
                patterns.clone(),
            ) {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "dart")]
        if first_lang == Some("dart")
            || (finders.is_empty() && first_lang != Some("sbom"))
        {
            match vlz_dart::DartManifestFinder::with_patterns(patterns.clone())
            {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(feature = "sbom")]
        if first_lang == Some("sbom") || finders.is_empty() {
            match vlz_sbom::SbomManifestFinder::with_patterns(patterns) {
                Ok(f) => finders.push(Box::new(f)),
                Err(e) => {
                    error!("Invalid language regex in config: {}", e);
                    return Err(anyhow!(
                        "Invalid language regex in config: {}",
                        e
                    ));
                }
            }
        }
        #[cfg(not(any(
            feature = "python",
            feature = "rust",
            feature = "go",
            feature = "javascript",
            feature = "java",
            feature = "ruby",
            feature = "php",
            feature = "dotnet",
            feature = "dart",
            feature = "sbom"
        )))]
        {
            error!(
                "Custom language regexes require a language plugin (e.g. python, rust, go, javascript, java, ruby, php, dotnet, dart, or sbom feature)"
            );
            return Err(anyhow!(
                "Custom language regexes require a language plugin"
            ));
        }
        let mut p = crate::registry::parsers().lock().unwrap();
        let mut r = crate::registry::resolvers().lock().unwrap();
        let langs: Vec<String> = finders
            .iter()
            .map(|f| f.language_name().to_string())
            .collect();
        let (matched_parsers, matched_resolvers) =
            take_matching_language_plugins(&langs, &mut p, &mut r);
        parsers = matched_parsers;
        resolvers = matched_resolvers;
    }

    let result = resolve_packages_with_plugins(
        root_path, effective, &finders, &parsers, &resolvers,
    )
    .await;

    if swapped_registries {
        std::mem::swap(
            &mut *crate::registry::finders().lock().unwrap(),
            &mut finders,
        );
        std::mem::swap(
            &mut *crate::registry::parsers().lock().unwrap(),
            &mut parsers,
        );
        std::mem::swap(
            &mut *crate::registry::resolvers().lock().unwrap(),
            &mut resolvers,
        );
    }

    result
}

/// Take parser/resolver plugins that match finder language names (FR-006).
/// Avoids pairing a language-specific finder with the wrong plugin via
/// positional `remove(0)`.
type LanguageParsers = Vec<Box<dyn Parser>>;
type LanguageResolvers = Vec<Box<dyn Resolver>>;

pub(crate) fn take_matching_language_plugins(
    languages: &[String],
    parsers: &mut LanguageParsers,
    resolvers: &mut LanguageResolvers,
) -> (LanguageParsers, LanguageResolvers) {
    let mut out_parsers = Vec::new();
    let mut out_resolvers = Vec::new();
    for lang in languages {
        if let Some(i) = parsers
            .iter()
            .position(|p| p.language_name() == lang.as_str())
        {
            out_parsers.push(parsers.remove(i));
        }
        if let Some(i) = resolvers
            .iter()
            .position(|r| r.language_name() == lang.as_str())
        {
            out_resolvers.push(resolvers.remove(i));
        }
    }
    (out_parsers, out_resolvers)
}

type LanguagePluginTripleRef<'a> =
    (&'a dyn ManifestFinder, &'a dyn Parser, &'a dyn Resolver);

/// Pair finder/parser/resolver plugins by `language_name` (not vec index).
fn pair_language_plugins<'a>(
    finders: &'a [Box<dyn ManifestFinder>],
    parsers: &'a [Box<dyn Parser>],
    resolvers: &'a [Box<dyn Resolver>],
) -> Vec<LanguagePluginTripleRef<'a>> {
    let mut out = Vec::new();
    for finder in finders {
        let language = finder.language_name();
        let Some(parser) = parsers
            .iter()
            .find(|parser| parser.language_name() == language)
        else {
            warn!(
                "Skipping language {language}: no Parser plug-in registered"
            );
            continue;
        };
        let Some(resolver) = resolvers
            .iter()
            .find(|resolver| resolver.language_name() == language)
        else {
            warn!(
                "Skipping language {language}: no Resolver plug-in registered"
            );
            continue;
        };
        out.push((finder.as_ref(), parser.as_ref(), resolver.as_ref()));
    }
    out
}

/// Plugin-injectable resolve path (used by production and concurrency tests).
pub(crate) async fn resolve_packages_with_plugins(
    root_path: PathBuf,
    effective: &EffectiveConfig,
    finders: &[Box<dyn ManifestFinder>],
    parsers: &[Box<dyn Parser>],
    resolvers: &[Box<dyn Resolver>],
) -> Result<ResolvePackagesOutput> {
    let paired = pair_language_plugins(finders, parsers, resolvers);
    let n = paired.len();
    if n == 0 {
        error!("No ManifestFinder, Parser, or Resolver plug-in registered");
        return Err(anyhow!(
            "No ManifestFinder, Parser, or Resolver plug-in registered"
        ));
    }

    let effective_resolution_parallel = if effective.benchmark {
        1
    } else {
        effective.parallel_resolutions.max(1)
    };

    let discovery_started_at = Instant::now();
    let exclude_dirs =
        normalized_exclude_dir_names(&effective.scan_exclude_dirs);
    let mut packages_with_manifests: Vec<(Package, PathBuf, String)> =
        Vec::new();
    let mut pkg_declarations: HashMap<
        Package,
        Vec<vlz_db::PackageDeclarationLocation>,
    > = HashMap::new();
    let mut multi_lock_warned: HashSet<PathBuf> = HashSet::new();
    let mut manifest_coverage: Vec<ManifestCoverageEntry> = Vec::new();
    let mut resolved_graph = vlz_manifest_parser::ResolvedGraph::default();
    let mut graph_warned: HashSet<String> = HashSet::new();
    let mut skip_cve_phase = false;
    let resolve_ctx = ResolveContext {
        keep_ephemeral_venv: effective.keep_ephemeral_venv,
        skip_pip_resolution: effective.offline || effective.benchmark,
        benchmark_mode: effective.benchmark,
        allow_dependency_code_execution: effective
            .allow_dependency_code_execution,
        allow_direct_only_fallback: effective.allow_direct_only_fallback,
        python_lock_files: effective.python_lock_files.clone(),
        scan_root: Some(root_path.clone()),
    };
    let can_use_shared_discovery = effective.language_regexes.is_empty()
        && paired.iter().all(|(finder, _, _)| {
            matches!(
                finder.language_name(),
                "python"
                    | "rust"
                    | "go"
                    | "javascript"
                    | "java"
                    | "ruby"
                    | "php"
                    | "dotnet"
                    | "dart"
                    | "sbom"
            )
        });

    let (mut manifests_by_language, orphan_multi_lock_warnings) =
        if can_use_shared_discovery {
            discover_manifests_one_pass(
                &root_path,
                &exclude_dirs,
                #[cfg(feature = "python")]
                &effective.python_lock_files,
            )
            .context("Failed during manifest discovery")?
        } else {
            (HashMap::new(), Vec::new())
        };

    #[cfg(feature = "sbom")]
    {
        if !effective.from_sbom.is_empty() {
            let entry =
                manifests_by_language.entry("sbom".to_string()).or_default();
            for path in &effective.from_sbom {
                let abs = if path.is_absolute() {
                    path.clone()
                } else {
                    root_path.join(path)
                };
                entry.push(abs);
            }
            entry.sort();
            entry.dedup();
        }
    }

    for (dir, lock_names) in &orphan_multi_lock_warnings {
        eprintln!(
            "{}",
            vlz_manifest_parser::format_multi_lock_warning(
                &dir.display().to_string(),
                lock_names,
            )
        );
    }

    let resolution_semaphore =
        Arc::new(Semaphore::new(effective_resolution_parallel));
    let parallel_languages = parallel_languages_enabled(effective, n);

    struct LanguageJob<'a> {
        language: String,
        precomputed: Option<Vec<PathBuf>>,
        finder: &'a dyn ManifestFinder,
        parser: &'a dyn Parser,
        resolver: &'a dyn Resolver,
    }

    let mut jobs: Vec<LanguageJob<'_>> = Vec::with_capacity(n);
    for (finder, parser, resolver) in paired {
        let language = finder.language_name().to_string();
        let precomputed = if can_use_shared_discovery {
            Some(manifests_by_language.remove(&language).unwrap_or_default())
        } else {
            None
        };
        jobs.push(LanguageJob {
            language,
            precomputed,
            finder,
            parser,
            resolver,
        });
    }

    {
        let mut sink = OutcomeSink {
            effective,
            packages_with_manifests: &mut packages_with_manifests,
            pkg_declarations: &mut pkg_declarations,
            multi_lock_warned: &mut multi_lock_warned,
            manifest_coverage: &mut manifest_coverage,
            resolved_graph: &mut resolved_graph,
            graph_warned: &mut graph_warned,
        };

        if parallel_languages {
            let root_for_tasks = root_path.clone();
            let cfg = effective.clone();
            let ctx = resolve_ctx.clone();
            let exclude_dirs_for_tasks = exclude_dirs.clone();
            let tasks: Vec<_> = jobs
                .into_iter()
                .map(|job| {
                    let sem = resolution_semaphore.clone();
                    let root = root_for_tasks.clone();
                    let cfg = cfg.clone();
                    let ctx = ctx.clone();
                    let exclude = exclude_dirs_for_tasks.clone();
                    async move {
                        run_language_phase(LanguagePhaseArgs {
                            language: job.language,
                            precomputed: job.precomputed,
                            root_path: root.as_path(),
                            finder: job.finder,
                            parser: job.parser,
                            resolver: job.resolver,
                            effective: &cfg,
                            resolve_ctx: &ctx,
                            resolution_semaphore: sem,
                            scan_exclude_dirs: &exclude,
                        })
                        .await
                    }
                })
                .collect();
            let joined = futures::future::join_all(tasks).await;
            for item in joined {
                let phase = item?;
                for msg in &phase.deferred_messages {
                    eprintln!("{msg}");
                }
                if let Some(missing) = phase.missing_package_manager {
                    return Ok(package_manager_missing_output(
                        root_path, &missing,
                    ));
                }
                let _ = apply_language_outcomes(phase.outcomes, &mut sink);
            }
        } else {
            for job in jobs {
                if skip_cve_phase {
                    break;
                }
                let phase = run_language_phase(LanguagePhaseArgs {
                    language: job.language,
                    precomputed: job.precomputed,
                    root_path: root_path.as_path(),
                    finder: job.finder,
                    parser: job.parser,
                    resolver: job.resolver,
                    effective,
                    resolve_ctx: &resolve_ctx,
                    resolution_semaphore: resolution_semaphore.clone(),
                    scan_exclude_dirs: &exclude_dirs,
                })
                .await?;
                for msg in &phase.deferred_messages {
                    eprintln!("{msg}");
                }
                if let Some(missing) = phase.missing_package_manager {
                    return Ok(package_manager_missing_output(
                        root_path, &missing,
                    ));
                }
                if apply_language_outcomes(phase.outcomes, &mut sink) {
                    skip_cve_phase = true;
                }
            }
        }
    }

    Ok(finish_resolve_output(
        root_path,
        exclude_dirs,
        packages_with_manifests,
        pkg_declarations,
        manifest_coverage,
        skip_cve_phase,
        resolved_graph,
        discovery_started_at,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use vlz_manifest_finder::FinderError;
    use vlz_manifest_parser::{
        DependencyGraph, ParserError, ResolveResult, ResolverError,
    };

    #[test]
    fn normalize_scan_root_absolutizes_relative_path() {
        let parent = tempfile::tempdir().unwrap();
        let name = "proj";
        let proj = parent.path().join(name);
        std::fs::create_dir_all(&proj).unwrap();
        let expected = proj.canonicalize().unwrap();

        let orig = std::env::current_dir().unwrap();
        std::env::set_current_dir(parent.path()).unwrap();
        let got = normalize_scan_root(PathBuf::from(name)).unwrap();
        let _ = std::env::set_current_dir(&orig);

        assert_eq!(got, expected);
        assert!(got.is_absolute());
    }

    #[test]
    fn normalize_scan_root_canonicalizes_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        let abs = dir.path().to_path_buf();
        let expected = abs.canonicalize().unwrap();
        let got = normalize_scan_root(abs).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn normalize_scan_root_errors_when_missing() {
        let err = normalize_scan_root(PathBuf::from(
            "/tmp/vlz-scan-root-does-not-exist-xyz",
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("does not exist")
                || err.to_string().contains("inaccessible")
                || err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn filter_manifests_in_excluded_dirs_drops_paths_under_node_modules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let excluded = root.join("node_modules").join("bom.json");
        let kept = root.join("bom.json");
        std::fs::create_dir_all(excluded.parent().unwrap()).unwrap();
        std::fs::write(&excluded, "{}").unwrap();
        std::fs::write(&kept, "{}").unwrap();
        let mut exclude = HashSet::new();
        exclude.insert("node_modules".to_string());
        let filtered = filter_manifests_in_excluded_dirs(
            vec![excluded.clone(), kept.clone()],
            &exclude,
        );
        assert_eq!(filtered, vec![kept]);
    }

    #[test]
    fn normalized_exclude_dir_names_trims_and_deduplicates() {
        let input = vec![
            ".git".to_string(),
            " target ".to_string(),
            "".to_string(),
            ".git".to_string(),
        ];
        let got = normalized_exclude_dir_names(&input);
        assert!(got.contains(".git"));
        assert!(got.contains("target"));
        assert_eq!(got.len(), 2);
    }

    #[test]
    fn parallel_languages_enabled_gates() {
        let mut cfg = EffectiveConfig {
            parallel_resolutions: 4,
            ..Default::default()
        };
        assert!(parallel_languages_enabled(&cfg, 2));
        assert!(!parallel_languages_enabled(&cfg, 1));
        cfg.fail_fast = true;
        assert!(!parallel_languages_enabled(&cfg, 2));
        cfg.fail_fast = false;
        cfg.benchmark = true;
        assert!(!parallel_languages_enabled(&cfg, 2));
    }

    #[cfg(feature = "python")]
    #[test]
    fn discover_manifests_one_pass_skips_venv_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let venv_setup = root
            .join(".venv")
            .join("lib")
            .join("python3.13")
            .join("site-packages")
            .join("pkg")
            .join("setup.py");
        std::fs::create_dir_all(venv_setup.parent().unwrap()).unwrap();
        std::fs::write(&venv_setup, "from setuptools import setup\n").unwrap();
        std::fs::write(root.join("requirements.txt"), "y==2.0\n").unwrap();
        let excludes = crate::config::DEFAULT_SCAN_EXCLUDE_DIRS
            .iter()
            .map(|s| (*s).to_string())
            .collect::<HashSet<_>>();
        let got = discover_manifests_one_pass(root, &excludes, &[]).unwrap();
        let manifests = got.0.get("python").cloned().unwrap_or_default();
        assert_eq!(manifests, vec![root.join("requirements.txt")]);
    }

    #[cfg(feature = "python")]
    #[test]
    fn discover_manifests_one_pass_skips_excluded_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git").join("requirements.txt"), "x==1.0\n")
            .unwrap();
        std::fs::write(root.join("requirements.txt"), "y==2.0\n").unwrap();
        let mut excludes = HashSet::new();
        excludes.insert(".git".to_string());
        let got = discover_manifests_one_pass(root, &excludes, &[]).unwrap();
        let manifests = got.0.get("python").cloned().unwrap_or_default();
        assert_eq!(manifests, vec![root.join("requirements.txt")]);
    }

    #[cfg(feature = "python")]
    #[test]
    fn discover_manifests_one_pass_finds_orphan_pylock() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pylock = root.join("pylock.toml");
        std::fs::write(
            &pylock,
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n[[packages]]\nname = \"a\"\nversion = \"1.0\"\n",
        )
        .unwrap();
        let got = discover_manifests_one_pass(root, &Default::default(), &[])
            .unwrap();
        let manifests = got.0.get("python").cloned().unwrap_or_default();
        assert_eq!(manifests, vec![pylock]);
    }

    #[cfg(feature = "dotnet")]
    #[test]
    fn discover_manifests_one_pass_finds_orphan_packages_lock() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let lock = root.join("packages.lock.json");
        std::fs::write(
            &lock,
            r#"{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "resolved": "13.0.3"
      }
    }
  }
}"#,
        )
        .unwrap();
        #[cfg(feature = "python")]
        let got = discover_manifests_one_pass(root, &Default::default(), &[])
            .unwrap();
        #[cfg(not(feature = "python"))]
        let got =
            discover_manifests_one_pass(root, &Default::default()).unwrap();
        let manifests = got.0.get("dotnet").cloned().unwrap_or_default();
        assert_eq!(manifests, vec![lock]);
    }

    #[cfg(feature = "dart")]
    #[test]
    fn discover_manifests_one_pass_finds_dart_manifest_and_orphan_lock() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app = root.join("app");
        let vendor = root.join("vendor");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&vendor).unwrap();
        std::fs::write(app.join("pubspec.yaml"), "name: app\n").unwrap();
        std::fs::write(app.join("pubspec.lock"), "packages: {}\n").unwrap();
        std::fs::write(vendor.join("pubspec.lock"), "packages: {}\n").unwrap();
        #[cfg(feature = "python")]
        let got = discover_manifests_one_pass(root, &Default::default(), &[])
            .unwrap();
        #[cfg(not(feature = "python"))]
        let got =
            discover_manifests_one_pass(root, &Default::default()).unwrap();
        let manifests = got.0.get("dart").cloned().unwrap_or_default();
        assert_eq!(
            manifests,
            vec![app.join("pubspec.yaml"), vendor.join("pubspec.lock")]
        );
    }

    #[cfg(feature = "python")]
    #[test]
    fn discover_manifests_one_pass_lock_allowlist_filters_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("pylock.toml"),
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n[[packages]]\nname = \"a\"\nversion = \"1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("poetry.lock"),
            "[[package]]\nname = \"b\"\nversion = \"2.0\"\n",
        )
        .unwrap();
        let got = discover_manifests_one_pass(
            root,
            &Default::default(),
            &["poetry.lock".to_string()],
        )
        .unwrap();
        let manifests = got.0.get("python").cloned().unwrap_or_default();
        assert_eq!(manifests, vec![root.join("poetry.lock")]);
    }

    #[cfg(feature = "python")]
    #[test]
    fn discover_manifests_one_pass_lock_allowlist_missing_listed_lock_errors()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("uv.lock"),
            "version = 1\n\n[[package]]\nname = \"pkg\"\nversion = \"1.0\"\n",
        )
        .unwrap();
        let err = discover_manifests_one_pass(
            root,
            &Default::default(),
            &["poetry.lock".to_string()],
        )
        .unwrap_err();
        assert!(err.to_string().contains("poetry.lock"));
    }

    struct FakeFinder {
        language: &'static str,
        manifests: Vec<PathBuf>,
        find_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ManifestFinder for FakeFinder {
        fn language_name(&self) -> &str {
            self.language
        }

        async fn find(
            &self,
            _root: &Path,
        ) -> Result<Vec<PathBuf>, FinderError> {
            self.find_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.manifests.clone())
        }

        fn is_sca_sensitive_basename(&self, _name: &str) -> bool {
            false
        }
    }

    struct FakeParser {
        language: &'static str,
    }

    #[async_trait]
    impl Parser for FakeParser {
        fn language_name(&self) -> &'static str {
            self.language
        }

        async fn parse(
            &self,
            manifest: &Path,
        ) -> Result<DependencyGraph, ParserError> {
            Ok(DependencyGraph {
                packages: vec![Package {
                    name: format!("pkg-{}", manifest.display()),
                    version: "1.0".to_string(),
                    ecosystem: None,
                    ..Default::default()
                }],
                parsed_dependencies: Vec::new(),
                manifest_path: Some(manifest.to_path_buf()),
                ..Default::default()
            })
        }
    }

    struct FakeResolver {
        language: &'static str,
        barrier: Option<Arc<tokio::sync::Barrier>>,
        current: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        resolve_calls: Arc<AtomicUsize>,
        fail: bool,
        hold: Option<Duration>,
        overlap_flag: Option<Arc<AtomicBool>>,
        in_resolve: Option<Arc<AtomicBool>>,
    }

    #[async_trait]
    impl Resolver for FakeResolver {
        async fn resolve(
            &self,
            graph: &DependencyGraph,
            _ctx: &ResolveContext,
        ) -> Result<ResolveResult, ResolverError> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(ResolverError::Resolve("fake fail".to_string()));
            }
            if let Some(in_resolve) = &self.in_resolve {
                if let Some(overlap) = &self.overlap_flag
                    && in_resolve.load(Ordering::SeqCst)
                {
                    overlap.store(true, Ordering::SeqCst);
                }
                in_resolve.store(true, Ordering::SeqCst);
            }
            let cur = self.current.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(cur, Ordering::SeqCst);
            if let Some(barrier) = &self.barrier {
                barrier.wait().await;
            }
            if let Some(hold) = self.hold {
                tokio::time::sleep(hold).await;
            }
            self.current.fetch_sub(1, Ordering::SeqCst);
            if let Some(in_resolve) = &self.in_resolve {
                in_resolve.store(false, Ordering::SeqCst);
            }
            Ok(ResolveResult {
                packages: graph.packages.clone(),
                ..Default::default()
            })
        }

        fn package_manager_available(&self) -> bool {
            true
        }

        fn package_manager_hint(&self) -> &'static str {
            "fake"
        }

        fn language_name(&self) -> &'static str {
            self.language
        }
    }

    fn test_cfg(parallel_resolutions: usize) -> EffectiveConfig {
        EffectiveConfig {
            parallel_resolutions,
            offline: true,
            allow_direct_only_fallback: true,
            ..Default::default()
        }
    }

    #[derive(Clone)]
    struct TwoLangCounters {
        peak: Arc<AtomicUsize>,
        current: Arc<AtomicUsize>,
        a_calls: Arc<AtomicUsize>,
        b_calls: Arc<AtomicUsize>,
        a_find: Arc<AtomicUsize>,
        b_find: Arc<AtomicUsize>,
    }

    impl TwoLangCounters {
        fn new() -> Self {
            Self {
                peak: Arc::new(AtomicUsize::new(0)),
                current: Arc::new(AtomicUsize::new(0)),
                a_calls: Arc::new(AtomicUsize::new(0)),
                b_calls: Arc::new(AtomicUsize::new(0)),
                a_find: Arc::new(AtomicUsize::new(0)),
                b_find: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    #[derive(Default)]
    struct TwoLangOpts {
        barrier: Option<Arc<tokio::sync::Barrier>>,
        a_fail: bool,
        hold_a: Option<Duration>,
        hold_b: Option<Duration>,
        overlap_flag: Option<Arc<AtomicBool>>,
        in_resolve: Option<Arc<AtomicBool>>,
    }

    async fn run_two_langs(
        cfg: &EffectiveConfig,
        counters: &TwoLangCounters,
        opts: TwoLangOpts,
    ) -> ResolvePackagesOutput {
        let dir = tempfile::tempdir().unwrap();
        let a_mf = dir.path().join("a.manifest");
        let b_mf = dir.path().join("b.manifest");
        std::fs::write(&a_mf, "a").unwrap();
        std::fs::write(&b_mf, "b").unwrap();
        let finders: Vec<Box<dyn ManifestFinder>> = vec![
            Box::new(FakeFinder {
                language: "lang_a",
                manifests: vec![a_mf],
                find_calls: counters.a_find.clone(),
            }),
            Box::new(FakeFinder {
                language: "lang_b",
                manifests: vec![b_mf],
                find_calls: counters.b_find.clone(),
            }),
        ];
        let parsers: Vec<Box<dyn Parser>> = vec![
            Box::new(FakeParser { language: "lang_a" }),
            Box::new(FakeParser { language: "lang_b" }),
        ];
        let resolvers: Vec<Box<dyn Resolver>> = vec![
            Box::new(FakeResolver {
                language: "lang_a",
                barrier: opts.barrier.clone(),
                current: counters.current.clone(),
                peak: counters.peak.clone(),
                resolve_calls: counters.a_calls.clone(),
                fail: opts.a_fail,
                hold: opts.hold_a,
                overlap_flag: opts.overlap_flag.clone(),
                in_resolve: opts.in_resolve.clone(),
            }),
            Box::new(FakeResolver {
                language: "lang_b",
                barrier: opts.barrier,
                current: counters.current.clone(),
                peak: counters.peak.clone(),
                resolve_calls: counters.b_calls.clone(),
                fail: false,
                hold: opts.hold_b,
                overlap_flag: opts.overlap_flag,
                in_resolve: opts.in_resolve,
            }),
        ];
        resolve_packages_with_plugins(
            dir.path().to_path_buf(),
            cfg,
            &finders,
            &parsers,
            &resolvers,
        )
        .await
        .expect("resolve")
    }

    #[tokio::test]
    async fn languages_overlap_when_parallel_enabled() {
        let counters = TwoLangCounters::new();
        let cfg = test_cfg(4);
        let out = run_two_langs(
            &cfg,
            &counters,
            TwoLangOpts {
                barrier: Some(Arc::new(tokio::sync::Barrier::new(2))),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(counters.a_calls.load(Ordering::SeqCst), 1);
        assert_eq!(counters.b_calls.load(Ordering::SeqCst), 1);
        assert_eq!(out.manifest_coverage.len(), 2);
    }

    #[tokio::test]
    async fn shared_semaphore_caps_cross_language_concurrency() {
        let counters = TwoLangCounters::new();
        let cfg = test_cfg(1);
        let _out = run_two_langs(
            &cfg,
            &counters,
            TwoLangOpts {
                hold_a: Some(Duration::from_millis(30)),
                hold_b: Some(Duration::from_millis(30)),
                ..Default::default()
            },
        )
        .await;
        assert!(
            counters.peak.load(Ordering::SeqCst) <= 1,
            "peak concurrent resolutions {}",
            counters.peak.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn fail_fast_keeps_later_language_unstarted() {
        let counters = TwoLangCounters::new();
        let mut cfg = test_cfg(4);
        cfg.fail_fast = true;
        let out = run_two_langs(
            &cfg,
            &counters,
            TwoLangOpts {
                a_fail: true,
                ..Default::default()
            },
        )
        .await;
        assert!(out.skip_cve_phase);
        assert_eq!(counters.a_find.load(Ordering::SeqCst), 1);
        assert_eq!(counters.b_find.load(Ordering::SeqCst), 0);
        assert_eq!(counters.b_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn registration_order_preserved_despite_completion_order() {
        let counters = TwoLangCounters::new();
        let cfg = test_cfg(4);
        let out = run_two_langs(
            &cfg,
            &counters,
            TwoLangOpts {
                hold_a: Some(Duration::from_millis(40)),
                hold_b: Some(Duration::from_millis(1)),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(out.manifest_coverage.len(), 2);
        assert_eq!(out.manifest_coverage[0].language, "lang_a");
        assert_eq!(out.manifest_coverage[1].language, "lang_b");
    }

    #[tokio::test]
    async fn benchmark_mode_does_not_overlap_language_resolves() {
        let counters = TwoLangCounters::new();
        let overlap = Arc::new(AtomicBool::new(false));
        let in_resolve = Arc::new(AtomicBool::new(false));
        let mut cfg = test_cfg(4);
        cfg.benchmark = true;
        let _out = run_two_langs(
            &cfg,
            &counters,
            TwoLangOpts {
                hold_a: Some(Duration::from_millis(20)),
                hold_b: Some(Duration::from_millis(20)),
                overlap_flag: Some(overlap.clone()),
                in_resolve: Some(in_resolve),
                ..Default::default()
            },
        )
        .await;
        assert!(
            !overlap.load(Ordering::SeqCst),
            "benchmark mode must not overlap language resolves"
        );
    }

    #[tokio::test]
    async fn resolve_failure_stores_error_causes_for_verbose_stderr() {
        use crate::mocks::CauseChainFailingResolver;
        use crate::scan::manifest_failure_detail_lines;
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("requirements.txt");
        std::fs::write(&manifest, "pkg==1.0\n").unwrap();
        let cfg = EffectiveConfig::default();
        let finders: Vec<Box<dyn ManifestFinder>> =
            vec![Box::new(FakeFinder {
                language: "python",
                manifests: vec![manifest],
                find_calls: Arc::new(AtomicUsize::new(0)),
            })];
        let parsers: Vec<Box<dyn Parser>> =
            vec![Box::new(FakeParser { language: "python" })];
        let resolvers: Vec<Box<dyn Resolver>> =
            vec![Box::new(CauseChainFailingResolver::new())];
        let out = resolve_packages_with_plugins(
            dir.path().to_path_buf(),
            &cfg,
            &finders,
            &parsers,
            &resolvers,
        )
        .await
        .expect("resolve");

        let failed = out
            .manifest_coverage
            .iter()
            .find(|entry| entry.status.is_blocking())
            .expect("blocking manifest failure");
        assert_eq!(failed.error_causes.len(), 1);
        assert!(
            failed.error_causes[0].contains("mock inner resolve cause"),
            "unexpected causes: {:?}",
            failed.error_causes
        );
        let lines = manifest_failure_detail_lines(failed, Some(dir.path()));
        assert!(
            lines.iter().any(|line| {
                line.contains("Caused by:")
                    && line.contains("mock inner resolve cause")
            }),
            "verbose detail lines should include cause chain: {lines:?}"
        );
    }

    #[tokio::test]
    async fn skip_pip_does_not_probe_package_manager_availability() {
        let dir = tempfile::tempdir().unwrap();
        let mf = dir.path().join("requirements.txt");
        std::fs::write(&mf, "pkg==1.0\n").unwrap();
        let probes = Arc::new(AtomicUsize::new(0));
        let mut cfg = test_cfg(1);
        cfg.offline = true;
        cfg.package_manager_required = false;
        let finders: Vec<Box<dyn ManifestFinder>> =
            vec![Box::new(FakeFinder {
                language: "python",
                manifests: vec![mf],
                find_calls: Arc::new(AtomicUsize::new(0)),
            })];
        let parsers: Vec<Box<dyn Parser>> =
            vec![Box::new(FakeParser { language: "python" })];
        let resolvers: Vec<Box<dyn Resolver>> = vec![Box::new(
            crate::mocks::ConfigurablePmResolver::new(
                "python", false, "pip hint",
            )
            .with_pm_probe_calls(probes.clone()),
        )];
        let _out = resolve_packages_with_plugins(
            dir.path().to_path_buf(),
            &cfg,
            &finders,
            &parsers,
            &resolvers,
        )
        .await
        .expect("resolve");
        assert_eq!(
            probes.load(Ordering::SeqCst),
            0,
            "offline/benchmark must not run pm --version per manifest"
        );
    }

    async fn run_pm_required_test(
        mut cfg: EffectiveConfig,
        jobs: Vec<(&'static str, Vec<PathBuf>, bool, bool)>,
    ) -> ResolvePackagesOutput {
        cfg.language_regexes = vec![("custom".to_string(), ".*".to_string())];
        let dir = tempfile::tempdir().unwrap();
        let finders: Vec<Box<dyn ManifestFinder>> = jobs
            .iter()
            .map(|(language, manifests, _, _)| {
                Box::new(FakeFinder {
                    language,
                    manifests: manifests.clone(),
                    find_calls: Arc::new(AtomicUsize::new(0)),
                }) as Box<dyn ManifestFinder>
            })
            .collect();
        let parsers: Vec<Box<dyn Parser>> = jobs
            .iter()
            .map(|(language, _, _, _)| {
                Box::new(FakeParser { language }) as Box<dyn Parser>
            })
            .collect();
        let resolvers: Vec<Box<dyn Resolver>> = jobs
            .into_iter()
            .map(|(language, _, pm_available, needs_pm)| {
                Box::new(
                    crate::mocks::ConfigurablePmResolver::new(
                        language,
                        pm_available,
                        "mock pm hint",
                    )
                    .with_manifest_needs_pm(needs_pm),
                ) as Box<dyn Resolver>
            })
            .collect();
        resolve_packages_with_plugins(
            dir.path().to_path_buf(),
            &cfg,
            &finders,
            &parsers,
            &resolvers,
        )
        .await
        .expect("resolve")
    }

    #[test]
    fn format_missing_package_manager_message_includes_language_and_count() {
        let msg =
            format_missing_package_manager_message(&MissingPackageManager {
                language: "go".to_string(),
                hint: "install go",
                manifest_count: 2,
            });
        assert!(msg.contains("go"));
        assert!(msg.contains("2 manifest(s) requiring it"));
        assert!(msg.contains("install go"));
    }

    #[tokio::test]
    async fn package_manager_required_skips_language_with_no_manifests() {
        let mut cfg = test_cfg(1);
        cfg.offline = false;
        cfg.package_manager_required = true;
        let dir = tempfile::tempdir().unwrap();
        let py_mf = dir.path().join("requirements.txt");
        std::fs::write(&py_mf, "pkg==1.0\n").unwrap();
        let out = run_pm_required_test(
            cfg,
            vec![
                ("python", vec![py_mf], true, true),
                ("go", Vec::new(), false, true),
            ],
        )
        .await;
        assert!(!out.package_manager_missing);
    }

    #[tokio::test]
    async fn package_manager_required_exits_when_pm_missing_for_language() {
        let mut cfg = test_cfg(1);
        cfg.offline = false;
        cfg.package_manager_required = true;
        let dir = tempfile::tempdir().unwrap();
        let go_mf = dir.path().join("go.mod");
        std::fs::write(&go_mf, "module example.com/test\n").unwrap();
        let out =
            run_pm_required_test(cfg, vec![("go", vec![go_mf], false, true)])
                .await;
        assert!(out.package_manager_missing);
    }

    #[tokio::test]
    async fn package_manager_required_skips_when_lock_covers_manifest() {
        let mut cfg = test_cfg(1);
        cfg.offline = false;
        cfg.package_manager_required = true;
        let dir = tempfile::tempdir().unwrap();
        let rust_mf = dir.path().join("Cargo.toml");
        std::fs::write(&rust_mf, "[package]\n").unwrap();
        let out = run_pm_required_test(
            cfg,
            vec![("rust", vec![rust_mf], false, false)],
        )
        .await;
        assert!(!out.package_manager_missing);
    }

    #[tokio::test]
    async fn package_manager_required_checks_pm_per_manifest() {
        let mut cfg = test_cfg(1);
        cfg.offline = false;
        cfg.package_manager_required = true;
        cfg.language_regexes = vec![("java".to_string(), ".*".to_string())];
        let dir = tempfile::tempdir().unwrap();
        let pom = dir.path().join("pom.xml");
        let gradle = dir.path().join("build.gradle");
        std::fs::write(&pom, "<project/>").unwrap();
        std::fs::write(&gradle, "plugins {}").unwrap();
        let finders: Vec<Box<dyn ManifestFinder>> =
            vec![Box::new(FakeFinder {
                language: "java",
                manifests: vec![pom, gradle],
                find_calls: Arc::new(AtomicUsize::new(0)),
            })];
        let parsers: Vec<Box<dyn Parser>> =
            vec![Box::new(FakeParser { language: "java" }) as Box<dyn Parser>];
        let resolvers: Vec<Box<dyn Resolver>> = vec![Box::new(
            crate::mocks::ConfigurablePmResolver::new("java", true, "java pm")
                .with_manifest_pm_available("pom.xml", false)
                .with_manifest_pm_hint("pom.xml", "install maven"),
        )];
        let out = resolve_packages_with_plugins(
            dir.path().to_path_buf(),
            &cfg,
            &finders,
            &parsers,
            &resolvers,
        )
        .await
        .expect("resolve");
        assert!(out.package_manager_missing);
    }

    #[tokio::test]
    async fn package_manager_required_offline_skips_check() {
        let mut cfg = test_cfg(1);
        cfg.offline = true;
        cfg.package_manager_required = true;
        let dir = tempfile::tempdir().unwrap();
        let py_mf = dir.path().join("requirements.txt");
        std::fs::write(&py_mf, "pkg==1.0\n").unwrap();
        let out = run_pm_required_test(
            cfg,
            vec![("python", vec![py_mf], false, true)],
        )
        .await;
        assert!(!out.package_manager_missing);
    }

    #[tokio::test]
    async fn package_manager_required_parallel_reports_first_language_in_order()
     {
        let mut cfg = test_cfg(4);
        cfg.offline = false;
        cfg.package_manager_required = true;
        let dir = tempfile::tempdir().unwrap();
        let a_mf = dir.path().join("a.manifest");
        let b_mf = dir.path().join("b.manifest");
        std::fs::write(&a_mf, "a").unwrap();
        std::fs::write(&b_mf, "b").unwrap();
        let out = run_pm_required_test(
            cfg,
            vec![
                ("lang_a", vec![a_mf], false, true),
                ("lang_b", vec![b_mf], false, true),
            ],
        )
        .await;
        assert!(out.package_manager_missing);
    }

    struct NamedFakeParser {
        language: &'static str,
    }

    #[async_trait]
    impl Parser for NamedFakeParser {
        fn language_name(&self) -> &'static str {
            self.language
        }

        async fn parse(
            &self,
            _manifest: &Path,
        ) -> Result<DependencyGraph, ParserError> {
            Ok(DependencyGraph::default())
        }
    }

    #[tokio::test]
    async fn resolve_pairs_plugins_by_language_name_not_vec_order() {
        let dir = tempfile::tempdir().unwrap();
        let py_mf = dir.path().join("requirements.txt");
        let js_mf = dir.path().join("package.json");
        std::fs::write(&py_mf, "pkg==1.0\n").unwrap();
        std::fs::write(&js_mf, "{}\n").unwrap();
        let py_parsed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let js_parsed = Arc::new(std::sync::Mutex::new(Vec::new()));

        struct RecordingParser {
            language: &'static str,
            parsed: Arc<std::sync::Mutex<Vec<PathBuf>>>,
        }

        #[async_trait]
        impl Parser for RecordingParser {
            fn language_name(&self) -> &'static str {
                self.language
            }

            async fn parse(
                &self,
                manifest: &Path,
            ) -> Result<DependencyGraph, ParserError> {
                self.parsed.lock().unwrap().push(manifest.to_path_buf());
                Ok(DependencyGraph {
                    packages: vec![Package {
                        name: format!("{}-pkg", self.language),
                        version: "1.0".to_string(),
                        ecosystem: None,
                        ..Default::default()
                    }],
                    parsed_dependencies: Vec::new(),
                    manifest_path: Some(manifest.to_path_buf()),
                    ..Default::default()
                })
            }
        }

        let cfg = test_cfg(1);
        let finders: Vec<Box<dyn ManifestFinder>> = vec![
            Box::new(FakeFinder {
                language: "python",
                manifests: vec![py_mf.clone()],
                find_calls: Arc::new(AtomicUsize::new(0)),
            }),
            Box::new(FakeFinder {
                language: "javascript",
                manifests: vec![js_mf.clone()],
                find_calls: Arc::new(AtomicUsize::new(0)),
            }),
        ];
        let parsers: Vec<Box<dyn Parser>> = vec![
            Box::new(RecordingParser {
                language: "javascript",
                parsed: js_parsed.clone(),
            }),
            Box::new(RecordingParser {
                language: "python",
                parsed: py_parsed.clone(),
            }),
        ];
        let resolvers: Vec<Box<dyn Resolver>> = vec![
            Box::new(FakeResolver {
                language: "javascript",
                barrier: None,
                current: Arc::new(AtomicUsize::new(0)),
                peak: Arc::new(AtomicUsize::new(0)),
                resolve_calls: Arc::new(AtomicUsize::new(0)),
                fail: false,
                hold: None,
                overlap_flag: None,
                in_resolve: None,
            }),
            Box::new(FakeResolver {
                language: "python",
                barrier: None,
                current: Arc::new(AtomicUsize::new(0)),
                peak: Arc::new(AtomicUsize::new(0)),
                resolve_calls: Arc::new(AtomicUsize::new(0)),
                fail: false,
                hold: None,
                overlap_flag: None,
                in_resolve: None,
            }),
        ];
        let out = resolve_packages_with_plugins(
            dir.path().to_path_buf(),
            &cfg,
            &finders,
            &parsers,
            &resolvers,
        )
        .await
        .expect("resolve");
        assert_eq!(py_parsed.lock().unwrap().as_slice(), &[py_mf]);
        assert_eq!(js_parsed.lock().unwrap().as_slice(), &[js_mf]);
        let langs: Vec<_> = out
            .packages_with_manifests
            .iter()
            .map(|(_, _, lang)| lang.as_str())
            .collect();
        assert!(langs.contains(&"python"));
        assert!(langs.contains(&"javascript"));
    }

    #[tokio::test]
    async fn unmatched_finder_does_not_drop_paired_language() {
        let dir = tempfile::tempdir().unwrap();
        let py_mf = dir.path().join("requirements.txt");
        std::fs::write(&py_mf, "pkg==1.0\n").unwrap();
        let cfg = test_cfg(1);
        let finders: Vec<Box<dyn ManifestFinder>> = vec![
            Box::new(FakeFinder {
                language: "rust",
                manifests: vec![],
                find_calls: Arc::new(AtomicUsize::new(0)),
            }),
            Box::new(FakeFinder {
                language: "python",
                manifests: vec![py_mf],
                find_calls: Arc::new(AtomicUsize::new(0)),
            }),
        ];
        let parsers: Vec<Box<dyn Parser>> =
            vec![Box::new(FakeParser { language: "python" })];
        let resolvers: Vec<Box<dyn Resolver>> = vec![Box::new(FakeResolver {
            language: "python",
            barrier: None,
            current: Arc::new(AtomicUsize::new(0)),
            peak: Arc::new(AtomicUsize::new(0)),
            resolve_calls: Arc::new(AtomicUsize::new(0)),
            fail: false,
            hold: None,
            overlap_flag: None,
            in_resolve: None,
        })];
        let out = resolve_packages_with_plugins(
            dir.path().to_path_buf(),
            &cfg,
            &finders,
            &parsers,
            &resolvers,
        )
        .await
        .expect("python triple must still resolve");
        let langs: Vec<_> = out
            .packages_with_manifests
            .iter()
            .map(|(_, _, lang)| lang.as_str())
            .collect();
        assert_eq!(langs, vec!["python"]);
    }

    #[test]
    fn take_matching_language_plugins_pairs_by_language_name() {
        let mut parsers: Vec<Box<dyn Parser>> = vec![
            Box::new(NamedFakeParser { language: "python" }),
            Box::new(NamedFakeParser {
                language: "javascript",
            }),
        ];
        let mut resolvers: Vec<Box<dyn Resolver>> = vec![
            Box::new(FakeResolver {
                language: "python",
                barrier: None,
                current: Arc::new(AtomicUsize::new(0)),
                peak: Arc::new(AtomicUsize::new(0)),
                resolve_calls: Arc::new(AtomicUsize::new(0)),
                fail: false,
                hold: None,
                overlap_flag: None,
                in_resolve: None,
            }),
            Box::new(FakeResolver {
                language: "javascript",
                barrier: None,
                current: Arc::new(AtomicUsize::new(0)),
                peak: Arc::new(AtomicUsize::new(0)),
                resolve_calls: Arc::new(AtomicUsize::new(0)),
                fail: false,
                hold: None,
                overlap_flag: None,
                in_resolve: None,
            }),
        ];
        let langs = vec!["javascript".to_string()];
        let (matched_p, matched_r) = take_matching_language_plugins(
            &langs,
            &mut parsers,
            &mut resolvers,
        );
        assert_eq!(matched_p.len(), 1);
        assert_eq!(matched_r.len(), 1);
        assert_eq!(matched_p[0].language_name(), "javascript");
        assert_eq!(matched_r[0].language_name(), "javascript");
        assert_eq!(parsers.len(), 1);
        assert_eq!(parsers[0].language_name(), "python");
        assert_eq!(resolvers.len(), 1);
        assert_eq!(resolvers[0].language_name(), "python");
    }
}
