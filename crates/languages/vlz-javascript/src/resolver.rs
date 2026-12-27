// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use vlz_manifest_parser::{
    CachedResolution, DependencyGraph, ResolutionDepth, ResolveContext,
    ResolveResult, Resolver, ResolverError, direct_only_result_from_graph,
    fr022_transitive_error, lock_declarations_from_parsed,
    require_transitive_or_fallback, resolve_declarations_for_packages,
    skip_package_manager_reason,
};

use crate::lock_names::{list_lock_files_in_dir, select_lock_file};
use crate::parser::{
    parse_bun_lock_with_declarations, parse_npm_lock_with_declarations,
    parse_package_json_with_meta, parse_pnpm_lock_with_declarations,
    parse_yarn_lock_with_declarations,
};

/// Default timeout for package-manager subprocesses.
const PM_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
struct LockFileFingerprint {
    len: u64,
    modified_nanos: Option<u128>,
}

fn lock_fingerprint(lock_path: &Path) -> Option<LockFileFingerprint> {
    let meta = std::fs::metadata(lock_path).ok()?;
    let len = meta.len();
    let modified_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());
    Some(LockFileFingerprint {
        len,
        modified_nanos,
    })
}

/// Find a usable lock file next to the manifest or in parent directories.
///
/// When `scan_root` is set, the walk stops at that directory and never
/// uses locks outside the scanned tree.
pub fn find_js_lock_file(
    manifest_path: &Path,
    package_manager: Option<&str>,
    scan_root: Option<&Path>,
) -> Option<(PathBuf, Vec<String>)> {
    let mut dir = manifest_path.parent()?.to_path_buf();
    loop {
        if let Some(root) = scan_root
            && !dir.starts_with(root)
        {
            break;
        }
        let candidates = list_lock_files_in_dir(&dir);
        if let Some(chosen) = select_lock_file(&candidates, package_manager) {
            return Some(chosen);
        }
        if let Some(root) = scan_root
            && dir == root
        {
            break;
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

/// Parse a lock file by basename into packages + declarations.
fn parse_lock_path(
    lock_path: &Path,
) -> Result<CachedResolution, ResolverError> {
    let content =
        std::fs::read_to_string(lock_path).map_err(ResolverError::Io)?;
    let name = lock_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let (packages, parsed) = match name {
        "package-lock.json" | "npm-shrinkwrap.json" => {
            parse_npm_lock_with_declarations(&content, lock_path)
                .map_err(|e| ResolverError::Resolve(e.to_string()))?
        }
        "yarn.lock" => parse_yarn_lock_with_declarations(&content, lock_path)
            .map_err(|e| ResolverError::Resolve(e.to_string()))?,
        "pnpm-lock.yaml" => {
            parse_pnpm_lock_with_declarations(&content, lock_path)
                .map_err(|e| ResolverError::Resolve(e.to_string()))?
        }
        "bun.lock" => parse_bun_lock_with_declarations(&content, lock_path)
            .map_err(|e| ResolverError::Resolve(e.to_string()))?,
        _ => {
            return Err(ResolverError::Resolve(format!(
                "unsupported lock file: {name}"
            )));
        }
    };
    let lock_declarations = lock_declarations_from_parsed(&parsed);
    let (roots, edges, warnings) =
        crate::graph::lock_graph_for(name, &content);
    Ok(CachedResolution {
        packages,
        package_declarations: lock_declarations,
        package_source_paths: HashMap::new(),
        graph: vlz_manifest_parser::ResolvedGraph {
            roots,
            edges,
            warnings,
            ..Default::default()
        },
    })
}

/// Public parse helpers for fuzz targets (re-exported from parser).
#[allow(unused_imports)]
pub use crate::parser::{
    parse_bun_lock as fuzz_parse_bun_lock,
    parse_npm_lock as fuzz_parse_npm_lock,
    parse_pnpm_lock as fuzz_parse_pnpm_lock,
    parse_yarn_lock as fuzz_parse_yarn_lock,
};

/// Resolver: adjacent/parent lock preferred; PM only with SEC-023 opt-in.
#[derive(Debug, Default)]
pub struct JsResolver {
    lock_cache: Mutex<HashMap<String, CachedLockResolution>>,
}

#[derive(Debug, Clone)]
struct CachedLockResolution {
    fingerprint: Option<LockFileFingerprint>,
    resolution: CachedResolution,
}

impl JsResolver {
    /// Create a new JavaScript resolver.
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    fn poison_lock_cache_for_test(&self) {
        std::thread::scope(|s| {
            let handle = s.spawn(|| {
                let _g = self.lock_cache.lock().unwrap();
                panic!("intentional js lock cache poison");
            });
            let _ = handle.join();
        });
    }
}

/// True when npm appears on PATH (default PM for FR-024).
pub fn js_package_manager_available() -> bool {
    ["npm", "yarn", "pnpm", "bun"].iter().any(|bin| {
        vlz_manifest_parser::package_manager_command_ok(bin, &["--version"])
    })
}

/// OS-specific hint when no JS package manager is found (FR-024).
pub fn js_package_manager_hint() -> &'static str {
    #[cfg(target_os = "linux")]
    return "Install Node.js/npm via: apt-get install npm (Debian/Ubuntu) or dnf install nodejs (Fedora), or install yarn/pnpm/bun for your stack.";
    #[cfg(target_os = "macos")]
    return "Install via: brew install node (npm), or yarn/pnpm/bun as needed.";
    #[cfg(target_os = "windows")]
    return "Install Node.js from https://nodejs.org/ (includes npm), or yarn/pnpm/bun.";
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    )))]
    return "Install Node.js/npm or yarn/pnpm/bun for your platform.";
}

fn read_package_manager_field(manifest_path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(manifest_path).ok()?;
    parse_package_json_with_meta(&content)
        .ok()?
        .1
        .package_manager
}

fn choose_pm_binary(package_manager: Option<&str>) -> Option<&'static str> {
    if let Some(pm) = package_manager {
        let name = pm.split('@').next().unwrap_or(pm).to_ascii_lowercase();
        let bin = match name.as_str() {
            "npm" => "npm",
            "yarn" => "yarn",
            "pnpm" => "pnpm",
            "bun" => "bun",
            _ => return first_available_pm(),
        };
        if command_available(bin) {
            return Some(bin);
        }
    }
    first_available_pm()
}

fn first_available_pm() -> Option<&'static str> {
    ["npm", "yarn", "pnpm", "bun"]
        .into_iter()
        .find(|&bin| command_available(bin))
}

fn command_available(bin: &str) -> bool {
    std::process::Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

async fn ephemeral_pm_resolve(
    manifest_path: &Path,
    package_manager: Option<&str>,
) -> Result<CachedResolution, ResolverError> {
    let bin = choose_pm_binary(package_manager).ok_or_else(|| {
        ResolverError::Resolve("no JavaScript package manager on PATH".into())
    })?;
    let tmp = tempfile::Builder::new()
        .prefix("vlz-js-")
        .tempdir()
        .map_err(ResolverError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            tmp.path(),
            std::fs::Permissions::from_mode(0o700),
        );
    }
    let src =
        std::fs::read_to_string(manifest_path).map_err(ResolverError::Io)?;
    let dest = tmp.path().join("package.json");
    std::fs::write(&dest, src).map_err(ResolverError::Io)?;

    let mut cmd = tokio::process::Command::new(bin);
    cmd.current_dir(tmp.path()).kill_on_drop(true);
    // Prefer lock-only / ignore-scripts style invocation.
    match bin {
        "npm" => {
            cmd.args([
                "install",
                "--package-lock-only",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
            ]);
        }
        "yarn" => {
            cmd.args(["install", "--mode=skip-build", "--ignore-scripts"]);
        }
        "pnpm" => {
            cmd.args(["install", "--lockfile-only", "--ignore-scripts"]);
        }
        "bun" => {
            cmd.args(["install", "--lockfile-only", "--ignore-scripts"]);
        }
        _ => {}
    }
    // Discourage lifecycle scripts via env when possible.
    cmd.env("npm_config_ignore_scripts", "true");
    cmd.env("NPM_CONFIG_IGNORE_SCRIPTS", "true");

    let output = tokio::time::timeout(PM_TIMEOUT, cmd.output())
        .await
        .map_err(|_| {
            ResolverError::Resolve(format!(
                "{bin} timed out after {}s",
                PM_TIMEOUT.as_secs()
            ))
        })?
        .map_err(ResolverError::Io)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ResolverError::Resolve(format!(
            "{bin} failed: {}",
            stderr.trim()
        )));
    }

    let candidates = list_lock_files_in_dir(tmp.path());
    let (lock_path, _) = select_lock_file(&candidates, package_manager)
        .ok_or_else(|| {
            ResolverError::Resolve(
                "package manager did not produce a lock file".into(),
            )
        })?;
    parse_lock_path(&lock_path)
}

#[async_trait]
impl Resolver for JsResolver {
    async fn resolve(
        &self,
        graph: &DependencyGraph,
        ctx: &ResolveContext,
    ) -> Result<ResolveResult, ResolverError> {
        let Some(manifest_path) = graph.manifest_path.as_ref() else {
            return Err(fr022_transitive_error());
        };

        let pm_field = read_package_manager_field(manifest_path);
        let scan_root = ctx.scan_root.as_deref();
        if let Some((lock_path, all_names)) =
            find_js_lock_file(manifest_path, pm_field.as_deref(), scan_root)
        {
            let cache_key = lock_path.to_string_lossy().to_string();
            let current_fingerprint = lock_fingerprint(&lock_path);
            let cached = {
                let cache = self.lock_cache.lock().map_err(|e| {
                    ResolverError::Other(format!("lock cache lock: {e}"))
                })?;
                cache.get(&cache_key).cloned()
            };
            let resolution = match cached {
                Some(cached_entry)
                    if current_fingerprint.is_some()
                        && cached_entry.fingerprint == current_fingerprint =>
                {
                    cached_entry.resolution
                }
                _ => {
                    let parsed = parse_lock_path(&lock_path)?;
                    if let Ok(mut cache) = self.lock_cache.lock() {
                        cache.insert(
                            cache_key,
                            CachedLockResolution {
                                fingerprint: current_fingerprint,
                                resolution: parsed.clone(),
                            },
                        );
                    }
                    parsed
                }
            };

            if !resolution.packages.is_empty() {
                let package_declarations = resolve_declarations_for_packages(
                    &resolution.packages,
                    graph,
                    &resolution.package_declarations,
                );
                let mut result = ResolveResult {
                    packages: resolution.packages,
                    depth: ResolutionDepth::Transitive,
                    direct_only_reason: None,
                    package_declarations,
                    resolved_lock_paths: vec![lock_path],
                    graph: resolution.graph,
                    ..Default::default()
                };
                if all_names.len() > 1 {
                    // Multi-lock warning is emitted by package_resolve when
                    // resolved_lock_paths.len() > 1; surface all names via paths
                    // under the same parent for the warning helper.
                    if let Some(dir) = result.resolved_lock_paths[0].parent() {
                        result.resolved_lock_paths = all_names
                            .iter()
                            .map(|n| dir.join(n))
                            .filter(|p| p.is_file())
                            .collect();
                        if result.resolved_lock_paths.is_empty() {
                            // keep at least the chosen path
                            if let Some((lock_path, _)) = find_js_lock_file(
                                manifest_path,
                                pm_field.as_deref(),
                                scan_root,
                            ) {
                                result.resolved_lock_paths = vec![lock_path];
                            }
                        }
                    }
                }
                return Ok(result);
            }
        }

        if let Some(reason) = skip_package_manager_reason(ctx) {
            return Ok(direct_only_result_from_graph(graph, reason));
        }

        // No lock: SEC-023 -- do not spawn PM unless explicitly allowed.
        if !ctx.allow_dependency_code_execution {
            return require_transitive_or_fallback(graph, ctx, None);
        }

        match ephemeral_pm_resolve(manifest_path, pm_field.as_deref()).await {
            Ok(resolution) => {
                let package_declarations = resolve_declarations_for_packages(
                    &resolution.packages,
                    graph,
                    &resolution.package_declarations,
                );
                Ok(ResolveResult {
                    packages: resolution.packages,
                    depth: ResolutionDepth::Transitive,
                    direct_only_reason: None,
                    package_declarations,
                    graph: resolution.graph,
                    ..Default::default()
                })
            }
            Err(e) => require_transitive_or_fallback(graph, ctx, Some(e)),
        }
    }

    fn package_manager_available(&self) -> bool {
        js_package_manager_available()
    }

    fn package_manager_hint(&self) -> &'static str {
        js_package_manager_hint()
    }

    fn manifest_needs_package_manager(
        &self,
        manifest_path: &Path,
        ctx: &ResolveContext,
    ) -> bool {
        let pm = read_package_manager_field(manifest_path);
        find_js_lock_file(
            manifest_path,
            pm.as_deref(),
            ctx.scan_root.as_deref(),
        )
        .is_none()
    }

    fn language_name(&self) -> &'static str {
        "javascript"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vlz_db::{NPM_ECOSYSTEM, Package};

    #[test]
    fn find_js_lock_file_adjacent() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(tmp.join("package.json"), r#"{"name":"a"}"#).unwrap();
        std::fs::write(
            tmp.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{}}"#,
        )
        .unwrap();
        let found =
            find_js_lock_file(&tmp.join("package.json"), None, Some(tmp))
                .unwrap();
        assert!(found.0.ends_with("package-lock.json"));
    }

    #[test]
    fn find_js_lock_file_parent_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let nested = tmp.join("packages/foo");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(tmp.join("package.json"), r#"{"name":"root"}"#)
            .unwrap();
        std::fs::write(nested.join("package.json"), r#"{"name":"foo"}"#)
            .unwrap();
        std::fs::write(
            tmp.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#,
        )
        .unwrap();
        let found =
            find_js_lock_file(&nested.join("package.json"), None, Some(tmp))
                .unwrap();
        assert!(found.0.ends_with("package-lock.json"));
    }

    #[test]
    fn find_js_lock_file_does_not_walk_above_scan_root() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path();
        let scan = outside.join("project");
        let nested = scan.join("packages/foo");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            outside.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        std::fs::write(nested.join("package.json"), r#"{"name":"foo"}"#)
            .unwrap();
        assert!(
            find_js_lock_file(&nested.join("package.json"), None, Some(&scan))
                .is_none(),
            "must not use lock files above the scan root"
        );
    }

    #[test]
    fn manifest_needs_pm_false_with_lock() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(tmp.join("package.json"), r#"{"name":"a"}"#).unwrap();
        std::fs::write(
            tmp.join("yarn.lock"),
            "# yarn lockfile v1\n\nlodash@^4.0.0:\n  version \"4.17.21\"\n",
        )
        .unwrap();
        let resolver = JsResolver::new();
        assert!(!resolver.manifest_needs_package_manager(
            &tmp.join("package.json"),
            &ResolveContext::default()
        ));
    }

    #[tokio::test]
    async fn resolve_from_lock_transitive() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"name":"a","dependencies":{"lodash":"^4.17.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("package-lock.json"),
            r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"name":"a"},
    "node_modules/lodash": {"version":"4.17.21"}
  }
}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "^4.17.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let result = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
        assert!(
            result
                .packages
                .iter()
                .any(|p| p.name == "lodash" && p.version == "4.17.21")
        );
    }

    #[tokio::test]
    async fn resolve_no_lock_without_exec_exits_fr022() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"name":"a","dependencies":{"lodash":"^4.17.0"}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "^4.17.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let err = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(
                vlz_manifest_parser::FR_022_TRANSITIVE_ERROR_MESSAGE
            )
        );
    }

    #[tokio::test]
    async fn resolve_offline_direct_only() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"dependencies":{"lodash":"4.17.21"}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "4.17.21".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let ctx = ResolveContext {
            skip_pip_resolution: true,
            ..Default::default()
        };
        let result = resolver.resolve(&graph, &ctx).await.unwrap();
        assert_eq!(
            result.direct_only_reason,
            Some(vlz_manifest_parser::DIRECT_ONLY_REASON_OFFLINE)
        );
    }

    #[tokio::test]
    async fn resolve_offline_with_lock_stays_transitive() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"dependencies":{"lodash":"^4.17.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("package-lock.json"),
            r#"{
  "name": "app",
  "lockfileVersion": 2,
  "packages": {
    "": { "name": "app", "version": "1.0.0" },
    "node_modules/lodash": { "version": "4.17.21" }
  }
}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "^4.17.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let ctx = ResolveContext {
            skip_pip_resolution: true,
            ..Default::default()
        };
        let result = resolver.resolve(&graph, &ctx).await.unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
        assert_eq!(result.direct_only_reason, None);
        assert!(
            result
                .packages
                .iter()
                .any(|p| p.name == "lodash" && p.version == "4.17.21")
        );
    }

    #[tokio::test]
    async fn resolve_benchmark_with_lock_stays_transitive() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"dependencies":{"lodash":"^4.17.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("package-lock.json"),
            r#"{
  "lockfileVersion": 2,
  "packages": {
    "": {},
    "node_modules/lodash": { "version": "4.17.21" }
  }
}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "^4.17.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let ctx = ResolveContext {
            skip_pip_resolution: true,
            benchmark_mode: true,
            ..Default::default()
        };
        let result = resolver.resolve(&graph, &ctx).await.unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
        assert_eq!(result.direct_only_reason, None);
    }

    #[tokio::test]
    async fn resolve_offline_empty_lock_falls_through_direct_only() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"dependencies":{"lodash":"4.17.21"}}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("package-lock.json"),
            r#"{"lockfileVersion": 2, "packages": {"": {}}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "4.17.21".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let ctx = ResolveContext {
            skip_pip_resolution: true,
            ..Default::default()
        };
        let result = resolver.resolve(&graph, &ctx).await.unwrap();
        assert_eq!(
            result.direct_only_reason,
            Some(vlz_manifest_parser::DIRECT_ONLY_REASON_OFFLINE)
        );
    }

    #[test]
    fn parse_helpers_smoke() {
        use crate::parser::{
            parse_bun_lock, parse_npm_lock, parse_pnpm_lock, parse_yarn_lock,
        };
        let _ = parse_npm_lock("{}");
        let _ = parse_yarn_lock("# yarn lockfile v1\n");
        let _ = parse_pnpm_lock("lockfileVersion: '6.0'\npackages: {}\n");
        let _ = parse_bun_lock(r#"{"packages":{}}"#);
    }

    #[test]
    fn language_name_and_pm_helpers() {
        let resolver = JsResolver::new();
        assert_eq!(resolver.language_name(), "javascript");
        assert!(!js_package_manager_hint().is_empty());
        assert_eq!(resolver.package_manager_hint(), js_package_manager_hint());
        // Availability depends on PATH; just ensure the probe does not panic.
        let _ = js_package_manager_available();
        let _ = resolver.package_manager_available();
    }

    #[test]
    fn choose_pm_binary_prefers_named_and_falls_back() {
        // Avoid racing PATH-mutating fake-PM tests on unix.
        #[cfg(unix)]
        let _guard =
            FAKE_PM_PATH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(unix)]
        {
            let bin_dir = tempfile::tempdir().unwrap();
            write_fake_pm_bin(
                bin_dir.path(),
                "npm",
                "#!/bin/sh\necho 1.0.0\n",
            );
            write_fake_pm_bin(
                bin_dir.path(),
                "yarn",
                "#!/bin/sh\necho 1.0.0\n",
            );
            let path = fake_pm_path(bin_dir.path());
            temp_env::with_vars([("PATH", Some(path.as_str()))], || {
                assert_eq!(choose_pm_binary(Some("npm@10")), Some("npm"));
                assert!(choose_pm_binary(Some("unknown-tool")).is_some());
                assert!(choose_pm_binary(None).is_some());
            });
        }
        #[cfg(not(unix))]
        {
            assert_eq!(choose_pm_binary(Some("npm@10")), Some("npm"));
            assert!(choose_pm_binary(Some("unknown-tool")).is_some());
            assert!(choose_pm_binary(None).is_some());
        }
    }

    #[tokio::test]
    async fn resolve_yarn_and_pnpm_and_bun_locks() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"name":"a","dependencies":{"lodash":"^4.17.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("yarn.lock"),
            "# yarn lockfile v1\n\nlodash@^4.17.0:\n  version \"4.17.21\"\n",
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "^4.17.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let yarn = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert_eq!(yarn.depth, ResolutionDepth::Transitive);

        // Second resolve hits lock cache.
        let yarn2 = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert_eq!(yarn2.depth, ResolutionDepth::Transitive);

        std::fs::remove_file(tmp.join("yarn.lock")).unwrap();
        std::fs::write(
            tmp.join("pnpm-lock.yaml"),
            "lockfileVersion: '6.0'\npackages:\n  /lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n",
        )
        .unwrap();
        let pnpm = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert!(pnpm.packages.iter().any(|p| p.name == "lodash"));

        std::fs::remove_file(tmp.join("pnpm-lock.yaml")).unwrap();
        std::fs::write(
            tmp.join("bun.lock"),
            r#"{"packages":{"lodash":["lodash@4.17.21",{},"h"]}}"#,
        )
        .unwrap();
        let bun = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert!(bun.packages.iter().any(|p| p.name == "lodash"));
    }

    #[tokio::test]
    async fn resolve_multi_lock_lists_all_paths() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"name":"a","packageManager":"npm@10","dependencies":{"lodash":"4.17.21"}}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("yarn.lock"),
            "# yarn lockfile v1\n\nlodash@4.17.21:\n  version \"4.17.21\"\n",
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "4.17.21".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let result = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert!(result.resolved_lock_paths.len() >= 2);
    }

    #[tokio::test]
    async fn resolve_missing_manifest_path_is_fr022() {
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "1.0.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: None,
            ..Default::default()
        };
        let resolver = JsResolver::new();
        let err = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(
                vlz_manifest_parser::FR_022_TRANSITIVE_ERROR_MESSAGE
            )
        );
    }

    /// Serialize PATH-mutating tests: `temp_env` is process-global.
    #[cfg(unix)]
    static FAKE_PM_PATH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(unix)]
    fn write_fake_pm_bin(bin_dir: &std::path::Path, name: &str, script: &str) {
        use std::os::unix::fs::PermissionsExt;

        let bin_path = bin_dir.join(name);
        std::fs::write(&bin_path, script).unwrap();
        let mut perms = std::fs::metadata(&bin_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin_path, perms).unwrap();
    }

    /// Install a fake PM that copies `lock.tpl` beside the binary into cwd.
    /// Uses `$0` so the script does not embed temp paths (quoting-safe).
    #[cfg(unix)]
    fn install_fake_pm_lock_writer(
        bin_dir: &std::path::Path,
        pm: &str,
        lock_name: &str,
        lock_body: &str,
    ) {
        assert!(
            !lock_name.contains('\''),
            "lock_name must not contain single quotes: {lock_name}"
        );
        std::fs::write(bin_dir.join("lock.tpl"), lock_body).unwrap();
        let script = format!(
            "#!/bin/sh\nDIR=$(dirname \"$0\")\nif [ \"$1\" = \"--version\" ]; then echo 1.0.0; exit 0; fi\ncp \"$DIR/lock.tpl\" '{lock_name}'\nexit 0\n"
        );
        write_fake_pm_bin(bin_dir, pm, &script);
    }

    #[cfg(unix)]
    fn fake_pm_path(bin_dir: &std::path::Path) -> String {
        format!("{}:/usr/bin:/bin", bin_dir.display())
    }

    #[cfg(unix)]
    #[allow(clippy::await_holding_lock)] // intentional: serialize temp_env PATH
    async fn resolve_with_fake_pm_path(
        bin_dir: &std::path::Path,
        graph: &DependencyGraph,
        ctx: &ResolveContext,
    ) -> Result<ResolveResult, ResolverError> {
        let _guard =
            FAKE_PM_PATH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = fake_pm_path(bin_dir);
        let resolver = JsResolver::new();
        temp_env::async_with_vars([("PATH", Some(path.as_str()))], async {
            resolver.resolve(graph, ctx).await
        })
        .await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_with_pm_exec_falls_back_on_npm_failure() {
        let bin_dir = tempfile::tempdir().unwrap();
        // Deterministic failure: do not depend on registry/network behavior.
        write_fake_pm_bin(
            bin_dir.path(),
            "npm",
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 1; exit 0; fi\necho npm failed >&2\nexit 1\n",
        );

        let proj = tempfile::tempdir().unwrap();
        std::fs::write(
            proj.path().join("package.json"),
            r#"{"name":"a","packageManager":"npm@10","dependencies":{"x":"1.0.0"}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "x".into(),
                version: "1.0.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(proj.path().join("package.json")),
            ..Default::default()
        };
        let ctx = ResolveContext {
            allow_dependency_code_execution: true,
            allow_direct_only_fallback: true,
            ..Default::default()
        };
        let result = resolve_with_fake_pm_path(bin_dir.path(), &graph, &ctx)
            .await
            .unwrap();
        assert_eq!(result.depth, ResolutionDepth::DirectOnly);
        assert_eq!(
            result.direct_only_reason,
            Some(vlz_manifest_parser::DIRECT_ONLY_REASON_FALLBACK_ON_FAILURE)
        );
    }

    #[test]
    fn manifest_needs_pm_true_without_lock() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(tmp.join("package.json"), r#"{"name":"a"}"#).unwrap();
        let resolver = JsResolver::new();
        assert!(resolver.manifest_needs_package_manager(
            &tmp.join("package.json"),
            &ResolveContext::default()
        ));
    }

    #[test]
    fn parse_lock_path_shrinkwrap_and_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let shrink = tmp.join("npm-shrinkwrap.json");
        std::fs::write(
            &shrink,
            r#"{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        let parsed = parse_lock_path(&shrink).unwrap();
        assert!(parsed.packages.iter().any(|p| p.name == "x"));
        let bad = tmp.join("Cargo.lock");
        std::fs::write(&bad, "x").unwrap();
        assert!(parse_lock_path(&bad).is_err());
    }

    #[test]
    fn find_js_lock_file_breaks_when_start_outside_scan_root() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        let scan = dir.path().join("scan");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&scan).unwrap();
        std::fs::write(outside.join("package.json"), r#"{"name":"o"}"#)
            .unwrap();
        std::fs::write(
            outside.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{}}"#,
        )
        .unwrap();
        assert!(
            find_js_lock_file(
                &outside.join("package.json"),
                None,
                Some(&scan)
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn resolve_poisoned_lock_cache_errors() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(
            tmp.join("package.json"),
            r#"{"name":"a","dependencies":{"lodash":"4.17.21"}}"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "lodash".into(),
                version: "4.17.21".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("package.json")),
            ..Default::default()
        };
        let resolver = JsResolver::new();
        resolver.poison_lock_cache_for_test();
        let err = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("lock cache"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_with_pm_exec_succeeds_for_empty_manifest() {
        // Deterministic success: do not depend on real npm lockfile behavior.
        let bin_dir = tempfile::tempdir().unwrap();
        install_fake_pm_lock_writer(
            bin_dir.path(),
            "npm",
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{}}"#,
        );

        let proj = tempfile::tempdir().unwrap();
        std::fs::write(
            proj.path().join("package.json"),
            r#"{"name":"vlz-empty","version":"1.0.0","packageManager":"npm@10"}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: Vec::new(),
            parsed_dependencies: Vec::new(),
            manifest_path: Some(proj.path().join("package.json")),
            ..Default::default()
        };
        let ctx = ResolveContext {
            allow_dependency_code_execution: true,
            ..Default::default()
        };
        let result = resolve_with_fake_pm_path(bin_dir.path(), &graph, &ctx)
            .await
            .unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_with_fake_yarn_pnpm_bun_on_path() {
        async fn run_with_fake_pm(pm: &str, lock_name: &str, lock_body: &str) {
            let bin_dir = tempfile::tempdir().unwrap();
            install_fake_pm_lock_writer(
                bin_dir.path(),
                pm,
                lock_name,
                lock_body,
            );

            let proj = tempfile::tempdir().unwrap();
            std::fs::write(
                proj.path().join("package.json"),
                format!(
                    r#"{{"name":"a","packageManager":"{pm}@1.0.0","dependencies":{{"lodash":"4.17.21"}}}}"#
                ),
            )
            .unwrap();
            let graph = DependencyGraph {
                packages: vec![Package {
                    name: "lodash".into(),
                    version: "4.17.21".into(),
                    ecosystem: Some(NPM_ECOSYSTEM.into()),
                    ..Default::default()
                }],
                parsed_dependencies: Vec::new(),
                manifest_path: Some(proj.path().join("package.json")),
                ..Default::default()
            };
            let ctx = ResolveContext {
                allow_dependency_code_execution: true,
                ..Default::default()
            };
            let result =
                resolve_with_fake_pm_path(bin_dir.path(), &graph, &ctx)
                    .await
                    .unwrap();
            assert_eq!(result.depth, ResolutionDepth::Transitive);
            assert!(
                result.packages.iter().any(|p| p.name == "lodash"),
                "pm={pm} packages={:?}",
                result.packages
            );
            assert!(
                result.packages.iter().any(|p| p.name == "lodash"),
                "ephemeral {pm} resolve must keep packages: {:?}",
                result.packages
            );
        }

        run_with_fake_pm(
            "yarn",
            "yarn.lock",
            "# yarn lockfile v1\n\nlodash@4.17.21:\n  version \"4.17.21\"\n",
        )
        .await;
        run_with_fake_pm(
            "pnpm",
            "pnpm-lock.yaml",
            "lockfileVersion: '6.0'\npackages:\n  /lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n",
        )
        .await;
        run_with_fake_pm(
            "bun",
            "bun.lock",
            r#"{"packages":{"lodash":["lodash@4.17.21",{},"h"]}}"#,
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ephemeral_npm_resolve_keeps_lock_graph() {
        let bin_dir = tempfile::tempdir().unwrap();
        install_fake_pm_lock_writer(
            bin_dir.path(),
            "npm",
            "package-lock.json",
            r#"{
              "lockfileVersion": 3,
              "packages": {
                "": {"dependencies": {"foo": "1.0.0"}},
                "node_modules/foo": {
                  "version": "1.0.0",
                  "dependencies": {"bar": "2.0.0"}
                },
                "node_modules/bar": {"version": "2.0.0"}
              }
            }"#,
        );
        let proj = tempfile::tempdir().unwrap();
        std::fs::write(
            proj.path().join("package.json"),
            r#"{"name":"a","packageManager":"npm@10","dependencies":{"foo":"1.0.0"}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "foo".into(),
                version: "1.0.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(proj.path().join("package.json")),
            roots: vec![vlz_manifest_parser::GraphRoot {
                package: Package {
                    name: "foo".into(),
                    version: "1.0.0".into(),
                    ecosystem: Some(NPM_ECOSYSTEM.into()),
                    ..Default::default()
                },
                scope: vlz_manifest_parser::DependencyScope::Production,
            }],
            ..Default::default()
        };
        let ctx = ResolveContext {
            allow_dependency_code_execution: true,
            ..Default::default()
        };
        let result = resolve_with_fake_pm_path(bin_dir.path(), &graph, &ctx)
            .await
            .unwrap();
        assert!(
            result.graph.edges.iter().any(|edge| {
                edge.from.name == "foo" && edge.to.name == "bar"
            }),
            "ephemeral npm lock edges must be retained: {:?}",
            result.graph
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_fake_pm_without_lock_errors_then_fallback() {
        let bin_dir = tempfile::tempdir().unwrap();
        write_fake_pm_bin(
            bin_dir.path(),
            "yarn",
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 1; exit 0; fi\nexit 0\n",
        );

        let proj = tempfile::tempdir().unwrap();
        std::fs::write(
            proj.path().join("package.json"),
            r#"{"name":"a","packageManager":"yarn@1.0.0","dependencies":{"x":"1.0.0"}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "x".into(),
                version: "1.0.0".into(),
                ecosystem: Some(NPM_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(proj.path().join("package.json")),
            ..Default::default()
        };
        let ctx = ResolveContext {
            allow_dependency_code_execution: true,
            allow_direct_only_fallback: true,
            ..Default::default()
        };
        let result = resolve_with_fake_pm_path(bin_dir.path(), &graph, &ctx)
            .await
            .unwrap();
        assert_eq!(result.depth, ResolutionDepth::DirectOnly);
    }

    #[cfg(unix)]
    #[test]
    fn no_package_manager_on_empty_path() {
        let _guard =
            FAKE_PM_PATH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        temp_env::with_var("PATH", Some("/nonexistent-vlz-path"), || {
            assert!(!js_package_manager_available());
            assert!(choose_pm_binary(None).is_none());
        });
    }
}
