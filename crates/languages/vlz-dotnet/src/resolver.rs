// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

use async_trait::async_trait;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use vlz_manifest_parser::{
    CachedResolution, DependencyGraph, ResolutionDepth, ResolveContext,
    ResolveResult, Resolver, ResolverError, direct_only_result_from_graph,
    fr022_transitive_error, lock_declarations_from_parsed,
    require_transitive_or_fallback, resolve_declarations_for_packages,
    skip_package_manager_reason,
};

use crate::lock_names::DOTNET_LOCK_FILE_NAMES;
use crate::parser::{
    DOTNET_LOCK_MAX_BYTES, graph_with_central_package_versions,
    parse_deps_json_with_declarations, parse_packages_lock_with_declarations,
    parse_project_assets_json_with_declarations,
};

const DOTNET_TIMEOUT: Duration = Duration::from_secs(120);

/// Find the best local NuGet lock for `manifest_path` up to `scan_root`.
///
/// Ladder: `packages.lock.json` (parent walk) then `obj/project.assets.json`
/// then the first `*.deps.json` under the project directory.
pub fn find_dotnet_lock_file(
    manifest_path: &Path,
    scan_root: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(lock) = find_packages_lock_json(manifest_path, scan_root) {
        return Some(lock);
    }
    let project_dir = manifest_path.parent()?;
    let assets = project_dir.join("obj").join("project.assets.json");
    if assets.is_file() {
        return Some(assets);
    }
    find_deps_json(project_dir)
}

fn find_packages_lock_json(
    manifest_path: &Path,
    scan_root: Option<&Path>,
) -> Option<PathBuf> {
    let mut dir = manifest_path.parent()?.to_path_buf();
    loop {
        if scan_root.is_some_and(|root| !dir.starts_with(root)) {
            return None;
        }
        for lock_name in DOTNET_LOCK_FILE_NAMES {
            let candidate = dir.join(lock_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        if scan_root.is_some_and(|root| dir == root) || !dir.pop() {
            return None;
        }
    }
}

fn find_deps_json(project_dir: &Path) -> Option<PathBuf> {
    if let Ok(entries) = std::fs::read_dir(project_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|n| n.ends_with(".deps.json")) {
                return Some(entry.path());
            }
        }
    }
    let bin = project_dir.join("bin");
    if !bin.is_dir() {
        return None;
    }
    if let Ok(configs) = std::fs::read_dir(&bin) {
        for cfg in configs.flatten() {
            if !cfg.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            if let Ok(tfms) = std::fs::read_dir(cfg.path()) {
                for tfm in tfms.flatten() {
                    if !tfm.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        continue;
                    }
                    if let Ok(files) = std::fs::read_dir(tfm.path()) {
                        for file in files.flatten() {
                            if file
                                .file_name()
                                .to_str()
                                .is_some_and(|n| n.ends_with(".deps.json"))
                            {
                                return Some(file.path());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn parse_lock_path(path: &Path) -> Result<CachedResolution, ResolverError> {
    let metadata = std::fs::metadata(path).map_err(ResolverError::Io)?;
    if metadata.len() > DOTNET_LOCK_MAX_BYTES {
        return Err(ResolverError::Resolve(format!(
            "{} exceeds {} byte limit",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("lock file"),
            DOTNET_LOCK_MAX_BYTES
        )));
    }
    let content = std::fs::read_to_string(path).map_err(ResolverError::Io)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let (packages, parsed) =
        if name.eq_ignore_ascii_case("packages.lock.json") {
            parse_packages_lock_with_declarations(&content, path)
        } else if name.eq_ignore_ascii_case("project.assets.json") {
            parse_project_assets_json_with_declarations(&content, path)
        } else if name.ends_with(".deps.json") {
            parse_deps_json_with_declarations(&content, path)
        } else {
            return Err(ResolverError::Resolve(format!(
                "unsupported .NET lock file: {}",
                path.display()
            )));
        }
        .map_err(|error| ResolverError::Resolve(error.to_string()))?;
    let graph = if name == "packages.lock.json" {
        match crate::graph::packages_lock_graph(&content) {
            Ok((roots, edges, warnings)) => {
                vlz_manifest_parser::ResolvedGraph {
                    roots,
                    edges,
                    warnings,
                    ..Default::default()
                }
            }
            Err(_) => vlz_manifest_parser::ResolvedGraph {
                warnings: vec![
                    "packages.lock.json edges could not be parsed; omitting dependency paths"
                        .to_string(),
                ],
                ..Default::default()
            },
        }
    } else {
        vlz_manifest_parser::ResolvedGraph::default()
    };
    Ok(CachedResolution {
        packages,
        package_declarations: lock_declarations_from_parsed(&parsed),
        package_source_paths: HashMap::new(),
        graph,
    })
}

/// True when `dotnet` appears on PATH.
pub fn dotnet_package_manager_available() -> bool {
    vlz_manifest_parser::package_manager_command_ok("dotnet", &["--info"])
}

/// OS-specific hint when the .NET SDK is not found (FR-024).
pub fn dotnet_package_manager_hint() -> &'static str {
    #[cfg(target_os = "linux")]
    return "Install the .NET SDK via https://dotnet.microsoft.com/download (or distro packages such as apt install dotnet-sdk-8.0). Enable RestorePackagesWithLockFile and commit packages.lock.json.";
    #[cfg(target_os = "macos")]
    return "Install the .NET SDK via https://dotnet.microsoft.com/download or brew install --cask dotnet-sdk. Enable RestorePackagesWithLockFile and commit packages.lock.json.";
    #[cfg(target_os = "windows")]
    return "Install the .NET SDK from https://dotnet.microsoft.com/download and ensure dotnet is on PATH. Enable RestorePackagesWithLockFile and commit packages.lock.json.";
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    )))]
    return "Install the .NET SDK for your platform (https://dotnet.microsoft.com/download). Enable RestorePackagesWithLockFile and commit packages.lock.json.";
}

async fn ephemeral_packages_lock(
    manifest_path: &Path,
    scan_root: Option<&Path>,
) -> Result<CachedResolution, ResolverError> {
    if !dotnet_package_manager_available() {
        return Err(ResolverError::Resolve(
            "dotnet is not available on PATH".into(),
        ));
    }
    let temp = tempfile::Builder::new()
        .prefix("vlz-dotnet-")
        .tempdir()
        .map_err(ResolverError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            temp.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .map_err(ResolverError::Io)?;
    }

    let file_name = manifest_path.file_name().ok_or_else(|| {
        ResolverError::Resolve("dotnet project has no file name".into())
    })?;
    let destination = temp.path().join(file_name);
    std::fs::copy(manifest_path, &destination).map_err(ResolverError::Io)?;
    // HC-10: copy adjacent or parent Directory.Packages.props so CPM restores
    // resolve Version-less PackageReferences in the ephemeral tree.
    copy_directory_packages_props_for_restore(
        manifest_path,
        temp.path(),
        scan_root,
    )?;

    let dest_str = destination.to_str().ok_or_else(|| {
        ResolverError::Resolve("dotnet project path is not UTF-8".into())
    })?;
    let mut command = tokio::process::Command::new("dotnet");
    command
        .args([
            "restore",
            dest_str,
            "/p:RestorePackagesWithLockFile=true",
            "/p:RestoreLockedMode=false",
            "--force",
        ])
        .current_dir(temp.path())
        .kill_on_drop(true);
    let output = tokio::time::timeout(DOTNET_TIMEOUT, command.output())
        .await
        .map_err(|_| {
            ResolverError::Resolve(format!(
                "dotnet restore timed out after {}s",
                DOTNET_TIMEOUT.as_secs()
            ))
        })?
        .map_err(ResolverError::Io)?;
    if !output.status.success() {
        return Err(ResolverError::Resolve(format!(
            "dotnet restore failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let lock = temp.path().join("packages.lock.json");
    if !lock.is_file() {
        return Err(ResolverError::Resolve(
            "dotnet restore did not produce packages.lock.json (set RestorePackagesWithLockFile=true in the project and commit the lock)".into(),
        ));
    }
    parse_lock_path(&lock)
}

/// Copy nearest `Directory.Packages.props` from the project dir or parents
/// into `temp_dir` when present (Central Package Management restore support).
///
/// Parent walk stops at `scan_root` when set (same bound as CPM fill). When
/// `scan_root` is `None`, only the project directory is checked.
fn copy_directory_packages_props_for_restore(
    manifest_path: &Path,
    temp_dir: &Path,
    scan_root: Option<&Path>,
) -> Result<(), ResolverError> {
    let Some(mut dir) = manifest_path.parent().map(Path::to_path_buf) else {
        return Ok(());
    };
    loop {
        if scan_root.is_some_and(|root| !dir.starts_with(root)) {
            return Ok(());
        }
        let props = dir.join("Directory.Packages.props");
        if props.is_file() {
            std::fs::copy(&props, temp_dir.join("Directory.Packages.props"))
                .map_err(ResolverError::Io)?;
            return Ok(());
        }
        if scan_root.is_none() {
            // No scan root: match CPM fill -- adjacent project dir only.
            return Ok(());
        }
        if scan_root.is_some_and(|root| dir == root) || !dir.pop() {
            return Ok(());
        }
    }
}

/// Resolver: adjacent/parent lock preferred; `dotnet restore` only with
/// SEC-023 opt-in.
#[derive(Debug, Default)]
pub struct DotnetResolver {
    lock_cache: Mutex<HashMap<PathBuf, CachedResolution>>,
}

impl DotnetResolver {
    /// Create a new .NET / NuGet resolver.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Resolver for DotnetResolver {
    async fn resolve(
        &self,
        graph: &DependencyGraph,
        ctx: &ResolveContext,
    ) -> Result<ResolveResult, ResolverError> {
        let graph = graph_with_central_package_versions(
            graph,
            ctx.scan_root.as_deref(),
        );
        if let Some(manifest) = graph.manifest_path.as_deref()
            && let Some(lock_path) =
                find_dotnet_lock_file(manifest, ctx.scan_root.as_deref())
        {
            let cached = self
                .lock_cache
                .lock()
                .map_err(|error| {
                    ResolverError::Other(format!("lock cache lock: {error}"))
                })?
                .get(&lock_path)
                .filter(|cached| !cached.packages.is_empty())
                .cloned();
            let resolution = if let Some(cached) = cached {
                Some(cached)
            } else {
                let parsed = parse_lock_path(&lock_path)?;
                if parsed.packages.is_empty() {
                    None
                } else {
                    if let Ok(mut cache) = self.lock_cache.lock() {
                        cache.insert(lock_path.clone(), parsed.clone());
                    }
                    Some(parsed)
                }
            };
            if let Some(resolution) = resolution {
                return Ok(ResolveResult {
                    package_declarations: resolve_declarations_for_packages(
                        &resolution.packages,
                        &graph,
                        &resolution.package_declarations,
                    ),
                    packages: resolution.packages,
                    depth: ResolutionDepth::Transitive,
                    resolved_lock_paths: vec![lock_path],
                    graph: resolution.graph,
                    ..Default::default()
                });
            }
        }

        if let Some(reason) = skip_package_manager_reason(ctx) {
            return Ok(direct_only_result_from_graph(&graph, reason));
        }
        // Empty project: no PackageReferences and no usable lock pins.
        if graph.packages.is_empty() && graph.parsed_dependencies.is_empty() {
            return Ok(ResolveResult {
                packages: Vec::new(),
                depth: ResolutionDepth::Transitive,
                ..Default::default()
            });
        }
        let Some(manifest) = graph.manifest_path.as_deref() else {
            return Err(fr022_transitive_error());
        };
        if !ctx.allow_dependency_code_execution {
            return require_transitive_or_fallback(&graph, ctx, None);
        }
        match ephemeral_packages_lock(manifest, ctx.scan_root.as_deref()).await
        {
            Ok(resolution) => Ok(ResolveResult {
                package_declarations: resolve_declarations_for_packages(
                    &resolution.packages,
                    &graph,
                    &resolution.package_declarations,
                ),
                packages: resolution.packages,
                depth: ResolutionDepth::Transitive,
                graph: resolution.graph,
                ..Default::default()
            }),
            Err(error) => {
                require_transitive_or_fallback(&graph, ctx, Some(error))
            }
        }
    }

    fn package_manager_available(&self) -> bool {
        dotnet_package_manager_available()
    }

    fn package_manager_hint(&self) -> &'static str {
        dotnet_package_manager_hint()
    }

    fn manifest_needs_package_manager(
        &self,
        manifest_path: &Path,
        ctx: &ResolveContext,
    ) -> bool {
        find_dotnet_lock_file(manifest_path, ctx.scan_root.as_deref())
            .is_none()
    }

    fn language_name(&self) -> &'static str {
        "dotnet"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vlz_db::{NUGET_ECOSYSTEM, Package};

    fn sample_lock() -> &'static str {
        r#"{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "requested": "[13.0.3, )",
        "resolved": "13.0.3",
        "contentHash": "abc"
      }
    }
  }
}"#
    }

    #[test]
    fn parent_walk_stops_at_scan_root() {
        let dir = tempfile::tempdir().unwrap();
        let scan = dir.path().join("scan");
        let nested = scan.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(dir.path().join("packages.lock.json"), "{}").unwrap();
        std::fs::write(nested.join("App.csproj"), "<Project />").unwrap();
        assert!(
            find_dotnet_lock_file(&nested.join("App.csproj"), Some(&scan))
                .is_none()
        );
    }

    #[test]
    fn parent_walk_finds_lock() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("src").join("App");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(dir.path().join("packages.lock.json"), sample_lock())
            .unwrap();
        std::fs::write(nested.join("App.csproj"), "<Project />").unwrap();
        let found = find_dotnet_lock_file(
            &nested.join("App.csproj"),
            Some(dir.path()),
        )
        .unwrap();
        assert!(found.ends_with("packages.lock.json"));
    }

    #[tokio::test]
    async fn resolve_from_lock_transitive() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(tmp.join("App.csproj"), "<Project />").unwrap();
        std::fs::write(tmp.join("packages.lock.json"), sample_lock()).unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("App.csproj")),
            ..Default::default()
        };
        let result = DotnetResolver::new()
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
        assert!(result.packages.iter().any(|p| {
            p.name == "Newtonsoft.Json" && p.version == "13.0.3"
        }));
    }

    #[tokio::test]
    async fn empty_project_is_transitive_without_fr022() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let graph = DependencyGraph {
            packages: Vec::new(),
            parsed_dependencies: Vec::new(),
            manifest_path: Some(manifest),
            ..Default::default()
        };
        let ctx = ResolveContext {
            scan_root: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let result =
            DotnetResolver::new().resolve(&graph, &ctx).await.unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
        assert!(result.packages.is_empty());
        assert_eq!(result.direct_only_reason, None);
    }

    #[tokio::test]
    async fn lockless_without_exec_is_fr022() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(manifest),
            ..Default::default()
        };
        let ctx = ResolveContext {
            scan_root: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let err = DotnetResolver::new()
            .resolve(&graph, &ctx)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(
                vlz_manifest_parser::FR_022_TRANSITIVE_ERROR_MESSAGE
            )
        );
    }

    #[tokio::test]
    async fn empty_lock_falls_through_to_fr022() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        std::fs::write(
            dir.path().join("packages.lock.json"),
            r#"{"version":1,"dependencies":{}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(manifest),
            ..Default::default()
        };
        let ctx = ResolveContext {
            scan_root: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let err = DotnetResolver::new()
            .resolve(&graph, &ctx)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(
                vlz_manifest_parser::FR_022_TRANSITIVE_ERROR_MESSAGE
            )
        );
    }

    #[tokio::test]
    async fn offline_with_lock_stays_transitive() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(tmp.join("App.csproj"), "<Project />").unwrap();
        std::fs::write(tmp.join("packages.lock.json"), sample_lock()).unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("App.csproj")),
            ..Default::default()
        };
        let ctx = ResolveContext {
            skip_pip_resolution: true,
            ..Default::default()
        };
        let result =
            DotnetResolver::new().resolve(&graph, &ctx).await.unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
        assert_eq!(result.direct_only_reason, None);
    }

    #[tokio::test]
    async fn offline_lockless_returns_direct_only() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(manifest),
            ..Default::default()
        };
        let ctx = ResolveContext {
            scan_root: Some(dir.path().to_path_buf()),
            skip_pip_resolution: true,
            ..Default::default()
        };
        let result =
            DotnetResolver::new().resolve(&graph, &ctx).await.unwrap();
        assert_eq!(result.depth, ResolutionDepth::DirectOnly);
        assert!(result.direct_only_reason.is_some());
    }

    #[tokio::test]
    async fn allow_direct_only_fallback_without_exec() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(manifest),
            ..Default::default()
        };
        let ctx = ResolveContext {
            scan_root: Some(dir.path().to_path_buf()),
            allow_direct_only_fallback: true,
            ..Default::default()
        };
        let result =
            DotnetResolver::new().resolve(&graph, &ctx).await.unwrap();
        assert_eq!(result.depth, ResolutionDepth::DirectOnly);
    }

    #[test]
    fn manifest_needs_package_manager_tracks_lock() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let resolver = DotnetResolver::new();
        let ctx = ResolveContext {
            scan_root: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert!(resolver.manifest_needs_package_manager(&manifest, &ctx));
        std::fs::write(dir.path().join("packages.lock.json"), "{}").unwrap();
        assert!(!resolver.manifest_needs_package_manager(&manifest, &ctx));
    }

    #[test]
    fn resolver_metadata_is_stable() {
        // PATH is process-global; serialize with fake-PATH tests on unix.
        #[cfg(unix)]
        let _guard = FAKE_DOTNET_PATH_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let resolver = DotnetResolver::new();
        assert_eq!(resolver.language_name(), "dotnet");
        assert!(!resolver.package_manager_hint().is_empty());
        let _ = resolver.package_manager_available();
    }

    #[tokio::test]
    async fn resolve_missing_manifest_path_is_fr022() {
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "A.B".into(),
                version: "1.0.0".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: None,
            ..Default::default()
        };
        let err = DotnetResolver::new()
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
    async fn second_resolve_hits_lock_cache() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        std::fs::write(tmp.join("App.csproj"), "<Project />").unwrap();
        std::fs::write(tmp.join("packages.lock.json"), sample_lock()).unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(tmp.join("App.csproj")),
            ..Default::default()
        };
        let resolver = DotnetResolver::new();
        let first = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        let second = resolver
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert_eq!(first.depth, ResolutionDepth::Transitive);
        assert_eq!(second.depth, ResolutionDepth::Transitive);
    }

    #[cfg(unix)]
    static FAKE_DOTNET_PATH_LOCK: std::sync::Mutex<()> =
        std::sync::Mutex::new(());

    /// Write an executable stub via rename-before-exec (avoids Linux ETXTBSY
    /// when the final path is still open for write).
    #[cfg(unix)]
    fn write_fake_dotnet(bin_dir: &Path, script: &str) {
        use std::os::unix::fs::PermissionsExt;
        let bin_path = bin_dir.join("dotnet");
        let tmp = bin_path.with_extension("write-tmp");
        std::fs::write(&tmp, script).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::rename(&tmp, &bin_path).unwrap();
    }

    #[cfg(unix)]
    #[allow(clippy::await_holding_lock)]
    async fn resolve_with_fake_dotnet_path(
        bin_dir: &Path,
        graph: &DependencyGraph,
        ctx: &ResolveContext,
    ) -> Result<ResolveResult, ResolverError> {
        let _guard = FAKE_DOTNET_PATH_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let path = format!("{}:/usr/bin:/bin", bin_dir.display());
        let resolver = DotnetResolver::new();
        temp_env::async_with_vars([("PATH", Some(path.as_str()))], async {
            resolver.resolve(graph, ctx).await
        })
        .await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_with_dotnet_exec_succeeds() {
        let bin_dir = tempfile::tempdir().unwrap();
        std::fs::write(bin_dir.path().join("lock.tpl"), sample_lock())
            .unwrap();
        write_fake_dotnet(
            bin_dir.path(),
            "#!/bin/sh\nDIR=$(dirname \"$0\")\nif [ \"$1\" = \"--info\" ]; then echo SDK; exit 0; fi\ncp \"$DIR/lock.tpl\" packages.lock.json\nexit 0\n",
        );

        let proj = tempfile::tempdir().unwrap();
        std::fs::write(proj.path().join("App.csproj"), "<Project />").unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(proj.path().join("App.csproj")),
            ..Default::default()
        };
        let ctx = ResolveContext {
            allow_dependency_code_execution: true,
            ..Default::default()
        };
        let result =
            resolve_with_fake_dotnet_path(bin_dir.path(), &graph, &ctx)
                .await
                .unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
        assert!(result.packages.iter().any(|p| p.name == "Newtonsoft.Json"));
        assert!(
            result
                .graph
                .roots
                .iter()
                .any(|root| root.package.name == "Newtonsoft.Json"),
            "ephemeral packages.lock.json graph must be retained: {:?}",
            result.graph
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_with_dotnet_failure_falls_back() {
        let bin_dir = tempfile::tempdir().unwrap();
        write_fake_dotnet(
            bin_dir.path(),
            "#!/bin/sh\nif [ \"$1\" = \"--info\" ]; then echo SDK; exit 0; fi\necho fail >&2\nexit 1\n",
        );
        let proj = tempfile::tempdir().unwrap();
        std::fs::write(proj.path().join("App.csproj"), "<Project />").unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "A.B".into(),
                version: "1.0.0".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(proj.path().join("App.csproj")),
            ..Default::default()
        };
        let ctx = ResolveContext {
            allow_dependency_code_execution: true,
            allow_direct_only_fallback: true,
            ..Default::default()
        };
        let result =
            resolve_with_fake_dotnet_path(bin_dir.path(), &graph, &ctx)
                .await
                .unwrap();
        assert_eq!(result.depth, ResolutionDepth::DirectOnly);
    }

    #[cfg(unix)]
    #[test]
    fn no_dotnet_on_empty_path() {
        let _guard = FAKE_DOTNET_PATH_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        temp_env::with_var("PATH", Some("/nonexistent-vlz-path"), || {
            assert!(!dotnet_package_manager_available());
        });
    }

    #[test]
    fn parse_lock_path_rejects_oversized_lock() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("packages.lock.json");
        // Just over the parser byte limit.
        let mut body = String::from(r#"{"version":1,"dependencies":{}}"#);
        body.push_str(
            &" ".repeat(
                (crate::parser::DOTNET_LOCK_MAX_BYTES as usize)
                    .saturating_sub(body.len())
                    + 1,
            ),
        );
        std::fs::write(&lock, body).unwrap();
        let err = parse_lock_path(&lock).unwrap_err();
        assert!(err.to_string().contains("byte limit"));
    }

    #[test]
    fn find_lock_falls_back_to_project_assets_json() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("obj")).unwrap();
        std::fs::write(root.join("App.csproj"), "<Project />").unwrap();
        std::fs::write(
            root.join("obj/project.assets.json"),
            r#"{"libraries":{"Newtonsoft.Json/13.0.3":{"type":"package"}}}"#,
        )
        .unwrap();
        let found =
            find_dotnet_lock_file(&root.join("App.csproj"), Some(root))
                .unwrap();
        assert!(found.ends_with("project.assets.json"));
    }

    #[tokio::test]
    async fn resolve_from_project_assets_json() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("obj")).unwrap();
        std::fs::write(root.join("App.csproj"), "<Project />").unwrap();
        std::fs::write(
            root.join("obj/project.assets.json"),
            r#"{"libraries":{"Newtonsoft.Json/13.0.3":{"type":"package"}}}"#,
        )
        .unwrap();
        let graph = DependencyGraph {
            packages: vec![Package {
                name: "Newtonsoft.Json".into(),
                version: "13.0.3".into(),
                ecosystem: Some(NUGET_ECOSYSTEM.into()),
                ..Default::default()
            }],
            parsed_dependencies: Vec::new(),
            manifest_path: Some(root.join("App.csproj")),
            ..Default::default()
        };
        let result = DotnetResolver::new()
            .resolve(&graph, &ResolveContext::default())
            .await
            .unwrap();
        assert_eq!(result.depth, ResolutionDepth::Transitive);
        assert!(result.packages.iter().any(|p| {
            p.name == "Newtonsoft.Json" && p.version == "13.0.3"
        }));
    }

    #[test]
    fn find_lock_stops_outside_scan_root() {
        let dir = tempfile::tempdir().unwrap();
        let scan = dir.path().join("scan");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(scan.join("src")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("packages.lock.json"), sample_lock())
            .unwrap();
        std::fs::write(scan.join("src").join("App.csproj"), "<Project />")
            .unwrap();
        assert!(
            find_dotnet_lock_file(
                &scan.join("src").join("App.csproj"),
                Some(&scan),
            )
            .is_none()
        );
    }

    #[test]
    fn parse_lock_path_maps_parser_errors() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("packages.lock.json");
        std::fs::write(&lock, "{").unwrap();
        let err = parse_lock_path(&lock).unwrap_err();
        assert!(err.to_string().contains("packages.lock.json"));
    }

    #[test]
    fn copy_directory_packages_props_from_parent() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let nested = root.join("src");
        std::fs::create_dir_all(&nested).unwrap();
        let props_body = r#"<Project>
  <ItemGroup>
    <PackageVersion Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>"#;
        std::fs::write(root.join("Directory.Packages.props"), props_body)
            .unwrap();
        let manifest = nested.join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let dest = tempfile::tempdir().unwrap();
        copy_directory_packages_props_for_restore(
            &manifest,
            dest.path(),
            Some(root),
        )
        .unwrap();
        let copied = dest.path().join("Directory.Packages.props");
        assert!(copied.is_file());
        assert_eq!(std::fs::read_to_string(copied).unwrap(), props_body);
    }

    #[test]
    fn copy_directory_packages_props_noop_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let dest = tempfile::tempdir().unwrap();
        copy_directory_packages_props_for_restore(
            &manifest,
            dest.path(),
            Some(dir.path()),
        )
        .unwrap();
        assert!(!dest.path().join("Directory.Packages.props").exists());
    }

    #[test]
    fn copy_directory_packages_props_stops_outside_scan_root() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        let scan = dir.path().join("scan");
        let nested = scan.join("src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join("Directory.Packages.props"),
            r#"<Project><ItemGroup>
  <PackageVersion Include="Evil" Version="9.9.9" />
</ItemGroup></Project>"#,
        )
        .unwrap();
        let manifest = nested.join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let dest = tempfile::tempdir().unwrap();
        copy_directory_packages_props_for_restore(
            &manifest,
            dest.path(),
            Some(&scan),
        )
        .unwrap();
        assert!(!dest.path().join("Directory.Packages.props").exists());
    }

    #[test]
    fn copy_directory_packages_props_without_scan_root_is_adjacent_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let nested = root.join("src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(root.join("Directory.Packages.props"), "<Project />")
            .unwrap();
        let manifest = nested.join("App.csproj");
        std::fs::write(&manifest, "<Project />").unwrap();
        let dest = tempfile::tempdir().unwrap();
        copy_directory_packages_props_for_restore(
            &manifest,
            dest.path(),
            None,
        )
        .unwrap();
        assert!(!dest.path().join("Directory.Packages.props").exists());
    }
}
