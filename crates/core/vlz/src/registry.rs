// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::Cell;
#[cfg(any(test, feature = "testing"))]
use std::sync::MutexGuard;
use std::sync::{Arc, Mutex, OnceLock};

use vlz_cve_client::{
    CveProvider, OSV_QUERY_URL, OsvProvider, SharedCveProvider,
};
use vlz_db::{DatabaseBackend, FileIgnoreDb, IgnoreDb};
use vlz_integrity::{BackendDelegatingChecker, IntegrityChecker};
use vlz_manifest_finder::ManifestFinder;
use vlz_manifest_parser::{Parser, Resolver};
use vlz_plugin_macro::vlz_register;
use vlz_reachability_trait::ReachabilityAnalyzer;
use vlz_remediate::{
    ApplyStrategy, BunRemediator, CargoRemediator, ComposerRemediator,
    DartRemediator, GoRemediator, GradleRemediator, MavenRemediator,
    NpmRemediator, NugetRemediator, PnpmRemediator, PythonRemediator,
    Remediator, RubyGemsRemediator, YarnRemediator,
};
use vlz_report::{DefaultReporter, Reporter};
// Keep the optional mem backend crate visible to Cargo when `mem` is enabled
// together with `redb` (`--all-features`). RedB still wins at runtime; this
// import does not register the mem backend.
#[cfg(feature = "mem")]
use vlz_db_mem as _;

/// All possible plug‑in kinds.  The enum makes it easy to route a boxed
/// implementation to the correct registry without needing `Any` tricks.
#[allow(dead_code)]
pub enum Plugin {
    ManifestFinder(Box<dyn ManifestFinder>),
    Parser(Box<dyn Parser>),
    Resolver(Box<dyn Resolver>),
    ReachabilityAnalyzer(Box<dyn ReachabilityAnalyzer>),
    CveProvider(Box<dyn CveProvider>),
    DatabaseBackend(Box<dyn DatabaseBackend>),
    Reporter(Box<dyn Reporter>),
    IntegrityChecker(Box<dyn IntegrityChecker>),
    Remediator(Box<dyn Remediator>),
}

/// Register a plug‑in.  Typical usage (inside a plug‑in crate) is:
///
/// ```ignore
/// vlz_register!(ManifestFinder, MyFinder);   // expands to registry::register(Plugin::ManifestFinder(...))
/// ```
///
/// The macro itself lives in the optional `vlz-plugin-macro` crate; the
/// binary only needs the `register` function.
pub fn register(plugin: Plugin) {
    // Serialize against parallel tests that clear/ensure global registries.
    #[cfg(any(test, feature = "testing"))]
    let _registry_test_guard = lock_registry_for_test();
    match plugin {
        Plugin::ManifestFinder(f) => {
            finders().lock().unwrap().push(f);
        }
        Plugin::Parser(p) => {
            parsers().lock().unwrap().push(p);
        }
        Plugin::Resolver(r) => {
            resolvers().lock().unwrap().push(r);
        }
        Plugin::ReachabilityAnalyzer(r) => {
            reachability_analyzers().lock().unwrap().push(r);
        }
        Plugin::CveProvider(cp) => {
            let boxed: Box<dyn CveProvider + Send + Sync> = cp;
            providers().lock().unwrap().push(Arc::from(boxed));
        }
        Plugin::DatabaseBackend(db) => {
            db_backends().lock().unwrap().push(db);
        }
        Plugin::Reporter(r) => {
            reporters().lock().unwrap().push(r);
        }
        Plugin::IntegrityChecker(ic) => {
            integrity_checkers().lock().unwrap().push(ic);
        }
        Plugin::Remediator(r) => {
            remediators().lock().unwrap().push(r);
        }
    }
}

/// Ensures at least one database backend is registered (e.g. RedB when built with `redb` feature).
/// Call this at startup so the default backend is used when no plugin has registered one.
#[cfg(feature = "redb")]
#[allow(dead_code)]
pub fn ensure_default_db_backend() {
    let mut backends = db_backends().lock().unwrap();
    if backends.is_empty() {
        let path = vlz_db_redb::RedbBackend::default_path();
        backends.push(Box::new(with_active_sealer(
            vlz_db_redb::RedbBackend::default(),
            &path,
        )));
    }
}

/// Registers the default RedB backend with an explicit path and TTL (OP-002, OP-003, OP-004).
#[cfg(feature = "redb")]
pub fn ensure_default_db_backend_with_path(
    path: std::path::PathBuf,
    ttl_secs: u64,
) -> Result<(), vlz_db::DatabaseError> {
    let mut backends = db_backends().lock().unwrap();
    if backends.is_empty() {
        let backend =
            vlz_db_redb::RedbBackend::with_path(path.clone(), ttl_secs)?;
        backends.push(Box::new(with_active_sealer(backend, &path)));
    }
    Ok(())
}

/// Attaches the build's cache seal (SEC-004 / SEC-005), if any.
#[cfg(feature = "redb")]
fn with_active_sealer(
    backend: vlz_db_redb::RedbBackend,
    path: &std::path::Path,
) -> vlz_db_redb::RedbBackend {
    match vlz_integrity::active_entry_sealer(path) {
        Some(sealer) => backend.with_sealer(sealer),
        None => backend,
    }
}

/// Registers the in-memory CVE cache backend (ephemeral; Docker / mem builds).
/// When both `redb` and `mem` are enabled (e.g. `cargo clippy --all-features`),
/// RedB wins; this path is compiled only for mem-only builds.
#[cfg(all(feature = "mem", not(feature = "redb")))]
pub fn ensure_default_db_backend_mem(
    ttl_secs: u64,
) -> Result<(), vlz_db::DatabaseError> {
    let mut backends = db_backends().lock().unwrap();
    if backends.is_empty() {
        backends.push(Box::new(vlz_db_mem::MemBackend::new(ttl_secs)));
    }
    Ok(())
}

/// Open the portable JSON ignore DB, migrating from legacy RedB when possible.
pub fn open_ignore_db(
    path: std::path::PathBuf,
) -> Result<Box<dyn IgnoreDb>, vlz_db::DatabaseError> {
    let path = resolve_ignore_path_for_open(path)?;
    Ok(Box::new(FileIgnoreDb::with_path(path)?))
}

fn resolve_ignore_path_for_open(
    path: std::path::PathBuf,
) -> Result<std::path::PathBuf, vlz_db::DatabaseError> {
    let is_redb = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("redb"));
    if is_redb {
        #[cfg(feature = "redb")]
        {
            let json_path = path.with_extension("json");
            let _ =
                vlz_db_redb::migrate_ignore_redb_to_json(&path, &json_path)?;
            return Ok(json_path);
        }
        #[cfg(not(feature = "redb"))]
        {
            return Err(vlz_db::DatabaseError::Other(
                "Legacy RedB ignore database paths are not supported in this \
                 build. Export false-positives to JSON (vlz-ignore.json) and \
                 pass --ignore-db / VLZ_IGNORE_DB to that file."
                    .into(),
            ));
        }
    }
    #[cfg(feature = "redb")]
    {
        let legacy = vlz_db::legacy_redb_path_for_json(&path);
        if legacy.exists() && path.exists() {
            log::warn!(
                "Both {} and {} exist; using the JSON ignore DB and not \
                 migrating legacy RedB entries. Remove the JSON file to \
                 re-run migration, or copy markings manually.",
                legacy.display(),
                path.display()
            );
        }
        // Best-effort: an unreadable/incompatible legacy RedB must not block
        // opening the JSON ignore path (fail-closed scan still applies to the
        // JSON file itself).
        if let Err(e) =
            vlz_db_redb::migrate_ignore_redb_to_json(&legacy, &path)
        {
            log::warn!(
                "Skipping legacy ignore migration from {}: {}",
                legacy.display(),
                e
            );
        }
    }
    Ok(path)
}

/// Ensures language finders are registered (when language features enabled).
/// Call this at startup so default finders are used.
pub fn ensure_default_manifest_finder() {
    let mut f = finders().lock().unwrap();
    #[cfg(feature = "python")]
    if !f.iter().any(|x| x.language_name() == "python") {
        f.push(Box::new(vlz_python::PythonManifestFinder::new()));
    }
    #[cfg(feature = "rust")]
    if !f.iter().any(|x| x.language_name() == "rust") {
        f.push(Box::new(vlz_rust::RustManifestFinder::new()));
    }
    #[cfg(feature = "go")]
    if !f.iter().any(|x| x.language_name() == "go") {
        f.push(Box::new(vlz_go::GoManifestFinder::new()));
    }
    #[cfg(feature = "javascript")]
    if !f.iter().any(|x| x.language_name() == "javascript") {
        f.push(Box::new(vlz_javascript::JsManifestFinder::new()));
    }
    #[cfg(feature = "java")]
    if !f.iter().any(|x| x.language_name() == "java") {
        f.push(Box::new(vlz_java::JavaManifestFinder::new()));
    }
    #[cfg(feature = "ruby")]
    if !f.iter().any(|x| x.language_name() == "ruby") {
        f.push(Box::new(vlz_ruby::RubyManifestFinder::new()));
    }
    #[cfg(feature = "php")]
    if !f.iter().any(|x| x.language_name() == "php") {
        f.push(Box::new(vlz_php::PhpManifestFinder::new()));
    }
    #[cfg(feature = "dotnet")]
    if !f.iter().any(|x| x.language_name() == "dotnet") {
        f.push(Box::new(vlz_dotnet::DotnetManifestFinder::new()));
    }
    #[cfg(feature = "dart")]
    if !f.iter().any(|x| x.language_name() == "dart") {
        f.push(Box::new(vlz_dart::DartManifestFinder::new()));
    }
    #[cfg(feature = "sbom")]
    if !f.iter().any(|x| x.language_name() == "sbom") {
        f.push(Box::new(vlz_sbom::SbomManifestFinder::new()));
    }
}

/// Ensures language parsers are registered (when language features enabled).
/// Deduplicates by `Parser::language_name` (same pattern as finders/resolvers).
pub fn ensure_default_parser() {
    let mut p = parsers().lock().unwrap();
    #[cfg(feature = "python")]
    if !p.iter().any(|x| x.language_name() == "python") {
        p.push(Box::new(vlz_python::RequirementsTxtParser::new()));
    }
    #[cfg(feature = "rust")]
    if !p.iter().any(|x| x.language_name() == "rust") {
        p.push(Box::new(vlz_rust::CargoTomlParser::new()));
    }
    #[cfg(feature = "go")]
    if !p.iter().any(|x| x.language_name() == "go") {
        p.push(Box::new(vlz_go::GoModParser::new()));
    }
    #[cfg(feature = "javascript")]
    if !p.iter().any(|x| x.language_name() == "javascript") {
        p.push(Box::new(vlz_javascript::JsManifestParser::new()));
    }
    #[cfg(feature = "java")]
    if !p.iter().any(|x| x.language_name() == "java") {
        p.push(Box::new(vlz_java::JavaManifestParser::new()));
    }
    #[cfg(feature = "ruby")]
    if !p.iter().any(|x| x.language_name() == "ruby") {
        p.push(Box::new(vlz_ruby::RubyManifestParser::new()));
    }
    #[cfg(feature = "php")]
    if !p.iter().any(|x| x.language_name() == "php") {
        p.push(Box::new(vlz_php::PhpManifestParser::new()));
    }
    #[cfg(feature = "dotnet")]
    if !p.iter().any(|x| x.language_name() == "dotnet") {
        p.push(Box::new(vlz_dotnet::DotnetManifestParser::new()));
    }
    #[cfg(feature = "dart")]
    if !p.iter().any(|x| x.language_name() == "dart") {
        p.push(Box::new(vlz_dart::DartManifestParser::new()));
    }
    #[cfg(feature = "sbom")]
    if !p.iter().any(|x| x.language_name() == "sbom") {
        p.push(Box::new(vlz_sbom::SbomParser::new()));
    }
}

/// Ensures language resolvers are registered (when language features enabled).
pub fn ensure_default_resolver() {
    let mut r = resolvers().lock().unwrap();
    #[cfg(feature = "python")]
    if !r.iter().any(|x| x.language_name() == "python") {
        r.push(Box::new(vlz_python::DirectOnlyResolver::new()));
    }
    #[cfg(feature = "rust")]
    if !r.iter().any(|x| x.language_name() == "rust") {
        r.push(Box::new(vlz_rust::CargoResolver::new()));
    }
    #[cfg(feature = "go")]
    if !r.iter().any(|x| x.language_name() == "go") {
        r.push(Box::new(vlz_go::GoResolver::new()));
    }
    #[cfg(feature = "javascript")]
    if !r.iter().any(|x| x.language_name() == "javascript") {
        r.push(Box::new(vlz_javascript::JsResolver::new()));
    }
    #[cfg(feature = "java")]
    if !r.iter().any(|x| x.language_name() == "java") {
        r.push(Box::new(vlz_java::JavaResolver::new()));
    }
    #[cfg(feature = "ruby")]
    if !r.iter().any(|x| x.language_name() == "ruby") {
        r.push(Box::new(vlz_ruby::RubyResolver::new()));
    }
    #[cfg(feature = "php")]
    if !r.iter().any(|x| x.language_name() == "php") {
        r.push(Box::new(vlz_php::PhpResolver::new()));
    }
    #[cfg(feature = "dotnet")]
    if !r.iter().any(|x| x.language_name() == "dotnet") {
        r.push(Box::new(vlz_dotnet::DotnetResolver::new()));
    }
    #[cfg(feature = "dart")]
    if !r.iter().any(|x| x.language_name() == "dart") {
        r.push(Box::new(vlz_dart::DartResolver::new()));
    }
    #[cfg(feature = "sbom")]
    if !r.iter().any(|x| x.language_name() == "sbom") {
        r.push(Box::new(vlz_sbom::SbomResolver::new()));
    }
}

/// Ensures language-specific Tier B reachability analyzers are registered.
pub fn ensure_default_reachability_analyzer() {
    let mut analyzers = reachability_analyzers().lock().unwrap();
    #[cfg(feature = "python")]
    if !analyzers.iter().any(|x| x.language_name() == "python") {
        analyzers.push(Box::new(vlz_python::PythonTierBAnalyzer::new()));
    }
    #[cfg(feature = "rust")]
    if !analyzers.iter().any(|x| x.language_name() == "rust") {
        analyzers.push(Box::new(vlz_rust::RustTierBAnalyzer::new()));
    }
    #[cfg(feature = "go")]
    if !analyzers.iter().any(|x| x.language_name() == "go") {
        analyzers.push(Box::new(vlz_go::GoTierBAnalyzer::new()));
    }
    #[cfg(feature = "javascript")]
    if !analyzers.iter().any(|x| x.language_name() == "javascript") {
        analyzers.push(Box::new(vlz_javascript::JsTierBAnalyzer::new()));
    }
    #[cfg(feature = "java")]
    if !analyzers.iter().any(|x| x.language_name() == "java") {
        analyzers.push(Box::new(vlz_java::JavaTierBAnalyzer::new()));
    }
    #[cfg(feature = "ruby")]
    if !analyzers.iter().any(|x| x.language_name() == "ruby") {
        analyzers.push(Box::new(vlz_ruby::RubyTierBAnalyzer::new()));
    }
    #[cfg(feature = "php")]
    if !analyzers.iter().any(|x| x.language_name() == "php") {
        analyzers.push(Box::new(vlz_php::PhpTierBAnalyzer::new()));
    }
    #[cfg(feature = "dart")]
    if !analyzers.iter().any(|x| x.language_name() == "dart") {
        analyzers.push(Box::new(vlz_dart::DartTierBAnalyzer::new()));
    }
    #[cfg(feature = "dotnet")]
    if !analyzers.iter().any(|x| x.language_name() == "dotnet") {
        analyzers.push(Box::new(vlz_dotnet::DotnetTierBAnalyzer::new()));
    }
}

/// Ensures at least one CVE provider is registered (default OSV.dev provider).
/// Call this at startup so the default provider is used when no plugin has registered one.
/// When the `nvd` feature is enabled, also registers the NVD provider.
pub fn ensure_default_cve_provider(cfg: &crate::config::EffectiveConfig) {
    #[cfg(any(test, feature = "testing"))]
    let _registry_test_guard = lock_registry_for_test();
    vlz_cve_client::ensure_default_decoders();
    let mut providers = providers().lock().unwrap();
    // In test builds, avoid network access in tests that run commands without
    // explicitly selecting a provider (e.g. `vlz preload`).
    //
    // We still register a provider named `osv` so tests that explicitly
    // request `--provider osv` can rely on the provider name for cache
    // lookups.
    #[cfg(feature = "testing")]
    {
        use crate::mocks::OsvMockCveProvider;
        if !providers.iter().any(|p| p.name() == "osv") {
            // Append, rather than insert, to preserve any test-registered
            // provider ordering (resolved names wrap registry Arcs; lookup
            // does not drain, so a later scan still sees the same provider).
            providers.push(Arc::new(OsvMockCveProvider));
        }
    }
    let c = cfg.provider_http_connect_timeout_secs;
    let r = cfg.provider_http_request_timeout_secs;
    let crl = cfg.tls_crl_bundle.as_deref();
    if !providers.iter().any(|p| p.name() == "osv") {
        providers.push(Arc::new(
            OsvProvider::with_base_url_timeouts(OSV_QUERY_URL, c, r, crl)
                .expect("OsvProvider HTTP client"),
        ));
    }
    #[cfg(feature = "nvd")]
    {
        if !providers.iter().any(|p| p.name() == "nvd") {
            vlz_cve_provider_nvd::register_nvd_decoder();
            providers.push(Arc::new(
                vlz_cve_provider_nvd::NvdProvider::with_base_url_timeouts(
                    vlz_cve_provider_nvd::NVD_DEFAULT_BASE_URL,
                    c,
                    r,
                    crl,
                )
                .expect("NvdProvider HTTP client"),
            ));
        }
    }
    #[cfg(feature = "github")]
    {
        if !providers.iter().any(|p| p.name() == "github") {
            vlz_cve_provider_github::register_github_decoder();
            providers.push(Arc::new(
                vlz_cve_provider_github::GitHubProvider::with_base_url_timeouts(
                    vlz_cve_provider_github::GITHUB_DEFAULT_ADVISORIES_URL,
                    c,
                    r,
                    crl,
                )
                .expect("GitHubProvider HTTP client"),
            ));
        }
    }
    #[cfg(feature = "sonatype")]
    {
        if !providers.iter().any(|p| p.name() == "sonatype") {
            vlz_cve_provider_sonatype::register_sonatype_decoder();
            providers.push(Arc::new(
                vlz_cve_provider_sonatype::SonatypeProvider::with_base_url_timeouts(
                    vlz_cve_provider_sonatype::OSSINDEX_DEFAULT_BASE_URL,
                    c,
                    r,
                    crl,
                )
                .expect("SonatypeProvider HTTP client"),
            ));
        }
    }
    #[cfg(feature = "testing")]
    {
        use crate::mocks::{CveReturningProvider, PanickingCveProvider};
        if !providers.iter().any(|p| p.name() == "panicking") {
            providers.push(Arc::new(PanickingCveProvider::new()));
        }
        if !providers.iter().any(|p| p.name() == "cve_returning") {
            providers.push(Arc::new(CveReturningProvider::new()));
        }
    }
}

/// Extra CVE providers registered only when `feature = "testing"`
/// (`panicking` and `cve_returning`). OSV mock replaces the network OSV
/// provider and does not add to this count.
#[cfg(any(test, feature = "testing"))]
pub const TESTING_EXTRA_CVE_PROVIDERS: usize = 2;

/// Ensures at least one reporter is registered (default plain-text table reporter).
/// Call this at startup so the default reporter is used when no plugin has registered one.
pub fn ensure_default_reporter() {
    if reporters().lock().unwrap().is_empty() {
        vlz_register!(Reporter, DefaultReporter);
    }
}

/// Ensures at least one integrity checker is registered (delegates to backend's verify_integrity).
pub fn ensure_default_integrity_checker() {
    let mut checkers = integrity_checkers().lock().unwrap();
    if checkers.is_empty() {
        checkers.push(Box::new(BackendDelegatingChecker::new()));
    }
}

/// Ensures default remediators are registered (MOD-011 / NFR-016).
pub fn ensure_default_remediator() {
    let register_if_missing = |strategy: ApplyStrategy, register: fn()| {
        if !remediators()
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.strategy() == strategy)
        {
            register();
        }
    };
    register_if_missing(ApplyStrategy::Npm, || {
        vlz_register!(Remediator, NpmRemediator);
    });
    register_if_missing(ApplyStrategy::Cargo, || {
        vlz_register!(Remediator, CargoRemediator);
    });
    register_if_missing(ApplyStrategy::Python, || {
        vlz_register!(Remediator, PythonRemediator);
    });
    register_if_missing(ApplyStrategy::Yarn, || {
        vlz_register!(Remediator, YarnRemediator);
    });
    register_if_missing(ApplyStrategy::Pnpm, || {
        vlz_register!(Remediator, PnpmRemediator);
    });
    register_if_missing(ApplyStrategy::Bun, || {
        vlz_register!(Remediator, BunRemediator);
    });
    register_if_missing(ApplyStrategy::Go, || {
        vlz_register!(Remediator, GoRemediator);
    });
    register_if_missing(ApplyStrategy::RubyGems, || {
        vlz_register!(Remediator, RubyGemsRemediator);
    });
    register_if_missing(ApplyStrategy::Gradle, || {
        vlz_register!(Remediator, GradleRemediator);
    });
    register_if_missing(ApplyStrategy::Maven, || {
        vlz_register!(Remediator, MavenRemediator);
    });
    register_if_missing(ApplyStrategy::Composer, || {
        vlz_register!(Remediator, ComposerRemediator);
    });
    register_if_missing(ApplyStrategy::Nuget, || {
        vlz_register!(Remediator, NugetRemediator);
    });
    register_if_missing(ApplyStrategy::Dart, || {
        vlz_register!(Remediator, DartRemediator);
    });
}

// ---------------------------------------------------------------------
// Global registries – OnceLock + helpers so `main.rs` can read them.
// ---------------------------------------------------------------------

pub fn finders() -> &'static Mutex<Vec<Box<dyn ManifestFinder>>> {
    static FINDERS: OnceLock<Mutex<Vec<Box<dyn ManifestFinder>>>> =
        OnceLock::new();
    FINDERS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn parsers() -> &'static Mutex<Vec<Box<dyn Parser>>> {
    static PARSERS: OnceLock<Mutex<Vec<Box<dyn Parser>>>> = OnceLock::new();
    PARSERS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn resolvers() -> &'static Mutex<Vec<Box<dyn Resolver>>> {
    static RESOLVERS: OnceLock<Mutex<Vec<Box<dyn Resolver>>>> =
        OnceLock::new();
    RESOLVERS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn providers() -> &'static Mutex<Vec<SharedCveProvider>> {
    static PROVIDERS: OnceLock<Mutex<Vec<SharedCveProvider>>> =
        OnceLock::new();
    PROVIDERS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn reachability_analyzers()
-> &'static Mutex<Vec<Box<dyn ReachabilityAnalyzer>>> {
    static REACHABILITY_ANALYZERS: OnceLock<
        Mutex<Vec<Box<dyn ReachabilityAnalyzer>>>,
    > = OnceLock::new();
    REACHABILITY_ANALYZERS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn db_backends() -> &'static Mutex<Vec<Box<dyn DatabaseBackend>>> {
    static DB_BACKENDS: OnceLock<Mutex<Vec<Box<dyn DatabaseBackend>>>> =
        OnceLock::new();
    DB_BACKENDS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn reporters() -> &'static Mutex<Vec<Box<dyn Reporter>>> {
    static REPORTERS: OnceLock<Mutex<Vec<Box<dyn Reporter>>>> =
        OnceLock::new();
    REPORTERS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn integrity_checkers() -> &'static Mutex<Vec<Box<dyn IntegrityChecker>>> {
    static INTEGRITY_CHECKERS: OnceLock<
        Mutex<Vec<Box<dyn IntegrityChecker>>>,
    > = OnceLock::new();
    INTEGRITY_CHECKERS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn remediators() -> &'static Mutex<Vec<Box<dyn Remediator>>> {
    static REMEDIATORS: OnceLock<Mutex<Vec<Box<dyn Remediator>>>> =
        OnceLock::new();
    REMEDIATORS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Serializes tests that mutate or consume global registries (avoids races with main's run() tests).
#[allow(dead_code)]
pub fn registry_test_mutex() -> &'static Mutex<()> {
    static REGISTRY_TEST_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();
    REGISTRY_TEST_MUTEX.get_or_init(|| Mutex::new(()))
}

thread_local! {
    static REGISTRY_TEST_LOCK_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// RAII guard for [`lock_registry_for_test`]. Nested acquires on the same
/// thread increment a depth counter instead of re-locking (std Mutex is not
/// reentrant).
#[cfg(any(test, feature = "testing"))]
pub struct RegistryTestGuard {
    held: Option<MutexGuard<'static, ()>>,
}

#[cfg(any(test, feature = "testing"))]
impl Drop for RegistryTestGuard {
    fn drop(&mut self) {
        let release = REGISTRY_TEST_LOCK_DEPTH.with(|depth| {
            let current = depth.get();
            if current <= 1 {
                depth.set(0);
                true
            } else {
                depth.set(current - 1);
                false
            }
        });
        if release {
            self.held.take();
        }
    }
}

/// Acquire the registry test mutex (reentrant on the calling thread).
///
/// Prefer this over locking [`registry_test_mutex`] directly so
/// `clear_*` / `register` / `ensure_default_cve_provider` can nest safely.
#[cfg(any(test, feature = "testing"))]
pub fn lock_registry_for_test() -> RegistryTestGuard {
    REGISTRY_TEST_LOCK_DEPTH.with(|depth| {
        let current = depth.get();
        if current > 0 {
            depth.set(current + 1);
            return RegistryTestGuard { held: None };
        }
        let held = registry_test_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        depth.set(1);
        RegistryTestGuard { held: Some(held) }
    })
}

/// Clear registries for test use. Call before registering mocks (e.g. FailingResolver).
#[cfg(any(test, feature = "testing"))]
pub fn clear_resolvers() {
    let _registry_test_guard = lock_registry_for_test();
    resolvers().lock().unwrap().clear();
}

#[cfg(any(test, feature = "testing"))]
pub fn clear_providers() {
    let _registry_test_guard = lock_registry_for_test();
    providers().lock().unwrap().clear();
}

#[cfg(any(test, feature = "testing"))]
pub fn clear_db_backends() {
    let _registry_test_guard = lock_registry_for_test();
    db_backends().lock().unwrap().clear();
}

#[cfg(any(test, feature = "testing"))]
pub fn clear_reporters() {
    let _registry_test_guard = lock_registry_for_test();
    reporters().lock().unwrap().clear();
}

#[cfg(any(test, feature = "testing"))]
pub fn clear_reachability_analyzers() {
    let _registry_test_guard = lock_registry_for_test();
    reachability_analyzers().lock().unwrap().clear();
}

#[cfg(any(test, feature = "testing"))]
pub fn clear_integrity_checkers() {
    let _registry_test_guard = lock_registry_for_test();
    integrity_checkers().lock().unwrap().clear();
}

#[cfg(any(test, feature = "testing"))]
pub fn clear_remediators() {
    let _registry_test_guard = lock_registry_for_test();
    remediators().lock().unwrap().clear();
}

// ---------------------------------------------------------------------
// Unit tests – mutate global registries. Single test runs all steps
// sequentially to avoid races when tests run in parallel.
// ---------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    fn clear_finders() {
        finders().lock().unwrap().clear();
    }
    fn clear_parsers() {
        parsers().lock().unwrap().clear();
    }
    fn clear_resolvers() {
        resolvers().lock().unwrap().clear();
    }
    fn clear_providers() {
        providers().lock().unwrap().clear();
    }
    fn clear_reachability_analyzers() {
        reachability_analyzers().lock().unwrap().clear();
    }
    fn clear_db_backends() {
        db_backends().lock().unwrap().clear();
    }
    fn clear_reporters() {
        reporters().lock().unwrap().clear();
    }
    fn clear_integrity_checkers() {
        integrity_checkers().lock().unwrap().clear();
    }

    /// Registry behavior: register() pushes to correct registry; ensure_default_*
    /// add one impl when empty and are idempotent. All steps in one test to avoid
    /// global-state races when tests run in parallel.
    #[test]
    fn test_registry_register_and_ensure_defaults() {
        let _guard = lock_registry_for_test();
        // 1) register(Plugin) pushes to the correct registry
        clear_finders();
        #[cfg(feature = "python")]
        register(Plugin::ManifestFinder(Box::new(
            vlz_python::PythonManifestFinder::new(),
        )));
        #[cfg(not(feature = "python"))]
        {
            // When python is disabled, no finder to register; skip this assertion
        }
        #[cfg(feature = "python")]
        assert_eq!(finders().lock().unwrap().len(), 1);

        clear_parsers();
        #[cfg(feature = "python")]
        register(Plugin::Parser(Box::new(
            vlz_python::RequirementsTxtParser::new(),
        )));
        #[cfg(feature = "python")]
        assert_eq!(parsers().lock().unwrap().len(), 1);

        clear_resolvers();
        #[cfg(feature = "python")]
        register(Plugin::Resolver(Box::new(
            vlz_python::DirectOnlyResolver::new(),
        )));
        #[cfg(feature = "python")]
        assert_eq!(resolvers().lock().unwrap().len(), 1);

        clear_reachability_analyzers();
        #[cfg(feature = "python")]
        register(Plugin::ReachabilityAnalyzer(Box::new(
            vlz_python::PythonTierBAnalyzer::new(),
        )));
        #[cfg(feature = "python")]
        assert_eq!(reachability_analyzers().lock().unwrap().len(), 1);

        clear_providers();
        register(Plugin::CveProvider(Box::new(OsvProvider::default())));
        assert_eq!(providers().lock().unwrap().len(), 1);

        clear_reporters();
        register(Plugin::Reporter(Box::new(DefaultReporter::new())));
        assert_eq!(reporters().lock().unwrap().len(), 1);

        clear_integrity_checkers();
        register(Plugin::IntegrityChecker(Box::new(
            BackendDelegatingChecker::new(),
        )));
        assert_eq!(integrity_checkers().lock().unwrap().len(), 1);

        #[cfg(feature = "redb")]
        {
            clear_db_backends();
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("reg.redb");
            let backend = vlz_db_redb::RedbBackend::with_path(path, 3600)
                .expect("RedbBackend::with_path");
            register(Plugin::DatabaseBackend(Box::new(backend)));
            assert_eq!(db_backends().lock().unwrap().len(), 1);
        }
        #[cfg(all(feature = "mem", not(feature = "redb")))]
        {
            clear_db_backends();
            ensure_default_db_backend_mem(3600).expect("mem backend");
            assert_eq!(db_backends().lock().unwrap().len(), 1);
            ensure_default_db_backend_mem(3600).expect("mem idempotent");
            assert_eq!(db_backends().lock().unwrap().len(), 1);
        }

        // 2) ensure_default_* when empty add one per language; second call is idempotent
        #[cfg(any(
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
        ))]
        {
            let expected: usize = [
                cfg!(feature = "python"),
                cfg!(feature = "rust"),
                cfg!(feature = "go"),
                cfg!(feature = "javascript"),
                cfg!(feature = "java"),
                cfg!(feature = "ruby"),
                cfg!(feature = "php"),
                cfg!(feature = "dotnet"),
                cfg!(feature = "dart"),
                cfg!(feature = "sbom"),
            ]
            .into_iter()
            .filter(|b| *b)
            .count();

            clear_finders();
            ensure_default_manifest_finder();
            assert_eq!(finders().lock().unwrap().len(), expected);
            ensure_default_manifest_finder();
            assert_eq!(finders().lock().unwrap().len(), expected);

            clear_parsers();
            ensure_default_parser();
            assert_eq!(parsers().lock().unwrap().len(), expected);
            ensure_default_parser();
            assert_eq!(parsers().lock().unwrap().len(), expected);

            clear_resolvers();
            ensure_default_resolver();
            assert_eq!(resolvers().lock().unwrap().len(), expected);
            ensure_default_resolver();
            assert_eq!(resolvers().lock().unwrap().len(), expected);

            // SBOM has no Tier B analyzer; reachability count excludes sbom.
            let expected_reachability =
                expected - if cfg!(feature = "sbom") { 1 } else { 0 };
            clear_reachability_analyzers();
            ensure_default_reachability_analyzer();
            assert_eq!(
                reachability_analyzers().lock().unwrap().len(),
                expected_reachability
            );
            ensure_default_reachability_analyzer();
            assert_eq!(
                reachability_analyzers().lock().unwrap().len(),
                expected_reachability
            );
        }

        clear_providers();
        let cve_cfg = crate::config::EffectiveConfig {
            provider_http_connect_timeout_secs:
                vlz_cve_client::DEFAULT_PROVIDER_HTTP_CONNECT_TIMEOUT_SECS,
            provider_http_request_timeout_secs:
                vlz_cve_client::DEFAULT_PROVIDER_HTTP_REQUEST_TIMEOUT_SECS,
            ..Default::default()
        };
        ensure_default_cve_provider(&cve_cfg);
        // testing builds register osv mock plus panicking and cve_returning.
        let expected_providers = 1
            + if cfg!(feature = "nvd") { 1 } else { 0 }
            + if cfg!(feature = "github") { 1 } else { 0 }
            + if cfg!(feature = "sonatype") { 1 } else { 0 }
            + if cfg!(feature = "testing") {
                TESTING_EXTRA_CVE_PROVIDERS
            } else {
                0
            };
        assert_eq!(providers().lock().unwrap().len(), expected_providers);
        ensure_default_cve_provider(&cve_cfg);
        assert_eq!(providers().lock().unwrap().len(), expected_providers);

        clear_reporters();
        ensure_default_reporter();
        assert_eq!(reporters().lock().unwrap().len(), 1);
        ensure_default_reporter();
        assert_eq!(reporters().lock().unwrap().len(), 1);

        clear_integrity_checkers();
        ensure_default_integrity_checker();
        assert_eq!(integrity_checkers().lock().unwrap().len(), 1);
        ensure_default_integrity_checker();
        assert_eq!(integrity_checkers().lock().unwrap().len(), 1);

        clear_remediators();
        ensure_default_remediator();
        {
            let rem = remediators().lock().unwrap();
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Npm));
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Cargo));
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Python));
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Yarn));
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Pnpm));
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Bun));
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Go));
            assert!(
                rem.iter().any(|r| r.strategy() == ApplyStrategy::RubyGems)
            );
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Gradle));
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Maven));
            assert!(
                rem.iter().any(|r| r.strategy() == ApplyStrategy::Composer)
            );
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Nuget));
            assert!(rem.iter().any(|r| r.strategy() == ApplyStrategy::Dart));
            assert_eq!(rem.len(), 13);
        }
        ensure_default_remediator();
        assert_eq!(remediators().lock().unwrap().len(), 13);

        // 3) ensure_default_db_backend_with_path (redb) when empty adds one
        #[cfg(feature = "redb")]
        {
            clear_db_backends();
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ensure.redb");
            ensure_default_db_backend_with_path(path.clone(), 3600)
                .expect("ensure_default_db_backend_with_path");
            let backends = db_backends().lock().unwrap();
            let expected = vlz_integrity::active_entry_sealer(&path)
                .map_or(vlz_db::INTEGRITY_LABEL_DISABLED, |s| s.label());
            assert_eq!(backends[0].integrity_label(), expected);
            assert_ne!(expected, vlz_db::INTEGRITY_LABEL_NOT_PERSISTED);
        }

        // 4) ensure_default_db_backend_with_path idempotent (redb)
        #[cfg(feature = "redb")]
        {
            clear_db_backends();
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("test.redb");
            let result = ensure_default_db_backend_with_path(path, 3600);
            assert!(result.is_ok());
            assert_eq!(db_backends().lock().unwrap().len(), 1);
            let path2 = dir.path().join("test2.redb");
            let result2 = ensure_default_db_backend_with_path(path2, 3600);
            assert!(result2.is_ok());
            assert_eq!(db_backends().lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn open_ignore_db_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vlz-ignore.json");
        let db = open_ignore_db(path.clone()).expect("open");
        db.mark("CVE-1", "c", None).unwrap();
        let db2 = open_ignore_db(path).expect("reopen");
        assert!(db2.is_marked("CVE-1").unwrap());
    }

    #[test]
    fn registry_test_lock_reentrant_with_clear_and_register() {
        let _outer = lock_registry_for_test();
        // Nested acquire must not deadlock (std Mutex is not reentrant).
        let _inner = lock_registry_for_test();
        super::clear_providers();
        register(Plugin::CveProvider(Box::new(OsvProvider::default())));
        assert_eq!(providers().lock().unwrap().len(), 1);
        super::clear_providers();
        assert_eq!(providers().lock().unwrap().len(), 0);
    }
}
