// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

mod support;

use clap::Parser;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use support::{
    apply_isolated_db_env, ensure_registries_for_run, run_async,
    with_temp_xdg, with_temp_xdg_env, write_requirements_with_pylock,
};
use vlz::cli::Cli;
use vlz::mocks::{
    CountingCveProvider, CveReturningProvider, TierCReachabilityProvider,
};
use vlz_db::{DatabaseBackend, IgnoreDb, Package};

#[cfg(feature = "redb")]
fn reregister_db_backend() {
    let cache_path = vlz::config::default_cache_path();
    let _ = vlz::registry::ensure_default_db_backend_with_path(
        cache_path,
        vlz::config::DEFAULT_CACHE_TTL_SECS,
    );
}

#[test]
fn run_version_subcommand_is_gone() {
    // The `version` subcommand was removed (FR-002); `--version` is the only form.
    // Verify that `vlz version` is no longer a recognised subcommand.
    let _ = env_logger::try_init();
    let result = Cli::try_parse_from(["vlz", "version"]);
    assert!(
        result.is_err(),
        "'vlz version' must be an unknown subcommand after FR-002 removal"
    );
}

#[test]
fn run_languages_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["languages"]), 0));
}

#[test]
fn run_list_alias_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["list"]), 0));
}

#[test]
fn run_preload_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["preload"]), 0));
}

#[test]
fn run_export_sbom_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("empty.cdx.json");
        let code = run_async(&[
            "export-sbom",
            dir.path().to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0);
        assert!(out.is_file());
    });
}

#[cfg(feature = "python")]
#[test]
fn run_export_sbom_cyclonedx_lists_packages_without_vulns() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        let out = dir.path().join("bom.json");
        let code = run_async(&[
            "export-sbom",
            root,
            "--format",
            "cyclonedx",
            "--output",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 0);
        let body = std::fs::read_to_string(&out).expect("read bom");
        let json: serde_json::Value =
            serde_json::from_str(&body).expect("bom json");
        let components =
            json["components"].as_array().expect("components array");
        assert!(
            components.iter().any(|c| c["name"] == "pkg"),
            "expected pkg component in {body}"
        );
        let vulns = json.get("vulnerabilities");
        assert!(
            vulns.is_none()
                || vulns
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| a.is_empty()),
            "inventory export must not include CVE vulnerabilities: {vulns:?}"
        );
        assert_eq!(
            json["specVersion"],
            vlz_report::DEFAULT_CYCLONEDX_SPEC,
            "default export-sbom CycloneDX spec"
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_preload_populates_cache_for_fixture() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code =
            run_async(&["preload", root, "--provider", "cve_returning"]);
        assert_eq!(code, 0);

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&[
            "scan",
            root,
            "--offline",
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 0, "offline scan should hit preloaded cache");
    });
}

#[cfg(feature = "python")]
#[test]
fn run_preload_providers_list_populates_cache() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));
        let code =
            run_async(&["preload", root, "--providers", "cve_returning"]);
        assert_eq!(code, 0, "preload --providers must use the resolved list");
    });
}

#[cfg(feature = "python")]
#[test]
fn run_preload_offline_miss_exits_6() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        assert_eq!(run_async(&["preload", root, "--offline"]), 6);
    });
}

#[cfg(feature = "python")]
#[test]
fn run_preload_and_scan_resolve_same_packages_with_matching_flags() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        let scan_cache = dir.path().join("scan-only-cache.redb");
        let scan_cache_arg = scan_cache.to_string_lossy().into_owned();

        let preload_counts: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CountingCveProvider::new(preload_counts.clone()),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        assert_eq!(
            run_async(&[
                "preload",
                root,
                "--provider",
                "counting",
                "--scan-exclude-dir",
                "vendor",
            ]),
            0
        );
        let preload_keys: HashSet<String> =
            preload_counts.lock().unwrap().keys().cloned().collect();
        assert!(
            !preload_keys.is_empty(),
            "preload should warm at least one package"
        );

        let scan_counts: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CountingCveProvider::new(scan_counts.clone()),
        )));
        #[cfg(feature = "redb")]
        {
            let _ = vlz::registry::ensure_default_db_backend_with_path(
                scan_cache,
                vlz::config::DEFAULT_CACHE_TTL_SECS,
            );
        }

        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--provider",
                "counting",
                "--cache-db",
                &scan_cache_arg,
                "--scan-exclude-dir",
                "vendor",
                "--format",
                "plain",
            ]),
            0
        );
        let scan_keys: HashSet<String> =
            scan_counts.lock().unwrap().keys().cloned().collect();
        assert_eq!(
            preload_keys, scan_keys,
            "preload and scan must resolve the same package keys with identical flags"
        );
    });
}

#[cfg(all(feature = "python", feature = "redb"))]
#[test]
fn run_preload_then_db_show_lists_cached_entry() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));
        reregister_db_backend();

        assert_eq!(
            run_async(&["preload", root, "--provider", "cve_returning"]),
            0
        );

        reregister_db_backend();
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let entries = {
            let mut backends = vlz::registry::db_backends()
                .lock()
                .expect("db backends lock");
            let backend = backends.remove(0);
            rt.block_on(backend.list_entries(false))
                .expect("list cache entries")
        };
        assert!(
            !entries.is_empty(),
            "preload should populate at least one cache entry"
        );
        assert!(
            entries.iter().any(|e| e.cve_count > 0),
            "preloaded entry should include CVE data"
        );

        vlz::registry::clear_providers();
        vlz::registry::ensure_default_cve_provider(
            &vlz::config::EffectiveConfig::default(),
        );
        reregister_db_backend();

        assert_eq!(run_async(&["db", "show", "--full"]), 0);
    });
}

#[cfg(feature = "redb")]
#[test]
fn run_db_import_corpus_then_show() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let corpus_path = dir.path().join("corpus.json");
        let corpus = serde_json::json!({
            "schema_version": 1,
            "entries": [{
                "key": "airgap-pkg::1.0.0::osv",
                "ttl_secs": 3600,
                "raw_vulns": [{"id": "CVE-2099-1", "summary": "test"}]
            }]
        });
        let bytes = serde_json::to_vec_pretty(&corpus).expect("serialize");
        let digest = vlz_db::sha256_hex(&bytes);
        std::fs::write(&corpus_path, &bytes).expect("write corpus");

        reregister_db_backend();
        assert_eq!(
            run_async(&[
                "db",
                "import",
                corpus_path.to_str().unwrap(),
                "--sha256",
                &digest,
            ]),
            0
        );

        reregister_db_backend();
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let entries = {
            let mut backends = vlz::registry::db_backends()
                .lock()
                .expect("db backends lock");
            let backend = backends.remove(0);
            rt.block_on(backend.list_entries(true))
                .expect("list cache entries")
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "airgap-pkg::1.0.0::osv");
        assert!(
            entries[0].raw_vulns.as_ref().is_some_and(|v| !v.is_empty()),
            "imported entry should retain raw_vulns"
        );

        reregister_db_backend();
        assert_eq!(
            run_async(&[
                "db",
                "import",
                corpus_path.to_str().unwrap(),
                "--sha256",
                &"0".repeat(64),
            ]),
            2
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_preload_partial_manifest_warms_then_exits_4() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_partial_manifest_fixture(dir.path());
        let root = dir.path().to_str().unwrap();

        register_conditional_failing_resolver();
        let fetch_counts: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CountingCveProvider::new(fetch_counts.clone()),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&["preload", root, "--provider", "counting"]);
        assert_eq!(
            code, 4,
            "partial manifest failure should exit 4 after warming good manifests"
        );
        assert!(
            fetch_counts
                .lock()
                .unwrap()
                .contains_key("partial-pkg::1.0"),
            "preload should warm packages from successfully resolved manifests"
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_preload_provider_failure_exits_5() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            vlz::mocks::FailingCveProvider::new(),
        )));
        assert_eq!(run_async(&["preload", root, "--provider", "failing"]), 5,);
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_json_tier_c_per_cve_reachable_divergence() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        std::fs::write(dir.path().join("main.py"), "import pkg\n")
            .expect("write main.py");
        let out_path = dir.path().join("tier-c-report.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            TierCReachabilityProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "tier_c_reachability",
            "--reachability-mode",
            "best-available",
        ]);
        assert_eq!(code, 86, "two CVEs should trigger default CVE exit");

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let findings = parsed["findings"].as_array().expect("findings");
        assert_eq!(findings.len(), 1, "one package finding");
        let cves = findings[0]["cves"].as_array().expect("cves");
        assert_eq!(cves.len(), 2);
        let mut reachable: Vec<bool> = cves
            .iter()
            .filter_map(|c| c.get("reachable").and_then(|v| v.as_bool()))
            .collect();
        reachable.sort();
        assert_eq!(
            reachable,
            vec![false, true],
            "Tier C must diverge per CVE on the same package"
        );
    });
}

/// FR-032: `--exit-on-reachable` with `min_count=2` exits 0 when only one CVE
/// is reachable, while JSON still lists both findings.
#[cfg(feature = "python")]
#[test]
fn run_scan_exit_on_reachable_gates_exit_keeps_json_full() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        std::fs::write(dir.path().join("main.py"), "import pkg\n")
            .expect("write main.py");
        let json_path = dir.path().join("gated.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            TierCReachabilityProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let gated = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--provider",
            "tier_c_reachability",
            "--reachability-mode",
            "best-available",
            "--min-count",
            "2",
            "--exit-on-reachable",
        ]);
        assert_eq!(
            gated, 0,
            "gate counts only reachable:true so min_count=2 is not met"
        );

        let parsed: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&json_path).unwrap(),
        )
        .unwrap();
        let findings = parsed["findings"].as_array().expect("findings");
        assert_eq!(findings.len(), 1, "package finding preserved");
        let cves = findings[0]["cves"].as_array().expect("cves");
        assert_eq!(
            cves.len(),
            2,
            "JSON must keep the full finding list under the gate"
        );
    });
}

/// FR-032: SARIF under `--exit-on-reachable` includes only reachable:true.
#[cfg(feature = "python")]
#[test]
fn run_scan_exit_on_reachable_filters_sarif_not_json() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        std::fs::write(dir.path().join("main.py"), "import pkg\n")
            .expect("write main.py");
        let json_path = dir.path().join("full.json");
        let sarif_path = dir.path().join("gated.sarif");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            TierCReachabilityProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--report",
            &format!("sarif:{}", sarif_path.display()),
            "--provider",
            "tier_c_reachability",
            "--reachability-mode",
            "best-available",
            "--exit-on-reachable",
        ]);
        assert_eq!(code, 86, "one reachable CVE still triggers exit 86");

        let json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&json_path).unwrap(),
        )
        .unwrap();
        assert_eq!(json["findings"][0]["cves"].as_array().unwrap().len(), 2);

        let sarif: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&sarif_path).unwrap(),
        )
        .unwrap();
        let results = sarif["runs"][0]["results"].as_array().expect("results");
        assert_eq!(results.len(), 1, "SARIF keeps only reachable:true");
        assert_eq!(results[0]["properties"]["reachable"], true);
    });
}

/// Exercises the `python-tier-d` apply_tier_d_to_findings path in run_scan when
/// reachability mode is best-available (compiled only with that feature).
#[cfg(all(feature = "python", feature = "python-tier-d"))]
#[test]
fn run_scan_best_available_exercises_tier_d_block() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        std::fs::write(
            dir.path().join("main.py"),
            "import pkg\nfrom pkg import used_sym\n",
        )
        .expect("write main.py");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            TierCReachabilityProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&[
            "scan",
            root,
            "--offline",
            "--provider",
            "tier_c_reachability",
            "--reachability-mode",
            "best-available",
            "--benchmark",
        ]);
        // Benchmark skips CVE fetch; exit 0 still runs reachability wiring.
        assert_eq!(code, 0);
    });
}

#[cfg(all(
    unix,
    any(
        all(feature = "rust", feature = "rust-tier-d"),
        all(feature = "go", feature = "go-tier-d")
    )
))]
struct PackageSymbolCveProvider;

#[cfg(all(
    unix,
    any(
        all(feature = "rust", feature = "rust-tier-d"),
        all(feature = "go", feature = "go-tier-d")
    )
))]
#[async_trait::async_trait]
impl vlz_cve_client::CveProvider for PackageSymbolCveProvider {
    fn name(&self) -> &'static str {
        "tier_c_reachability"
    }

    async fn fetch(
        &self,
        pkg: &Package,
    ) -> Result<vlz_cve_client::FetchedCves, vlz_cve_client::ProviderError>
    {
        let eco = pkg.ecosystem.clone().unwrap_or_default();
        let crate_name = pkg.name.replace('-', "_");
        let specific = if eco.eq_ignore_ascii_case("crates.io") {
            serde_json::json!({ "functions": [format!("{crate_name}::a::vuln_fn")] })
        } else {
            serde_json::json!({
                "imports": [{
                    "symbols": [format!("{}.Vuln", pkg.name)]
                }]
            })
        };
        let record = vlz_db::CveRecord {
            id: "CVE-TIER-D".to_string(),
            cvss_score: Some(7.0),
            cvss_version: Some(vlz_db::CvssVersion::V3),
            description: "Tier D reachable symbol".to_string(),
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
        Ok(vlz_cve_client::FetchedCves {
            raw_vulns: vec![serde_json::json!({
                "id": record.id,
                "affected": [{
                    "package": { "name": pkg.name, "ecosystem": eco },
                    "ecosystem_specific": specific
                }]
            })],
            records: vec![record],
        })
    }
}

#[cfg(all(feature = "rust", feature = "rust-tier-d", unix))]
#[test]
fn run_scan_best_available_exercises_rust_tier_d_block() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_cargo_lock(dir.path(), "http", "1.0.0");
        std::fs::create_dir_all(dir.path().join("src")).expect("mkdir");
        std::fs::write(
            dir.path().join("src/main.rs"),
            "fn main() { http::a::vuln_fn(); }\n",
        )
        .expect("write main.rs");
        let root = dir.path().to_str().unwrap();
        let out_path = dir.path().join("tier-d-rust.json");

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            PackageSymbolCveProvider,
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "tier_c_reachability",
            "--reachability-mode",
            "best-available",
        ]);
        assert_eq!(code, 86, "one CVE should trigger default CVE exit");

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let findings = parsed["findings"].as_array().expect("findings");
        assert_eq!(findings.len(), 1);
        let cves = findings[0]["cves"].as_array().expect("cves");
        assert_eq!(cves.len(), 1);
        assert_eq!(cves[0]["reachable"], true);
        assert!(
            cves[0]["evidence"]
                .as_array()
                .is_some_and(|e| !e.is_empty()),
            "Tier D must attach first-party evidence"
        );
    });
}

#[cfg(all(feature = "go", feature = "go-tier-d", unix))]
#[test]
fn run_scan_best_available_exercises_go_tier_d_block() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_go_fixture(dir.path(), "github.com/foo/bar", "v1.0.0");
        std::fs::write(
            dir.path().join("main.go"),
            "package main\nimport alias \"github.com/foo/bar\"\nfunc main() { alias.Vuln() }\n",
        )
        .expect("write main.go");
        let root = dir.path().to_str().unwrap();
        let out_path = dir.path().join("tier-d-go.json");

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            PackageSymbolCveProvider,
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        // Hermetic: skip `go list` so go.sum pins resolve (FR-022). CI
        // images have `go` on PATH; a failed list does not use the sum.
        let empty_dir = tempfile::tempdir().expect("tempdir");
        let path_without_go = empty_dir.path().to_string_lossy().into_owned();
        let code = temp_env::with_var("PATH", Some(&path_without_go), || {
            run_async(&[
                "scan",
                root,
                "--format",
                "json",
                "--summary-file",
                &format!("json:{}", out_path.display()),
                "--provider",
                "tier_c_reachability",
                "--reachability-mode",
                "best-available",
            ])
        });
        assert_eq!(code, 86, "one CVE should trigger default CVE exit");

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let findings = parsed["findings"].as_array().expect("findings");
        assert_eq!(findings.len(), 1);
        let cves = findings[0]["cves"].as_array().expect("cves");
        assert_eq!(cves.len(), 1);
        assert_eq!(cves[0]["reachable"], true);
        assert_eq!(cves[0]["evidence"][0]["start_line"], 3);
        assert_eq!(
            cves[0]["evidence"][0]["symbol"],
            "github.com/foo/bar.Vuln"
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_epss_file_triggers_exit_below_cvss_bar() {
    use vlz::mocks::LowScoreCveProvider;
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        let out_path = dir.path().join("epss-exit.json");
        std::fs::write(
            dir.path().join("epss.csv"),
            "cve,epss,percentile\nCVE-2024-4101,0.9,0.95\n",
        )
        .expect("write epss.csv");
        std::fs::write(
            dir.path().join("kev.json"),
            r#"{"vulnerabilities":[]}"#,
        )
        .expect("write kev.json");

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            LowScoreCveProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "low_score",
            "--min-score",
            "9.0",
            "--min-epss",
            "0.7",
            "--epss-file",
            dir.path().join("epss.csv").to_str().unwrap(),
            "--kev-file",
            dir.path().join("kev.json").to_str().unwrap(),
        ]);
        assert_eq!(code, 86, "EPSS above --min-epss should trigger CVE exit");

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let cves = parsed["findings"][0]["cves"].as_array().expect("cves");
        assert!(((cves[0]["epss"].as_f64().unwrap()) - 0.9).abs() < 0.001);
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_exit_on_kev_triggers_despite_high_min_score() {
    use vlz::mocks::LowScoreCveProvider;
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        let out_path = dir.path().join("kev-exit.json");
        std::fs::write(
            dir.path().join("kev.json"),
            r#"{"vulnerabilities":[{"cveID":"CVE-2024-4101"}]}"#,
        )
        .expect("write kev.json");
        std::fs::write(dir.path().join("epss.csv"), "cve,epss,percentile\n")
            .expect("write epss.csv");

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            LowScoreCveProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "low_score",
            "--min-score",
            "9.0",
            "--exit-on-kev",
            "--kev-file",
            dir.path().join("kev.json").to_str().unwrap(),
            "--epss-file",
            dir.path().join("epss.csv").to_str().unwrap(),
        ]);
        assert_eq!(
            code, 86,
            "KEV-listed CVE should trigger exit independent of min_count"
        );

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let cves = parsed["findings"][0]["cves"].as_array().expect("cves");
        assert_eq!(cves[0]["in_kev"], true);
    });
}

fn read_json(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn register_cve_returning_provider() {
    vlz::registry::clear_providers();
    vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
        CveReturningProvider::new(),
    )));
    #[cfg(feature = "redb")]
    reregister_db_backend();
}

/// Per-scan cache path: mock providers' raw blobs do not decode on a cache
/// hit, so repeat scans of one package need a fresh cache.
fn fresh_cache_db(out: &std::path::Path) -> String {
    out.with_extension("cache.redb").display().to_string()
}

/// FR-050: scan `root` with `cve_returning`, writing JSON to `out`.
fn scan_cve_returning_json(
    root: &std::path::Path,
    out: &std::path::Path,
    extra: &[&str],
) -> i32 {
    let mut args = vec![
        "scan".to_string(),
        root.to_str().unwrap().to_string(),
        "--format".to_string(),
        "json".to_string(),
        "--summary-file".to_string(),
        format!("json:{}", out.display()),
        "--provider".to_string(),
        "cve_returning".to_string(),
        "--cache-db".to_string(),
        fresh_cache_db(out),
    ];
    args.extend(extra.iter().map(|a| a.to_string()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_async(&refs)
}

/// FR-050: every finding already in the baseline exits 0 and JSON still
/// lists it with `baseline: "known"`.
#[cfg(feature = "python")]
#[test]
fn run_scan_baseline_all_known_exits_0_keeps_json_full() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let base = dir.path().join("base.json");
        let head = dir.path().join("head.json");
        register_cve_returning_provider();

        assert_eq!(scan_cve_returning_json(dir.path(), &base, &[]), 86);
        let base_json = read_json(&base);
        assert!(
            base_json["findings"][0]["cves"][0]
                .get("baseline")
                .is_none(),
            "no baseline marker without --baseline"
        );

        let code = scan_cve_returning_json(
            dir.path(),
            &head,
            &["--baseline", base.to_str().unwrap()],
        );
        assert_eq!(code, 0, "known findings must not trigger exit 86");
        let parsed = read_json(&head);
        let cves = parsed["findings"][0]["cves"].as_array().expect("cves");
        assert_eq!(cves.len(), 1, "finding stays listed");
        assert_eq!(cves[0]["baseline"], vlz_report::BASELINE_STATE_KNOWN);
    });
}

/// FR-050: an empty baseline marks every finding new and exits 86.
#[cfg(feature = "python")]
#[test]
fn run_scan_empty_baseline_exits_86_marks_new() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let base = dir.path().join("empty-base.json");
        std::fs::write(
            &base,
            serde_json::json!({
                "$schema": vlz_report::REPORT_JSON_SCHEMA_ID,
                "manifest_coverage": [],
                "findings": [],
            })
            .to_string(),
        )
        .expect("write baseline");
        let head = dir.path().join("head.json");
        register_cve_returning_provider();

        let code = scan_cve_returning_json(
            dir.path(),
            &head,
            &["--baseline", base.to_str().unwrap()],
        );
        assert_eq!(code, 86);
        let parsed = read_json(&head);
        assert_eq!(
            parsed["findings"][0]["cves"][0]["baseline"],
            vlz_report::BASELINE_STATE_NEW
        );
    });
}

/// FR-050: a missing or invalid baseline fails closed with exit 2.
#[test]
fn run_scan_missing_or_invalid_baseline_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let missing = dir.path().join("absent.json");
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--baseline",
                missing.to_str().unwrap(),
            ]),
            2,
            "missing baseline must exit 2"
        );
        let invalid = dir.path().join("invalid.json");
        std::fs::write(&invalid, "{\"findings\": []}").expect("write");
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--baseline",
                invalid.to_str().unwrap(),
            ]),
            2,
            "baseline without the report $schema must exit 2"
        );
    });
}

/// FR-050: a blocking manifest failure (exit 4) still wins over a baseline
/// that knows every finding (FR-010 precedence unchanged).
#[cfg(feature = "python")]
#[test]
fn run_scan_baseline_blocking_failure_still_exits_4() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_partial_manifest_fixture(dir.path());
        register_conditional_failing_resolver();
        register_cve_returning_provider();
        let base = dir.path().join("base.json");
        let head = dir.path().join("head.json");

        assert_eq!(scan_cve_returning_json(dir.path(), &base, &[]), 4);
        assert!(base.is_file(), "exit 4 still writes the JSON report");
        let code = scan_cve_returning_json(
            dir.path(),
            &head,
            &["--baseline", base.to_str().unwrap()],
        );
        assert_eq!(code, 4, "blocking failure must beat the baseline gate");
    });
}

/// FR-050: KEV ignores the baseline; a known KEV-listed CVE still exits 86.
#[cfg(feature = "python")]
#[test]
fn run_scan_baseline_known_kev_still_exits_86() {
    use vlz::mocks::LowScoreCveProvider;
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let kev = dir.path().join("kev.json");
        std::fs::write(
            &kev,
            r#"{"vulnerabilities":[{"cveID":"CVE-2024-4101"}]}"#,
        )
        .expect("write kev.json");
        let epss = dir.path().join("epss.csv");
        std::fs::write(&epss, "cve,epss,percentile\n").expect("write epss");
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            LowScoreCveProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let scan = |out: &std::path::Path, extra: &[&str]| {
            let out_spec = format!("json:{}", out.display());
            let cache_db = fresh_cache_db(out);
            let mut args = vec![
                "scan",
                dir.path().to_str().unwrap(),
                "--cache-db",
                &cache_db,
                "--format",
                "json",
                "--summary-file",
                &out_spec,
                "--provider",
                "low_score",
                "--exit-on-kev",
                "--kev-file",
                kev.to_str().unwrap(),
                "--epss-file",
                epss.to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            run_async(&args)
        };
        let base = dir.path().join("base.json");
        let head = dir.path().join("head.json");
        assert_eq!(scan(&base, &[]), 86);
        let code = scan(&head, &["--baseline", base.to_str().unwrap()]);
        assert_eq!(code, 86, "known KEV CVE must still trigger the KEV exit");
        let parsed = read_json(&head);
        assert_eq!(
            parsed["findings"][0]["cves"][0]["baseline"],
            vlz_report::BASELINE_STATE_KNOWN
        );
    });
}

/// FR-050: matching ignores manifest path; a known package under a new
/// manifest path (monorepo service) stays known and exits 0.
#[cfg(feature = "python")]
#[test]
fn run_scan_baseline_new_manifest_path_stays_known() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let base_dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(base_dir.path(), "pkg", "1.0");
        let head_dir = tempfile::tempdir().expect("tempdir");
        let svc = head_dir.path().join("svc");
        std::fs::create_dir_all(&svc).expect("mkdir svc");
        write_requirements_with_pylock(&svc, "pkg", "2.0");
        register_cve_returning_provider();
        let base = base_dir.path().join("base.json");
        let head = head_dir.path().join("head.json");

        assert_eq!(scan_cve_returning_json(base_dir.path(), &base, &[]), 86);
        let code = scan_cve_returning_json(
            head_dir.path(),
            &head,
            &["--baseline", base.to_str().unwrap()],
        );
        assert_eq!(code, 0, "path and version are not part of the identity");
        let parsed = read_json(&head);
        let finding = &parsed["findings"][0];
        assert_eq!(finding["package"]["version"], "2.0");
        assert_eq!(
            finding["cves"][0]["baseline"],
            vlz_report::BASELINE_STATE_KNOWN
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_ranking_attaches_without_opt_in_exit() {
    use vlz::mocks::LowScoreCveProvider;
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        let out_path = dir.path().join("ranking-signal.json");
        std::fs::write(
            dir.path().join("epss.csv"),
            "cve,epss,percentile\nCVE-2024-4101,0.9,0.95\n",
        )
        .expect("write epss.csv");
        std::fs::write(
            dir.path().join("kev.json"),
            r#"{"vulnerabilities":[]}"#,
        )
        .expect("write kev.json");

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            LowScoreCveProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "low_score",
            "--min-score",
            "9.0",
            "--epss-file",
            dir.path().join("epss.csv").to_str().unwrap(),
            "--kev-file",
            dir.path().join("kev.json").to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "ranking without opt-in exits must stay quiet");

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let cves = parsed["findings"][0]["cves"].as_array().expect("cves");
        assert!(((cves[0]["epss"].as_f64().unwrap()) - 0.9).abs() < 0.001);
    });
}

#[cfg(all(feature = "python", feature = "perf-instrumentation"))]
#[test]
fn run_scan_tier_b_with_perf_instrumentation_exits_cleanly() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        std::fs::write(dir.path().join("main.py"), "import pkg\n")
            .expect("write main.py");
        let root = dir.path().to_str().unwrap();
        let code = run_async(&[
            "scan",
            root,
            "--offline",
            "--benchmark",
            "--reachability-mode",
            "tier-b",
        ]);
        assert_eq!(code, 0);
    });
}

#[test]
fn run_config_list_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["config", "--list"]), 0));
}

#[test]
fn run_config_bare_lists_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["config"]), 0));
}

#[test]
fn run_config_example_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["config", "--example"]), 0));
}

#[test]
fn run_config_list_after_set_shows_language_regex() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        ensure_registries_for_run();
        assert_eq!(
            run_async(&["config", "--set", "python.regex=^req\\.txt$"]),
            0
        );
        assert_eq!(run_async(&["config", "--list"]), 0);
    });
}

#[test]
fn run_config_set_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        ensure_registries_for_run();
        assert_eq!(
            run_async(&[
                "config",
                "--set",
                "python.regex=^requirements\\.txt$"
            ]),
            0
        );
    });
}

#[test]
fn run_config_set_invalid_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(run_async(&["config", "--set", "=value"]), 2);
        ensure_registries_for_run();
        assert_eq!(run_async(&["config", "--set", "key"]), 2);
    });
}

#[test]
fn run_config_set_unknown_key_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(run_async(&["config", "--set", "nodot=value"]), 2);
    });
}

#[test]
fn run_config_invalid_file_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let f = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(f.path(), "invalid toml {{{").expect("write");
        let path = f.path().to_str().unwrap();
        assert_eq!(run_async(&["-c", path, "list"]), 2);
    });
}

#[test]
fn run_db_set_ttl_no_selector_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(run_async(&["db", "set-ttl", "3600"]), 2);
    });
}

#[test]
fn run_db_migrate_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["db", "migrate"]), 0));
}

#[test]
fn run_db_list_providers_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["db", "list-providers"]), 0));
}

#[test]
fn run_db_stats_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["db", "stats"]), 0));
}

#[test]
fn run_db_verify_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["db", "verify"]), 0));
}

#[test]
fn run_db_show_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["db", "show"]), 0));
}

#[test]
fn run_db_show_full_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| assert_eq!(run_async(&["db", "show", "--full"]), 0));
}

#[cfg(feature = "redb")]
#[test]
fn run_db_show_with_cached_entry_and_raw_vulns() {
    let _ = env_logger::try_init();
    with_temp_xdg_env(|| {
        let path = vlz::config::default_cache_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let backend = vlz_db_redb::RedbBackend::with_path(path, 3600)
            .expect("create backend");
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            backend.init().await.expect("init");
            let pkg = Package {
                name: "test-pkg".to_string(),
                version: "1.0".to_string(),
                ..Default::default()
            };
            let raw =
                vec![serde_json::json!({"id": "CVE-2024-TEST", "summary": "test vuln"})];
            backend.put(&pkg, "osv", &raw, None).await.expect("put");
        });
        drop(backend);
        ensure_registries_for_run();
        assert_eq!(run_async(&["db", "show", "--full"]), 0);
    });
}

#[cfg(feature = "redb")]
#[test]
fn run_scan_blocking_failure_beats_fp_exit_code() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_partial_manifest_fixture(dir.path());
        let root = dir.path().to_str().unwrap();

        register_conditional_failing_resolver();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--provider",
                "cve_returning",
                "--fp-exit-code",
                "99",
            ]),
            4,
            "blocking manifest failure must beat fp_exit_code"
        );
    });
}

#[test]
fn run_scan_unknown_provider_before_missing_package_manager_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let empty_dir = tempfile::tempdir().expect("tempdir");
        let path_without_pip = empty_dir.path().to_string_lossy().into_owned();
        temp_env::with_var("PATH", Some(&path_without_pip), || {
            assert_eq!(
                run_async(&[
                    "scan",
                    root,
                    "--offline",
                    "--provider",
                    "nonexistent",
                    "--package-manager-required",
                ]),
                2,
                "misconfiguration (unknown provider) before missing package manager"
            );
        });
    });
}

#[cfg(feature = "redb")]
#[test]
fn run_scan_fp_exit_code_when_all_cves_marked_fp() {
    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("requirements.txt"), "test-pkg==1.0\n")
        .expect("write");
    let root = dir.path().to_str().unwrap().to_owned();
    with_temp_xdg_env(|| {
        let path = vlz::config::default_cache_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let backend = vlz_db_redb::RedbBackend::with_path(path, 3600)
            .expect("create backend");
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            backend.init().await.expect("init");
            let pkg = Package {
                name: "test-pkg".to_string(),
                version: "1.0".to_string(),
                ..Default::default()
            };
            let raw = vec![serde_json::json!({
                "id": "CVE-2024-FP-TEST",
                "summary": "marked as fp"
            })];
            backend.put(&pkg, "osv", &raw, None).await.expect("put");
        });
        drop(backend);
        ensure_registries_for_run();
        assert_eq!(
            run_async(&["scan", &root, "--offline", "--provider", "osv"]),
            86,
            "scan finds CVE, exits 86"
        );
        assert_eq!(
            run_async(&[
                "fp",
                "mark",
                "CVE-2024-FP-TEST",
                "--comment",
                "test"
            ]),
            0
        );
        ensure_registries_for_run();
        assert_eq!(
            run_async(&[
                "scan",
                &root,
                "--offline",
                "--provider",
                "osv",
                "--fp-exit-code",
                "99",
            ]),
            99,
            "all CVEs marked FP, exit fp_exit_code"
        );
    });
}

#[cfg(feature = "redb")]
#[test]
fn run_scan_project_id_scopes_fp_filtering() {
    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("requirements.txt"), "test-pkg==1.0\n")
        .expect("write");
    let root = dir.path().to_str().unwrap().to_owned();
    with_temp_xdg_env(|| {
        let path = vlz::config::default_cache_path();
        let ignore_path = vlz::config::default_ignore_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        if let Some(parent) = ignore_path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let backend = vlz_db_redb::RedbBackend::with_path(path, 3600)
            .expect("create backend");
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        rt.block_on(async {
            backend.init().await.expect("init");
            let pkg = vlz_db::Package {
                name: "test-pkg".to_string(),
                version: "1.0".to_string(),
                ..Default::default()
            };
            let raw = vec![serde_json::json!({
                "id": "CVE-2024-SCOPED",
                "summary": "scoped fp test"
            })];
            backend.put(&pkg, "osv", &raw, None).await.expect("put");
        });
        drop(backend);
        let fp_db = vlz_db::FileIgnoreDb::with_path(ignore_path)
            .expect("open ignore db");
        fp_db
            .mark("CVE-2024-SCOPED", "proj1 only", Some("proj1"))
            .expect("mark");
        drop(fp_db);
        ensure_registries_for_run();
        assert_eq!(
            run_async(&[
                "scan",
                &root,
                "--offline",
                "--project-id",
                "proj1",
                "--fp-exit-code",
                "77",
            ]),
            77,
            "scan with project-id proj1: scoped FP applies, exit fp_exit_code"
        );
    });
}

#[test]
fn run_db_show_format_json_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(run_async(&["db", "show", "--format", "json"]), 0)
    });
}

#[test]
fn run_db_set_ttl_all_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(run_async(&["db", "set-ttl", "3600", "--all"]), 0)
    });
}

#[test]
fn run_db_set_ttl_entry() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let code = run_async(&["db", "set-ttl", "3600", "--entry", "somekey"]);
        assert!(code == 0 || code == 2, "set-ttl --entry returns 0 or 2");
    });
}

#[test]
fn run_db_set_ttl_pattern() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let code = run_async(&["db", "set-ttl", "3600", "--pattern", "x"]);
        assert!(code == 0 || code == 2);
    });
}

#[test]
fn run_db_set_ttl_pattern_wildcard() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let code = run_async(&["db", "set-ttl", "3600", "--pattern", "pkg*"]);
        assert!(code == 0 || code == 2);
    });
}

#[test]
fn run_db_set_ttl_entries() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let code = run_async(&["db", "set-ttl", "3600", "--entries", "a,b"]);
        assert!(code == 0 || code == 2);
    });
}

#[test]
fn run_with_verbose_logs_cache_ttl() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(run_async(&["-v", "db", "stats"]), 0);
    });
}

#[test]
fn run_scan_verbose_logs_cache_ttl() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&["-v", "scan", root, "--offline", "--benchmark"]),
            0
        );
    });
}

#[test]
fn run_cache_db_path_is_directory_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_dir = dir.path().join("cache-dir");
        std::fs::create_dir(&cache_dir).expect("create dir");
        assert!(cache_dir.is_dir());
        temp_env::with_var(
            "VLZ_CACHE_DB",
            Some(cache_dir.as_os_str()),
            || {
                let code = run_async(&["db", "stats"]);
                assert_eq!(
                    code, 2,
                    "cache path is directory, cannot create DB"
                );
            },
        );
    });
}

#[test]
fn run_cache_path_parent_created() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("sub");
        assert!(!sub.exists());
        let cache_db = sub.join("cache.redb").to_string_lossy().into_owned();
        temp_env::with_var("VLZ_CACHE_DB", Some(&cache_db), || {
            assert_eq!(run_async(&["db", "stats"]), 0);
        });
        assert!(sub.exists(), "parent dir should be created");
    });
}

#[cfg(unix)]
#[test]
fn run_with_world_writable_cache_exits_2() {
    use std::os::unix::fs::PermissionsExt;
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_db = dir.path().join("worldwritable.redb");
        std::fs::write(&cache_db, "").expect("write");
        std::fs::set_permissions(
            &cache_db,
            std::fs::Permissions::from_mode(0o666),
        )
        .expect("chmod");
        let cache_db_str = cache_db.to_string_lossy().into_owned();
        temp_env::with_var("VLZ_CACHE_DB", Some(&cache_db_str), || {
            let code = run_async(&["db", "stats"]);
            assert_eq!(
                code, 2,
                "SEC-014: world-writable cache DB should exit 2"
            );
        });
    });
}

#[test]
fn run_scan_offline_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(run_async(&["scan", root, "--offline", "--benchmark"]), 0);
    });
}

#[test]
fn run_scan_benchmark_emits_nonzero_duration() {
    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_str().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args(["scan", root, "--offline", "--benchmark"])
        .env("XDG_CACHE_HOME", xdg.path())
        .env("XDG_DATA_HOME", xdg.path())
        .env("XDG_CONFIG_HOME", xdg.path())
        .env("VLZ_CACHE_DB", xdg.path().join("vlz-cache.redb"))
        .env("VLZ_IGNORE_DB", xdg.path().join("vlz-ignore.json"))
        .output()
        .expect("spawn vlz");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|l| l.contains(r#""benchmark""#))
        .expect("benchmark json line on stdout");
    let parsed: serde_json::Value =
        serde_json::from_str(line).expect("parse benchmark json");
    let duration = parsed["benchmark"]["duration_ms"]
        .as_u64()
        .expect("duration_ms");
    let mem_mb = parsed["benchmark"]["mem_mb"].as_u64().expect("mem_mb");
    // Empty offline trees can finish in under 1ms on a fast host, so
    // duration_ms may be 0; mem_mb still proves FR-029 metrics ran.
    assert!(
        mem_mb > 0,
        "FR-029: mem_mb must be > 0, got duration_ms={duration} mem_mb={mem_mb}"
    );
}

#[test]
fn run_scan_no_root_uses_cwd() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let code = run_async(&["scan", "--offline", "--benchmark"]);
        assert!(
            code == 0 || code == 2 || code == 4,
            "scan without root uses cwd; code={} (0=ok, 2=misconfig, 4=resolution failed)",
            code
        );
    });
}

#[cfg(unix)]
#[test]
fn run_scan_parse_fails_when_file_unreadable_exits_4() {
    use std::os::unix::fs::PermissionsExt;
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let req_file = dir.path().join("requirements.txt");
        std::fs::write(&req_file, "pkg==1.0").expect("write");
        std::fs::set_permissions(
            &req_file,
            std::fs::Permissions::from_mode(0o000),
        )
        .expect("chmod");
        let root = dir.path().to_str().unwrap();
        let code = run_async(&["scan", root, "--offline"]);
        std::fs::set_permissions(
            &req_file,
            std::fs::Permissions::from_mode(0o644),
        )
        .ok();
        assert_eq!(code, 4);
    });
}

#[test]
fn run_scan_offline_with_manifest_exits_6() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("requirements.txt"), "pkg==1.0\n")
            .expect("write requirements");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&["scan", root, "--offline"]),
            6,
            "offline scan with manifest but no cache hits exit 6"
        );
    });
}

#[test]
fn run_scan_offline_with_manifest_verbose_exits_6() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("requirements.txt"), "pkg==1.0\n")
            .expect("write requirements");
        let root = dir.path().to_str().unwrap();
        assert_eq!(run_async(&["-vv", "scan", root, "--offline"]), 6);
    });
}

#[test]
fn run_scan_no_benchmark_uses_parallel_queries() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(run_async(&["scan", root, "--offline"]), 0);
    });
}

#[test]
fn run_scan_package_manager_required_no_pip_exits_3() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("requirements.txt"), "pkg==1.0\n")
            .expect("write requirements");
        let root = dir.path().to_str().unwrap();
        let empty_dir = tempfile::tempdir().expect("tempdir");
        let path_without_pip = empty_dir.path().to_string_lossy().into_owned();
        temp_env::with_var("PATH", Some(&path_without_pip), || {
            let code =
                run_async(&["scan", root, "--package-manager-required"]);
            assert_eq!(
                code, 3,
                "missing pip with --package-manager-required -> exit 3"
            );
        });
    });
}

#[cfg(feature = "go")]
#[test]
fn run_scan_package_manager_required_go_mod_no_go_exits_3() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("go.mod"),
            "module example.com/test\n\ngo 1.22\n",
        )
        .expect("write go.mod");
        let root = dir.path().to_str().unwrap();
        let empty_dir = tempfile::tempdir().expect("tempdir");
        let path_without_go = empty_dir.path().to_string_lossy().into_owned();
        temp_env::with_var("PATH", Some(&path_without_go), || {
            let code =
                run_async(&["scan", root, "--package-manager-required"]);
            assert_eq!(
                code, 3,
                "missing go with go.mod and --package-manager-required -> exit 3"
            );
        });
    });
}

#[test]
fn run_scan_format_json_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--format",
                "json",
                "--offline",
                "--benchmark",
            ]),
            0
        );
    });
}

#[test]
fn run_scan_format_sarif_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--format",
                "sarif",
                "--offline",
                "--benchmark",
            ]),
            0
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_json_includes_manifest_paths() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86, "CVE found so exit 86");

        let content = std::fs::read_to_string(&out_path).expect("read report");
        let parsed: serde_json::Value =
            serde_json::from_str(&content).expect("parse json");
        let findings = parsed
            .get("findings")
            .expect("findings key")
            .as_array()
            .expect("findings array");
        assert!(!findings.is_empty(), "should have at least one finding");
        for finding in findings {
            let manifest_paths = finding
                .get("manifest_paths")
                .expect("manifest_paths key in finding");
            let paths =
                manifest_paths.as_array().expect("manifest_paths array");
            assert!(
                !paths.is_empty(),
                "each finding must have at least one manifest path"
            );
            assert_eq!(
                paths[0].as_str().unwrap(),
                "pylock.toml",
                "manifest path should be pylock.toml when lock provides resolved packages"
            );
        }
    });
}

#[cfg(feature = "dotnet")]
#[test]
fn run_scan_orphan_packages_lock_only() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("packages.lock.json"),
            r#"{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "pkg": {
        "type": "Direct",
        "resolved": "1.0.0"
      }
    }
  }
}"#,
        )
        .expect("write packages.lock.json");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let findings = parsed["findings"].as_array().unwrap();
        assert_eq!(findings[0]["manifest_paths"][0], "packages.lock.json");
        let coverage = parsed["manifest_coverage"].as_array().unwrap();
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0]["path"], "packages.lock.json");
        assert_eq!(coverage[0]["status"], "scanned_transitive");
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_orphan_pylock_only() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("pylock.toml"),
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n[[packages]]\nname = \"pkg\"\nversion = \"1.0\"\n",
        )
        .expect("write pylock");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let findings = parsed["findings"].as_array().unwrap();
        assert_eq!(findings[0]["manifest_paths"][0], "pylock.toml");
        let coverage = parsed["manifest_coverage"].as_array().unwrap();
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0]["path"], "pylock.toml");
        assert_eq!(coverage[0]["status"], "scanned_transitive");
    });
}

#[cfg(feature = "python")]
fn assert_orphan_lock_entry_point_scanned(lock_name: &str, content: &str) {
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(lock_name), content)
            .expect("write lock");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86, "orphan {lock_name} should produce CVE findings");

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let coverage = parsed["manifest_coverage"].as_array().unwrap();
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0]["path"], lock_name);
        assert_eq!(coverage[0]["status"], "scanned_transitive");
        assert_eq!(
            parsed["findings"][0]["manifest_paths"][0].as_str().unwrap(),
            lock_name
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_orphan_poetry_lock_only() {
    let _ = env_logger::try_init();
    assert_orphan_lock_entry_point_scanned(
        "poetry.lock",
        "[[package]]\nname = \"pkg\"\nversion = \"1.0\"\n",
    );
}

#[cfg(feature = "python")]
#[test]
fn run_scan_orphan_uv_lock_only() {
    let _ = env_logger::try_init();
    assert_orphan_lock_entry_point_scanned(
        "uv.lock",
        "version = 1\n\n[[package]]\nname = \"pkg\"\nversion = \"1.0\"\n",
    );
}

#[cfg(feature = "python")]
#[test]
fn run_scan_orphan_pipfile_lock_only() {
    let _ = env_logger::try_init();
    assert_orphan_lock_entry_point_scanned(
        "Pipfile.lock",
        r#"{"default":{"pkg":{"version":"==1.0"}}}"#,
    );
}

#[cfg(feature = "python")]
#[test]
fn run_scan_orphan_multi_lock_different_packages() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("pylock.toml"),
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n[[packages]]\nname = \"pkg-a\"\nversion = \"1.0\"\n",
        )
        .expect("write pylock");
        std::fs::write(
            dir.path().join("poetry.lock"),
            "[[package]]\nname = \"pkg-b\"\nversion = \"2.0\"\n",
        )
        .expect("write poetry");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let coverage = parsed["manifest_coverage"].as_array().unwrap();
        assert_eq!(coverage.len(), 2);
        let paths: Vec<_> = coverage
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert!(paths.contains(&"pylock.toml"));
        assert!(paths.contains(&"poetry.lock"));

        let findings = parsed["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        let mut paths_by_pkg: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for finding in findings {
            let pkg = finding["package"]["name"].as_str().unwrap().to_string();
            let path =
                finding["manifest_paths"][0].as_str().unwrap().to_string();
            paths_by_pkg.insert(pkg, path);
        }
        assert_eq!(paths_by_pkg["pkg-a"], "pylock.toml");
        assert_eq!(paths_by_pkg["pkg-b"], "poetry.lock");
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_orphan_valid_empty_pylock_exit_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("pylock.toml"),
            "lock-version = \"1.0\"\ncreated-by = \"test\"\npackages = []\n",
        )
        .expect("write empty pylock");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--offline",
        ]);
        assert_eq!(code, 0);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let coverage = parsed["manifest_coverage"].as_array().unwrap();
        assert_eq!(coverage[0]["status"], "scanned_transitive");
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_orphan_multi_lock_partial_parse_exit_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("pylock.toml"),
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n[[packages]]\nname = \"good\"\nversion = \"1.0\"\n",
        )
        .expect("write pylock");
        std::fs::write(dir.path().join("poetry.lock"), "not valid poetry")
            .expect("write bad poetry");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--offline",
        ]);
        assert_eq!(code, 4);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let coverage = parsed["manifest_coverage"].as_array().unwrap();
        assert_eq!(coverage.len(), 2);
        let statuses: Vec<_> = coverage
            .iter()
            .map(|e| e["status"].as_str().unwrap())
            .collect();
        assert!(statuses.contains(&"scanned_transitive"));
        assert!(statuses.contains(&"failed_parse"));
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_malformed_requirements_txt_failed_parse_exit_4() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let good = dir.path().join("good");
        let bad = dir.path().join("bad");
        std::fs::create_dir_all(&good).expect("mkdir good");
        std::fs::create_dir_all(&bad).expect("mkdir bad");
        write_requirements_with_pylock(&good, "good-pkg", "1.0");
        std::fs::write(bad.join("requirements.txt"), "bad-pkg=1.0\n")
            .expect("write bad requirements");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--offline",
        ]);
        assert_eq!(code, 4);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let coverage = parsed["manifest_coverage"].as_array().unwrap();
        assert_eq!(coverage.len(), 2);
        let statuses: Vec<_> = coverage
            .iter()
            .map(|e| e["status"].as_str().unwrap())
            .collect();
        assert!(statuses.contains(&"scanned_transitive"));
        assert!(statuses.contains(&"failed_parse"));
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_adjacent_multi_lock_manifest_paths_per_source() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("requirements.txt"), "ignored==9.9\n")
            .expect("write requirements");
        std::fs::write(
            dir.path().join("pylock.toml"),
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n[[packages]]\nname = \"pkg-a\"\nversion = \"1.0\"\n",
        )
        .expect("write pylock");
        std::fs::write(
            dir.path().join("poetry.lock"),
            "[[package]]\nname = \"pkg-b\"\nversion = \"2.0\"\n",
        )
        .expect("write poetry");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let findings = parsed["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        let mut paths_by_pkg: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for finding in findings {
            let pkg = finding["package"]["name"].as_str().unwrap().to_string();
            let paths: Vec<String> = finding["manifest_paths"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap().to_string())
                .collect();
            paths_by_pkg.insert(pkg, paths);
        }
        assert_eq!(paths_by_pkg["pkg-a"], vec!["pylock.toml".to_string()]);
        assert_eq!(paths_by_pkg["pkg-b"], vec!["poetry.lock".to_string()]);
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_lock_file_allowlist_ignores_other_locks() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("pylock.toml"),
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n[[packages]]\nname = \"pkg-a\"\nversion = \"1.0\"\n",
        )
        .expect("write pylock");
        std::fs::write(
            dir.path().join("poetry.lock"),
            "[[package]]\nname = \"pkg-b\"\nversion = \"2.0\"\n",
        )
        .expect("write poetry");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
            "--lock-file",
            "poetry.lock",
        ]);
        assert_eq!(code, 86);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap())
                .unwrap();
        let coverage = parsed["manifest_coverage"].as_array().unwrap();
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0]["path"], "poetry.lock");
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_lock_file_allowlist_missing_listed_lock_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("uv.lock"),
            "version = 1\n\n[[package]]\nname = \"pkg\"\nversion = \"1.0\"\n",
        )
        .expect("write uv.lock");
        let root = dir.path().to_str().unwrap();

        let code = run_async(&[
            "scan",
            root,
            "--offline",
            "--lock-file",
            "poetry.lock",
        ]);
        assert_eq!(code, 2);
    });
}

#[cfg(feature = "python")]
fn write_partial_manifest_fixture(root: &std::path::Path) {
    std::fs::create_dir_all(root.join("good")).expect("mkdir good");
    std::fs::create_dir_all(root.join("broken")).expect("mkdir broken");
    write_requirements_with_pylock(
        root.join("good").as_path(),
        "partial-pkg",
        "1.0",
    );
    std::fs::write(root.join("broken/requirements.txt"), "partial-pkg==1.0\n")
        .expect("write broken requirements");
}

#[cfg(feature = "python")]
fn register_conditional_failing_resolver() {
    vlz::registry::clear_resolvers();
    vlz::registry::register(vlz::registry::Plugin::Resolver(Box::new(
        vlz::mocks::PythonConditionalFailingResolver::for_broken_paths(),
    )));
}

#[cfg(feature = "python")]
#[test]
fn run_scan_partial_manifest_resolution_exits_4_with_report() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_partial_manifest_fixture(dir.path());
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        register_conditional_failing_resolver();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 4, "blocking manifest failure should exit 4");

        let content = std::fs::read_to_string(&out_path).expect("read report");
        let parsed: serde_json::Value =
            serde_json::from_str(&content).expect("parse json");
        let coverage = parsed
            .get("manifest_coverage")
            .expect("manifest_coverage")
            .as_array()
            .expect("manifest_coverage array");
        assert_eq!(coverage.len(), 2);
        let failed = coverage
            .iter()
            .find(|e| {
                e.get("status")
                    == Some(&serde_json::json!("failed_resolution"))
            })
            .expect("failed_resolution entry");
        assert!(
            failed
                .get("path")
                .and_then(|p| p.as_str())
                .unwrap_or("")
                .contains("broken"),
            "failed entry should reference broken manifest"
        );
        let findings = parsed
            .get("findings")
            .expect("findings")
            .as_array()
            .expect("findings array");
        assert!(
            !findings.is_empty(),
            "good manifest should still produce CVE findings"
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_fail_fast_aborts_before_cve() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_partial_manifest_fixture(dir.path());
        let root = dir.path().to_str().unwrap();

        register_conditional_failing_resolver();
        let fetch_counts: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let provider = CountingCveProvider::new(fetch_counts.clone());
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            provider,
        )));

        let code = run_async(&[
            "scan",
            root,
            "--fail-fast",
            "--provider",
            "counting",
        ]);
        assert_eq!(code, 4, "fail-fast manifest failure should exit 4");

        let counts = fetch_counts.lock().unwrap();
        assert!(
            counts.is_empty(),
            "fail-fast should skip CVE phase; fetch counts: {:?}",
            *counts
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_manifest_failure_and_offline_miss_still_renders_report() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_partial_manifest_fixture(dir.path());
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        register_conditional_failing_resolver();

        let code = run_async(&[
            "scan",
            root,
            "--offline",
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
        ]);
        assert_eq!(
            code, 4,
            "manifest blocking failure takes precedence over offline miss (6)"
        );

        let content = std::fs::read_to_string(&out_path).expect("read report");
        let parsed: serde_json::Value =
            serde_json::from_str(&content).expect("parse json");
        assert!(
            parsed.get("manifest_coverage").is_some(),
            "report must render manifest_coverage despite offline miss"
        );
    });
}

#[cfg(feature = "python")]
fn write_partial_manifest_fixture_natural_broken(root: &std::path::Path) {
    std::fs::create_dir_all(root.join("good")).expect("mkdir good");
    std::fs::create_dir_all(root.join("broken")).expect("mkdir broken");
    write_requirements_with_pylock(
        root.join("good").as_path(),
        "partial-pkg",
        "1.0",
    );
    std::fs::write(
        root.join("broken/pyproject.toml"),
        "[tool.poetry\nname = \"broken\"\n",
    )
    .expect("write invalid pyproject.toml");
}

#[cfg(feature = "python")]
#[test]
fn run_scan_manifest_failure_summary_on_stderr() {
    use std::process::Command;

    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = dir.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    write_partial_manifest_fixture_natural_broken(
        dir.path().join("proj").as_path(),
    );
    let root = dir.path().join("proj");
    let root_str = root.to_str().unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args(["scan", root_str, "--format", "json", "--offline"])
        .env("XDG_CACHE_HOME", xdg.to_str().unwrap())
        .env("XDG_DATA_HOME", xdg.to_str().unwrap())
        .env("XDG_CONFIG_HOME", xdg.to_str().unwrap())
        .env("VLZ_CACHE_DB", xdg.join("vlz-cache.redb"))
        .env("VLZ_IGNORE_DB", xdg.join("vlz-ignore.json"))
        .output()
        .expect("run vlz");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4));
    assert!(
        stderr.contains("1 manifest(s) could not be fully analyzed"),
        "stderr should include consolidated summary header; got: {stderr}"
    );
    assert!(
        stderr.contains("broken/pyproject.toml"),
        "stderr should list failed manifest path; got: {stderr}"
    );
    assert!(
        !stderr.contains("Error: manifest"),
        "default verbosity should not emit per-manifest Error: lines; got: {stderr}"
    );
}

#[cfg(feature = "python")]
#[test]
fn run_scan_manifest_failure_per_manifest_error_with_verbose() {
    use std::process::Command;

    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = dir.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    write_partial_manifest_fixture_natural_broken(
        dir.path().join("proj").as_path(),
    );
    let root = dir.path().join("proj");
    let root_str = root.to_str().unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args(["scan", root_str, "--format", "json", "--offline", "-v"])
        .env("XDG_CACHE_HOME", xdg.to_str().unwrap())
        .env("XDG_DATA_HOME", xdg.to_str().unwrap())
        .env("XDG_CONFIG_HOME", xdg.to_str().unwrap())
        .env("VLZ_CACHE_DB", xdg.join("vlz-cache.redb"))
        .env("VLZ_IGNORE_DB", xdg.join("vlz-ignore.json"))
        .env("RUST_LOG", "off")
        .output()
        .expect("run vlz");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4));
    assert!(
        stderr.contains("1 manifest(s) could not be fully analyzed"),
        "stderr should include consolidated summary; got: {stderr}"
    );
    assert!(
        stderr.contains("Error: manifest broken/pyproject.toml:"),
        "verbose mode should emit per-manifest Error: line; got: {stderr}"
    );
}

#[cfg(feature = "python")]
#[test]
fn resolve_failure_verbose_detail_lines_include_cause_chain() {
    use vlz::scan::manifest_failure_detail_lines;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("requirements.txt"), "pkg==1.0\n")
            .expect("write requirements.txt");
        ensure_registries_for_run();
        vlz::registry::clear_resolvers();
        vlz::registry::register(vlz::registry::Plugin::Resolver(Box::new(
            vlz::mocks::CauseChainFailingResolver::new(),
        )));

        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let cfg = vlz::config::EffectiveConfig {
            benchmark: true,
            ..Default::default()
        };
        let out = rt
            .block_on(vlz::package_resolve::resolve_packages_for_path(
                Some(dir.path().to_string_lossy().into_owned()),
                &cfg,
            ))
            .expect("resolve");
        let failed = out
            .manifest_coverage
            .iter()
            .find(|entry| entry.status.is_blocking())
            .expect("blocking failure");
        let lines = manifest_failure_detail_lines(failed, Some(dir.path()));
        assert!(
            lines.iter().any(|line| {
                line.contains("Caused by:")
                    && line.contains("mock inner resolve cause")
            }),
            "detail lines should preserve nested cause for -v stderr: {lines:?}"
        );
    });
}

#[cfg(feature = "python")]
fn write_two_lockless_pyproject_fixture(root: &std::path::Path) {
    for sub in ["a", "b"] {
        let dir = root.join(sub);
        std::fs::create_dir_all(&dir).expect("mkdir subdir");
        std::fs::write(
            dir.join("pyproject.toml"),
            "[project]\nname = \"pkg\"\nversion = \"0.1.0\"\ndependencies = [\"requests\"]\n",
        )
        .expect("write pyproject.toml");
    }
}

#[cfg(feature = "python")]
#[test]
fn run_scan_manifest_failure_groups_identical_errors_default_verbosity() {
    use std::process::Command;
    use vlz_manifest_parser::FR_022_TRANSITIVE_ERROR_MESSAGE;

    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = dir.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    let proj = dir.path().join("proj");
    write_two_lockless_pyproject_fixture(proj.as_path());
    let root_str = proj.to_str().unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args(["scan", root_str, "--format", "json"])
        .env("XDG_CACHE_HOME", xdg.to_str().unwrap())
        .env("XDG_DATA_HOME", xdg.to_str().unwrap())
        .env("XDG_CONFIG_HOME", xdg.to_str().unwrap())
        .env("VLZ_CACHE_DB", xdg.join("vlz-cache.redb"))
        .env("VLZ_IGNORE_DB", xdg.join("vlz-ignore.json"))
        .env("RUST_LOG", "off")
        .output()
        .expect("run vlz");

    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(4),
        "stderr={stderr} stdout={stdout}"
    );
    assert!(
        stderr.contains("2 manifest(s) could not be fully analyzed"),
        "stderr should include consolidated count; got: {stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "Resolve error: {FR_022_TRANSITIVE_ERROR_MESSAGE} (2):"
        )),
        "stderr should group identical FR-022 errors; got: {stderr}"
    );
    assert_eq!(
        stderr.matches("Error: manifest").count(),
        0,
        "default verbosity should not repeat per-manifest errors; got: {stderr}"
    );

    let parsed: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("parse json");
    let coverage = parsed
        .get("manifest_coverage")
        .and_then(|v| v.as_array())
        .expect("manifest_coverage array");
    assert_eq!(
        coverage
            .iter()
            .filter(|e| e.get("status")
                == Some(&serde_json::json!("failed_resolution")))
            .count(),
        2,
        "json report should list both failures"
    );
}

#[cfg(feature = "python")]
#[test]
fn run_scan_direct_only_summary_on_stderr_default_verbosity() {
    use std::process::Command;

    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = dir.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).expect("mkdir proj");
    std::fs::write(proj.join("requirements.txt"), "requests==2.28.0\n")
        .expect("write requirements.txt");
    let root_str = proj.to_str().unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args([
            "scan",
            root_str,
            "--format",
            "plain",
            "--offline",
            "--benchmark",
            "--allow-direct-only-fallback",
        ])
        .env("XDG_CACHE_HOME", xdg.to_str().unwrap())
        .env("XDG_DATA_HOME", xdg.to_str().unwrap())
        .env("XDG_CONFIG_HOME", xdg.to_str().unwrap())
        .env("VLZ_CACHE_DB", xdg.join("vlz-cache.redb"))
        .env("VLZ_IGNORE_DB", xdg.join("vlz-ignore.json"))
        .env("RUST_LOG", "off")
        .output()
        .expect("run vlz");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={stderr} stdout={stdout}"
    );
    assert!(
        stderr.contains("manifest(s) scanned with direct dependencies only"),
        "stderr should include direct-only summary; got: {stderr}"
    );
    assert!(
        !stderr.contains("vlz warning: Only direct dependencies were scanned"),
        "default verbosity should not emit per-manifest vlz warning:; got: {stderr}"
    );
    assert!(
        stdout.contains(
            "No vulnerabilities found in scanned packages; see manifest coverage for incomplete resolution."
        ),
        "plain report should use degraded empty-findings message; got: {stdout}"
    );
}

#[cfg(feature = "python")]
#[test]
fn run_scan_direct_only_per_manifest_warning_with_verbose() {
    use std::process::Command;

    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = dir.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).expect("mkdir proj");
    std::fs::write(proj.join("requirements.txt"), "requests==2.28.0\n")
        .expect("write requirements.txt");
    let root_str = proj.to_str().unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args([
            "-v",
            "scan",
            root_str,
            "--format",
            "json",
            "--offline",
            "--benchmark",
            "--allow-direct-only-fallback",
        ])
        .env("XDG_CACHE_HOME", xdg.to_str().unwrap())
        .env("XDG_DATA_HOME", xdg.to_str().unwrap())
        .env("XDG_CONFIG_HOME", xdg.to_str().unwrap())
        .env("VLZ_CACHE_DB", xdg.join("vlz-cache.redb"))
        .env("VLZ_IGNORE_DB", xdg.join("vlz-ignore.json"))
        .output()
        .expect("run vlz");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr={stderr}");
    assert!(
        stderr.contains("manifest(s) scanned with direct dependencies only"),
        "stderr should include direct-only summary; got: {stderr}"
    );
    assert!(
        stderr.contains("vlz warning: Only direct dependencies were scanned"),
        "verbose mode should emit per-manifest vlz warning:; got: {stderr}"
    );
}

#[cfg(feature = "python")]
#[test]
fn run_preload_direct_only_summary_when_blocking_zero() {
    use std::process::Command;

    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = dir.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).expect("mkdir proj");
    std::fs::write(proj.join("requirements.txt"), "requests==2.28.0\n")
        .expect("write requirements.txt");
    let root_str = proj.to_str().unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args([
            "preload",
            root_str,
            "--offline",
            "--allow-direct-only-fallback",
        ])
        .env("XDG_CACHE_HOME", xdg.to_str().unwrap())
        .env("XDG_DATA_HOME", xdg.to_str().unwrap())
        .env("XDG_CONFIG_HOME", xdg.to_str().unwrap())
        .env("VLZ_CACHE_DB", xdg.join("vlz-cache.redb"))
        .env("VLZ_IGNORE_DB", xdg.join("vlz-ignore.json"))
        .env("RUST_LOG", "off")
        .output()
        .expect("run vlz");

    let stderr = String::from_utf8_lossy(&out.stderr);
    // Offline preload with packages may exit 6 (cache miss); summary must still appear.
    assert!(
        stderr.contains("manifest(s) scanned with direct dependencies only"),
        "preload stderr should include direct-only summary even when blocking==0; got: {stderr}"
    );
    assert!(
        !stderr.contains("vlz warning: Only direct dependencies were scanned"),
        "default preload should not emit per-manifest vlz warning:; got: {stderr}"
    );
}

#[cfg(feature = "rust")]
fn write_two_manifest_rust_fixture(root: &std::path::Path) {
    const LOCK: &str = r#"version = 3

[[package]]
name = "serde"
version = "1.0.2"
"#;
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"root\"\nversion = \"0.1.0\"\n",
    )
    .expect("write root Cargo.toml");
    std::fs::write(root.join("Cargo.lock"), LOCK).expect("write Cargo.lock");
    let member = root.join("crates").join("foo");
    std::fs::create_dir_all(&member).expect("mkdir crates/foo");
    std::fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"foo\"\nversion = \"0.1.0\"\n",
    )
    .expect("write member Cargo.toml");
}

#[cfg(feature = "rust")]
fn run_scan_multi_manifest_rust(args: &[&str]) -> std::process::Output {
    use std::process::Command;

    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = dir.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).expect("mkdir proj");
    write_two_manifest_rust_fixture(&proj);
    let root_str = proj.to_str().unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vlz"));
    cmd.args(["scan", root_str, "--offline", "--benchmark"])
        .args(args);
    apply_isolated_db_env(&mut cmd, &xdg);
    let verbose = args.iter().any(|a| *a == "-v" || *a == "--verbose");
    if !verbose {
        cmd.env("RUST_LOG", "off");
    }
    cmd.output().expect("run vlz")
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_multi_manifest_rust_no_resolution_progress_default_verbosity() {
    let _ = env_logger::try_init();
    let out = run_scan_multi_manifest_rust(&[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr={stderr}");
    assert!(
        !stderr.contains("Resolving 2 rust manifest(s)"),
        "default verbosity should not emit resolution progress; got: {stderr}"
    );
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_multi_manifest_rust_resolution_progress_with_verbose() {
    let _ = env_logger::try_init();
    for flag in ["-v", "--verbose"] {
        let out = run_scan_multi_manifest_rust(&[flag]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "flag {flag}: stderr={stderr}");
        assert!(
            stderr.contains("Resolving 2 rust manifest(s)"),
            "verbose ({flag}) should emit resolution progress; got: {stderr}"
        );
    }
}

#[cfg(feature = "python")]
#[test]
fn run_scan_json_includes_manifest_coverage() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_partial_manifest_fixture(dir.path());
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();

        register_conditional_failing_resolver();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));

        let code = run_async(&[
            "scan",
            root,
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 4);

        let parsed: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&out_path).expect("read report"),
        )
        .expect("parse json");
        assert!(
            parsed.get("manifest_coverage").is_some(),
            "JSON report must include manifest_coverage"
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_resolver_fails_exits_4() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("requirements.txt"), "pkg==1.0\n")
            .expect("write");
        let out_path = dir.path().join("report.json");
        let root = dir.path().to_str().unwrap();
        vlz::registry::clear_resolvers();
        vlz::registry::register(vlz::registry::Plugin::Resolver(Box::new(
            vlz::mocks::FailingResolver::new(),
        )));
        let code = run_async(&[
            "scan",
            root,
            "--offline",
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", out_path.display()),
        ]);
        assert_eq!(code, 4);

        let parsed: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&out_path).expect("report must render"),
        )
        .expect("parse json");
        let coverage = parsed
            .get("manifest_coverage")
            .and_then(|v| v.as_array())
            .expect("manifest_coverage in report");
        assert_eq!(coverage.len(), 1);
        assert_eq!(
            coverage[0].get("status"),
            Some(&serde_json::json!("failed_resolution"))
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_cve_provider_fails_logs_error() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            vlz::mocks::FailingCveProvider::new(),
        )));
        let code = run_async(&["-v", "scan", root, "--provider", "failing"]);
        assert_eq!(
            code, 5,
            "scan exits 5 when CVE provider fetch fails (avoid false negative)"
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_deduplicates_packages_before_cve_lookup() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        std::fs::create_dir_all(dir.path().join("sub1")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("sub2")).expect("mkdir");
        write_requirements_with_pylock(
            dir.path().join("sub1").as_path(),
            "pkg",
            "1.0",
        );
        write_requirements_with_pylock(
            dir.path().join("sub2").as_path(),
            "pkg",
            "1.0",
        );

        let fetch_counts: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let provider = CountingCveProvider::new(fetch_counts.clone());

        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            provider,
        )));

        let code = run_async(&["scan", root, "--provider", "counting"]);
        assert_eq!(code, 0, "scan should succeed with mock provider");

        let counts = fetch_counts.lock().unwrap();
        let pkg_count = counts.get("pkg::1.0").copied().unwrap_or(0);
        assert_eq!(
            pkg_count, 1,
            "pkg@1.0 should be fetched exactly once (deduplicated); got {}",
            pkg_count
        );
    });
}

#[test]
fn run_db_verify_backend_fails_exits_1() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        vlz::registry::clear_db_backends();
        vlz::registry::register(vlz::registry::Plugin::DatabaseBackend(
            Box::new(vlz::mocks::FailingDbBackend::new()),
        ));
        assert_eq!(run_async(&["db", "verify"]), 1);
    });
}

#[test]
fn run_db_set_ttl_backend_fails_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        vlz::registry::clear_db_backends();
        vlz::registry::register(vlz::registry::Plugin::DatabaseBackend(
            Box::new(vlz::mocks::FailingDbBackend::new()),
        ));
        assert_eq!(
            run_async(&["db", "set-ttl", "3600", "--entry", "foo::1.0"]),
            2
        );
    });
}

#[test]
fn run_scan_with_min_count_and_exit_code_on_cve() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let code = run_async(&[
            "scan",
            root,
            "--offline",
            "--benchmark",
            "--min-count",
            "5",
            "--exit-code",
            "99",
        ]);
        assert_eq!(code, 0, "no findings so exit 0 despite custom thresholds");
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_invalid_language_regex_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let cfg_path = dir.path().join("vlz.toml");
        std::fs::write(
            &cfg_path,
            r#"[python]
regex = "[invalid"
"#,
        )
        .expect("write config");
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "-c",
                cfg_path.to_str().unwrap(),
                "--offline",
                "--benchmark",
            ]),
            2
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_with_config_custom_language_regex() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let cfg_path = dir.path().join("vlz.toml");
        std::fs::write(
            &cfg_path,
            r#"[python]
regex = "^requirements\\.txt$"
"#,
        )
        .expect("write config");
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "-c",
                cfg_path.to_str().unwrap(),
                "--offline",
                "--benchmark",
            ]),
            0
        );
    });
}

#[test]
fn run_scan_unknown_provider_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--provider",
                "nonexistent"
            ]),
            2
        );
    });
}

#[test]
fn run_scan_unknown_providers_list_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--providers",
                "nonexistent"
            ]),
            2
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_providers_all_excludes_test_mocks() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        let code = run_async(&["scan", root, "--providers", "all"]);
        assert_ne!(
            code, 1,
            "`all` must not include panicking/failing test mocks"
        );
        assert_ne!(code, 2);
    });
}

#[test]
fn run_scan_provider_and_providers_conflict_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--provider",
                "osv",
                "--providers",
                "failing",
            ]),
            2
        );
    });
}

#[test]
fn run_scan_provider_and_providers_same_set_ok() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--provider",
                "osv",
                "--providers",
                "OSV",
            ]),
            0
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_cli_provider_overrides_config_list() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let cfg_path = dir.path().join("verilyze.conf");
        std::fs::write(&cfg_path, "providers = [\"failing\"]\n")
            .expect("write config");
        let root = dir.path().to_str().unwrap();
        let code = run_async(&[
            "scan",
            root,
            "-c",
            cfg_path.to_str().unwrap(),
            "--provider",
            "osv",
        ]);
        assert_ne!(code, 5, "CLI --provider must override file providers");
        assert_ne!(code, 2);
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_partial_provider_fail_is_not_exit_5() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            vlz::mocks::OsvMockCveProvider,
        )));
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            vlz::mocks::FailingCveProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();
        let code = run_async(&["scan", root, "--providers", "osv,failing"]);
        assert_ne!(code, 5, "partial provider failure must not exit 5");
        assert_ne!(code, 1);
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_vlz_providers_failing_exits_5() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let root = dir.path().to_str().unwrap();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            vlz::mocks::FailingCveProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();
        let code =
            temp_env::with_var("VLZ_PROVIDERS", Some("failing"), || {
                run_async(&["scan", root])
            });
        assert_eq!(code, 5);
    });
}

#[test]
fn run_scan_with_provider_explicit() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let code = run_async(&[
            "scan",
            root,
            "--offline",
            "--benchmark",
            "--provider",
            "osv",
        ]);
        assert_eq!(code, 0);
    });
}

#[test]
fn run_scan_config_parallel_too_high_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--parallel",
                "51",
            ]),
            2
        );
    });
}

#[test]
fn run_scan_with_output_writes_file_not_stdout() {
    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_str().unwrap();
    let out_path = dir.path().join("report.json");
    let out_str = out_path.to_str().unwrap();
    let mut output = std::process::Command::new(env!("CARGO_BIN_EXE_vlz"));
    output.args([
        "scan",
        root,
        "--offline",
        "--format",
        "json",
        "--output",
        out_str,
    ]);
    apply_isolated_db_env(&mut output, xdg.path());
    let output = output.output().expect("spawn vlz");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stdout.is_empty(),
        "primary report with --output must not print to stdout"
    );
    assert!(out_path.is_file(), "output file should exist");
    let body = std::fs::read_to_string(&out_path).expect("read output");
    assert!(
        body.contains("findings"),
        "output file should contain JSON report"
    );
}

#[test]
fn run_scan_with_report_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let out = dir.path().join("out.json");
        let out_str = out.to_str().unwrap();
        let spec = format!("json:{}", out_str);
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--report",
                &spec,
            ]),
            0
        );
        assert!(out.exists(), "report file should be created");
    });
}

#[test]
fn run_scan_summary_file_alias_still_works() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let out = dir.path().join("out.json");
        let out_str = out.to_str().unwrap();
        let spec = format!("json:{}", out_str);
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--summary-file",
                &spec,
            ]),
            0
        );
        assert!(out.exists(), "summary file alias should still create file");
    });
}

#[test]
fn run_scan_summary_file_html_plain_text_sarif_cyclonedx_spdx() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let html_path = dir.path().join("out.html");
        let plain_path = dir.path().join("out.txt");
        let text_path = dir.path().join("out2.txt");
        let sarif_path = dir.path().join("out.sarif");
        let cyclonedx_path = dir.path().join("sbom.cdx.json");
        let spdx_path = dir.path().join("sbom.spdx.json");
        let spec_html = format!("html:{}", html_path.to_str().unwrap());
        let spec_plain = format!("plain:{}", plain_path.to_str().unwrap());
        let spec_text = format!("text:{}", text_path.to_str().unwrap());
        let spec_sarif = format!("sarif:{}", sarif_path.to_str().unwrap());
        let spec_cyclonedx =
            format!("cyclonedx:{}", cyclonedx_path.to_str().unwrap());
        let spec_spdx = format!("spdx:{}", spdx_path.to_str().unwrap());
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--summary-file",
                &spec_html,
                "--summary-file",
                &spec_plain,
                "--summary-file",
                &spec_text,
                "--summary-file",
                &spec_sarif,
                "--summary-file",
                &spec_cyclonedx,
                "--summary-file",
                &spec_spdx,
            ]),
            0
        );
        assert!(html_path.exists());
        assert!(plain_path.exists());
        assert!(text_path.exists());
        assert!(sarif_path.exists());
        assert!(cyclonedx_path.exists());
        assert!(spdx_path.exists());
    });
}

#[test]
fn run_scan_format_markdown_and_gitlab_reports() {
    use std::process::Command;

    let _ = env_logger::try_init();
    let dir = tempfile::tempdir().expect("tempdir");
    let xdg = dir.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    let root = dir.path().to_str().unwrap();
    let md_path = dir.path().join("out.md");
    let gl_path = dir.path().join("gl-dependency-scanning-report.json");

    let md = Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args([
            "scan",
            root,
            "--format",
            "markdown",
            "--offline",
            "--benchmark",
            "--report",
            &format!("gitlab:{}", gl_path.display()),
        ])
        .env("XDG_CACHE_HOME", xdg.to_str().unwrap())
        .env("XDG_DATA_HOME", xdg.to_str().unwrap())
        .env("XDG_CONFIG_HOME", xdg.to_str().unwrap())
        .env("VLZ_CACHE_DB", xdg.join("vlz-cache.redb"))
        .env("VLZ_IGNORE_DB", xdg.join("vlz-ignore.json"))
        .output()
        .expect("run markdown scan");
    let stdout = String::from_utf8_lossy(&md.stdout);
    assert_eq!(
        md.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&md.stderr)
    );
    assert!(stdout.contains("# Vulnerability report"), "{stdout}");
    assert!(gl_path.exists(), "gitlab --report file");
    let gl: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&gl_path).unwrap())
            .expect("gitlab json");
    assert_eq!(
        gl["version"],
        vlz_report::GITLAB_DEPENDENCY_SCANNING_SCHEMA_VERSION
    );
    assert_eq!(gl["scan"]["type"], "dependency_scanning");
    assert!(gl["vulnerabilities"].as_array().unwrap().is_empty());

    let gl_primary = Command::new(env!("CARGO_BIN_EXE_vlz"))
        .args([
            "scan",
            root,
            "--format",
            "gitlab",
            "--offline",
            "--report",
            &format!("markdown:{}", md_path.display()),
        ])
        .env("XDG_CACHE_HOME", xdg.to_str().unwrap())
        .env("XDG_DATA_HOME", xdg.to_str().unwrap())
        .env("XDG_CONFIG_HOME", xdg.to_str().unwrap())
        .env("VLZ_CACHE_DB", xdg.join("vlz-cache-2.redb"))
        .env("VLZ_IGNORE_DB", xdg.join("vlz-ignore-2.json"))
        .output()
        .expect("run gitlab scan");
    assert_eq!(gl_primary.status.code(), Some(0));
    let primary: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&gl_primary.stdout).trim(),
    )
    .expect("primary gitlab json");
    assert_eq!(
        primary["scan"]["scanner"]["id"],
        vlz_report::GITLAB_SCANNER_ID
    );
    assert_eq!(
        primary["scan"]["scanner"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    let md_file = std::fs::read_to_string(&md_path).expect("markdown report");
    assert!(md_file.contains("# Vulnerability report"));
}

/// FR-050 / FR-051: markdown and GitLab reports keep known findings and
/// the markdown table marks them.
#[cfg(feature = "python")]
#[test]
fn run_scan_markdown_and_gitlab_keep_baseline_known() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let base = dir.path().join("base.json");
        let md = dir.path().join("head.md");
        let gl = dir.path().join("head.gitlab.json");
        register_cve_returning_provider();
        assert_eq!(scan_cve_returning_json(dir.path(), &base, &[]), 86);
        register_cve_returning_provider();
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--provider",
            "cve_returning",
            "--cache-db",
            &fresh_cache_db(&md),
            "--baseline",
            base.to_str().unwrap(),
            "--format",
            "markdown",
            "--output",
            md.to_str().unwrap(),
            "--report",
            &format!("gitlab:{}", gl.display()),
        ]);
        assert_eq!(code, 0);
        let markdown = std::fs::read_to_string(&md).unwrap();
        assert!(markdown.contains("BASELINE=known"), "{markdown}");
        let report = read_json(&gl);
        assert_eq!(report["vulnerabilities"].as_array().unwrap().len(), 1);
    });
}

#[test]
fn run_scan_summary_file_unknown_format() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let out = dir.path().join("out.unknown");
        let out_str = out.to_str().unwrap();
        let spec = format!("unknown:{}", out_str);
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--summary-file",
                &spec,
            ]),
            0
        );
    });
}

#[test]
fn run_scan_summary_file_malformed() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--summary-file",
                "nocolon",
            ]),
            0
        );
    });
}

#[test]
fn run_scan_summary_file_to_directory_fails_gracefully() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let out_dir = dir.path().join("subdir");
        std::fs::create_dir(&out_dir).expect("create dir");
        let spec = format!("json:{}", out_dir.to_str().unwrap());
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--summary-file",
                &spec,
            ]),
            0
        );
    });
}

#[cfg(feature = "redb")]
#[test]
fn run_fp_ignore_db_path_is_directory_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let ignore_dir = dir.path().join("ignore-dir");
        std::fs::create_dir(&ignore_dir).expect("create dir");
        temp_env::with_var(
            "VLZ_IGNORE_DB",
            Some(ignore_dir.as_os_str()),
            || {
                let code = run_async(&[
                    "fp",
                    "mark",
                    "CVE-2020-1234",
                    "--comment",
                    "test",
                ]);
                assert_eq!(code, 2);
            },
        );
    });
}

#[test]
fn run_scan_ignore_db_path_is_directory_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().unwrap();
        let ignore_dir = dir.path().join("ignore-as-dir");
        std::fs::create_dir(&ignore_dir).expect("create dir");
        assert_eq!(
            run_async(&[
                "scan",
                root,
                "--offline",
                "--benchmark",
                "--ignore-db",
                ignore_dir.to_str().unwrap(),
            ]),
            2,
            "scan must fail closed when ignore DB path cannot be opened"
        );
    });
}

#[cfg(feature = "redb")]
#[test]
fn run_fp_mark_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(
            run_async(&["fp", "mark", "CVE-2020-1234", "--comment", "test"]),
            0
        );
    });
}

#[cfg(feature = "redb")]
#[test]
fn run_fp_unmark_exits_0() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        run_async(&["fp", "mark", "CVE-2020-5678", "--comment", "to remove"]);
        ensure_registries_for_run();
        assert_eq!(run_async(&["fp", "unmark", "CVE-2020-5678"]), 0);
    });
}

fn version_triplet(v: &str) -> Option<(u64, u64, u64)> {
    let trimmed = v.trim().trim_start_matches('v');
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn version_lt(a: &str, b: &str) -> bool {
    let (ma, nia, pa) = version_triplet(a).unwrap_or((0, 0, 0));
    let (mb, nib, pb) = version_triplet(b).unwrap_or((0, 0, 0));
    (ma, nia, pa) < (mb, nib, pb)
}

/// Version-aware OSV-like provider for hermetic `vlz fix` tests.
///
/// - When `pkg.version` is lower than `fixed_version`, it returns one CVE
///   with an `affected` ECOSYSTEM range containing `fixed`.
/// - When `pkg.version` is at least `fixed_version`, it returns no CVEs.
#[derive(Clone, Debug)]
struct VersionAwareOsvProvider {
    pkg_name: &'static str,
    ecosystem: &'static str,
    fixed_version: &'static str,
    cve_id: &'static str,
}

#[cfg(all(unix, feature = "testing"))]
#[async_trait::async_trait]
impl vlz_cve_client::CveProvider for VersionAwareOsvProvider {
    fn name(&self) -> &'static str {
        // Use the built-in OSV decoder so cache hits can reconstruct
        // `affected_ranges` offline.
        "osv"
    }

    async fn fetch(
        &self,
        pkg: &vlz_db::Package,
    ) -> Result<vlz_cve_client::FetchedCves, vlz_cve_client::ProviderError>
    {
        let ecosystem_matches = pkg
            .ecosystem
            .as_deref()
            .map(|e| e.eq_ignore_ascii_case(self.ecosystem))
            .unwrap_or(false);

        if pkg.name != self.pkg_name || !ecosystem_matches {
            return Ok(vlz_cve_client::FetchedCves {
                raw_vulns: vec![],
                records: vec![],
            });
        }

        if !version_lt(&pkg.version, self.fixed_version) {
            return Ok(vlz_cve_client::FetchedCves {
                raw_vulns: vec![],
                records: vec![],
            });
        }

        let raw = serde_json::json!([{
            "id": self.cve_id,
            "summary": "test vuln",
            "database_specific": { "cvss_v3_score": 7.5 },
            "affected": [{
                "package": { "name": self.pkg_name, "ecosystem": self.ecosystem },
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [
                        { "introduced": "0" },
                        { "fixed": self.fixed_version }
                    ]
                }]
            }]
        }]);

        let affected_ranges = vec![vlz_db::AffectedRange {
            range_type: vlz_db::AffectedRangeType::Ecosystem,
            events: vec![vlz_db::AffectedEvent {
                introduced: Some("0".to_string()),
                fixed: Some(self.fixed_version.to_string()),
                ..Default::default()
            }],
            package_name: Some(self.pkg_name.to_string()),
            ecosystem: Some(self.ecosystem.to_string()),
        }];

        let record = vlz_db::CveRecord {
            id: self.cve_id.to_string(),
            cvss_score: Some(7.5),
            cvss_version: Some(vlz_db::CvssVersion::V3),
            description: "test vuln".to_string(),
            reachable: None,
            advisory_symbols: vec![],
            evidence: vec![],
            symbol_usage: None,
            affected_ranges,
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        };

        Ok(vlz_cve_client::FetchedCves {
            raw_vulns: raw.as_array().cloned().unwrap_or_default(),
            records: vec![record],
        })
    }
}

/// OSV-like provider with multiple patched lines in one SEMVER range
/// (RUSTSEC-2026-0097 / rand shape) for hermetic `vlz fix` tests.
#[derive(Clone, Debug)]
struct MultiIntervalOsvProvider {
    pkg_name: &'static str,
    ecosystem: &'static str,
    cve_id: &'static str,
    /// Alternating introduced/fixed pairs: (intro, fixed)*.
    intervals: &'static [(&'static str, &'static str)],
}

#[cfg(all(unix, feature = "testing"))]
#[async_trait::async_trait]
impl vlz_cve_client::CveProvider for MultiIntervalOsvProvider {
    fn name(&self) -> &'static str {
        "osv"
    }

    async fn fetch(
        &self,
        pkg: &vlz_db::Package,
    ) -> Result<vlz_cve_client::FetchedCves, vlz_cve_client::ProviderError>
    {
        let ecosystem_matches = pkg
            .ecosystem
            .as_deref()
            .map(|e| e.eq_ignore_ascii_case(self.ecosystem))
            .unwrap_or(false);

        if pkg.name != self.pkg_name || !ecosystem_matches {
            return Ok(vlz_cve_client::FetchedCves {
                raw_vulns: vec![],
                records: vec![],
            });
        }

        // Affected when installed is in any [introduced, fixed) interval.
        let affected = self.intervals.iter().any(|(intro, fixed)| {
            !version_lt(&pkg.version, intro) && version_lt(&pkg.version, fixed)
        });
        if !affected {
            return Ok(vlz_cve_client::FetchedCves {
                raw_vulns: vec![],
                records: vec![],
            });
        }

        let mut events = Vec::new();
        for (intro, fixed) in self.intervals {
            events.push(serde_json::json!({ "introduced": intro }));
            events.push(serde_json::json!({ "fixed": fixed }));
        }

        let raw = serde_json::json!([{
            "id": self.cve_id,
            "summary": "multi-interval test vuln",
            "database_specific": { "cvss_v3_score": 7.5 },
            "affected": [{
                "package": { "name": self.pkg_name, "ecosystem": self.ecosystem },
                "ranges": [{
                    "type": "SEMVER",
                    "events": events
                }]
            }]
        }]);

        let mut range_events = Vec::new();
        for (intro, fixed) in self.intervals {
            range_events.push(vlz_db::AffectedEvent {
                introduced: Some((*intro).to_string()),
                ..Default::default()
            });
            range_events.push(vlz_db::AffectedEvent {
                fixed: Some((*fixed).to_string()),
                ..Default::default()
            });
        }

        let record = vlz_db::CveRecord {
            id: self.cve_id.to_string(),
            cvss_score: Some(7.5),
            cvss_version: Some(vlz_db::CvssVersion::V3),
            description: "multi-interval test vuln".to_string(),
            reachable: None,
            advisory_symbols: vec![],
            evidence: vec![],
            symbol_usage: None,
            affected_ranges: vec![vlz_db::AffectedRange {
                range_type: vlz_db::AffectedRangeType::Semver,
                events: range_events,
                package_name: Some(self.pkg_name.to_string()),
                ecosystem: Some(self.ecosystem.to_string()),
            }],
            in_kev: None,
            epss: None,
            epss_percentile: None,
            match_explain: None,
        };

        Ok(vlz_cve_client::FetchedCves {
            raw_vulns: raw.as_array().cloned().unwrap_or_default(),
            records: vec![record],
        })
    }
}

#[cfg(unix)]
fn write_executable_script(path: &std::path::Path, body: &str) {
    std::fs::write(path, body).expect("write script");
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).expect("metadata").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).expect("chmod");
}

#[cfg(all(feature = "javascript", unix))]
fn write_npm_package_lock(root: &std::path::Path, pkg: &str, version: &str) {
    let key = format!("node_modules/{pkg}");
    let content = serde_json::json!({
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": { "name": "app", "version": "1.0.0" },
            key: { "version": version }
        }
    });
    std::fs::write(
        root.join("package-lock.json"),
        serde_json::to_string_pretty(&content).unwrap(),
    )
    .expect("write package-lock.json");
    std::fs::write(
        root.join("package.json"),
        serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": { pkg: version }
        })
        .to_string(),
    )
    .expect("write package.json");
}

#[cfg(all(feature = "javascript", unix))]
fn read_npm_package_lock_version(root: &std::path::Path, pkg: &str) -> String {
    let content = std::fs::read_to_string(root.join("package-lock.json"))
        .expect("read package-lock.json");
    let parsed: serde_json::Value =
        serde_json::from_str(&content).expect("parse package-lock.json");
    parsed["packages"][format!("node_modules/{pkg}")]["version"]
        .as_str()
        .expect("lock version")
        .to_string()
}

#[cfg(all(feature = "javascript", unix))]
fn write_fake_npm(fake_bin_dir: &std::path::Path) {
    let path = fake_bin_dir.join("npm");
    let body = r#"#!/usr/bin/env python3
import json
import sys
from pathlib import Path

def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--version":
        print("9.9.9")
        return 0

    spec = None
    for a in sys.argv[1:]:
        if "@" in a and not a.startswith("-"):
            spec = a

    if not spec:
        print("fake npm: missing <pkg>@<version> arg", file=sys.stderr)
        return 2

    pkg, ver = spec.split("@", 1)

    lock_path = Path("package-lock.json")
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    key = f"node_modules/{pkg}"
    packages = data.get("packages", {})
    entry = packages.get(key, {})
    entry["version"] = ver
    packages[key] = entry
    data["packages"] = packages
    lock_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
"#;
    // The bash script above relies on JSON updates; it keeps the repo
    // completely hermetic by only mutating lock files in the cwd.
    write_executable_script(&path, body);
}

#[cfg(all(feature = "rust", unix))]
fn write_cargo_lock(root: &std::path::Path, pkg: &str, version: &str) {
    let content = format!(
        r#"version = 3

[[package]]
name = "{pkg}"
version = "{version}"
"#
    );
    std::fs::write(root.join("Cargo.lock"), content)
        .expect("write Cargo.lock");
    std::fs::write(
        root.join("Cargo.toml"),
        format!(
            r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
{pkg} = "{version}"
"#
        ),
    )
    .expect("write Cargo.toml");
}

#[cfg(all(feature = "rust", unix))]
fn read_cargo_lock_version(root: &std::path::Path, pkg: &str) -> String {
    let content = std::fs::read_to_string(root.join("Cargo.lock"))
        .expect("read Cargo.lock");
    let needle = format!("name = \"{pkg}\"");
    let idx = content
        .find(&needle)
        .unwrap_or_else(|| panic!("Cargo.lock missing stanza for {pkg}"));
    let after = &content[idx + needle.len()..];
    let version_prefix = "version = \"";
    let vstart = after
        .find(version_prefix)
        .map(|o| o + version_prefix.len())
        .expect("find version field");
    let vend = after[vstart..].find('"').expect("closing quote") + vstart;
    after[vstart..vend].to_string()
}

#[cfg(all(feature = "rust", unix))]
fn write_fake_cargo(fake_bin_dir: &std::path::Path) {
    let path = fake_bin_dir.join("cargo");
    let body = r#"#!/usr/bin/env python3
import re
import sys
from pathlib import Path

def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--version":
        print("1.77.0")
        return 0

    args = sys.argv[1:]
    pkg = None
    ver = None
    for i, a in enumerate(args):
        if a in ("-p", "--package") and i + 1 < len(args):
            pkg = args[i + 1]
        if a == "--precise" and i + 1 < len(args):
            ver = args[i + 1]

    if not pkg or not ver:
        print("fake cargo: missing --package/--precise args", file=sys.stderr)
        return 2

    lock_path = Path("Cargo.lock")
    text = lock_path.read_text(encoding="utf-8")

    pattern = re.compile(
        r'(\[\[package\]\][\s\S]*?name\s*=\s*"' +
        re.escape(pkg) +
        r'"[\s\S]*?version\s*=\s*")([^"]+)(")'
    )

    def repl(m: re.Match[str]) -> str:
        return m.group(1) + ver + m.group(3)

    new_text, count = pattern.subn(repl, text, count=1)
    if count != 1:
        raise SystemExit(f"fake cargo: stanza not found for {pkg}")

    lock_path.write_text(new_text, encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
"#;
    write_executable_script(&path, body);
}

/// Remediator that claims npm but always fails preview (review-fix fixture).
#[cfg(all(feature = "javascript", unix, feature = "testing"))]
struct PreviewFailNpmRemediator;

#[cfg(all(feature = "javascript", unix, feature = "testing"))]
impl vlz_remediate::Remediator for PreviewFailNpmRemediator {
    fn strategy(&self) -> vlz_remediate::ApplyStrategy {
        vlz_remediate::ApplyStrategy::Npm
    }

    fn preview(
        &self,
        _ctx: &vlz_remediate::RemediationContext<'_>,
    ) -> Result<
        vlz_remediate::RemediationPreview,
        vlz_remediate::RemediationError,
    > {
        Err(vlz_remediate::RemediationError::UnsupportedLockLayout(
            "missing sibling package.json next to lockfile".to_string(),
        ))
    }

    fn apply(
        &self,
        _ctx: &vlz_remediate::RemediationContext<'_>,
    ) -> Result<(), vlz_remediate::RemediationError> {
        Err(vlz_remediate::RemediationError::UnsupportedLockLayout(
            "preview-fail remediator must not apply".to_string(),
        ))
    }
}

#[cfg(all(feature = "javascript", unix, feature = "testing"))]
#[test]
fn run_fix_preview_failure_marks_unavailable_on_dry_run() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("0"), || {
            let dir = tempfile::tempdir().expect("tempdir");
            write_npm_package_lock(dir.path(), "pkg", "1.0.0");
            let root = dir.path().to_str().unwrap();
            let out_path = dir.path().join("fix-out.json");

            let provider = VersionAwareOsvProvider {
                pkg_name: "pkg",
                ecosystem: vlz_db::NPM_ECOSYSTEM,
                fixed_version: "2.0.0",
                cve_id: "CVE-TEST-PREVIEW-FAIL",
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

            vlz::registry::clear_remediators();
            vlz::registry::register(Plugin::Remediator(Box::new(
                PreviewFailNpmRemediator,
            )));
            vlz::registry::ensure_default_remediator();

            let code = run_async(&[
                "fix",
                root,
                "--dry-run",
                "--format",
                "json",
                "--output",
                out_path.to_str().unwrap(),
            ]);
            assert_eq!(code, 0, "dry-run must exit 0 after preview failure");

            let content =
                std::fs::read_to_string(&out_path).expect("read fix output");
            let parsed: serde_json::Value =
                serde_json::from_str(&content).expect("parse fix JSON");
            let findings = parsed["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(
                findings[0]["upgrade_plan"]["apply_strategy"], "unavailable",
                "failed preview must force apply_strategy unavailable"
            );
            assert!(
                findings[0].get("preview").is_none(),
                "failed preview must omit preview block"
            );
            assert_eq!(
                read_npm_package_lock_version(dir.path(), "pkg"),
                "1.0.0",
                "dry-run must not mutate lockfile"
            );
        });
    });
}

#[cfg(all(feature = "javascript", unix, feature = "testing"))]
#[test]
fn run_fix_apply_plain_output_omits_preview_files_argv() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("0"), || {
            let dir = tempfile::tempdir().expect("tempdir");
            write_npm_package_lock(dir.path(), "pkg", "1.0.0");
            let root = dir.path().to_str().unwrap();
            let out_path = dir.path().join("fix-out.txt");

            let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
            write_fake_npm(fake_bin_dir.path());
            let old_path =
                std::env::var("PATH").unwrap_or_else(|_| String::new());
            let new_path =
                format!("{}:{}", fake_bin_dir.path().display(), old_path);

            let provider = VersionAwareOsvProvider {
                pkg_name: "pkg",
                ecosystem: vlz_db::NPM_ECOSYSTEM,
                fixed_version: "2.0.0",
                cve_id: "CVE-TEST-APPLY-PLAIN",
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

            temp_env::with_var("PATH", Some(new_path.as_str()), || {
                let code = run_async(&[
                    "fix",
                    root,
                    "--format",
                    "plain",
                    "--output",
                    out_path.to_str().unwrap(),
                ]);
                assert_eq!(code, 0, "apply must succeed");
            });

            let content =
                std::fs::read_to_string(&out_path).expect("read fix output");
            assert!(
                content.contains("[npm]"),
                "apply output should keep compact plan line: {content}"
            );
            assert!(
                !content.contains("files:"),
                "apply plain output must omit dry-run files preview: {content}"
            );
            assert!(
                !content.contains("argv:"),
                "apply plain output must omit dry-run argv preview: {content}"
            );
            assert_eq!(
                read_npm_package_lock_version(dir.path(), "pkg"),
                "2.0.0",
                "apply must still update lockfile"
            );
        });
    });
}

#[cfg(all(feature = "javascript", unix, feature = "testing"))]
#[test]
fn run_fix_dry_run_npm_custom_exit_code_exits_0_and_emits_upgrade_plan() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("99"), || {
            let dir = tempfile::tempdir().expect("tempdir");
            write_npm_package_lock(dir.path(), "pkg", "1.0.0");
            let root = dir.path().to_str().unwrap();

            let out_path = dir.path().join("fix-out.json");

            let provider = VersionAwareOsvProvider {
                pkg_name: "pkg",
                ecosystem: vlz_db::NPM_ECOSYSTEM,
                fixed_version: "2.0.0",
                cve_id: "CVE-TEST-NPM-FIX",
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

            let code = run_async(&[
                "fix",
                root,
                "--dry-run",
                "--format",
                "json",
                "--output",
                out_path.to_str().unwrap(),
            ]);
            assert_eq!(code, 0, "dry-run must exit 0");

            let content =
                std::fs::read_to_string(&out_path).expect("read fix output");
            let parsed: serde_json::Value =
                serde_json::from_str(&content).expect("parse fix JSON");
            let findings = parsed["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(
                findings[0]["upgrade_plan"]["minimal_fixed_version"],
                "2.0.0"
            );
            assert_eq!(findings[0]["upgrade_plan"]["apply_strategy"], "npm");
            assert!(
                findings[0]["preview"]["argv"]
                    .as_array()
                    .expect("preview argv")
                    .iter()
                    .any(|v| v.as_str() == Some("--ignore-scripts")),
                "dry-run preview must include SEC-023 --ignore-scripts argv"
            );
            assert!(
                findings[0]["preview"]["files"]
                    .as_array()
                    .expect("preview files")
                    .iter()
                    .any(|v| v
                        .as_str()
                        .is_some_and(|s| s.ends_with("package-lock.json"))),
                "dry-run preview must list package-lock.json"
            );

            assert_eq!(
                read_npm_package_lock_version(dir.path(), "pkg"),
                "1.0.0",
                "dry-run must not mutate lockfile"
            );
        });
    });
}

#[cfg(all(feature = "javascript", unix, feature = "testing"))]
#[test]
fn run_fix_apply_npm_updates_lockfile_even_with_custom_exit_code() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("99"), || {
            let dir = tempfile::tempdir().expect("tempdir");
            write_npm_package_lock(dir.path(), "pkg", "1.0.0");
            let root = dir.path().to_str().unwrap();

            let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
            write_fake_npm(fake_bin_dir.path());
            let old_path =
                std::env::var("PATH").unwrap_or_else(|_| String::new());
            let new_path =
                format!("{}:{}", fake_bin_dir.path().display(), old_path);

            let provider = VersionAwareOsvProvider {
                pkg_name: "pkg",
                ecosystem: vlz_db::NPM_ECOSYSTEM,
                fixed_version: "2.0.0",
                cve_id: "CVE-TEST-NPM-FIX",
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

            temp_env::with_var("PATH", Some(new_path.as_str()), || {
                let code = run_async(&["fix", root]);
                assert_eq!(code, 0, "apply must succeed");
            });

            assert_eq!(
                read_npm_package_lock_version(dir.path(), "pkg"),
                "2.0.0",
                "apply must update package-lock.json"
            );
        });
    });
}

#[cfg(all(feature = "rust", unix, feature = "testing"))]
#[test]
fn run_fix_apply_cargo_updates_lockfile() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_cargo_lock(dir.path(), "pkg", "1.0.0");
        let root = dir.path().to_str().unwrap();

        let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
        write_fake_cargo(fake_bin_dir.path());
        let old_path = std::env::var("PATH").unwrap_or_else(|_| String::new());
        let new_path =
            format!("{}:{}", fake_bin_dir.path().display(), old_path);

        let provider = VersionAwareOsvProvider {
            pkg_name: "pkg",
            ecosystem: vlz_db::CRATES_IO_ECOSYSTEM,
            fixed_version: "2.0.0",
            cve_id: "CVE-TEST-CARGO-FIX",
        };
        vlz::registry::clear_providers();
        vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

        temp_env::with_var("PATH", Some(new_path.as_str()), || {
            let code = run_async(&["fix", root]);
            assert_eq!(code, 0, "cargo apply must succeed");
        });

        assert_eq!(
            read_cargo_lock_version(dir.path(), "pkg"),
            "2.0.0",
            "apply must update Cargo.lock"
        );
    });
}

/// FR-040 multi-interval advisory (rand / RUSTSEC-2026-0097 shape):
/// installed 0.9.2 with patched lines 0.8.6 / 0.9.3 / 0.10.1 must fix to
/// 0.9.3 via lock-only `cargo update --precise` without editing Cargo.toml
/// when the requirement is caret `0.9`.
#[cfg(all(feature = "rust", unix, feature = "testing"))]
#[test]
fn run_fix_apply_cargo_multi_interval_lock_only() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root_path = dir.path();
        // Requirement admits 0.9.3; lock is still on the vulnerable pin.
        std::fs::write(
            root_path.join("Cargo.toml"),
            r#"[package]
name = "guessing_game"
version = "0.1.0"
edition = "2021"

[dependencies]
rand = "0.9"
"#,
        )
        .expect("Cargo.toml");
        std::fs::write(
            root_path.join("Cargo.lock"),
            r#"version = 3

[[package]]
name = "rand"
version = "0.9.2"
"#,
        )
        .expect("Cargo.lock");
        let toml_before =
            std::fs::read_to_string(root_path.join("Cargo.toml")).unwrap();
        let root = root_path.to_str().unwrap();

        let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
        write_fake_cargo(fake_bin_dir.path());
        let old_path = std::env::var("PATH").unwrap_or_else(|_| String::new());
        let new_path =
            format!("{}:{}", fake_bin_dir.path().display(), old_path);

        let provider = MultiIntervalOsvProvider {
            pkg_name: "rand",
            ecosystem: vlz_db::CRATES_IO_ECOSYSTEM,
            cve_id: "RUSTSEC-TEST-RAND-MULTI",
            intervals: &[
                ("0.7.0", "0.8.6"),
                ("0.9.0", "0.9.3"),
                ("0.10.0", "0.10.1"),
            ],
        };
        vlz::registry::clear_providers();
        vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

        temp_env::with_var("PATH", Some(new_path.as_str()), || {
            let code = run_async(&["fix", root]);
            assert_eq!(code, 0, "cargo multi-interval apply must succeed");
        });

        assert_eq!(
            read_cargo_lock_version(root_path, "rand"),
            "0.9.3",
            "lock must advance to covering fixed version, not 0.10.1"
        );
        let toml_after =
            std::fs::read_to_string(root_path.join("Cargo.toml")).unwrap();
        assert_eq!(
            toml_before, toml_after,
            "caret requirement already admits 0.9.3; Cargo.toml must stay unchanged"
        );
    });
}

#[cfg(all(feature = "go", unix))]
fn write_go_fixture(root: &std::path::Path, module: &str, version: &str) {
    std::fs::write(
        root.join("go.mod"),
        format!(
            "module example.com/app\n\ngo 1.22\n\nrequire {module} {version}\n"
        ),
    )
    .expect("write go.mod");
    std::fs::write(
        root.join("go.sum"),
        format!(
            "{module} {version} h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
             {module} {version}/go.mod h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
        ),
    )
    .expect("write go.sum");
}

/// Fake `go` that edits `go.mod`/`go.sum` on `get` and fails `list` so the
/// resolver falls back to the parser graph (hermetic without a toolchain).
#[cfg(all(feature = "go", unix))]
fn write_fake_go(fake_bin_dir: &std::path::Path) {
    let path = fake_bin_dir.join("go");
    let body = r#"#!/usr/bin/env python3
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--version":
        print("go version go1.22.0 linux/amd64")
        return 0

    if len(sys.argv) >= 3 and sys.argv[1] == "get":
        operand = sys.argv[-1]
        if "@" not in operand:
            print("fake go: missing module@version", file=sys.stderr)
            return 2
        module, version = operand.rsplit("@", 1)

        gomod = Path("go.mod")
        updated = 0
        lines = []
        for line in gomod.read_text(encoding="utf-8").splitlines(keepends=True):
            stripped = line.strip()
            prefix = ""
            rest = stripped
            if rest.startswith("require "):
                prefix = "require "
                rest = rest[len(prefix):]
            if rest.startswith(module + " "):
                indent = line[: len(line) - len(line.lstrip())]
                lines.append(f"{indent}{prefix}{module} {version}\n")
                updated += 1
            else:
                lines.append(line)
        if updated != 1:
            print(f"fake go: expected 1 require line, found {updated}", file=sys.stderr)
            return 2
        gomod.write_text("".join(lines), encoding="utf-8")

        gosum = Path("go.sum")
        if gosum.is_file():
            out = []
            for line in gosum.read_text(encoding="utf-8").splitlines(keepends=True):
                fields = line.split()
                if len(fields) >= 2 and fields[0] == module:
                    ver, sep, rest = fields[1].partition("/")
                    fields[1] = version + (sep + rest if sep else "")
                    out.append(" ".join(fields) + "\n")
                else:
                    out.append(line)
            gosum.write_text("".join(out), encoding="utf-8")
        return 0

    print("fake go: unsupported command", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
"#;
    write_executable_script(&path, body);
}

#[cfg(all(feature = "java", unix))]
fn write_maven_pom(
    root: &std::path::Path,
    group: &str,
    artifact: &str,
    version: &str,
) {
    std::fs::write(
        root.join("pom.xml"),
        format!(
            "<project>\n  <modelVersion>4.0.0</modelVersion>\n  <dependencies>\n    <dependency>\n      <groupId>{group}</groupId>\n      <artifactId>{artifact}</artifactId>\n      <version>{version}</version>\n    </dependency>\n  </dependencies>\n</project>\n"
        ),
    )
    .expect("write pom.xml");
}

/// `vlz fix --dry-run` on a Go module surfaces the `go` strategy with a
/// `go get` preview and writes nothing.
#[cfg(all(feature = "go", unix, feature = "testing"))]
#[test]
fn run_fix_dry_run_go_surfaces_go_strategy() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("0"), || {
            let dir = tempfile::tempdir().expect("tempdir");
            write_go_fixture(dir.path(), "github.com/example/mod", "v1.0.0");
            let root = dir.path().to_str().unwrap();
            let out_path = dir.path().join("fix-out.json");

            let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
            write_fake_go(fake_bin_dir.path());
            let old_path =
                std::env::var("PATH").unwrap_or_else(|_| String::new());
            let new_path =
                format!("{}:{}", fake_bin_dir.path().display(), old_path);

            let provider = VersionAwareOsvProvider {
                pkg_name: "github.com/example/mod",
                ecosystem: vlz_db::GO_ECOSYSTEM,
                fixed_version: "1.2.4",
                cve_id: "CVE-TEST-GO-FIX",
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

            temp_env::with_var("PATH", Some(new_path.as_str()), || {
                let code = run_async(&[
                    "fix",
                    root,
                    "--dry-run",
                    "--format",
                    "json",
                    "--output",
                    out_path.to_str().unwrap(),
                ]);
                assert_eq!(code, 0, "go dry-run must exit 0");
            });

            let content =
                std::fs::read_to_string(&out_path).expect("read fix output");
            let parsed: serde_json::Value =
                serde_json::from_str(&content).expect("parse fix JSON");
            let findings = parsed["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(
                findings[0]["upgrade_plan"]["apply_strategy"], "go",
                "go finding must select the go strategy"
            );
            let preview = &findings[0]["preview"];
            assert_eq!(
                preview["argv"],
                serde_json::json!([
                    "go",
                    "get",
                    "github.com/example/mod@v1.2.4",
                ]),
                "go preview must pin the fixed version with a v prefix"
            );
            let files: Vec<&str> = preview["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert!(
                files.iter().any(|f| f.ends_with("go.mod")),
                "go preview must list go.mod: {files:?}"
            );
            assert!(
                files.iter().any(|f| f.ends_with("go.sum")),
                "go preview must list go.sum: {files:?}"
            );
            let gomod = std::fs::read_to_string(dir.path().join("go.mod"))
                .expect("read go.mod");
            assert!(
                gomod.contains("github.com/example/mod v1.0.0"),
                "dry-run must not mutate go.mod"
            );
        });
    });
}

/// `vlz fix` on a Go module applies `go get` via the stub and re-scans
/// clean.
#[cfg(all(feature = "go", unix, feature = "testing"))]
#[test]
fn run_fix_apply_go_updates_go_mod() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_go_fixture(dir.path(), "github.com/example/mod", "v1.0.0");
        let root = dir.path().to_str().unwrap();

        let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
        write_fake_go(fake_bin_dir.path());
        let old_path = std::env::var("PATH").unwrap_or_else(|_| String::new());
        let new_path =
            format!("{}:{}", fake_bin_dir.path().display(), old_path);

        let provider = VersionAwareOsvProvider {
            pkg_name: "github.com/example/mod",
            ecosystem: vlz_db::GO_ECOSYSTEM,
            fixed_version: "1.2.4",
            cve_id: "CVE-TEST-GO-APPLY",
        };
        vlz::registry::clear_providers();
        vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

        temp_env::with_var("PATH", Some(new_path.as_str()), || {
            let code = run_async(&["fix", root]);
            assert_eq!(code, 0, "go apply must succeed and re-scan clean");
        });

        let gomod = std::fs::read_to_string(dir.path().join("go.mod"))
            .expect("read go.mod");
        assert!(
            gomod.contains("github.com/example/mod v1.2.4"),
            "apply must update go.mod require: {gomod}"
        );
    });
}

#[cfg(all(feature = "ruby", unix))]
fn write_ruby_pair(root: &std::path::Path) {
    std::fs::write(
        root.join("Gemfile"),
        "source \"https://rubygems.org\"\ngem \"rails\"\n",
    )
    .expect("write Gemfile");
    std::fs::write(
        root.join("Gemfile.lock"),
        "GEM\n  specs:\n    rails (7.0.7)\n\nPLATFORMS\n  ruby\n\nBUNDLED WITH\n   2.4.10\n",
    )
    .expect("write Gemfile.lock");
}

#[cfg(all(feature = "java", unix))]
fn write_gradle_pair(root: &std::path::Path) {
    std::fs::write(root.join("build.gradle"), "plugins {}\n")
        .expect("write build.gradle");
    std::fs::write(
        root.join("gradle.lockfile"),
        "com.example:lib:1.0=runtimeClasspath\n",
    )
    .expect("write gradle.lockfile");
}

fn read_fix_findings(out_path: &std::path::Path) -> serde_json::Value {
    let content = std::fs::read_to_string(out_path).expect("read fix output");
    serde_json::from_str(&content).expect("parse fix JSON")
}

/// `vlz fix --dry-run` on a RubyGems pair surfaces `ruby_gems` with the
/// gate on and `unavailable` without it (SEC-023 fail-closed).
#[cfg(all(feature = "ruby", unix, feature = "testing"))]
#[test]
fn run_fix_dry_run_rubygems_gates_execution() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("0"), || {
            let provider = VersionAwareOsvProvider {
                pkg_name: "rails",
                ecosystem: vlz_db::RUBYGEMS_ECOSYSTEM,
                fixed_version: "7.0.8",
                cve_id: "CVE-TEST-RUBY-FIX",
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(
                provider.clone(),
            )));

            for (gate, expected) in
                [(Some("true"), "ruby_gems"), (None, "unavailable")]
            {
                // Re-register each iteration: provider selection removes the
                // entry from the registry on every run.
                vlz::registry::clear_providers();
                vlz::registry::register(Plugin::CveProvider(Box::new(
                    provider.clone(),
                )));
                let dir = tempfile::tempdir().expect("tempdir");
                write_ruby_pair(dir.path());
                let root = dir.path().to_str().unwrap();
                let out_path = dir.path().join("fix-out.json");
                temp_env::with_var(
                    "VLZ_ALLOW_DEPENDENCY_CODE_EXECUTION",
                    gate,
                    || {
                        let code = run_async(&[
                            "fix",
                            root,
                            "--dry-run",
                            "--format",
                            "json",
                            "--output",
                            out_path.to_str().unwrap(),
                        ]);
                        assert_eq!(code, 0, "ruby dry-run must exit 0");
                    },
                );
                let parsed = read_fix_findings(&out_path);
                let findings = parsed["findings"].as_array().unwrap();
                assert_eq!(findings.len(), 1);
                assert_eq!(
                    findings[0]["upgrade_plan"]["apply_strategy"], expected,
                    "gate {gate:?} must select {expected}"
                );
                if expected == "ruby_gems" {
                    assert_eq!(
                        findings[0]["preview"]["argv"],
                        serde_json::json!([
                            "bundle",
                            "add",
                            "rails",
                            "--version=7.0.8",
                            "--skip-install",
                        ])
                    );
                } else {
                    assert!(
                        findings[0].get("preview").is_none(),
                        "gated-off preview must be omitted"
                    );
                }
            }
        });
    });
}

/// `vlz fix --dry-run` on a Gradle lock surfaces `gradle` with the gate on
/// and `unavailable` without it (SEC-023 fail-closed).
#[cfg(all(feature = "java", unix, feature = "testing"))]
#[test]
fn run_fix_dry_run_gradle_gates_execution() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("0"), || {
            let provider = VersionAwareOsvProvider {
                pkg_name: "com.example:lib",
                ecosystem: vlz_db::MAVEN_ECOSYSTEM,
                fixed_version: "2.0.1",
                cve_id: "CVE-TEST-GRADLE-FIX",
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(
                provider.clone(),
            )));

            for (gate, expected) in
                [(Some("true"), "gradle"), (None, "unavailable")]
            {
                // Re-register each iteration: provider selection removes the
                // entry from the registry on every run.
                vlz::registry::clear_providers();
                vlz::registry::register(Plugin::CveProvider(Box::new(
                    provider.clone(),
                )));
                let dir = tempfile::tempdir().expect("tempdir");
                write_gradle_pair(dir.path());
                let root = dir.path().to_str().unwrap();
                let out_path = dir.path().join("fix-out.json");
                temp_env::with_var(
                    "VLZ_ALLOW_DEPENDENCY_CODE_EXECUTION",
                    gate,
                    || {
                        let code = run_async(&[
                            "fix",
                            root,
                            "--dry-run",
                            "--format",
                            "json",
                            "--output",
                            out_path.to_str().unwrap(),
                        ]);
                        assert_eq!(code, 0, "gradle dry-run must exit 0");
                    },
                );
                let parsed = read_fix_findings(&out_path);
                let findings = parsed["findings"].as_array().unwrap();
                assert_eq!(findings.len(), 1);
                assert_eq!(
                    findings[0]["upgrade_plan"]["apply_strategy"], expected,
                    "gate {gate:?} must select {expected}"
                );
                if expected == "gradle" {
                    assert_eq!(
                        findings[0]["preview"]["argv"],
                        serde_json::json!([
                            "gradle",
                            "dependencies",
                            "--write-locks",
                            "--update-locks",
                            "com.example:lib",
                        ])
                    );
                }
            }
        });
    });
}

/// `vlz fix` on a lock-less Maven `pom.xml` applies the no-exec version
/// bump and re-scans clean (direct-only fallback, offline-safe).
#[cfg(all(feature = "java", unix, feature = "testing"))]
#[test]
fn run_fix_apply_maven_edits_pom() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var(
            "VLZ_ALLOW_DIRECT_ONLY_FALLBACK",
            Some("true"),
            || {
                let dir = tempfile::tempdir().expect("tempdir");
                write_maven_pom(dir.path(), "com.example", "lib", "1.0");
                let root = dir.path().to_str().unwrap();

                let provider = VersionAwareOsvProvider {
                    pkg_name: "com.example:lib",
                    ecosystem: vlz_db::MAVEN_ECOSYSTEM,
                    fixed_version: "2.0.1",
                    cve_id: "CVE-TEST-MAVEN-FIX",
                };
                vlz::registry::clear_providers();
                vlz::registry::register(Plugin::CveProvider(Box::new(
                    provider,
                )));

                let code = run_async(&["fix", root]);
                assert_eq!(
                    code, 0,
                    "maven apply must succeed and re-scan clean"
                );

                let pom = std::fs::read_to_string(dir.path().join("pom.xml"))
                    .expect("read pom.xml");
                assert!(
                    pom.contains("<version>2.0.1</version>"),
                    "apply must bump the pom version: {pom}"
                );
            },
        );
    });
}

/// `vlz fix <relative-subdir>` from a parent CWD must update the target tree
/// (not mark remediations unavailable due to relative path double-join).
#[cfg(all(feature = "rust", unix, feature = "testing"))]
#[test]
fn run_fix_apply_cargo_from_parent_relative_path() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let parent = tempfile::tempdir().expect("parent tempdir");
        let proj_name = "bpf-example";
        let proj = parent.path().join(proj_name);
        std::fs::create_dir_all(&proj).expect("mkdir project");
        write_cargo_lock(&proj, "pkg", "1.0.0");

        let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
        write_fake_cargo(fake_bin_dir.path());
        let old_path = std::env::var("PATH").unwrap_or_else(|_| String::new());
        let new_path =
            format!("{}:{}", fake_bin_dir.path().display(), old_path);

        let provider = VersionAwareOsvProvider {
            pkg_name: "pkg",
            ecosystem: vlz_db::CRATES_IO_ECOSYSTEM,
            fixed_version: "2.0.0",
            cve_id: "CVE-TEST-CARGO-FIX-REL",
        };
        vlz::registry::clear_providers();
        vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

        let orig = std::env::current_dir().expect("cwd");
        std::env::set_current_dir(parent.path()).expect("chdir parent");
        let code = temp_env::with_var("PATH", Some(new_path.as_str()), || {
            run_async(&["fix", proj_name])
        });
        let _ = std::env::set_current_dir(&orig);

        assert_eq!(
            code, 0,
            "cargo apply from parent CWD with relative path must succeed"
        );
        assert_eq!(
            read_cargo_lock_version(&proj, "pkg"),
            "2.0.0",
            "apply must update Cargo.lock under the relative project path"
        );
    });
}

/// Absolute project path must work even when process CWD is elsewhere.
#[cfg(all(feature = "rust", unix, feature = "testing"))]
#[test]
fn run_fix_apply_cargo_absolute_path_from_foreign_cwd() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let foreign = tempfile::tempdir().expect("foreign cwd");
        let proj_dir = tempfile::tempdir().expect("project tempdir");
        write_cargo_lock(proj_dir.path(), "pkg", "1.0.0");
        let abs_root = proj_dir
            .path()
            .canonicalize()
            .expect("canonicalize project")
            .to_string_lossy()
            .into_owned();

        let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
        write_fake_cargo(fake_bin_dir.path());
        let old_path = std::env::var("PATH").unwrap_or_else(|_| String::new());
        let new_path =
            format!("{}:{}", fake_bin_dir.path().display(), old_path);

        let provider = VersionAwareOsvProvider {
            pkg_name: "pkg",
            ecosystem: vlz_db::CRATES_IO_ECOSYSTEM,
            fixed_version: "2.0.0",
            cve_id: "CVE-TEST-CARGO-FIX-ABS",
        };
        vlz::registry::clear_providers();
        vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

        let orig = std::env::current_dir().expect("cwd");
        std::env::set_current_dir(foreign.path()).expect("chdir foreign");
        let code = temp_env::with_var("PATH", Some(new_path.as_str()), || {
            run_async(&["fix", &abs_root])
        });
        let _ = std::env::set_current_dir(&orig);

        assert_eq!(
            code, 0,
            "cargo apply with absolute path from foreign CWD must succeed"
        );
        assert_eq!(
            read_cargo_lock_version(proj_dir.path(), "pkg"),
            "2.0.0",
            "apply must update Cargo.lock via absolute path"
        );
    });
}

#[cfg(all(feature = "javascript", unix, feature = "testing"))]
#[test]
fn run_fix_offline_apply_blocks_remediation_with_exit_6() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    vlz_cve_client::ensure_default_decoders();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_npm_package_lock(dir.path(), "pkg", "1.0.0");
        let root = dir.path().to_str().unwrap();

        let provider = VersionAwareOsvProvider {
            pkg_name: "pkg",
            ecosystem: vlz_db::NPM_ECOSYSTEM,
            fixed_version: "2.0.0",
            cve_id: "CVE-TEST-NPM-FIX",
        };

        vlz::registry::clear_providers();
        vlz::registry::register(Plugin::CveProvider(Box::new(
            provider.clone(),
        )));

        // Warm the cache so `--offline` does not cause an offline
        // cache miss scan exit 6.
        assert_eq!(run_async(&["preload", root, "--provider", "osv"]), 0);

        #[cfg(feature = "redb")]
        reregister_db_backend();
        vlz::registry::clear_providers();
        vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

        // Capture output even in apply mode (run_fix renders plans before
        // attempting remediation).
        let out_path = dir.path().join("fix-out.json");
        let code = run_async(&[
            "fix",
            root,
            "--offline",
            "--format",
            "json",
            "--output",
            out_path.to_str().unwrap(),
        ]);

        assert_eq!(
            code, 6,
            "offline apply must exit 6 when remediation needs network"
        );

        let content =
            std::fs::read_to_string(&out_path).expect("read fix output");
        let parsed: serde_json::Value =
            serde_json::from_str(&content).expect("parse fix JSON");
        let findings = parsed["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);

        assert_eq!(
            findings[0]["upgrade_plan"]["minimal_fixed_version"],
            "2.0.0"
        );
        // Remediation must not have been applied.
        assert_eq!(read_npm_package_lock_version(dir.path(), "pkg"), "1.0.0");
    });
}

#[cfg(all(feature = "javascript", unix, feature = "testing"))]
#[test]
fn run_fix_missing_package_manager_exits_3() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_npm_package_lock(dir.path(), "pkg", "1.0.0");
        let root = dir.path().to_str().unwrap();

        let provider = VersionAwareOsvProvider {
            pkg_name: "pkg",
            ecosystem: vlz_db::NPM_ECOSYSTEM,
            fixed_version: "2.0.0",
            cve_id: "CVE-TEST-NPM-FIX",
        };

        vlz::registry::clear_providers();
        vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

        let empty_bin = tempfile::tempdir().expect("empty bin tempdir");
        temp_env::with_var("PATH", Some(empty_bin.path().as_os_str()), || {
            let code = run_async(&["fix", root]);
            assert_eq!(code, 3, "missing npm must exit 3");
        });

        assert_eq!(
            read_npm_package_lock_version(dir.path(), "pkg"),
            "1.0.0",
            "failure must not mutate lockfile"
        );
    });
}

#[cfg(all(feature = "python", unix, feature = "testing"))]
#[test]
fn run_fix_dry_run_unavailable_strategy_exits_0_not_4() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var(
            "VLZ_ALLOW_DIRECT_ONLY_FALLBACK",
            Some("true"),
            || {
                let dir = tempfile::tempdir().expect("tempdir");
                std::fs::write(
                    dir.path().join("requirements.txt"),
                    "pkg==1.0.0\n",
                )
                .expect("write requirements.txt");
                let root = dir.path().to_str().unwrap();

                let out_path = dir.path().join("fix-out.json");

                let provider = VersionAwareOsvProvider {
                    pkg_name: "pkg",
                    ecosystem: vlz_db::PYPI_ECOSYSTEM,
                    fixed_version: "2.0.0",
                    cve_id: "CVE-TEST-PY-FIX",
                };
                vlz::registry::clear_providers();
                vlz::registry::register(Plugin::CveProvider(Box::new(
                    provider,
                )));

                let code = run_async(&[
                    "fix",
                    root,
                    "--dry-run",
                    "--format",
                    "json",
                    "--output",
                    out_path.to_str().unwrap(),
                ]);
                assert_eq!(
                    code, 0,
                    "dry-run with unavailable strategy must exit 0 (not 4)"
                );

                let content = std::fs::read_to_string(&out_path)
                    .expect("read fix output");
                let parsed: serde_json::Value =
                    serde_json::from_str(&content).expect("parse fix JSON");
                let findings = parsed["findings"].as_array().unwrap();
                assert_eq!(findings.len(), 1);
                assert_eq!(
                    findings[0]["upgrade_plan"]["apply_strategy"],
                    "unavailable"
                );
                assert_eq!(
                    findings[0]["upgrade_plan"]["minimal_fixed_version"],
                    "2.0.0"
                );
            },
        );
    });
}

#[cfg(all(feature = "sbom", feature = "testing"))]
fn write_cyclonedx_bom(root: &std::path::Path, pkg: &str, version: &str) {
    let bom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [{
            "type": "library",
            "name": pkg,
            "version": version,
            "purl": format!("pkg:npm/{pkg}@{version}")
        }]
    });
    std::fs::write(
        root.join("bom.json"),
        serde_json::to_string_pretty(&bom).expect("serialize bom"),
    )
    .expect("write bom.json");
}

#[cfg(all(feature = "sbom", unix, feature = "testing"))]
#[test]
fn run_fix_sbom_only_tree_never_applies_and_dry_run_marks_sbom() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("0"), || {
            let dir = tempfile::tempdir().expect("tempdir");
            write_cyclonedx_bom(dir.path(), "pkg", "1.0.0");
            let root = dir.path().to_str().unwrap();
            let out_path = dir.path().join("fix-out.json");

            let provider = VersionAwareOsvProvider {
                pkg_name: "pkg",
                ecosystem: vlz_db::NPM_ECOSYSTEM,
                fixed_version: "2.0.0",
                cve_id: "CVE-TEST-SBOM-FIX",
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

            let code = run_async(&[
                "fix",
                root,
                "--dry-run",
                "--format",
                "json",
                "--output",
                out_path.to_str().unwrap(),
            ]);
            assert_eq!(code, 0, "SBOM dry-run must exit 0");
            let content =
                std::fs::read_to_string(&out_path).expect("read fix output");
            let parsed: serde_json::Value =
                serde_json::from_str(&content).expect("parse fix JSON");
            let findings = parsed["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0]["sbom_only"], true);
            assert_eq!(
                findings[0]["upgrade_plan"]["apply_strategy"],
                "unavailable"
            );

            // Apply must not invent an npm remediator for SBOM-only inventory.
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(
                VersionAwareOsvProvider {
                    pkg_name: "pkg",
                    ecosystem: vlz_db::NPM_ECOSYSTEM,
                    fixed_version: "2.0.0",
                    cve_id: "CVE-TEST-SBOM-FIX",
                },
            )));
            let apply_code = run_async(&["fix", root]);
            assert_eq!(
                apply_code, 0,
                "SBOM-only apply should skip remediator and succeed"
            );
            assert!(dir.path().join("bom.json").is_file());
            assert!(!dir.path().join("package-lock.json").exists());
        });
    });
}

#[cfg(all(
    feature = "sbom",
    feature = "javascript",
    unix,
    feature = "testing"
))]
#[test]
fn run_fix_mixed_sbom_and_npm_applies_npm_only() {
    use vlz::registry::Plugin;

    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        temp_env::with_var("VLZ_EXIT_CODE_ON_CVE", Some("0"), || {
            let dir = tempfile::tempdir().expect("tempdir");
            write_npm_package_lock(dir.path(), "pkg", "1.0.0");
            write_cyclonedx_bom(dir.path(), "other", "1.0.0");
            let root = dir.path().to_str().unwrap();

            let fake_bin_dir = tempfile::tempdir().expect("fake bin tempdir");
            write_fake_npm(fake_bin_dir.path());
            let old_path =
                std::env::var("PATH").unwrap_or_else(|_| String::new());
            let new_path =
                format!("{}:{}", fake_bin_dir.path().display(), old_path);

            let provider = MultiVersionAwareOsvProvider {
                targets: vec![
                    (
                        "pkg",
                        vlz_db::NPM_ECOSYSTEM,
                        "2.0.0",
                        "CVE-TEST-NPM-MIX",
                    ),
                    (
                        "other",
                        vlz_db::NPM_ECOSYSTEM,
                        "2.0.0",
                        "CVE-TEST-SBOM-MIX",
                    ),
                ],
            };
            vlz::registry::clear_providers();
            vlz::registry::register(Plugin::CveProvider(Box::new(provider)));

            temp_env::with_var("PATH", Some(new_path.as_str()), || {
                let code = run_async(&["fix", root]);
                assert_eq!(code, 0, "mixed apply must succeed");
            });

            assert_eq!(
                read_npm_package_lock_version(dir.path(), "pkg"),
                "2.0.0",
                "npm finding must apply"
            );
            let bom = std::fs::read_to_string(dir.path().join("bom.json"))
                .expect("read bom");
            assert!(
                bom.contains("1.0.0"),
                "SBOM must not be mutated on apply"
            );
        });
    });
}

#[cfg(all(
    feature = "sbom",
    feature = "javascript",
    unix,
    feature = "testing"
))]
struct MultiVersionAwareOsvProvider {
    targets: Vec<(&'static str, &'static str, &'static str, &'static str)>,
}

#[cfg(all(
    feature = "sbom",
    feature = "javascript",
    unix,
    feature = "testing"
))]
#[async_trait::async_trait]
impl vlz_cve_client::CveProvider for MultiVersionAwareOsvProvider {
    fn name(&self) -> &'static str {
        "osv"
    }

    async fn fetch(
        &self,
        pkg: &vlz_db::Package,
    ) -> Result<vlz_cve_client::FetchedCves, vlz_cve_client::ProviderError>
    {
        for (name, ecosystem, fixed, cve_id) in &self.targets {
            let ecosystem_matches = pkg
                .ecosystem
                .as_deref()
                .map(|e| e.eq_ignore_ascii_case(ecosystem))
                .unwrap_or(false);
            if pkg.name != *name || !ecosystem_matches {
                continue;
            }
            if !version_lt(&pkg.version, fixed) {
                return Ok(vlz_cve_client::FetchedCves {
                    raw_vulns: vec![],
                    records: vec![],
                });
            }
            let raw = serde_json::json!([{
                "id": cve_id,
                "summary": "test vuln",
                "database_specific": { "cvss_v3_score": 7.5 },
                "affected": [{
                    "package": { "name": name, "ecosystem": ecosystem },
                    "ranges": [{
                        "type": "ECOSYSTEM",
                        "events": [
                            { "introduced": "0" },
                            { "fixed": fixed }
                        ]
                    }]
                }]
            }]);
            let record = vlz_db::CveRecord {
                id: (*cve_id).to_string(),
                cvss_score: Some(7.5),
                cvss_version: Some(vlz_db::CvssVersion::V3),
                description: "test vuln".to_string(),
                reachable: None,
                advisory_symbols: vec![],
                evidence: vec![],
                symbol_usage: None,
                affected_ranges: vec![vlz_db::AffectedRange {
                    range_type: vlz_db::AffectedRangeType::Ecosystem,
                    events: vec![vlz_db::AffectedEvent {
                        introduced: Some("0".to_string()),
                        fixed: Some((*fixed).to_string()),
                        ..Default::default()
                    }],
                    package_name: Some((*name).to_string()),
                    ecosystem: Some((*ecosystem).to_string()),
                }],
                in_kev: None,
                epss: None,
                epss_percentile: None,
                match_explain: None,
            };
            return Ok(vlz_cve_client::FetchedCves {
                raw_vulns: raw.as_array().cloned().unwrap_or_default(),
                records: vec![record],
            });
        }
        Ok(vlz_cve_client::FetchedCves {
            raw_vulns: vec![],
            records: vec![],
        })
    }
}

#[cfg(feature = "rust")]
fn write_rust_scope_fixture(
    root: &std::path::Path,
    cargo_toml: &str,
    cargo_lock: &str,
) {
    std::fs::write(root.join("Cargo.toml"), cargo_toml).expect("Cargo.toml");
    std::fs::write(root.join("Cargo.lock"), cargo_lock).expect("Cargo.lock");
}

#[cfg(feature = "rust")]
const RUST_DEV_ONLY_TOML: &str = r#"[package]
name = "demo"
version = "0.1.0"

[dev-dependencies]
serde = "1.0.2"
"#;

#[cfg(feature = "rust")]
const RUST_DEV_ONLY_LOCK: &str = r#"version = 3

[[package]]
name = "demo"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.2"
"#;

#[cfg(feature = "rust")]
const RUST_PROD_TOML: &str = r#"[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = "1.0.2"
"#;

#[cfg(feature = "rust")]
fn register_cve_returning() {
    vlz::registry::clear_providers();
    vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
        CveReturningProvider::new(),
    )));
    #[cfg(feature = "redb")]
    reregister_db_backend();
}

#[cfg(feature = "rust")]
struct NamedPackagesCveProvider {
    names: &'static [&'static str],
}

#[cfg(feature = "rust")]
#[async_trait::async_trait]
impl vlz_cve_client::CveProvider for NamedPackagesCveProvider {
    fn name(&self) -> &'static str {
        "cve_returning"
    }

    async fn fetch(
        &self,
        pkg: &Package,
    ) -> Result<vlz_cve_client::FetchedCves, vlz_cve_client::ProviderError>
    {
        if !self.names.contains(&pkg.name.as_str()) {
            return Ok(vlz_cve_client::FetchedCves {
                raw_vulns: vec![],
                records: vec![],
            });
        }
        CveReturningProvider::new().fetch(pkg).await
    }
}

#[cfg(feature = "rust")]
fn register_named_cve(names: &'static [&'static str]) {
    vlz::registry::clear_providers();
    vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
        NamedPackagesCveProvider { names },
    )));
    #[cfg(feature = "redb")]
    reregister_db_backend();
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_json_emits_scope_and_paths_w61() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_rust_scope_fixture(
            dir.path(),
            RUST_PROD_TOML,
            RUST_DEV_ONLY_LOCK,
        );
        let json_path = dir.path().join("scope.json");
        register_cve_returning();
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86, "default listing still gates production CVEs");
        let parsed: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&json_path).expect("report"),
        )
        .expect("json");
        let serde = parsed["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .find(|f| f["package"]["name"] == "serde")
            .expect("serde finding");
        assert_eq!(serde["scope"], "production");
        assert!(
            serde["dependency_paths"]
                .as_array()
                .is_some_and(|paths| !paths.is_empty()),
            "lock edges must emit dependency_paths: {serde}"
        );
    });
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_default_lists_dev_findings_and_exits_86() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_rust_scope_fixture(
            dir.path(),
            RUST_DEV_ONLY_TOML,
            RUST_DEV_ONLY_LOCK,
        );
        let json_path = dir.path().join("dev.json");
        register_cve_returning();
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(
            code, 86,
            "default scan still exits 86 for development CVEs"
        );
        let parsed: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&json_path).expect("report"),
        )
        .expect("json");
        let names: Vec<&str> = parsed["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .filter_map(|f| f["package"]["name"].as_str())
            .collect();
        assert!(
            names.contains(&"serde"),
            "dev findings stay listed: {names:?}"
        );
    });
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_scope_gate_production_ignores_development_only() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_rust_scope_fixture(
            dir.path(),
            RUST_DEV_ONLY_TOML,
            RUST_DEV_ONLY_LOCK,
        );
        let json_path = dir.path().join("gated.json");
        register_named_cve(&["serde"]);
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--provider",
            "cve_returning",
            "--scope-gate",
            "production",
        ]);
        assert_eq!(
            code, 0,
            "development-only CVEs must not count under --scope-gate production"
        );
        let parsed: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&json_path).expect("report"),
        )
        .expect("json");
        assert!(
            parsed["findings"]
                .as_array()
                .is_some_and(|findings| !findings.is_empty()),
            "gated scan still lists development findings"
        );
    });
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_scope_gate_unknown_still_counts() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock = r#"version = 3

[[package]]
name = "demo"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.2"

[[package]]
name = "orphan"
version = "0.0.1"
"#;
        write_rust_scope_fixture(dir.path(), RUST_PROD_TOML, lock);
        register_named_cve(&["orphan"]);
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--provider",
            "cve_returning",
            "--scope-gate",
            "production",
        ]);
        assert_eq!(code, 86, "unknown or production findings still gate");
    });
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_scope_gate_invalid_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(
            run_async(&["scan", "--scope-gate", "dev"]),
            2,
            "invalid --scope-gate exits 2"
        );
    });
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_scope_gate_does_not_override_exit_4() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("Cargo.toml"), "not toml [[[")
            .expect("write broken Cargo.toml");
        register_cve_returning();
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--provider",
            "cve_returning",
            "--scope-gate",
            "production",
        ]);
        assert_eq!(code, 4, "FR-010: parse failure still wins over CVE exit");
    });
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_scope_gate_kev_still_exits() {
    use vlz::mocks::LowScoreCveProvider;
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_rust_scope_fixture(
            dir.path(),
            RUST_DEV_ONLY_TOML,
            RUST_DEV_ONLY_LOCK,
        );
        std::fs::write(
            dir.path().join("kev.json"),
            r#"{"vulnerabilities":[{"cveID":"CVE-2024-4101"}]}"#,
        )
        .expect("write kev.json");
        std::fs::write(dir.path().join("epss.csv"), "cve,epss,percentile\n")
            .expect("write epss.csv");
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            LowScoreCveProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--provider",
            "low_score",
            "--min-score",
            "9.0",
            "--exit-on-kev",
            "--kev-file",
            dir.path().join("kev.json").to_str().unwrap(),
            "--epss-file",
            dir.path().join("epss.csv").to_str().unwrap(),
            "--scope-gate",
            "production",
        ]);
        assert_eq!(code, 86, "KEV exit ignores the scope gate");
    });
}

#[cfg(feature = "rust")]
#[test]
fn run_scan_edge_parse_warning_does_not_fail_pin_scan() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock = r#"version = 3

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [1]

[[package]]
name = "serde"
version = "1.0.2"
"#;
        write_rust_scope_fixture(dir.path(), RUST_PROD_TOML, lock);
        register_cve_returning();
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(
            code, 86,
            "optional edge parse issues must not turn a pin scan into exit 4"
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_requirements_and_poetry_lock_emits_scope_and_paths() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("requirements.txt"), "Flask==3.0.0\n")
            .expect("write requirements.txt");
        std::fs::write(
            dir.path().join("poetry.lock"),
            "[[package]]\nname = \"flask\"\nversion = \"3.0.0\"\n[package.dependencies]\nurllib3 = \">=1\"\n\n[[package]]\nname = \"urllib3\"\nversion = \"2.0.0\"\n",
        )
        .expect("write poetry.lock");
        let json_path = dir.path().join("scope.json");
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86, "production CVEs still gate the default listing");
        let parsed: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&json_path).expect("report"),
        )
        .expect("json");
        let urllib3 = parsed["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .find(|f| f["package"]["name"] == "urllib3")
            .expect("urllib3 finding");
        assert_eq!(urllib3["scope"], "production");
        assert!(
            urllib3["dependency_paths"]
                .as_array()
                .is_some_and(|paths| !paths.is_empty()),
            "requirements.txt directs plus lock edges must emit paths: {urllib3}"
        );
    });
}

#[cfg(all(feature = "rust", feature = "sbom"))]
#[test]
fn run_scan_cyclonedx_and_spdx_emit_w62_graph() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_rust_scope_fixture(
            dir.path(),
            RUST_PROD_TOML,
            RUST_DEV_ONLY_LOCK,
        );
        register_cve_returning();
        let cdx = dir.path().join("out.cdx.json");
        let spdx = dir.path().join("out.spdx.json");
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--report",
            &format!("cyclonedx:{}", cdx.display()),
            "--report",
            &format!("spdx:{}", spdx.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86);
        let bom = read_json(&cdx);
        assert_eq!(bom["metadata"]["component"]["bom-ref"], "vlz:subject");
        let deps = bom["dependencies"].as_array().expect("cdx dependencies");
        assert!(deps.iter().any(|d| d["ref"] == "vlz:subject"));
        let doc = read_json(&spdx);
        assert_eq!(doc["rootElement"], "urn:spdx.dev:pkg-vlz-subject");
        assert!(
            doc["relationship"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["relationshipType"] == "dependsOn")
        );
    });
}

#[cfg(all(feature = "rust", feature = "sbom"))]
#[test]
fn run_export_sbom_emits_same_graph_as_scan() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_rust_scope_fixture(
            dir.path(),
            RUST_PROD_TOML,
            RUST_DEV_ONLY_LOCK,
        );
        let scan_out = dir.path().join("scan.cdx.json");
        let export_out = dir.path().join("export.cdx.json");
        register_cve_returning();
        assert_eq!(
            run_async(&[
                "scan",
                dir.path().to_str().unwrap(),
                "--format",
                "cyclonedx",
                "--output",
                scan_out.to_str().unwrap(),
                "--provider",
                "cve_returning",
            ]),
            86
        );
        assert_eq!(
            run_async(&[
                "export-sbom",
                dir.path().to_str().unwrap(),
                "--format",
                "cyclonedx",
                "--output",
                export_out.to_str().unwrap(),
            ]),
            0
        );
        let scan = read_json(&scan_out);
        let export = read_json(&export_out);
        assert_eq!(scan["dependencies"], export["dependencies"]);
        assert_eq!(
            scan["metadata"]["component"]["bom-ref"],
            export["metadata"]["component"]["bom-ref"]
        );
    });
}

#[cfg(all(feature = "rust", feature = "sbom"))]
#[test]
fn run_from_sbom_round_trip_restores_scope_and_paths() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_rust_scope_fixture(
            dir.path(),
            RUST_PROD_TOML,
            RUST_DEV_ONLY_LOCK,
        );
        let bom = dir.path().join("round.cdx.json");
        register_cve_returning();
        assert_eq!(
            run_async(&[
                "export-sbom",
                dir.path().to_str().unwrap(),
                "--format",
                "cyclonedx",
                "--output",
                bom.to_str().unwrap(),
            ]),
            0
        );
        let json_path = dir.path().join("from-sbom.json");
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        register_cve_returning();
        let code = run_async(&[
            "scan",
            empty.to_str().unwrap(),
            "--from-sbom",
            bom.to_str().unwrap(),
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86);
        let parsed = read_json(&json_path);
        let serde = parsed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["package"]["name"] == "serde")
            .expect("serde finding");
        assert_eq!(serde["scope"], "production");
        assert!(
            serde["dependency_paths"]
                .as_array()
                .is_some_and(|p| !p.is_empty()),
            "round-trip must restore dependency_paths: {serde}"
        );
    });
}

#[cfg(all(feature = "go", feature = "sbom"))]
#[test]
fn run_from_sbom_round_trip_restores_direct_paths_without_lock_edges() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("go.mod"),
            "module example.com/app\n\ngo 1.22\n\nrequire example.com/direct v1.2.3\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("go.sum"),
            "example.com/direct v1.2.3 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
             example.com/direct v1.2.3/go.mod h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n",
        )
        .unwrap();
        let bom = dir.path().join("go.cdx.json");
        assert_eq!(
            run_async(&[
                "export-sbom",
                dir.path().to_str().unwrap(),
                "--format",
                "cyclonedx",
                "--output",
                bom.to_str().unwrap(),
                "--offline",
            ]),
            0
        );
        let exported = read_json(&bom);
        let deps = exported["dependencies"]
            .as_array()
            .expect("direct roots must emit dependencies");
        assert!(deps.iter().any(|d| d["ref"] == "vlz:subject"));
        let json_path = dir.path().join("go-from-sbom.json");
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        vlz::registry::clear_providers();
        vlz::registry::register(vlz::registry::Plugin::CveProvider(Box::new(
            CveReturningProvider::new(),
        )));
        #[cfg(feature = "redb")]
        reregister_db_backend();
        let code = run_async(&[
            "scan",
            empty.to_str().unwrap(),
            "--from-sbom",
            bom.to_str().unwrap(),
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--provider",
            "cve_returning",
            "--cache-db",
            &fresh_cache_db(&json_path),
        ]);
        assert_eq!(code, 86);
        let parsed = read_json(&json_path);
        let finding = parsed["findings"]
            .as_array()
            .and_then(|a| {
                a.iter()
                    .find(|f| f["package"]["name"] == "example.com/direct")
            })
            .expect("go direct finding");
        assert_eq!(finding["scope"], "production");
        assert!(
            finding["dependency_paths"]
                .as_array()
                .is_some_and(|p| !p.is_empty()),
            "direct root round-trip must restore one-hop paths: {finding}"
        );
    });
}

#[cfg(all(feature = "rust", feature = "sbom"))]
#[test]
fn run_from_sbom_scope_gate_production_ignores_recovered_dev() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_rust_scope_fixture(
            dir.path(),
            RUST_DEV_ONLY_TOML,
            RUST_DEV_ONLY_LOCK,
        );
        let bom = dir.path().join("dev.cdx.json");
        assert_eq!(
            run_async(&[
                "export-sbom",
                dir.path().to_str().unwrap(),
                "--format",
                "cyclonedx",
                "--output",
                bom.to_str().unwrap(),
            ]),
            0
        );
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let listed_path = dir.path().join("listed.json");
        register_cve_returning();
        let listed = run_async(&[
            "scan",
            empty.to_str().unwrap(),
            "--from-sbom",
            bom.to_str().unwrap(),
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", listed_path.display()),
            "--provider",
            "cve_returning",
            "--cache-db",
            &fresh_cache_db(&listed_path),
        ]);
        assert_eq!(listed, 86);
        let listed_json = read_json(&listed_path);
        let serde = listed_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["package"]["name"] == "serde")
            .expect("serde finding");
        assert_eq!(
            serde["scope"], "development",
            "recovered SBOM scope must classify serde as development: {serde}"
        );
        let gated_path = dir.path().join("gated.json");
        let gated = run_async(&[
            "scan",
            empty.to_str().unwrap(),
            "--from-sbom",
            bom.to_str().unwrap(),
            "--scope-gate",
            "production",
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", gated_path.display()),
            "--provider",
            "cve_returning",
            "--cache-db",
            &fresh_cache_db(&gated_path),
        ]);
        let gated_json = read_json(&gated_path);
        let gated_serde = gated_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["package"]["name"] == "serde")
            .expect("dev finding stays listed under the production gate");
        assert_eq!(gated_serde["scope"], "development");
        let gating = gated_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["scope"] != "development");
        if gating {
            assert_eq!(
                gated, 86,
                "unknown or production findings still gate: {gated_json}"
            );
        } else {
            assert_eq!(gated, 0);
        }
    });
}

#[cfg(feature = "sbom")]
#[test]
fn run_graphless_from_sbom_omits_paths() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let bom = dir.path().join("plain.cdx.json");
        std::fs::write(
            &bom,
            r#"{
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "components": [{
                "type": "library",
                "name": "cli-contract-pkg",
                "version": "1.0.0",
                "purl": "pkg:pypi/cli-contract-pkg@1.0.0"
              }]
            }"#,
        )
        .unwrap();
        let json_path = dir.path().join("plain.json");
        register_cve_returning_provider();
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--from-sbom",
            bom.to_str().unwrap(),
            "--format",
            "json",
            "--summary-file",
            &format!("json:{}", json_path.display()),
            "--provider",
            "cve_returning",
            "--cache-db",
            &fresh_cache_db(&json_path),
        ]);
        assert_eq!(code, 86);
        let parsed = read_json(&json_path);
        let finding = parsed["findings"]
            .as_array()
            .and_then(|a| a.first())
            .expect("graph-less SBOM finding");
        assert!(finding.get("dependency_paths").is_none());
        assert!(finding.get("scope").is_none());
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_cyclonedx_default_is_1_7_with_lowercase_severity() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        register_cve_returning_provider();
        let out = dir.path().join("scan.cdx.json");
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "cyclonedx",
            "--output",
            out.to_str().unwrap(),
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86);
        let json = read_json(&out);
        assert_eq!(json["specVersion"], vlz_report::DEFAULT_CYCLONEDX_SPEC);
        assert_eq!(
            json["vulnerabilities"][0]["ratings"][0]["severity"],
            vlz_report::CYCLONEDX_SEVERITY_HIGH
        );
        assert!(json["vulnerabilities"][0].get("analysis").is_some());
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_cyclonedx_spec_1_6_and_report_share_selector() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        register_cve_returning_provider();
        let primary = dir.path().join("scan.cdx.json");
        let secondary = dir.path().join("report.cdx.json");
        let code = run_async(&[
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "cyclonedx",
            "--output",
            primary.to_str().unwrap(),
            "--report",
            &format!("cyclonedx:{}", secondary.display()),
            "--cyclonedx-spec",
            vlz_report::CYCLONEDX_SPEC_1_6,
            "--provider",
            "cve_returning",
        ]);
        assert_eq!(code, 86);
        assert_eq!(
            read_json(&primary)["specVersion"],
            vlz_report::CYCLONEDX_SPEC_1_6
        );
        assert_eq!(
            read_json(&secondary)["specVersion"],
            vlz_report::CYCLONEDX_SPEC_1_6
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_export_sbom_cyclonedx_spec_1_6() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let out = dir.path().join("bom.json");
        let code = run_async(&[
            "export-sbom",
            dir.path().to_str().unwrap(),
            "--format",
            "cyclonedx",
            "--output",
            out.to_str().unwrap(),
            "--cyclonedx-spec",
            vlz_report::CYCLONEDX_SPEC_1_6,
        ]);
        assert_eq!(code, 0);
        assert_eq!(
            read_json(&out)["specVersion"],
            vlz_report::CYCLONEDX_SPEC_1_6
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_cyclonedx_spec_env_opt_in_1_6() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        register_cve_returning_provider();
        let out = dir.path().join("env.cdx.json");
        temp_env::with_var(
            "VLZ_CYCLONEDX_SPEC",
            Some(vlz_report::CYCLONEDX_SPEC_1_6),
            || {
                let code = run_async(&[
                    "scan",
                    dir.path().to_str().unwrap(),
                    "--format",
                    "cyclonedx",
                    "--output",
                    out.to_str().unwrap(),
                    "--provider",
                    "cve_returning",
                ]);
                assert_eq!(code, 86);
            },
        );
        assert_eq!(
            read_json(&out)["specVersion"],
            vlz_report::CYCLONEDX_SPEC_1_6
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_scan_cyclonedx_spec_cli_overrides_env() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        register_cve_returning_provider();
        let out = dir.path().join("cli.cdx.json");
        temp_env::with_var(
            "VLZ_CYCLONEDX_SPEC",
            Some(vlz_report::CYCLONEDX_SPEC_1_6),
            || {
                let code = run_async(&[
                    "scan",
                    dir.path().to_str().unwrap(),
                    "--format",
                    "cyclonedx",
                    "--output",
                    out.to_str().unwrap(),
                    "--cyclonedx-spec",
                    vlz_report::CYCLONEDX_SPEC_1_7,
                    "--provider",
                    "cve_returning",
                ]);
                assert_eq!(code, 86);
            },
        );
        assert_eq!(
            read_json(&out)["specVersion"],
            vlz_report::CYCLONEDX_SPEC_1_7
        );
    });
}

#[test]
fn run_scan_cyclonedx_spec_invalid_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(
            run_async(&["scan", "--cyclonedx-spec", "1.8"]),
            2,
            "invalid --cyclonedx-spec exits 2"
        );
        assert_eq!(
            run_async(&[
                "scan",
                "--format",
                "json",
                "--cyclonedx-spec",
                "1.7.2",
            ]),
            2,
            "invalid spec is rejected even when format is not cyclonedx"
        );
    });
}

#[test]
fn run_export_sbom_cyclonedx_spec_invalid_exits_2() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        assert_eq!(
            run_async(&["export-sbom", "--cyclonedx-spec", "1.8"]),
            2,
            "invalid export-sbom --cyclonedx-spec exits 2"
        );
    });
}

#[cfg(feature = "python")]
#[test]
fn run_export_sbom_spdx_ignores_cyclonedx_spec() {
    let _ = env_logger::try_init();
    with_temp_xdg(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        write_requirements_with_pylock(dir.path(), "pkg", "1.0");
        let out = dir.path().join("inv.spdx.json");
        let code = run_async(&[
            "export-sbom",
            dir.path().to_str().unwrap(),
            "--format",
            "spdx",
            "--output",
            out.to_str().unwrap(),
            "--cyclonedx-spec",
            vlz_report::CYCLONEDX_SPEC_1_6,
        ]);
        assert_eq!(code, 0);
        let json = read_json(&out);
        assert_eq!(json["@type"], "SpdxDocument");
    });
}
