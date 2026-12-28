<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Changelog

Human-readable release notes for each version.

## [Unreleased]

### Changed

- CI cargo tool versions and the AFL++ tag now live in
  `.github/ci-tool-versions.env`. Workflows, `make setup`, and fuzz
  bootstrap read that file.

- Default CycloneDX output is specVersion 1.7. Opt in to 1.6 with
  `--cyclonedx-spec 1.6`, config `cyclonedx_spec`, or
  `VLZ_CYCLONEDX_SPEC`. CycloneDX `ratings.severity` values are
  lowercase to match the official schema.

### Added

- **SBOM dependency graph (roadmap W6-2):** CycloneDX and SPDX export
  emit a scan subject, known dependency edges, and `vlz:scope`.
  `--from-sbom` recovers graph and scope when the SBOM records them.
  Graph-less SBOMs still omit invented paths.

- **Dependency graph and scope (roadmap W6-1):** lock-first scans keep
  edges and prod / dev / optional scope. Findings emit `scope` and
  `dependency_paths` when known. `--scope-gate production` counts
  production, optional, and unknown findings toward exit 86 without
  hiding listed development findings.

- **Released SBOM monitor recipes (roadmap W5-5):** GitHub and GitLab
  samples re-scan a released SBOM on a schedule with `--from-sbom` and
  `--from-vex`. The job scans an empty directory so the current checkout
  stays out of the released inventory.

### Fixed

- `verilyze.conf.example` quotes `cyclonedx_spec` so uncommenting the
  default loads a TOML string.

- CI installs the host-architecture gitleaks binary so the ARM
  reproducible-build nightly can run.

- ClusterFuzzLite `fuzz_setup_py` no longer aborts on nested `setup.py`
  input. Parsing now applies a shared recursion budget before Ruff and
  skips over-limit trees in Tier D (SEC-017). Lambda and postfix chains
  count toward that budget, and rejected trees are dropped on a stack
  sized for their depth.

## [0.17.0] - 2026-12-24

### Added

- **Public-repo proof harness (roadmap W5-4):** `make public-repo-benchmark`
  clones SHA-pinned public repositories and records findings, coverage
  honesty, and scan time. Offline pin-file shape is
  `make check-public-repo-pins`. Nightly results upload from
  `public-repo-benchmark-nightly.yml`. This is separate from the NFR-001
  `--benchmark` fixture gate.

### Changed

- GHCR version tags, and `:latest` for a stable release, now appear only
  after the GitHub Release is public. `cargo install vlz` still publishes
  before that GitHub Release.

### Fixed

- JSON CVE records omit `reachable`, `cvss_score`, and `cvss_version` when
  the value is unknown, matching `schemas/v1/report.json`. A missing field
  still loads as unknown. Reports that previously wrote JSON `null` for
  those fields now validate against the schema.

## [0.16.0] - 2026-12-23

### Added

- **Distribution channels (roadmap W5-3):** tagged releases publish
  `linux-aarch64` and static musl archives, plus Homebrew, Scoop, and winget
  manifests. `cargo binstall vlz` can install those archives, and
  `.pre-commit-hooks.yaml` provides a `vlz` pre-commit hook. The Homebrew
  formula is verified before it is written to `verilyze/homebrew-tap`, and
  Linux Homebrew installs use the static musl archives.
- **PR-native reporters (FR-051, roadmap W5-2):** `vlz scan --format markdown`
  writes a GitHub-flavored summary for a job step or a merge-request comment,
  and `--format gitlab` writes a GitLab dependency scanning report. Both names
  also work with `--report`. The `vlz-scan` action appends the markdown report
  to the job step summary. Findings stay listed, including baseline-known CVEs.
- **Baseline gate (FR-050, roadmap W5-1):** `vlz scan --baseline PATH`
  (also config key `baseline` and `VLZ_BASELINE`) reads a prior
  `--format json` report so only CVEs absent from it count toward the
  CVSS / EPSS thresholds for exit 86. A CVE is known when ecosystem, package
  name, and advisory id or alias match; version and manifest path are
  ignored. KEV exits (`--exit-on-kev`) ignore the baseline, FR-010
  precedence is unchanged, and a missing or invalid baseline exits 2. All
  findings stay listed with `baseline: new` / `baseline: known` in JSON,
  SARIF `properties.baseline`, and a plain-output marker.
- The JSON report schema v1 gains the optional `baseline` field on each
  CVE. It appears only with `--baseline`; validators pinned to an older copy
  of v1 reject reports that carry it.
- The `vlz-scan` composite action accepts `baseline-ref` (usually the pull
  request base SHA): it scans the base commit in a temporary worktree and
  gates the head scan on new findings only. Set `fetch-depth: 0` on
  checkout; the action never makes a full clone shallow.
- CI annotations from `scripts/lib/ci-verilyze-scan-metrics.sh` skip
  known CVEs when a report carries baseline markers, except KEV-listed ones
  (the KEV exit ignores the baseline). When the scan path does not exist at
  the base commit, the action uses an empty baseline instead of failing.

### Changed

- CVE provider TLS now uses the rustls **aws-lc-rs** crypto provider
  instead of the deprecated *ring* provider (rustls 0.23.49 or newer). The
  client offers the hybrid post-quantum `X25519MLKEM768` key exchange first,
  so recorded sessions resist later quantum decryption; cipher suites are
  still TLS 1.3 AES-GCM only. The bundled AWS-LC sources are always built
  (`AWS_LC_SYS_USE_SYSTEM=0`) and Windows release builds assemble AWS-LC
  with NASM instead of linking prebuilt objects. Older TLS-inspecting
  proxies may reject the larger ClientHello; see the FAQ.

### Removed

- **Breaking (crates.io):** the `tls-ring` Cargo feature of
  `vlz-cve-client`. It was never truly optional (the crate always installed
  the ring provider), and `ring` is now banned in `deny.toml`. Remove the
  feature from any `features = [...]` list that names it.

## [0.15.0] - 2026-12-20

### Added

- Optional FIPS-204 cache signatures (SEC-005, HC-7): the
  `integrity-fips204` build feature signs every RedB cache entry with
  ML-DSA-65 (RustCrypto `ml-dsa`, algorithm conformance only, not FIPS 140
  validated). The keypair is created beside the cache DB on first write
  (`cache-signing.mldsa65.key`, mode 0600, and `cache-signing.mldsa65.pub`);
  verify needs only the public key and missing or corrupt keys fail closed.
  It wins over SHA-256 when both features are enabled.
- `vlz db migrate` seals cache entries written before sealing existed and
  prints the count; it never re-seals a mismatched entry.
- Cursor Cloud Agent image installs a pinned Flutter Linux SDK (amd64) or
  Dart SDK (arm64 fallback) so `DartRemediator` / `vlz fix` can be tested
  against real binaries; CONTRIBUTING lists Dart/Flutter as recommended
  remediator prerequisites (HC-12).

### Changed

- `vlz db verify` now detects tampering (SEC-004, FR-033). Previously the
  SHA-256 pass discarded its digest and always succeeded. Each RedB cache
  write stores a per-entry seal in a new `cve_cache_seal` table; verify
  reports mismatched, unsealed, other-algorithm, and orphan seals and
  exits 1. The success line is now `integrity OK (SHA-256)` or
  `integrity OK (FIPS-204)`. `vlz scan` does not check seals on read.
- `vlz db set-ttl` checks the seal of every selected entry and changes
  nothing when any of them is mismatched, unsealed, or sealed by another
  algorithm, so a TTL change cannot re-seal a tampered entry.
- **Upgrade note:** caches written by earlier versions have no seals, so
  `vlz db verify` exits 1 until you run `vlz db migrate` once.
- New default build feature `integrity-sha256`. Builds with
  `--no-default-features` need it (or `integrity-fips204`) for
  `vlz db verify` to pass.
- RedB cache backend moves to `redb` 5. Existing cache files open
  unchanged (the cache tables do not use the re-encoded `Option` types).
- Rust toolchain 1.100.1; routine dependency and CI image updates.

### Fixed

- `rustls` 0.23.49 and `rustls-webpki` 0.103.17 address RUSTSEC-2026-0346,
  RUSTSEC-2026-0347, RUSTSEC-2026-0348, RUSTSEC-2026-0349, and
  RUSTSEC-2026-0382 in the HTTPS client used for CVE lookups.
- `url` 2.5.9 addresses RUSTSEC-2026-0592; `serde_json` 1.0.157 addresses
  RUSTSEC-2026-0649, RUSTSEC-2026-0650, and RUSTSEC-2026-0659.

## [0.14.1] - 2026-10-11

### Changed

- MSRV is `rust-version = "1.98"` again (v0.14.0 raised it to 1.99 only
  because the CI toolchain moved). The MSRV now follows the Rust shipped by
  enabled distro targets, not the latest stable toolchain; see CONTRIBUTING
  "Rust toolchain and MSRV policy". OBS/RPM `BuildRequires` are generated
  from `rust-version` (`make generate-packaging`).

### Added

- Live distro Rust probe via the OBS public build API for SUSE targets
  (`probe_kind = "obs"`) plus a nightly `live-probe` job that fails when live
  Rust drops below `rust_available` or the MSRV (HC-21).
- Non-blocking nightly canary builds for disabled OBS targets and Alpine/Arch
  (`[canaries.*]` in `packaging/obs/distro-rust.toml`; HC-22).

### Fixed

- openSUSE Tumbleweed RPM builds are enabled again (v0.14.0 required Rust
  1.99, which Tumbleweed did not ship). OBS package `_meta` no longer
  disables `openSUSE_Tumbleweed`; BuildRequires use `rust1.98` /
  `cargo1.98`.

## [0.14.0] - 2026-10-10

### Changed

- OBS / RPM BuildRequires track MSRV 1.99 (`cargo1.99` / `rust1.99` on
  openSUSE; `cargo` / `rust` >= 1.99.0 elsewhere). `openSUSE_Tumbleweed`
  package builds stay disabled until OBS provides those packages (#577).

### Added

- Dart / Flutter language plugin (`vlz-dart`, feature `dart`, HC-9): discover
  `pubspec.yaml` and orphan `pubspec.lock`, lock-first resolution from
  `pubspec.lock`, OSV `Pub` pins (pub.dev hosted only), fail-closed lock-less
  exit 4. Tier B/C/D reachability scans `.dart` `package:` imports. `vlz fix`
  applies direct upgrades with `dart|flutter pub add --no-precompile` behind
  the SEC-023 gate. `.dart_tool` is excluded from discovery by default.
- Container image SLSA Build L3 provenance via
  `generator_container_slsa3.yml` (HC-5 / SEC-021); replaces the hand-written
  Cosign predicate in the release workflow.
- Reproducible release binaries (HC-6 / NFR-006): `SOURCE_DATE_EPOCH` and
  path remapping in release builds; `make check-reproducible-build` plus a
  nightly CI gate compare two clean release digests.
- KEV to OpenVEX `exploited` on VEX generate (HC-3 / FR-048): active
  findings with `in_kev` emit status `exploited` (FP marks still win;
  ingest of `exploited` never suppresses).
- `vlz export-sbom` inventory CycloneDX/SPDX export without CVE matching
  (HC-2 / MOD-008).
- NuGet orphan `packages.lock.json` entry points and ephemeral restore
  `Directory.Packages.props` copy (HC-10).
- `vlz export-sbom --offline` for air-gapped inventory resolution.
- Matching transparency (W3-1): JSON/SARIF CVE objects include a `match`
  explain payload (providers, winner reason, query identity, aliases, local
  covering-range check).
- FP expiry and path scope (W3-2): `vlz fp mark --expires-at` and repeatable
  `--path`; expired marks are ignored at scan time.
- SBOM PURL qualifier fidelity (W3-3): consume preserves `?qualifiers` and
  `#subpath` for round-trip; OSV identity stays name/version/ecosystem.
- Composer and NuGet remediators for `vlz fix` (W4-1 / FR-041). Composer
  uses `composer require name:ver --no-install --no-scripts --no-plugins
  --no-interaction` (no transitive apply). NuGet edits `Version=` on
  `*.csproj` / `Directory.Packages.props`.
- Pylock apply for `vlz fix` (W4-1 leftover): in-place PEP 751
  `pylock.toml` / `pylock.*.toml` version edit (empty argv, offline-safe,
  strips `wheels` / `sdist` / `archive` on the bumped package).
- Tier D reachability for Java, Ruby, PHP, and .NET (W4-2); on by default.
- `vlz db import --cosign-bundle PATH` (alias `--signature`) runs
  `cosign verify-blob --bundle` and fails closed (W4-3).
- Signed VEX verification when `allow_unsigned_vex` is false: sibling
  `{vex}.sigstore.json` or `--vex-cosign-bundle` (W4-4 / FR-049). Default
  unsigned ingest remains allowed.
- FAQ: add `github` to `--providers` when a token is set; OSV stays default
  (W4-5).
- Examples: `vlz fix --format diff` forge recipes for GitHub Actions and
  GitLab CI without a GitHub App (W4-6).

### Fixed

- FR-040 upgrade planner: `minimal_fixed_version` uses the fixed endpoint of
  the SEMVER/ECOSYSTEM interval that contains the installed pin (max across
  CVEs), so multi-line advisories such as rand RUSTSEC-2026-0097 no longer
  target the wrong major. Cargo `vlz fix` remains lock-first; it rewrites
  `Cargo.toml` only when a direct requirement excludes the target, verifies
  `Cargo.lock` after `cargo update --precise`, and prints remediator errors
  on apply failure (CLI and LSP).

## [0.13.0] - 2026-09-20

### Changed

- Default `reachability_mode` is `best-available` (Tier B plus Tier C
  symbol matching). Use `tier-b` for cheaper package-level-only scans.
  Findings stay listed; reachability does not change exit codes. Default
  JSON may include `advisory_symbols` / `evidence` when the provider
  supplies symbol metadata (schema unchanged).

### Added

- VEX consume (FR-049): `vlz scan` ingests OpenVEX and CycloneDX
  `vulnerabilities[].analysis` as ephemeral suppress input via `--from-vex`,
  `[vex] from_vex`, and `VLZ_FROM_VEX`, merged with `vlz-ignore.json` at
  filter time. Unsigned documents require `allow_unsigned_vex` /
  `--allow-unsigned-vex` (default true). Unreadable configured paths exit 2.

- OSV `MAL-*` finding class (FR-011): JSON/SARIF include
  `finding_class` (`vulnerability` | `malicious`); `MAL-*` ids do not
  merge into CVE/GHSA alias groups (FR-019-EXT). SARIF helpUri for
  malicious ids points at osv.dev.

- GitLab CI sample at `examples/gitlab-ci-vlz-scan.yml` (NFR-014): release
  binary install, SARIF/JSON artifacts, FR-010 exit enforcement.

- Opt-in reachability CI gate (`exit_on_reachable` / `VLZ_EXIT_ON_REACHABLE`
  / `--exit-on-reachable`): only `reachable: true` CVEs count toward exit
  86 and SARIF; plain/JSON keep the full finding list (FR-032).

- PHP Composer language plugin (`vlz-php`, feature `php`): discover
  `composer.json`, parse `composer.lock` (`packages` + `packages-dev`) for
  Packagist OSV pins, fail-closed lock-less exit 4 (Composer executes PHP).
  Tier B/C reachability scans `.php` `use` / `require` references. CLI
  contract fixtures and dual fuzz targets for composer.json / composer.lock.

- .NET / NuGet language plugin (`vlz-dotnet`, feature `dotnet`): discover
  `*.csproj` / `*.fsproj` / `*.vbproj`, prefer `packages.lock.json` (opt-in
  via `RestorePackagesWithLockFile`), NuGet OSV pins, fail-closed lock-less
  exit 4 (MSBuild may execute project targets). Tier B/C reachability on
  `.cs` / `.fs` `using` / `open` heuristics. CLI contract fixtures and dual
  fuzz targets for csproj / packages.lock.json.

- JavaScript Tier D first-party reachability (`javascript-tier-d`, default):
  import-binding selectors (default / named / require) match advisory
  trailing identifiers in first-party sources only -- no `node_modules`
  fetch. Improves `exit_on_reachable` usefulness on Node trees (FR-032).

- `vlz db import PATH [--sha256 HEX]` (FR-021a): load a versioned JSON CVE
  corpus (or `vlz db show --full --format json` with `raw_vulns`) so
  `--offline` works without per-tree online `vlz preload`. Optional SHA-256
  digest check before parse.

- Composite GitHub Action at `.github/actions/vlz-scan` (NFR-014 packaging):
  download a pinned release, scan, upload SARIF, enforce FR-010 exits.

- `vlz fix --format diff` (FR-041): explicit unified-diff recipe for dry-run
  remediations (optional `--output`); does not use ambient stdout.

- Go and Rust Tier D first-party refinement: Go (`go-tier-d`, default)
  uses import-aware selectors (no new parser); Rust (`rust-tier-d`,
  opt-in) uses `syn` AST paths. Evidence sets `reachable: true`;
  otherwise unknown. Never `reachable: false` from Tier D. Rust matches
  only crate-rooted paths (not last-segment suffixes on other crates).
  Go selectors use imports of the vulnerable module only. A blank or
  dot import no longer skips named-import selector matches in the same
  file. Tier D may promote a prior `reachable: false` to true when
  consumer evidence exists.

- `vlz fix` remediators for Go, RubyGems, Gradle, and Maven (FR-041,
  MOD-011): Go via `go get` on `go.mod` manifests; RubyGems via
  `bundle add --version --skip-install` on pair-matched locks (requires
  `allow_dependency_code_execution`); Gradle via `dependencies
  --write-locks --update-locks` on `gradle.lockfile` (requires
  `allow_dependency_code_execution`); Maven via no-exec in-place `pom.xml`
  version bump (works offline). Report schema `apply_strategy` gains `go`,
  `ruby_gems`, `gradle`, and `maven`.

- CISA KEV and FIRST EPSS ranking on findings (FR-048): attach `in_kev`,
  `epss`, and `epss_percentile` as report signal (JSON/SARIF/CycloneDX
  properties). Default exit codes are unchanged; opt in with
  `[exploitability] exit_on_kev` / `min_epss`. Ranking is not OpenVEX
  `exploited` (that mapping is not shipped).

- Opt-in multi-provider CVE merge (FR-019-EXT): `--providers`, config
  `providers`, and `VLZ_PROVIDERS` query more than one registered provider
  and merge by alias-set (including GitHub `ghsa_id`/`cve_id` and Sonatype
  `cve`). Default remains OSV only. `--providers all` expands to production
  names actually compiled in (never test mocks). Partial provider failure
  warns on stderr and does not exit 5; cause chains require `-v`. Empty
  `VLZ_PROVIDERS` is rejected like an empty TOML list.

## [0.12.0] - 2026-09-15

### Added

- VEX generation from scan results (FR-044): CycloneDX 1.6 reports embed
  `vulnerabilities[].analysis` (state, justification, detail). Standalone
  OpenVEX JSON via `--format openvex` or `--report openvex:PATH`. `--no-vex`
  omits VEX analysis from CycloneDX and OpenVEX output.
- VEX status derivation (FR-045): one statement per (package, CVE) from false-
  positive marks, reachability, and active findings. Precedence is FP mark,
  then reachability, then active finding. Default maps reachability `false` to
  `in_triage`; opt in with `[vex].reachability_not_affected` or
  `--vex-reachability-not-affected` for `not_affected` /
  `vulnerable_code_not_in_execute_path`.
- `[vex]` configuration and CLI overrides (FR-046): `product_id`, `author_name`,
  `author_namespace`, `reachability_not_affected`; env `VLZ_VEX_*`; flags
  `--vex-product-id`, `--vex-author-name`, `--vex-author-namespace`. OpenVEX
  requires a product identifier (config, `--vex-product-id`, or `--project-id`).
- `vlz fp mark --justification` and `--status` (FR-047): CISA allowlist
  justifications and optional status persist in `vlz-ignore.json` for VEX
  `not_affected` output.
- PRD rows for FR-044--FR-047 (VEX generation, status derivation, config, FP
  triage metadata).

### Changed

- Exit code 86 (CVE threshold exceeded) logs now explain the threshold and
  name the failing check before exit.

### Fixed

- SBOM inventory no longer self-ingests the bundled `rustls` advisory when
  scanning with `--from-sbom`, which could inflate CVE counts and trigger exit
  86 on otherwise clean trees.
- Exit 86 messaging and exclude handling hardened when threshold checks fail
  after filtered findings.

## [0.11.0] - 2026-09-14

### Added

- Read-only `vlz lsp` Language Server Protocol diagnostics and non-writing
  upgrade-plan Code Actions (FR-042). Editor scans never execute dependency
  code.
- FR-043 folder trust for `vlz lsp`: config key `lsp_folder_trust`, env
  `VLZ_LSP_FOLDER_TRUST`, and `vlz lsp --folder-trust`. Trusted workspaces
  advertise **Apply upgrade**, which uses the same Remediator path as
  `vlz fix`.
- `vlz fix` remediation CLI (FR-041 / MOD-011): apply by default with
  `--dry-run` preview; first npm and Cargo remediators.
- Appendix B remediators: Python (`poetry.lock` / `uv.lock`), Yarn, pnpm, and
  bun, with allowlisted argv and registry registration (MOD-011).
- Finding-level `upgrade_plan` in JSON/SARIF scan reports (FR-040), derived
  from OSV advisory ranges; plain/HTML keep Ranges only (no Fix column).
- Java/Kotlin Tier C reachability (`best-available`): FQCN and import
  heuristics, conservative `NotReachable`, and advisory-symbol evidence
  for Maven coordinates (FR-032).
- Shared Tier C decision helper: `Reachable` requires evidence; parent/module
  import without symbol evidence stays `Unknown`; empty source trees are
  `Unknown` (JS/Ruby); Rust use-line evidence covers the symbol module, not
  only the crate root.
- Tier C quality/coverage: union OSV `affected[]` symbols in provider order,
  allowlisted `database_specific` fallback, ignore PyPI advisory `path` for
  consumer matching, and reject URL/absolute-path symbol hints.
- NFR-026 incremental save filter: non-dependency `didSave` events skip a full
  rescan; DOC-014 editor snippets for VS Code / Neovim / Helix in the FAQ.
- PRD rows for FR-040--043, MOD-011, SEC-025, NFR-026, and DOC-014
  (`vlz fix`, `vlz lsp`, folder trust, remediator trait).

### Changed

- Reachability persist cache version bumped to `3` after Tier C policy
  changes. Default `reachability_mode` remains `tier-b`; docs recommend
  opt-in `--reachability-mode best-available` for CI.

### Fixed

- `vlz fix <relative-path>` from a parent directory no longer double-joins
  lock declarations; scan roots are absolutized before discovery.
- Lone-quote `Cargo.toml` version strings no longer abort the process during
  Rust manifest parsing.
- Java reachability: require dotted FQCN segments for artifact matches, scrub
  `//`/`/* */` with string awareness (shared `scrub_c_style_comments`), and
  attribute Tier C evidence only to symbol-specific hits.
- SEC-023 scripts gate for Yarn (Classic `--ignore-scripts` / Berry
  `--mode=skip-build`) and bun (`--ignore-scripts`); pylock findings stay
  `unavailable` for apply; trusted LSP Apply must match the last scan;
  failed LSP scans retain prior diagnostics.
- crates.io publish retries on HTTP 429 using the server `try again after`
  timestamp in the cargo error body (with per-crate retry budget and wait cap).

## [0.10.0] - 2026-08-31

### Added

- SBOM inventory input (FR-038): `vlz scan` / `vlz preload` accept
  CycloneDX 1.x JSON and SPDX 2.2 / 2.3 / 3.0 JSON via `--from-sbom` and
  allowlisted discovery (`bom.json`, `*.cdx.json`, `*.spdx.json`); packages
  are treated as pre-resolved for CVE lookup. Export remains CycloneDX 1.6
  and SPDX 3.0 (FR-017 / SEC-019).
- crates.io publication: `cargo install vlz` installs the default-feature CLI;
  tagged releases publish all workspace crates via `publish-crates` in
  `release.yml` (requires `CARGO_REGISTRY_TOKEN` or crates.io trusted
  publishing). Published crates inherit workspace keywords, categories,
  README, and rust-version (MSRV 1.98). `check-config-docs` verifies
  crate-local assets stay synced with repo sources.

### Fixed

- OBS RPM builds on aarch64 when distro `rustc` is below MSRV 1.98: require
  `rust1.98` / `cargo1.98` on openSUSE targets.
- OBS: disable Leap 16.0 and openSUSE Tumbleweed aarch64 until `rust1.98`
  is published for those targets (`nothing provides rust1.98`).
- Release workflow: tolerate crates.io publish failures (for example an
  unverified registry email) without blocking GitHub Release promotion.
- SBOM import: CLI contract coverage, empty BOM handling, and review
  hardening for CycloneDX and SPDX parsers.
- Third-party license regeneration pinned to the `cargo-about` version used
  in CI.

### Changed

- Lock file maintenance (Renovate #473): refresh fuzz lockfile and SBOM
  vendored metadata.

## [0.9.1] - 2026-08-24

### Fixed

- Java `pom.xml` parsing: UTF-8 panic in `line_number_at` (#439).
- Java `pom_xml` resolver migrated to `quick-xml` 0.42.
- Python plugin: inline `setup.py` syntax-error test fixture.
- Bash completion passes `-F` to `complete` correctly.
- SBOM regeneration drops stale `syn@3.0.3` after the 3.0.4 lockfile bump
  (#450).
- `deny.toml`: remove obsolete skip pins; harden skip-drop sync with CI.
- `h2` dependency bump addresses RUSTSEC-2026-0258.
- ClusterFuzzLite workflow pins aligned with upstream v1.
- Coverage nightly AFL++ pin; benchmark gate quiet by default.

### Changed

- Rust toolchain 1.98.0; routine dependency and CI image updates.

## [0.9.0] - 2026-08-15

### Added

- JavaScript/TypeScript (`package.json` plus npm/yarn/pnpm/`bun.lock`),
  Java/Kotlin (Maven `pom.xml` and Gradle), and Ruby (Gemfile / gems.rb /
  gemspec) language plugins. Default lock-less scans exit **4**.
- CLI contract suite (`make cli-contract`, `tests/cli_contract/`) for
  subprocess checks against an installed or built `vlz`. PR/nightly GitHub
  jobs run it on Ubuntu, macOS, and Windows. Tagged releases download draft
  platform archives, verify checksums and Cosign, then run smoke before
  publish.
- ClusterFuzzLite continuous fuzzing with AFL target parity.
- In-memory CVE cache and JSON ignore lists for the vulnerability database.

### Changed

- `--offline` / `--benchmark` parse committed JavaScript locks and Gradle
  lockfiles before skip-PM. Go reads `go.sum` pins when `go list` is skipped
  or `go` is not on PATH. Empty or unreadable `go.sum` is not a usable lock
  (FR-024). Lock-less scans without those flags still exit 4 (FR-022);
  PRD/FAQ acceptance text matches exit 4 (not 2).
- Known coverage limits: Maven has no lock file; binary `bun.lockb` is out
  of scope (text `bun.lock` is supported). Lock-less Rust and Go still run
  `cargo metadata` / `go list` by default when those tools are on PATH.
  `--offline` / `--benchmark` skip them. `go.sum` is a checksum set, not
  the `go list` build graph.

### Fixed

- Cargo.toml parsing applies SEC-017 guards against oversized or hostile
  manifests.
- Startup no longer stalls on NFR-001 PATH probes for missing package
  managers.
- Release `cli-contract-draft` jobs use `contents: write` so the default
  `GITHUB_TOKEN` can download draft platform archives (`gh release download`
  returned "release not found" with `contents: read`).
- Draft CLI contract verification uses a portable SHA-256 check (macOS BSD
  `sha256sum`) and Cosign identity regexes without backslash-dot so Git
  bash on Windows does not rewrite `\.` to `/.`.
- `publish-release` passes `--repo` to `gh release edit` so publishing a
  draft does not require a git checkout.

## [0.8.0] - 2026-08-09

### Added

- GitHub Release downloads are versioned platform archives
  (`vlz-<version>-linux-x86_64.tar.gz`, `vlz-<version>-macos-aarch64.tar.gz`,
  `vlz-<version>-windows-x86_64.zip`) instead of raw
  `vlz-linux-x86_64` / `vlz-macos-aarch64` / `vlz-windows-x86_64.exe` binaries.
  Each archive extracts a consistently named `vlz` (or `vlz.exe` on Windows).
  `SHA256SUMS` lists the same flat basenames as the release page. Update
  download scripts and CI to use the new names; see INSTALL.md and
  docs/install-archive.md. Older releases remain downloadable under the
  previous asset names.

### Fixed

- Non-Linux release builds no longer emit rustc warnings for Linux-only TLS
  CRL helpers in `vlz-cve-client` (cfg-gated). Multi-OS CI `build-matrix`,
  `make release`, release workflow binary builds, and the Docker image build
  set `RUSTFLAGS=-Dwarnings` so warning-free binaries are required.
- Release workflow uploads Windows platform archives via a relative
  `dist-archive/` path so `upload-artifact` finds the zip on windows-latest
  (MSYS absolute paths like `/d/a/...` were silently skipped).
- `requirements.txt` parsing rejects malformed version specifiers (for example
  `package=version` instead of `package==version`), records `failed_parse` in
  manifest coverage, and exits 4 (FR-010, FR-037). Supported PEP 508 operators:
  `==`, `===`, `~=`, `!=`, `>=`, `<=`, `>`, `<`.

### Changed

- Native gitleaks runs in `make check-super-linter-native` / `make check-fast`
  via `gitleaks directory --redact` (worktree scan + `.gitleaks.toml`; same
  command shape as super-linter Gitleaks; host binary may differ from the
  pinned image). CI installs the pinned binary with
  `scripts/ci-install-gitleaks.sh`.
- Multi-manifest resolution progress (`Resolving N {language} manifest(s)...`)
  is now logged at info level and appears only with `-v` / `--verbose`
  (NFR-013). Default scan stderr stays quiet on successful runs.

## [0.7.1] - 2026-07-25

### Fixed

- CycloneDX and SPDX SBOM timestamps no longer report incorrect years (for
  example 3996) due to a calendar conversion bug in `vlz-report`.

## [0.7.0] - 2026-07-24

### Added

- Committed `pylock.dev.toml` dogfoods Python `.[dev]` deps (SEC-015);
  regenerate with `make generate-pylock-dev` / Renovate
  `renovate-post-upgrade-sbom.sh`.

### Changed

- **Breaking:** Standardized exit codes with numeric precedence
  `1 > 2 > 3 > 4 > 5 > 6 > 86 > 0`. Resolution/parse failures now exit
  **4** (was 2). Offline CVE cache miss now exits **6** (was 4). Code **2**
  is misconfiguration only. Unhandled panics exit **1** (not Rust default
  101). Update CI scripts that branch on numeric exit codes.
- **Breaking:** Python project manifests without an adjacent lock
  (`requirements.txt`, `pyproject.toml`, `Pipfile`, `setup.cfg`, `setup.py`)
  fail closed and exit 4 by default (FR-022 / SEC-023). There is no soft
  direct-only default for pyproject/setup/Pipfile. Remediation: commit a PEP
  751 lock (`pylock.toml` / `pylock.<name>.toml` preferred), use safe
  `pip lock -r` on requirements.txt (pip >= 25.1),
  `--allow-dependency-code-execution` in trusted environments, or
  `--allow-direct-only-fallback` for direct-only with FR-022a warning.
- FR-022 exit-4 message and FAQ/man remediation aligned with lock-first UX.
- FR-022a direct-only warnings: consolidated end-of-scan stderr summary at
  default verbosity; per-manifest `vlz warning:` lines with `-v` (NFR-013).
- FR-022a manifest failures: consolidated end-of-scan stderr summary at
  default verbosity (grouped by reason); per-manifest `Error: manifest` lines
  with `-v` (NFR-013).
- Default log filter is Warn (`RUST_LOG=warn`); `-v`/`-vv`/`-vvv` map to
  Info/Debug/Trace. Empty-findings plain text qualifies degraded coverage.
- `--package-manager-required` checks only languages with discovered manifests
  that would invoke the package manager; adjacent lock files may satisfy
  resolution without the tool (FR-024).

### Fixed

- `vlz config` with no subcommand lists settings by default.
- Manifest failure stderr deferred until after the report (no duplicate errors).
- Coverage nightly workflow repair.
- Release workflow parallelizes deb and rpm packaging jobs.
- Dependency updates: Rust workspace crates, GitHub Actions, and super-linter
  digests.

## [0.6.0] - 2026-07-20

### Added

- Concurrent Python/Rust/Go manifest resolution when fail-fast and
  benchmark modes are off, sharing one `parallel_resolutions` semaphore.
- Scan CLI output refinements: `vlz languages` (alias `list`), primary
  `--output`/`-o`, canonical `--report`/`-s` (alias `--summary-file`),
  canonical `--exit-code` (alias `--exit-code-on-cve`), global `-v`, and
  short flags `-f`/`-j`.
- CI SARIF upload to GitHub code scanning from nightlies and same-repo
  pull requests (with fork guard).
- Local `make check-pr` pre-merge gate (check-fast then coverage-quick).

### Changed

- Shell completions omit deprecated aliases so TAB suggests preferred
  names; aliases remain accepted at runtime and in `--help`.
- CI check logs use brief `[RUN]`/`[PASS]`/`[FAIL]` lines with failure
  replay; quieter recursive make and setup banner behavior.

### Fixed

- Dependency allowlist for syn 3.x pulled by async-trait 0.1.91.
- Super-linter and scan-exit helpers for SARIF workflow scripts.

## [0.5.0] - 2026-07-18

### Added

- JSON findings may include Tier 1 `declarations[]` with manifest and lockfile
  declaration lines (`path`, `start_line`, `kind`) per vulnerable package
  (FR-036a).
- Reachability symbol evidence locations in scan output (FR-032).
- Release pre-tag upload round-trip validation (`make release-preflight`).

### Changed

- Default `scan_exclude_dirs` skips `.venv`, `venv`, `node_modules`, `target`,
  `site-packages`, and other common vendor/build directory names.
- Manifest failure stderr summary groups identical errors; live errors use
  paths relative to the scan root; multi-manifest resolve progress on stderr.
- Release prep pull requests skip the full AFL matrix when only version,
  packaging, and SBOM paths change.
- `make check` runs fuzz and coverage after parallel gates so llvm-cov does
  not race other Cargo jobs in CI.
- Plain reports group additional CVE rows under the same package.
- Dependency updates: Rust 1.97.1, GitHub Actions, super-linter digest,
  and Python tooling (Renovate).

### Fixed

- Plain and HTML reports no longer print "No vulnerabilities found." when
  analysis did not complete (FR-010).
- Super-linter no longer fails on untracked `.vlz/reachability-cache.json`
  left by local reachability tests.
- CI nightly download job uses correct v0.4.0 release asset names.
- Coverage and cargo run probes aligned with test feature flags.

## [0.4.0] - 2026-07-12

### Added

- Optional `declarations[]` on JSON findings with manifest and lockfile
  declaration lines (`path`, `start_line`, `kind`) per vulnerable package
  (FR-036a Tier 1). SARIF uses declaration regions when known.
- `vlz preload` subcommand to warm the CVE cache without generating a scan
  report (FR-021).
- Tier C per-CVE reachability matching with persistent cache (FR-032 phase 2a).
- Python Tier D AST reachability refinement for Tier C unknowns (FR-032
  stretch).
- Shell tab-completion for CLI flag values (e.g. `--format`, `--lang`).
- SBOM generation and compliance tooling (Trust Milestone 1).
- Benchmark metrics reporting and CI gate (FR-029, NFR-001).
- SLSA Level 3 binary provenance attestations on release artifacts.
- Cross-platform CI build matrix (Linux x86_64, aarch64, macOS, Windows).

### Changed

- Dependency updates: Rust 1.97.0, cargo-deny 0.20.0, GitHub Actions, and
  Python/Rust tooling.
- Release workflow publishes draft assets before promotion; OBS `_meta` synced
  on `main` pushes.
- CI: quieter default logs with optional verbose debug mode; scoped coverage
  ship gates.

### Fixed

- SBOM PURLs now use ecosystem-correct package URLs.
- Renovate post-upgrade SBOM regeneration for PEP 621/Python dependencies.
- CI reliability: nightly attestation, rust-cache alignment, coverage
  reporting, and OBS release scan fixes.
- Release workflow: portable `base64` for macOS SLSA subject hashes;
  `private-repository` for SLSA generator on private repos; slsa-verifier
  builder regex accepts Renovate-pinned generator SHA; unique GitHub Release
  asset names for cross-platform binaries.

## [0.3.1] - 2026-07-04

### Changed

- Go: `go.mod` scans without `go` on PATH or when `go list -m all` fails now
  exit 2 (FR-022) instead of continuing with a direct-only warning, unless
  `--allow-direct-only-fallback` is set.
- Rust: `Cargo.toml` without `Cargo.lock` now attempts `cargo metadata` for
  transitive resolution; exit 2 when `cargo` is unavailable or metadata fails
  (unless `--allow-direct-only-fallback`).
- Rust and Go resolvers emit FR-022a `direct_only_reason` warnings and honor
  offline/benchmark `ResolveContext` (parity with Python).

### Fixed

- OBS `_meta` reconciliation: product-focused titles, package `_meta` omits
  redundant maintainers, offline validation gates malformed XML, and a workflow
  syncs `packaging/obs/**/_meta` on every `main` push.
- OBS release upload ignores and cleans stale `vendor.tar.zst` artifacts.
- Parallel `make -j check` no longer races on `check-headers`.
- Cursor agent sandbox no longer triggers git errors on protected LICENSE
  paths during commit.
- OBS integration tests use sandbox-safe cleanup paths.

### Added

- Shared FR-022 helpers in `vlz-manifest-parser` for cross-language resolver
  policy.
- Integration tests for Rust and Go FR-022 resolver behavior.
- Fuzz target for `cargo metadata` JSON parsing.

## [0.3.0] - 2026-07-03

### Added

- Python transitive dependency resolution when no lock file is found, with
  parallel resolution per manifest, batched error reporting, and new
  `fail_fast` and `allow_direct_only_fallback` options.
- Scan `setup.py` files via Ruff AST analysis for direct dependency CVE
  checks.
- Scan orphan lock files when no manifest is present; warn when multiple
  lock files exist in the same directory.
- `lock_file` allowlist configuration.

### Fixed

- OBS release upload always replaces and re-adds `vendor.tar.zst` so a prior
  delete on OBS cannot leave the package without vendored Rust sources.
- Post-upload checksum verification fails when OBS metadata omits an expected
  source file (catches delete-without-reupload commits).
- Disable OBS `Fedora_43` builds: worker Rust 1.90 cannot compile v0.3.0
  (Ruff-based setup.py support requires Rust 1.94+).
- Cursor agent validation no longer runs on read-only turns (plans, questions,
  reviews with no file edits).
- CI header and super-linter failures.
- Transient OBS build errors in release workflow.
- Removed unnecessary `rpmlintrc` from RPM packaging.

### Changed

- Dependency updates: GitHub Actions, `clap_complete`, Rust 1.96.1, and
  Docker base image digests.

## [0.2.4] - 2026-06-30

### Fixed

- Release workflow waits for OBS builds to succeed before publishing the
  GitHub Release.
- OBS upload verifies checksums on uploaded sources and removes stale
  source tarballs from the package directory.
- RPM packaging resolves rpmlint warnings in OBS builds.
- OBS project `_meta` drops Leap 15.7 target until `openSUSE:Leap:15.7`
  exists on build.opensuse.org (fixes release `publish-obs` sync).
- OBS upload verifies `.changes` checksum from the checkout render (not the
  seed-only dry-run digest).
- OBS upload stages untracked source archives with `osc add` and fails when
  `osc commit` reports no package changes.
- Release workflow skips OBS project `_meta` push when `--check` already
  matches live OBS (package upload does not require project PUT).
- OBS project `_meta` grants `verilyze-obs-bot` maintainer so release
  `publish-obs` can sync project metadata without HTTP 403.

### Changed

- OBS project and package `_meta` files in git are the single source of
  truth; the release workflow syncs them to build.opensuse.org.
- Dependency updates: Rust workspace crates, Python dev tooling, Docker
  base image digests, and click 8.4.2.

### CI

- Native codespell and super-linter checks run in `make check-fast`.
- Workflow permissions tightened for least-privilege (zizmor).

## [0.2.3] - 2026-06-13

### Fixed

- Release workflow gates GitHub Release promotion on successful OBS source
  upload, rebuild trigger, and completed OBS builds (`wait-obs-builds` job).
- OpenSSF Scorecard Packaging check: requires a fully successful release
  workflow run (including OBS jobs) so `docker push` to GHCR is recognized.
- OBS upload and build-wait scripts use shared `scripts/lib/osc-cmd.sh` with
  `--config` for the transient oscrc (not `-c`, which conflicts with `osc co`).
- OBS transient `oscrc` includes an apiurl-named section with credentials;
  Ubuntu apt `osc` ignores `OSC_*` env vars without it.

### Added

- `scripts/obs-wait-for-builds.sh` polls OBS build results for enabled build
  repositories derived from committed `_meta` files.
- `scripts/sync-obs-project-meta.sh` pushes `packaging/obs/project/_meta` to
  OBS on release (`--push`); supports `--pull` (bootstrap) and `--check`
  (drift detection).
- `scripts/obs_repositories.py` derives enabled repositories from project and
  package `_meta` files (replaces `OBS_WAIT_REPOSITORIES` in `obs-project.env`).
- `release.yml` supports `workflow_dispatch` to exercise build and OBS jobs
  from a branch ref without publishing a GitHub Release.

## [0.2.2] - 2026-06-07

### Fixed

- OBS upload-driven release flow replaces the broken `_service` pipeline on
  public `build.opensuse.org` (pre-generated tarball, vendor archive, and spec
  uploaded via `scripts/obs-upload-release-sources.sh`).
- RPM spec sync and OBS build reliability (`make sync-rpm-specs`,
  `make check-rpm-spec-sync`).
- Release workflow hardening:
  - draft GitHub Release before publish with local and downloaded asset
    verification.
  - sign all release artifacts including edge cases with missing artifacts.
  - OBS rebuild uses operation-scoped `OBS_TOKEN_REBUILD` tokens.

### Changed

- Dependency updates: Rust toolchain 1.96.0, workspace crates (redb, tokio,
  serde_json, and related), GitHub Actions pins, Docker base image digest,
  and REUSE tooling.

### Fixed (CI)

- Coverage nightly workflow Python venv caching.

## [0.2.1] - 2026-04-30

### Changed

- GitHub Release signing outputs now use Sigstore JSON bundles
  (`*.sigstore.json`) with `cosign verify-blob --bundle ...` instead of
  separate `.sig` and `.pem` files from older `cosign sign-blob` options.

### Fixed

- Release workflow regressions from `v0.2.0`:
  - `build-rpm` now installs `git` before `actions/checkout` in the Fedora
    container so `make rpm` can run `git archive` against a real `.git` tree.
  - container provenance attestation now includes the required SLSA `builder`
    field and avoids zizmor template-injection findings.

## [0.2.0] - 2026-04-30

### Added

- Initial reachability analysis (behind feature gates and configuration).
- OBS packaging metadata under `packaging/obs/` and release workflow trigger
  for `build.opensuse.org` (`scripts/obs-trigger-build.sh`).

### Changed

- Release workflow now fails early when the pushed tag does not match
  `[workspace.package].version` in `Cargo.toml` via
  `scripts/release-verify-tag-version.sh`.
- GitHub Release artifacts now include a `SHA256SUMS` manifest generated by
  `scripts/release-generate-checksums.sh`.
- Release artifact integrity metadata now includes keyless Sigstore signing for
  binary/package assets and `SHA256SUMS` (format details evolved in `v0.2.1`;
  see that section).
- GHCR release images are now keyless-signed and receive a provenance
  attestation during the release workflow.
- Performance improvements for reachability analysis.
- Dependency updates: rustls 0.23.40, redb 4.x, GitHub Actions minor/patch.

### Fixed

- Mermaid diagram output now includes reachability where applicable.

## [0.1.0] - 2026-04-09

First public GitHub-tagged release for the verilyze workspace at **0.1.0**
(see `Cargo.toml` `[workspace.package].version`).

### Added

- Core `vlz` CLI: scan, list, config, db, fp, generate-completions, help.
- SCA workflow: manifest discovery, dependency resolution, CVE lookup (OSV by default), reporting (plain, JSON, SARIF, HTML, CycloneDX, SPDX), cache and false-positive stores.
- Documentation: README, INSTALL, CONTRIBUTING, PRD, SECURITY, configuration reference, and man pages (when built with the `docs` feature).

### Notes for packagers and CI

- Release artifacts for this version are published via GitHub Release assets:
  Linux binary, `.deb`, `.rpm`, and GHCR container image tags.
- crates.io publishing and external distro/community repo publication are out of
  scope for this first release.
- `COMPLIANCE.md` remains an in-repo compliance roadmap placeholder for this
  release and will be expanded in subsequent releases.
- Merge-queue and release shell scripts validate Actions-fed inputs per PRD OP-019 (`scripts/lib/ci-input-validate.sh`).
