<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Ecosystem capabilities

Readable view of language coverage for scanners and remediators. Canonical
sources:

- Manifest and lock formats: [architecture/PRD.md](../architecture/PRD.md)
  Appendix A
- Remediator strategies: `crates/core/vlz-remediate` registry

When you add a language plugin, update **both** Appendix A and this matrix
(see CONTRIBUTING "Adding a new language plugin").

## Matrix

Default `reachability_mode` is `best-available` (Tier B + Tier C where
supported). Tier D is on by default for Python, Go, JavaScript, Java/Kotlin,
Ruby, PHP, .NET, and Dart; Rust Tier D is opt-in (`rust-tier-d`). Reachability
never suppresses findings by default.

| Ecosystem | Manifests (summary) | Preferred locks | Lock-less default | Reachability | `vlz fix` apply |
|-----------|---------------------|-----------------|-------------------|--------------|-----------------|
| Python | `requirements*.txt`, `pyproject.toml`, `Pipfile`, `setup.cfg`, `setup.py` | `pylock.toml` / `pylock.<name>.toml`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pdm.lock` | Exit **4** (safe `pip lock -r` may help `requirements.txt` only) | Tier B/C; Tier D on by default | poetry / uv locks; pylock in-place version edit (strips wheels/sdist/archive on bump) |
| Rust | `Cargo.toml` | `Cargo.lock` | May run `cargo metadata` when `cargo` is on PATH | Tier B/C; Tier D opt-in | Yes (`cargo`) |
| Go | `go.mod` | `go.sum` | May run `go list` when `go` is on PATH | Tier B/C; Tier D on by default | Yes (`go`) |
| JavaScript / TypeScript | `package.json` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` (text; `bun.lockb` out of scope) | Exit **4** | Tier B/C; Tier D on by default | npm / yarn / pnpm / bun |
| Java / Kotlin | `pom.xml`, `build.gradle(.kts)`, version catalogs | `gradle.lockfile` (Maven has no standard lock) | Exit **4** | Tier B/C (`.java` / `.kt`); Tier D on by default | gradle / maven (gradle apply needs SEC-023 gate) |
| Ruby | `Gemfile`, `gems.rb`, `*.gemspec` | `Gemfile.lock`, `gems.locked` | Exit **4** | Tier B/C; Tier D on by default | bundler (needs SEC-023 gate; no transitive apply) |
| PHP | `composer.json` | `composer.lock` | Exit **4** | Tier B/C; Tier D on by default | composer (`require --no-install --no-scripts --no-plugins`; no transitive apply) |
| .NET | `*.csproj` / `*.fsproj` / `*.vbproj`, `packages.config` | `packages.lock.json` (incl. orphan lock-only dirs), then `project.assets.json` / `*.deps.json` | Exit **4** | Tier B/C (`.cs` / `.fs`); Tier D on by default | nuget (in-place `Version=` on `*.csproj` / `Directory.Packages.props`; no transitive / no-pin refuse) |
| Dart / Flutter | `pubspec.yaml` | `pubspec.lock` (incl. orphan lock-only dirs; Dart workspaces walk to the scan root) | Exit **4** | Tier B/C (`.dart`); Tier D on by default | dart / flutter (`pub add --no-precompile`; needs SEC-023 gate; no transitive apply) |
| SBOM | CycloneDX 1.x / SPDX 2.2--3.0 JSON | n/a (pre-resolved) | n/a | n/a | Dry-run only; never apply |

## Notes

- **Dart / Flutter:** Tier D matches `alias.symbol` through an `as` prefix, or
  a bare symbol name when the import has no prefix (narrowed by `show` /
  `hide`); bare names are a heuristic and can over-report for common
  identifiers. `vlz fix` runs `pub add name:^fixed`, which replaces the
  existing version constraint, and refuses packages declared only in a Dart
  workspace member (the lock lives at the workspace root).
  Tier B reports `not_reachable` for packages never imported by name
  (federated plugin implementations such as `*_android`, and tooling such as
  `build_runner`); findings stay listed.
- **Fail closed:** For ecosystems marked exit 4, commit a usable lock (or use
  an explicit opt-in such as `--allow-direct-only-fallback` /
  `--allow-dependency-code-execution`) before expecting CI green.
- **SBOM / VEX:** Scan export supports CycloneDX 1.7 by default (1.6 via
  `--cyclonedx-spec 1.6`), SPDX 3.0, and OpenVEX.
  Inventory-only export (no CVE matching) uses `vlz export-sbom`. Scan and
  export emit a scan subject plus CycloneDX `dependencies` / SPDX
  `dependsOn` when the lock graph or direct roots are known, and
  `vlz:scope` for production / optional / development. Import via
  `--from-sbom` or discovered allowlisted names recovers that graph when
  present. VEX consume uses `--from-vex`
  (see FAQ). Scheduled GitHub and GitLab recipes re-scan a released SBOM
  and VEX (W5-5; see [examples/](../examples/)).
- **PR reports:** `--format markdown` writes a step-summary or merge-request
  comment body. `--format gitlab` writes a GitLab dependency scanning
  report (FR-051). Both list every finding, including baseline-known CVEs.
- **Baseline gate:** `--baseline PATH` (a prior JSON report) works for every
  ecosystem above, including SBOM input. Only CVEs absent from the baseline
  count toward the CVSS / EPSS exit; matching uses ecosystem, package name,
  and advisory id or alias, ignoring version and manifest path. KEV exits
  ignore the baseline (FR-050; see FAQ).
- **Scope and dependency paths (W6-1):** JSON / SARIF / plain / markdown /
  HTML findings emit `scope` and `dependency_paths` when the lock graph is
  known. Honesty by format: Cargo.lock and cargo metadata edges; npm /
  yarn / pnpm / bun.lock maps; poetry / uv / pdm / Pipfile lock tables;
  composer.lock `require`; Gemfile.lock SPECS; NuGet lock `dependencies`;
  Dart paths only for directs; Go roots from `go.mod` without `go mod graph`
  (no transitive paths); Gradle lock configurations for scope only; Maven
  stays direct-only until W6-3; graph-less SBOM input omits invented paths;
  graph-bearing vlz SBOMs restore scope and paths (W6-2).
  `--scope-gate production` is opt-in and never hides listed findings.
- **Cache integrity:** The RedB CVE cache seals every entry (SHA-256 by
  default, ML-DSA-65 / FIPS 204 with the `integrity-fips204` build feature).
  `vlz db verify` exits 1 on tamper; `vlz db migrate` seals older caches. See
  [SECURITY.md](../SECURITY.md#cache-integrity-sec-004-sec-005).
- **Roadmap:** Matching transparency, suppression expiry, and remediator
  gaps are tracked in [ROADMAP.md](ROADMAP.md).
