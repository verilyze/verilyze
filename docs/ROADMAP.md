<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Product roadmap

verilyze stays a **lock-first CVE SCA CLI**: fail closed, prefer locks over
executing project code, and ship SBOM/VEX without a hosted platform. This
file is the single product backlog. Do not mirror Must lists into the PRD,
a GitHub Project, or a batch of tracking issues.

## How to update status

The pull request that implements an ID sets **Status** to `done` (or
`in progress` while that PR is open). When behavior changes, update the FAQ,
[capabilities.md](capabilities.md), report schema, and CHANGELOG in the same
PR. The optional **Issue** column stays empty unless a human pastes a link;
agents do not open issues to fill it.

Status values: `done`, `in progress`, `planned`, `later`.

## Shipped (waves 1-2)

- Airgap CVE corpus import (`vlz db import`)
- Versioned GitHub Action and refreshed GHA sample
- PHP Composer language plugin
- Opt-in reachability CI gate (`exit_on_reachable`)
- `vlz fix --format diff`
- OSV `MAL-*` as `finding_class: malicious`
- GitLab CI sample
- NuGet / .NET language plugin
- JavaScript Tier D reachability
- VEX consume (FR-049)

## Open items

| ID | Item | Status | Issue |
|----|------|--------|-------|
| W3-1 | Matching transparency report (structured matching/explain fields per finding) | done | |
| W3-2 | Suppression expiry (`expires_at`) and path-scoped false positives | done | |
| W3-3 | PURL qualifier fidelity on SBOM consume | done | |
| W4-1 | Guided remediation ROI; PHP and NuGet remediators; pylock apply if practical | done | Composer + NuGet + pylock in-place apply |
| W4-2 | Polyglot Tier D (Java/Kotlin, Ruby, PHP, .NET); keep capabilities matrix accurate | done | Tier D on by default (like JS) |
| W4-3 | Airgap corpus authenticity (`vlz db import` signature / cosign-verify path) | done | `--cosign-bundle` / `--signature` + fail closed |
| W4-4 | Signed VEX verification scheme (FR-049) | done | sibling / `--vex-cosign-bundle`; default unsigned still allowed |
| W4-5 | GHSA docs only: how to add `github` to `--providers` when a token is set; keep OSV default | done | FAQ |
| W4-6 | Forge recipes that apply `vlz fix --format diff` (no GitHub App) | done | examples/ GitHub + GitLab |
| W5-1 | Baseline gate: `vlz scan --baseline PATH` (prior JSON report); exit 86 counts only findings absent from the baseline, all findings stay listed, FR-010 precedence unchanged; composite action base-ref mode | done | FR-050; KEV exit ignores the baseline; action `baseline-ref` |
| W5-2 | PR-native reporters: `--format markdown` (step summary / MR comment) and GitLab `dependency_scanning` report; composite action writes `$GITHUB_STEP_SUMMARY` | done | FR-051; CLI token `gitlab`; action `summary` |
| W5-3 | Distribution: Homebrew tap, Scoop / winget manifests, `cargo-binstall` metadata, linux-aarch64 and static musl release artifacts (FR-025), `.pre-commit-hooks.yaml` | done | Shipped in 0.16.0. `homebrew-core` later (source build with `std_cargo_args`, keep formula name `vlz`, deprecate the tap formula if core accepts it; self-submission needs 90 forks, 90 watchers, or 225 stars) |
| W5-4 | Proof: [why-verilyze.md](why-verilyze.md) kept current plus a reproducible benchmark harness (nightly or manual, not default CI) measuring findings, coverage honesty, and scan time on pinned public repos | done | `make public-repo-benchmark`; pins in `tests/benchmark/public-repos.toml` |
| W5-5 | Monitor recipe: scheduled re-scan of released SBOMs (`--from-sbom` plus `--from-vex`) as a no-SaaS continuous monitor | done | examples/ GitHub + GitLab |
| W6-1 | Dependency graph and scope model: keep lock edges and prod / dev / optional scope; `scope` and `dependency_paths` in JSON / SARIF / plain and report schema; opt-in scope gate, never a default suppress | done | FR-052 |
| W6-2 | SBOM dependency graph: CycloneDX `dependencies` and SPDX relationships plus component scope (NTIA dependency relationship element); needs W6-1 | done | FR-038, FR-052 |
| W6-3 | Maven registry resolution: transitive `pom.xml` resolution from POM metadata (parents, BOM imports, `dependencyManagement`, nearest-wins) without plugin execution; opt-in first, mirror config, fail closed when unresolved | planned | |
| W6-4 | Ecosystem-scale offline DB: `vlz db import` of OSV per-ecosystem dumps with local range matching (FR-039 / FR-040 comparators) and existing sha256 / cosign verification | planned | |
| W7-1 | More lock-first ecosystems (HC-9 rule): Swift `Package.resolved`, CocoaPods `Podfile.lock`, then Hex `mix.lock`, Conan `conan.lock`, renv `renv.lock` | planned | |
| W7-2 | Transitive remediation: suggest and apply the direct dependency bump that clears a transitive CVE (npm and Cargo first); needs W6-1 | planned | |
| W7-3 | Reachability depth: publish Tier B/C/D precision measurements; opt-in Go call-graph tier; evaluate Rust; never-suppress default stays | planned | |
| W7-4 | 1.0 readiness: report schema v1 stability commitment and COMPLIANCE reviewer sign-off (human); release only on explicit request | planned | |
| HC-1 | Opt-in license policy (needs PRD Purpose and Scope amendment first); smaller first step is SBOM-only license inventory with no policy | later | |
| HC-2 | Dedicated `vlz export-sbom` (MOD-008) | done | |
| HC-3 | KEV to OpenVEX `exploited` (FR-048) | done | |
| HC-4 | SQLite DB backend | later | |
| HC-5 | Container image SLSA only (SEC-021); still no image CVE scan | done | |
| HC-6 | Reproducible release binaries (NFR-006) | done | |
| HC-7 | Optional FIPS-204 cache signatures (SEC-005) | done | |
| HC-8 | Marketplace editor clients (sibling repo) | later | |
| HC-9 | More ecosystems only with lock-first + OSV coverage | done | Dart/Pub (`vlz-dart`) |
| HC-10 | NuGet residual depth (orphan locks, restore edge cases); `Directory.Packages.props` version fill already ships | done | orphan packages.lock.json; ephemeral restore copies Directory.Packages.props |
| HC-11 | Optional CONTRIBUTING split if TOC/matrix still leave it unusable | later | |
| HC-12 | Install the real Dart/Flutter SDK in the Cursor Cloud Agent image (`.cursor/Dockerfile`) and document it as a general dev prerequisite, so `DartRemediator` (`pub add`) and Dart scans can be tested against real binaries | done | Flutter Linux amd64 + Dart arm64 fallback; CONTRIBUTING recommended dep |
| HC-13 | Restore openSUSE Tumbleweed RPM builds: lower MSRV to the Rust that enabled distro targets ship (1.98 if the workspace builds and tests on 1.98.x), re-enable the target, ship a patch release. Never move a published tag | done | v0.14.1; live OBS `_meta` keeps Tumbleweed enabled; Factory has `rust1.98`/`cargo1.98` (and `rust1.99`) |
| HC-14 | MSRV policy: `rust-toolchain.toml` (dev/CI toolchain) is decoupled from `rust-version` (MSRV); the toolchain may lead the MSRV but never trail it; MSRV rises only for a code or dependency reason after the distro gate passes | done | `scripts/crates_publish.py`; CONTRIBUTING "Rust toolchain and MSRV policy" |
| HC-15 | Single-source packaging: `packaging/obs/distro-rust.toml` lists per-distro Rust floors; RPM spec `BuildRequires` are derived from `rust-version` instead of hand-edited literals | done | `scripts/distro_rust.py`; `sync_rpm_specs.py` |
| HC-16 | Distro Rust availability gate (`make check-distro-rust`) in `check-fast` and `release-preflight.sh`, so an unbuildable target blocks before the tag, not after | done | offline data check plus optional live container probe |
| HC-17 | CI MSRV job (check with exactly `rust-version`) and MSRV-aware resolver v3 so dependency updates cannot raise the floor silently | done | |
| HC-18 | Distro container build matrix (PR path filter plus nightly) building with distro-packaged `rust`/`cargo` and `--locked` | done | `.github/workflows/distro-build.yml` |
| HC-19 | Renovate: toolchain bumps never edit `rust-version`; MSRV changes need a deliberate PR and never automerge | done | `renovate.json` |
| HC-20 | Docs and agent guidance for the MSRV / distro policy (INSTALL, CONTRIBUTING, PRD, AGENTS, rules, skills) | done | README pointer moves to HC-23; `ai-learnings` entry deferred until a human approves posting |
| HC-21 | Live distro Rust probe: query the OBS public API (no auth) for the exact `rust<MSRV>` and `cargo<MSRV>` packages each SUSE target needs, keep the container probe for Fedora, and add a nightly drift check that fails when live Rust is below `rust_available` or the MSRV | done | `scripts/distro_rust.py --live`; Tumbleweed probes `openSUSE:Factory` via `obs_project`; nightly `live-probe` job in `distro-build.yml` |
| HC-22 | Non-blocking nightly canary builds for disabled OBS targets (Fedora 43, Leap 16.0) plus Alpine and Arch; a green canary signals that a target can be re-enabled in a PR | done | `[canaries.*]` in `distro-rust.toml`; `canary-*` jobs use `continue-on-error` |
| HC-23 | Require the `msrv` check in the `default` ruleset (human action; keep `distro-build` advisory because it has no `merge_group` trigger and a path filter) and add a one-line MSRV policy pointer to the README install section | done | `msrv` required on `default` ruleset; `distro-build` stays advisory |
| HC-24 | GitHub Actions workflow dependency scanning (OSV `GitHub Actions` ecosystem); needs a scope decision because it borders the IaC non-goal | later | |

## Non-goals

- Container, OS package, IaC, or secret scanning as product features
- Hosted dashboards, assignment desks, or SaaS governance UI
- Dependabot-style auto-PR bot as a first-party service
- Socket-style behavioral install-time malware analysis
- Default enabling of package-manager code execution (SEC-023)
- Using reachability to suppress findings by default (list + opt-in
  `exit_on_reachable` stays)

See also [architecture/PRD.md](../architecture/PRD.md) Appendix B (pointer
only) and [COMPLIANCE.md](../COMPLIANCE.md) Gaps.
