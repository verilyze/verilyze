<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Guidance for AI agents and contributors

This file orients automated agents and human contributors to the key
sources of truth for the **verilyze (vlz)** project.

## Primary references

- **Requirements and scope:** [architecture/PRD.md](architecture/PRD.md)
  Functional (FR-*), non-functional (NFR-*), security (SEC-*), operational
  (OP-*), configuration (CFG-*), modularity (MOD-*), and documentation
  (DOC-*) requirements. Use requirement IDs when proposing or implementing
  features.

- **Contributing and crate layout:** [CONTRIBUTING.md](CONTRIBUTING.md)
  Crate architecture, public traits, extension points, how to add a new
  language plugin, code style, use of `write_stdout()` for CLI output, and
  **test-driven development (TDD)** workflow (preferred when adding or changing
  behavior).

- **Architecture diagrams (Mermaid):**
  - [architecture/execution-flow.mmd](architecture/execution-flow.mmd) -- Scan
    flow (config, find, parse, resolve, cache, report, exit codes).
  - [architecture/plugin-registration-flow.mmd](architecture/plugin-registration-flow.mmd) --
    Per-trait plugin registries and `vlz_register!` macro.
  - [architecture/workspace-layout.mmd](architecture/workspace-layout.mmd) --
    Workspace crates and trait definitions.

## AI agent requirements

When adding or changing **production logic** (Rust in `crates/**`, Python in
`scripts/` with branching, parsing, transformation, or I/O), you **must**
follow test-driven development (TDD):

1. **Write tests first** -- Define tests from expected inputs/outputs or behavior.
   Do not create mock implementations for functionality that does not exist yet.
2. **Run tests and confirm they fail** -- Ensure new tests fail for the right reason.
   Do not write implementation code at this stage.
3. **Implement to pass** -- Write the minimal code that makes the tests pass.
   Do not modify the tests to match the implementation.
4. **Iterate** -- Keep iterating on the implementation until all tests pass.
5. **Code coverage** -- Meet PRD minimum thresholds (NFR-012). For Python,
   each touched `scripts/**/*.py` module should reach **>= 95% line coverage**
   (target 100% where practical). Add mocking if necessary.

Full workflow and rationale:
[CONTRIBUTING.md -- Test-driven development](CONTRIBUTING.md#test-driven-development-tdd).
Test layering (what not to test):
[CONTRIBUTING.md -- Test scope and layering](CONTRIBUTING.md#test-scope-and-layering).

**TDD not required** for Makefile-only, `.github/**` workflow-only,
packaging-only, or documentation-only changes. Run the relevant `make check-*`
targets instead of adding `read_text()` substring tests on config files.

**Scope:** Mandatory TDD applies only to AI agents on production logic. Human
contributors may use TDD but it remains **preferred**, not required (see
CONTRIBUTING.md). Exceptions for AI: documentation-only, comment/typo fixes, or
changes that do not affect observable behavior.

## Pre-merge validation

Before commit, push, or opening a PR, run the minimal local gates for what
changed. Full path-to-target matrix:
[`.cursor/skills/pre-merge-check/targets.md`](.cursor/skills/pre-merge-check/targets.md).

1. After edits: path-scoped `make` targets from that matrix
2. Production behavior (`crates/**`, `scripts/**/*.py` logic): `make check-pr`
   before declaring PR-ready
3. Non-behavior docs/config-only work: `make check-fast` before declaring
   PR-ready
4. Super-linter paths touched: `make super-linter` must exit 0 (Docker)
5. Dependency manifests (`Cargo.toml`, `Cargo.lock`, `pyproject.toml`): targeted
   deny, locked Cargo check, license, and SBOM gates from the matrix; for
   `rust-version`, `rust-toolchain.toml`, or `packaging/obs/**` also
   `make check-distro-rust`
6. Human-only: signed commits + DCO (`make setup-hooks` recommended)

`make check-pr` runs `check-fast` then `coverage-quick` sequentially
(cache-dependent cost). Full CI parity: `make -j check`.

**AI learnings:** Systemic CI/local parity gaps and agent process mistakes use
the GitHub label `ai-learnings` and Issue Type `Learning` (one issue per
fingerprint). Follow
[`.cursor/skills/pre-merge-check/ai-learnings.md`](.cursor/skills/pre-merge-check/ai-learnings.md)
for classification, recurrence, and safe posting. Post evidence and issues
only via `scripts/ai-learnings-gh-post.sh` (gitleaks preflight; sets type
`Learning`). Do not load the full issue backlog into always-on context;
search on demand. Makefile recipe-shape changes need `make test-scripts`,
not only `make check-fast`.

**CI gate quietness:** New Makefile leaf gates that run tools must wrap the
recipe with `MAKE_RUN_LEAF` and quiet tool chatter by default via
[`scripts/lib/check-quiet-env.sh`](scripts/lib/check-quiet-env.sh). Capture or
suppress tool stderr (including `eprintln!` such as FR-022a), not only
`RUST_LOG`; stream when `VLZ_CHECK_VERBOSE=1`. Reference:
[`scripts/benchmark-gate.sh`](scripts/benchmark-gate.sh).

## Conventions

- **TDD:** Strict for production Rust and Python script logic; use make/lint
  gates for config and wiring. See
  [CONTRIBUTING.md -- Test scope and layering](CONTRIBUTING.md#test-scope-and-layering)
  and [Test-driven development](CONTRIBUTING.md#test-driven-development-tdd).
- **Commit bodies:** When a commit lists multiple distinct changes, use `-`
  bullets in the body (72-char wrap). Single-change bodies stay prose. See
  [CONTRIBUTING -- Commit messages](CONTRIBUTING.md#commit-messages).
- Follow SOLID and the Unix philosophy as stated in the PRD (design principles).
- The codebase uses `#![deny(unsafe_code)]`; no new `unsafe` or
  `#[allow(unsafe_code)]` without explicit justification and approval.
- When changing behavior or CLI, align with the PRD and update README,
  [INSTALL.md](INSTALL.md), or CONTRIBUTING if user- or contributor-facing.
- Do not delete or modify the root `LICENSE` file or any files in the
  `LICENSES` directory.
- **Dashes:** Do not use em dashes or en dashes in code comments or
  documentation. Use `--` instead of em dashes, and `-` instead of en dashes.
- **SPDX headers (manual):** When adding SPDX copyright/license headers without
  using REUSE (`make headers` or `reuse annotate`), include a trailing blank
  line after the header block. Use an actual blank line (empty), not a commented
  blank line (e.g. `# ` or `// `). This prevents REUSE automation from
  replacing existing file header comments when it later adds or updates SPDX
  tags.
- **No duplicate copyright holders:** Do not add the same copyright owner twice.
  Use `.mailmap` to map alternate identities (e.g. different emails) to a single
  canonical form. See CONTRIBUTING "Copyright and licensing".
- **DRY:** Avoid hard-coding values. Use constants (single `pub const` for shared
  values), configuration (for user-overridable values), or programmatic
  derivation. Tests must use the same constants as production. Shared tool and
  CI pins live in one machine-readable file; consumers read that file. See PRD
  NFR-024, CONTRIBUTING "Shared tool and CI pins", and `make check-ci-tool-pins`.
- **Rust toolchain vs MSRV:** `rust-toolchain.toml` is the dev/CI toolchain
 (Renovate tracks latest stable); `rust-version` in the root `Cargo.toml` is the
 MSRV. Never raise `rust-version`, or require a newer `rust`/`cargo` in
 packaging, just because the toolchain moved. Raise it only for a code or
 dependency need, after `make check-distro-rust` passes against every enabled
 distro target (`packaging/obs/distro-rust.toml`), then `make generate-packaging`.
 Do not edit RPM `BuildRequires` Rust versions by hand. See CONTRIBUTING
 "Rust toolchain and MSRV policy".
- **Python modern style:** Follow CONTRIBUTING Python style (3.11+ typing; no
  `__future__` imports or legacy `typing` aliases).

## Cursor Cloud specific instructions

Cloud Agents use [`.cursor/environment.json`](.cursor/environment.json):

- **Base image:** [`.cursor/Dockerfile`](.cursor/Dockerfile) installs Docker CE
  (fuse-overlayfs), the Rust channel from `rust-toolchain.toml` so
  `install.sh` can build `vlz`, and a pinned Flutter Linux SDK on amd64
  (Dart SDK fallback on arm64) so `DartRemediator` / `vlz fix` can be
  tested against real `dart` / `flutter` binaries (HC-12). Build context is
  the repo root. `cargo` / `rustc` / `rustup` are also symlinked into
  `/usr/local/bin` so build `install` finds them even when Dockerfile
  `ENV PATH` is not applied.
- **Per boot:** `start` runs `sign-setup.sh` then
 `/usr/local/lib/vlz/docker-start.sh` (baked into the image so warm-fork
 start does not depend on checkout). That script starts `dockerd` and
 falls back to `vfs` via `--storage-driver` if fuse-overlayfs cannot start.
 Both steps soft-fail: a signing or dockerd outage warns and the agent
 continues, and Docker still starts if signing setup fails.
 `sign-setup.sh` materializes the `ssh_key` secret, configures global *and*
 repo-local SSH signing (local wins if Cursor later overwrites global with a
 managed key), and `ship-pr.sh` re-runs it before remote writes. If commits
 show GitHub `unknown_key`, re-run `bash .cursor/sign-setup.sh` then re-sign.
- **Verify:** `docker info` then `make super-linter` (needed by
  verilyze-ship-pr). Trivy prefers `ghcr.io/aquasecurity/trivy-db` (see
  `trivy.yaml`); allowlist `ghcr.io` (and optionally `mirror.gcr.io` /
  `public.ecr.aws` as fallbacks).
- New agents pick up Dockerfile changes only after an environment **Build**
  reaches **SUCCEEDED** from the revision that contains them. If `docker` is
  missing, check
  [environment builds](https://cursor.com/dashboard/cloud-agents/environments/e/a1d34e27-a381-11f1-a7d1-d6b4613131ce)
  rather than apt-installing Docker at runtime.

## Roadmap and product boundaries

- Product backlog and status live in [docs/ROADMAP.md](docs/ROADMAP.md). Do
  not invent a parallel roadmap in the PRD, a GitHub Project, or a batch of
  tracking issues.
- Implement a roadmap item only when the user asks for that ID (or "the next
  roadmap item"). In that PR, set the row status and update the FAQ,
  [docs/capabilities.md](docs/capabilities.md), report schema, and CHANGELOG
  when behavior changes.
- Do not expand the product into ROADMAP non-goals (containers, IaC, secrets,
  hosted dashboards, Dependabot-style app, Socket-style behavioral malware,
  default package-manager execution, default reachability suppression).
- README must keep the DOC-001 floor: Python quick start, config precedence,
  compact CLI table, full exit-code table with FR-010 scan-phase precedence
  (`4 > 5 > 6 > 86 > 0`), and a release-binary install path beside Cargo.
  Ecosystem matrix: [docs/capabilities.md](docs/capabilities.md).

## Quick links

| Topic                | Where to look                                            |
|----------------------|----------------------------------------------------------|
| Install / build      | [INSTALL.md](INSTALL.md); README “Quick start”           |
| Cursor Cloud env     | This file "Cursor Cloud specific instructions"; [`.cursor/environment.json`](.cursor/environment.json) |
| Exit codes           | PRD FR-009, FR-010, FR-016; README “Exit codes”          |
| Shell script style   | CONTRIBUTING "Code style and checks"; PRD NFR-022        |
| Config precedence    | PRD CFG-001--CFG-008; README “Configuration precedence”  |
| HTTP proxy (CVE)     | PRD OP-018; [INSTALL.md](INSTALL.md); `man vlz` ENVIRONMENT |
| CI script inputs (GHA) | PRD OP-019; CONTRIBUTING "GitHub Actions (`ci.yml`)"; [scripts/lib/ci-input-validate.sh](scripts/lib/ci-input-validate.sh) |
| Adding a plugin      | CONTRIBUTING "Adding a new language plugin" (lock-first resolver checklist); PRD MOD-002 |
| Config documentation | CONTRIBUTING "Adding or updating configuration keys"; `make generate-config-example` |
| Commit messages      | CONTRIBUTING "Commit messages"                           |
| TDD / test scope     | [CONTRIBUTING.md -- Test scope and layering](CONTRIBUTING.md#test-scope-and-layering); [TDD](CONTRIBUTING.md#test-driven-development-tdd) |
| Pre-merge validation | This file "Pre-merge validation"; [targets.md](.cursor/skills/pre-merge-check/targets.md) |
| Ship PR pipeline | [`.cursor/skills/verilyze-ship-pr/SKILL.md`](.cursor/skills/verilyze-ship-pr/SKILL.md) (explicit user request only) |
| crates.io publish | CONTRIBUTING "crates.io" and "Adding a new production crate"; [scripts/crates_publish.py](scripts/crates_publish.py) auto-discovers publishable crates (no manual allowlist); `make check-crates-publish` |
| CI gate quiet / verbose | This file "CI gate quietness"; CONTRIBUTING "CI check debug output"; [`scripts/lib/check-quiet-env.sh`](scripts/lib/check-quiet-env.sh); `benchmark-gate` reference |
| Public-repo proof (W5-4) | `make check-public-repo-pins`; live `make public-repo-benchmark` (nightly/manual); [`docs/why-verilyze.md`](docs/why-verilyze.md) |
| AI learnings (`ai-learnings` / type `Learning`) | [ai-learnings.md](.cursor/skills/pre-merge-check/ai-learnings.md) |
| Rust toolchain / MSRV | CONTRIBUTING "Rust toolchain and MSRV policy"; PRD NFR-027; [`packaging/obs/distro-rust.toml`](packaging/obs/distro-rust.toml); `make check-distro-rust` |
| Roadmap              | [docs/ROADMAP.md](docs/ROADMAP.md); this file "Roadmap and product boundaries" |
| Capability matrix    | [docs/capabilities.md](docs/capabilities.md) |
| Security             | PRD section 6 (SEC-*), section 11 (Risk & Threat Model); [SECURITY.md](SECURITY.md); [COMPLIANCE.md](COMPLIANCE.md) |
| OpenSSF Best Practices | [bestpractices.dev](https://www.bestpractices.dev/en/projects/12361) |
| Copyright duplicates | `make check-header-duplicates`; CONTRIBUTING "Copyright and licensing"; `.mailmap` |
| DRY / constants      | PRD NFR-024; CONTRIBUTING "DRY (Don't Repeat Yourself)"                              |
| CI tool pins         | [`.github/ci-tool-versions.env`](.github/ci-tool-versions.env); CONTRIBUTING "Shared tool and CI pins"; `make check-ci-tool-pins` |
| Parser selection     | PRD NFR-025 (manifest format compatibility, use existing vs in-house)               |
| Super-linter         | CONTRIBUTING "Code style and checks" (Super-linter bullet; Biome file globs in [biome.json](biome.json)) |
| Renovate             | [renovate.json](renovate.json); [`.github/workflows/renovate.yml`](.github/workflows/renovate.yml); GitHub App secrets `RENOVATE_APP_CLIENT_ID` / `RENOVATE_APP_PRIVATE_KEY`; Cargo workspace + `RENOVATE_ALLOWED_COMMANDS` (CONTRIBUTING Super-linter / Rust sections) |
