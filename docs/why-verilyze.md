<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Why verilyze

This page helps you decide whether verilyze (`vlz`) fits your project. It
covers dependency vulnerability scanning (SCA) only. Planned work is tracked
in [ROADMAP.md](ROADMAP.md) (W5-W7); ecosystem coverage details live in
[capabilities.md](capabilities.md).

## What verilyze is for

verilyze is a lock-first SCA CLI. It fails closed when it cannot finish the
analysis, reads lock files instead of running package managers, and emits
SBOM and VEX without a hosted platform. It is not a container, IaC, or
secret scanner and does not open pull requests on its own (see the ROADMAP
non-goals).

## Key properties

- **No false green.** Exit 0 requires full transitive coverage (or an
  explicit direct-only opt-in). Every report carries `manifest_coverage`, so
  a missing lock or a failed parse is visible and exits non-zero instead of
  silently under-scanning.
- **Safe on untrusted repositories.** The default scan never executes
  project code or package-manager hooks (SEC-023). Code execution is an
  explicit opt-in.
- **Verifiable supply chain.** SLSA L3 provenance, reproducible release
  binaries, Cosign-signed assets, a sealed CVE cache (SHA-256 or ML-DSA-65),
  signature-verified airgap corpus import, and signed VEX verification.
- **VEX lifecycle in one CLI.** Generate OpenVEX and CycloneDX analysis from
  triage, reachability, and CISA KEV; consume VEX as scan suppress input.
- **Evidence over suppression.** Reachability findings include first-party
  evidence locations and never hide findings by default. KEV and EPSS are
  ranking signals with opt-in gates.
- **Transparent matching.** Each CVE records how it matched (FR-039 ranges,
  W3-1 match fields), so results can be audited.

## When verilyze fits

- You want a CI gate that runs on any forge, offline if needed, and never
  reports success on a partial scan.
- You scan repositories you do not fully trust and cannot allow install
  scripts or build hooks to run.
- You need SBOM and VEX output from the same tool that gates CI, without a
  hosted account.
- For pull request automation without a bot, see the `vlz fix --format diff`
  recipes in [examples/](../examples/).
- To re-scan a released SBOM on a schedule without a hosted monitor, see
  the W5-5 recipes in [examples/](../examples/).

verilyze does not scan container images, infrastructure as code, or secrets;
pair it with a dedicated tool for those.

## Feature overview

`Yes` means shipped in verilyze today; `Planned` links to a ROADMAP ID.

| Capability | verilyze |
|------------|----------|
| Fail-closed exit codes with per-manifest coverage | Yes |
| No package-manager execution by default | Yes |
| SARIF, JSON, HTML, CycloneDX, SPDX, OpenVEX, Markdown, GitLab output | Yes |
| VEX generate and consume (signed VEX verification) | Yes |
| CISA KEV and FIRST EPSS signals with opt-in gates | Yes |
| Heuristic reachability with evidence (never a default suppress) | Yes |
| Local remediation (`vlz fix`) and editor diagnostics (`vlz lsp`) | Yes |
| Airgap cache import with signature verification | Yes |
| OpenSSF `MAL-*` malicious package findings | Yes |
| Baseline gate (new findings only) | Yes |
| Markdown and GitLab dependency scanning reports | Yes |
| Homebrew, Scoop, winget, cargo-binstall, pre-commit | Yes |
| Public-repo proof harness (findings, coverage, time) | Yes |
| Dependency paths and dev / prod scope | Planned (W6-1) |
| SBOM dependency graph | Planned (W6-2) |
| Maven resolution without a lock file | Planned (W6-3) |
| Whole-ecosystem offline database | Planned (W6-4) |
| Swift, CocoaPods, Hex, Conan, renv | Planned (W7-1) |
| Transitive remediation | Planned (W7-2) |
| License policy | Later (HC-1) |
| Container, IaC, secret scanning | Non-goal |
| Hosted dashboard or auto pull request bot | Non-goal |

## Measured proof (W5-4)

Default `vlz scan --format json` on SHA-pinned public repositories.
This is not the NFR-001 `--benchmark` fixture gate, which always reports
zero CVEs. Pins live in
[`tests/benchmark/public-repos.toml`](../tests/benchmark/public-repos.toml).
Re-run with `make public-repo-benchmark` (nightly workflow
`public-repo-benchmark-nightly.yml`; not part of default CI). Offline pin
shape is `make check-public-repo-pins`.

Finding counts follow the OSV corpus at scan time. Scan times are wall
clock for the isolated JSON scan on the measurement host.

Measured 2026-12-24 with `vlz 0.16.0` plus the omit-unknown JSON fix.
Lock-first pins require exit 0 or 86 and `scanned_transitive` coverage.
The express pin is lock-less JavaScript and must exit 4 with
`failed_resolution`.

| Pin | Coverage | Exit | Findings | CVEs | Scan ms |
|-----|----------|------|----------|------|---------|
| [sharkdp/fd](https://github.com/sharkdp/fd) `d5e53849` | lock-first | 0 | 0 | 0 | 1625 |
| [Kludex/starlette](https://github.com/Kludex/starlette) `a82d6354` | lock-first | 86 | 4 | 11 | 3042 |
| [tj/commander.js](https://github.com/tj/commander.js) `6d7d1143` | lock-first | 86 | 1 | 1 | 5379 |
| [spf13/cobra](https://github.com/spf13/cobra) `7e347144` | lock-first | 0 | 0 | 0 | 406 |
| [symfony/demo](https://github.com/symfony/demo) `2057831c` | lock-first | 0 | 0 | 0 | 2440 |
| [expressjs/express](https://github.com/expressjs/express) `43fca52d` | lock-less fail-closed | 4 | 0 | 0 | 7 |

This host had no `go` on `PATH`, so the cobra scan recorded `go_sum`.
When `go` is available, a default Go scan uses `go list -m all` and the
harness records `go_list`.
