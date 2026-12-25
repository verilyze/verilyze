<!--
SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>

SPDX-License-Identifier: GPL-3.0-or-later
-->

# Examples

Sample integrations for verilyze (`vlz`).

| File | Description |
|------|-------------|
| [github-action-vlz-scan.yml](github-action-vlz-scan.yml) | GitHub Actions patterns: release binary, build from source, offline cache (NFR-014) |
| [gitlab-ci-vlz-scan.yml](gitlab-ci-vlz-scan.yml) | GitLab CI jobs: build from source or release binary, SARIF/JSON/GitLab reports, FR-010 exit (NFR-014, FR-051) |
| [github-action-vlz-fix-diff.yml](github-action-vlz-fix-diff.yml) | GitHub Actions: `vlz fix --format diff` artifact / PR (W4-6; no GitHub App) |
| [gitlab-ci-vlz-fix-diff.yml](gitlab-ci-vlz-fix-diff.yml) | GitLab CI: `vlz fix --format diff` artifact (W4-6) |
| [github-action-vlz-sbom-monitor.yml](github-action-vlz-sbom-monitor.yml) | GitHub Actions: scheduled re-scan of a released SBOM and VEX (W5-5) |
| [gitlab-ci-vlz-sbom-monitor.yml](gitlab-ci-vlz-sbom-monitor.yml) | GitLab CI: scheduled re-scan of a released SBOM and VEX (W5-5) |

See also:

- [INSTALL.md](../INSTALL.md) -- install and build
- [README.md](../README.md) -- CLI usage and exit codes
- [schemas/v1/report.json](../schemas/v1/report.json) -- JSON report schema (DOC-005)
- [docs/FAQ.md](../docs/FAQ.md) -- direct-only warnings and remediation
- Composite GitHub Action: `.github/actions/vlz-scan` (`uses: verilyze/verilyze/.github/actions/vlz-scan@<sha>`)
