#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Regenerate THIRD-PARTY-LICENSES after Cargo dependency updates (Renovate
# postUpgradeTasks). Calls scripts/generate-third-party-licenses.sh (same as
# make generate-third-party-licenses).
#
# cargo-about: that script expects cargo-about on PATH; install a version
# aligned with .github/ci-tool-versions.env when absent.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

export PATH="${HOME}/.cargo/bin:${PATH}"

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: cargo not on PATH (Rust installTools missing?)" >&2
  exit 1
fi

# Pinned to match .github/ci-tool-versions.env.
# shellcheck source=lib/ci-tool-versions.sh
source "${ROOT}/scripts/lib/ci-tool-versions.sh"
CARGO_ABOUT_VERSION="$(vlz_ci_tool_version CARGO_ABOUT_VERSION)"
if [[ -z "${CARGO_ABOUT_VERSION}" ]]; then
  echo "ERROR: could not read CARGO_ABOUT_VERSION from .github/ci-tool-versions.env" >&2
  exit 1
fi
if ! command -v cargo-about >/dev/null 2>&1 \
  || ! grep -Fq "${CARGO_ABOUT_VERSION}" <<<"$(cargo-about --version 2>/dev/null || true)"; then
  cargo install cargo-about --locked --version "${CARGO_ABOUT_VERSION}" --features cli --force
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not on PATH (Python installTools missing?)" >&2
  exit 1
fi

bash "${ROOT}/scripts/generate-third-party-licenses.sh"

# SEC-019: refresh committed workspace SBOM (Cargo and pep621 post-upgrade hooks).
if [[ -f "${ROOT}/Cargo.lock" ]]; then
  if ! command -v make >/dev/null 2>&1; then
    echo "ERROR: make not on PATH (required for generate-sbom)" >&2
    exit 1
  fi
  make -C "${ROOT}" -f "${ROOT}/Makefile" generate-sbom
fi
