#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Sync deny.toml [bans.skip] version pins after Cargo dependency updates (Renovate
# postUpgradeTasks). Keeps cargo-deny skip entries aligned with Cargo.lock.
#
# Advisories are excluded: they depend on the live RustSec database, not on
# this branch, so an advisory fixed by a different PR would fail artifact
# generation here. CI deny-check still enforces advisories.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

export PATH="${HOME}/.cargo/bin:${PATH}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not on PATH (Python installTools missing?)" >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: cargo not on PATH (Rust installTools missing?)" >&2
  exit 1
fi

python3 "${ROOT}/scripts/sync_deny_skips.py"

# shellcheck source=lib/ci-tool-versions.sh
source "${ROOT}/scripts/lib/ci-tool-versions.sh"
CARGO_DENY_VERSION="$(vlz_ci_tool_version CARGO_DENY_VERSION)"
if [[ -z "${CARGO_DENY_VERSION}" ]]; then
  echo "ERROR: could not read CARGO_DENY_VERSION from .github/ci-tool-versions.env" >&2
  exit 1
fi
if ! command -v cargo-deny >/dev/null 2>&1 \
  || ! grep -Fq "cargo-deny ${CARGO_DENY_VERSION}" <<<"$(cargo-deny --version 2>/dev/null || true)"; then
  cargo install cargo-deny --locked --version "${CARGO_DENY_VERSION}"
fi

cargo deny check bans licenses sources
