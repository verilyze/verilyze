#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# W5-4 public-repo proof harness. Offline ``--check-pins`` validates the
# pin file. The live run clones SHA-pinned public repos and records
# findings, coverage honesty, and scan time. Quiet by default; stream
# Python output when VLZ_CHECK_VERBOSE=1 or the harness fails.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

# shellcheck source=lib/check-quiet-env.sh
source "${ROOT}/scripts/lib/check-quiet-env.sh"
vlz_apply_check_log_env

PYTHON="${ROOT}/.venv-test/bin/python"
if [[ ! -x "${PYTHON}" ]]; then
  PYTHON="python3"
fi

if [[ "${1:-}" == "--check-pins" ]]; then
  _stdout="$(mktemp)"
  _stderr="$(mktemp)"
  trap 'rm -f "${_stdout}" "${_stderr}"' EXIT
  set +e
  PYTHONPATH="${ROOT}" "${PYTHON}" -m scripts.public_repo_benchmark \
    --check-pins >"${_stdout}" 2>"${_stderr}"
  _ec=$?
  set -e
  if vlz_check_verbose_enabled || [[ "${_ec}" -ne 0 ]]; then
    cat "${_stdout}"
    cat "${_stderr}" >&2
  fi
  exit "${_ec}"
fi

VLZ_BIN="${VLZ_BIN:-}"
if [[ -z "${VLZ_BIN}" ]]; then
  if [[ -n "${CARGO_TARGET_DIR:-}" && -x "${CARGO_TARGET_DIR}/release/vlz" ]]; then
    VLZ_BIN="${CARGO_TARGET_DIR}/release/vlz"
  elif [[ -x "${ROOT}/target/release/vlz" ]]; then
    VLZ_BIN="${ROOT}/target/release/vlz"
  elif [[ -x "${ROOT}/target/debug/vlz" ]]; then
    VLZ_BIN="${ROOT}/target/debug/vlz"
  fi
fi
if [[ -z "${VLZ_BIN}" || ! -x "${VLZ_BIN}" ]]; then
  echo "ERROR: vlz binary not found. Run: make release" >&2
  exit 1
fi

_stderr="$(mktemp)"
trap 'rm -f "${_stderr}"' EXIT

set +e
PYTHONPATH="${ROOT}" "${PYTHON}" -m scripts.public_repo_benchmark \
  --vlz "${VLZ_BIN}" 2>"${_stderr}"
_ec=$?
set -e

if vlz_check_verbose_enabled || [[ "${_ec}" -ne 0 ]]; then
  cat "${_stderr}" >&2
fi
exit "${_ec}"
