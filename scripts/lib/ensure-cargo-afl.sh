# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Install or refresh cargo-afl at the pin from .github/workflows/ci.yml.
# Sourced by scripts/fuzz.sh and Makefile setup-cargo-afl.
#
# shellcheck shell=bash

# Print the cargo-afl crate version pinned in ci.yml.
# Optional first argument: path to a workflow file (tests).
vlz_ci_cargo_afl_pin() {
  local ci_yml="${1:-}"
  local lib_dir pin_line pin
  if [[ -z "${ci_yml}" ]]; then
    lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    ci_yml="${lib_dir}/../../.github/workflows/ci.yml"
  fi
  pin_line="$(
    grep -oE 'cargo-afl@[0-9]+\.[0-9]+\.[0-9]+' "${ci_yml}" 2>/dev/null \
      | head -n 1 || true
  )"
  pin="${pin_line#cargo-afl@}"
  if [[ -z "${pin}" || "${pin}" == "${pin_line}" ]]; then
    echo "error: cargo-afl pin missing in ${ci_yml}" >&2
    return 1
  fi
  printf '%s\n' "${pin}"
}

# True when cargo-afl is on PATH and reports the requested crate version.
# Query the PATH binary directly: cargo may prefer a sibling cargo-afl that
# is not the first cargo-afl on PATH.
vlz_cargo_afl_matches_pin() {
  local pin="$1"
  local cargo_afl_bin version_out
  cargo_afl_bin="$(command -v cargo-afl)" || return 1
  version_out="$("${cargo_afl_bin}" afl --version 2>/dev/null || true)"
  [[ "${version_out}" == *"cargo-afl ${pin}"* ]]
}

# Ensure cargo-afl matches the ci.yml pin, reinstalling on mismatch.
# Optional first argument: path to a workflow file (tests).
vlz_ensure_cargo_afl() {
  local pin
  pin="$(vlz_ci_cargo_afl_pin "${1:-}")" || return 1
  if vlz_cargo_afl_matches_pin "${pin}"; then
    return 0
  fi
  cargo install cargo-afl --locked --version "${pin}" --force
}
