# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Install or refresh cargo-afl at the pin from .github/ci-tool-versions.env.
# Sourced by scripts/fuzz.sh and Makefile setup-cargo-afl.
#
# shellcheck shell=bash

_vlz_ensure_cargo_afl_lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/ci-tool-versions.sh
source "${_vlz_ensure_cargo_afl_lib_dir}/ci-tool-versions.sh"
unset _vlz_ensure_cargo_afl_lib_dir

# Print the cargo-afl crate version pinned in the shared pin file.
vlz_ci_cargo_afl_pin() {
  vlz_ci_tool_version CARGO_AFL_VERSION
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

# Ensure cargo-afl matches the shared pin, reinstalling on mismatch.
vlz_ensure_cargo_afl() {
  local pin
  pin="$(vlz_ci_cargo_afl_pin)" || return 1
  if vlz_cargo_afl_matches_pin "${pin}"; then
    return 0
  fi
  cargo install cargo-afl --locked --version "${pin}" --force
}
