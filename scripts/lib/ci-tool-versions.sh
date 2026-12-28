# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Read pinned CI cargo tool versions from .github/ci-tool-versions.env.
# Sourced by Makefile setup targets, fuzz bootstrap, and Renovate hooks.
#
# Optional override: VLZ_CI_TOOL_VERSIONS=/path/to/pins.env
#
# shellcheck shell=bash

if [[ -z "${VLZ_CI_TOOL_VERSIONS_LIB_LOADED:-}" ]]; then
  VLZ_CI_TOOL_VERSIONS_LIB_LOADED=1

  # Keys required by CI install-action and local setup.
  # shellcheck disable=SC2034
  VLZ_CI_TOOL_VERSION_KEYS=(
    CARGO_LLVM_COV_VERSION
    CARGO_DENY_VERSION
    CARGO_ABOUT_VERSION
    CARGO_AFL_VERSION
    AFL_PLUSPLUS_TAG
  )
fi

# Print the pin file path.
vlz_ci_tool_versions_path() {
  if [[ -n "${VLZ_CI_TOOL_VERSIONS:-}" ]]; then
    printf '%s\n' "${VLZ_CI_TOOL_VERSIONS}"
    return 0
  fi
  local lib_dir
  lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  printf '%s\n' "${lib_dir}/../../.github/ci-tool-versions.env"
}

# True when key is one of the required pin names.
vlz_ci_tool_version_known_key() {
  local key="$1"
  local candidate
  for candidate in "${VLZ_CI_TOOL_VERSION_KEYS[@]}"; do
    if [[ "${candidate}" == "${key}" ]]; then
      return 0
    fi
  done
  return 1
}

# True when value matches the expected shape for key.
vlz_ci_tool_version_valid() {
  local key="$1"
  local value="$2"
  case "${key}" in
    AFL_PLUSPLUS_TAG)
      [[ "${value}" =~ ^v[0-9]+\.[0-9]+[A-Za-z0-9._-]*$ ]]
      ;;
    CARGO_LLVM_COV_VERSION | CARGO_DENY_VERSION | CARGO_ABOUT_VERSION | CARGO_AFL_VERSION)
      [[ "${value}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
      ;;
    *)
      return 1
      ;;
  esac
}

# Print one pin value. Optional second argument overrides the pin file path.
vlz_ci_tool_version() {
  local key="$1"
  local file="${2:-}"
  local line value="" found=0
  if [[ -z "${file}" ]]; then
    file="$(vlz_ci_tool_versions_path)"
  fi
  if [[ ! -f "${file}" ]]; then
    echo "error: pin file missing: ${file}" >&2
    return 1
  fi
  if ! vlz_ci_tool_version_known_key "${key}"; then
    echo "error: unknown CI tool pin key: ${key}" >&2
    return 1
  fi
  while IFS= read -r line || [[ -n "${line}" ]]; do
    [[ -z "${line}" || "${line}" == \#* ]] && continue
    if [[ "${line}" == "${key}="* ]]; then
      if [[ "${found}" -eq 1 ]]; then
        echo "error: duplicate ${key} in ${file}" >&2
        return 1
      fi
      found=1
      value="${line#*=}"
    fi
  done < "${file}"
  if [[ "${found}" -eq 0 || -z "${value}" ]]; then
    echo "error: ${key} missing in ${file}" >&2
    return 1
  fi
  if ! vlz_ci_tool_version_valid "${key}" "${value}"; then
    echo "error: invalid ${key} in ${file}: ${value}" >&2
    return 1
  fi
  printf '%s\n' "${value}"
}

# Append every required pin to GITHUB_ENV for later workflow steps.
vlz_write_ci_tool_versions_github_env() {
  local key value
  if [[ -z "${GITHUB_ENV:-}" ]]; then
    echo "error: GITHUB_ENV is required" >&2
    return 1
  fi
  for key in "${VLZ_CI_TOOL_VERSION_KEYS[@]}"; do
    value="$(vlz_ci_tool_version "${key}")" || return 1
    printf '%s=%s\n' "${key}" "${value}" >> "${GITHUB_ENV}"
  done
}
