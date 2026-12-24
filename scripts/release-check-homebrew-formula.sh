#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Check a rendered Homebrew formula against local release archives before the
# release is published. The formula URLs are rewritten to file:// archives, so
# draft release assets do not need to be public.
# Usage: release-check-homebrew-formula.sh --formula <vlz.rb> --archive-dir <dir>

set -euo pipefail

readonly TAP_NAME="verilyze/tap"
readonly FORMULA_NAME="${TAP_NAME}/vlz"
readonly RELEASE_URL_PREFIX="https://github.com/verilyze/verilyze/releases/download/"
# Homebrew Version.detect reads a trailing arch token such as aarch64 as
# version 64 once the GitHub releases/download path is rewritten to file://.
# Keep the published archive name, and point the draft check at a local
# basename whose stem ends with this tag instead of a digit.
readonly HOMEBREW_CHECK_ARCHIVE_TAG="bin"
# GitHub-hosted Ubuntu runners install Homebrew here and leave it off PATH.
readonly DEFAULT_LINUXBREW_PREFIX="/home/linuxbrew/.linuxbrew"

usage() {
  echo "usage: $0 --formula <vlz.rb> --archive-dir <dir>" >&2
  exit 2
}

formula=""
archive_dir=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --formula)
      [[ $# -ge 2 ]] || usage
      formula="$2"
      shift 2
      ;;
    --archive-dir)
      [[ $# -ge 2 ]] || usage
      archive_dir="$2"
      shift 2
      ;;
    *) usage ;;
  esac
done

if [[ -z "${formula}" || -z "${archive_dir}" ]]; then
  usage
fi
if [[ ! -s "${formula}" ]]; then
  echo "error: formula does not exist or is empty: ${formula}" >&2
  exit 1
fi
if [[ ! -d "${archive_dir}" ]]; then
  echo "error: archive directory does not exist: ${archive_dir}" >&2
  exit 1
fi
ensure_brew() {
  if command -v brew >/dev/null 2>&1; then
    return 0
  fi
  local prefix="${VLZ_LINUXBREW_PREFIX:-${DEFAULT_LINUXBREW_PREFIX}}"
  if [[ -x "${prefix}/bin/brew" ]]; then
    eval "$("${prefix}/bin/brew" shellenv)"
  fi
}

ensure_brew
if ! command -v brew >/dev/null 2>&1; then
  echo "error: brew is required to check the Homebrew formula" >&2
  exit 1
fi

archive_dir="$(cd "${archive_dir}" && pwd)"
work="$(mktemp -d)"
tap_dir=""
cleanup() {
  if [[ -n "${tap_dir}" && -L "${tap_dir}" ]]; then
    rm -f "${tap_dir}"
  fi
  rm -rf "${work}"
}
trap cleanup EXIT

tap_work="${work}/tap"
archive_work="${work}/archives"
mkdir -p "${tap_work}/Formula" "${archive_work}"

# Rewrite every release archive URL to a local archive whose stem does not
# end in a digit, so brew test sees the release version on macOS.
while IFS= read -r line; do
  if [[ "${line}" =~ url\ \"${RELEASE_URL_PREFIX}[^\"]+/([^\"]+)\" ]]; then
    archive="${BASH_REMATCH[1]}"
    if [[ ! -s "${archive_dir}/${archive}" ]]; then
      echo "error: missing archive ${archive} in ${archive_dir}" >&2
      exit 1
    fi
    if [[ "${archive}" != *.tar.gz ]]; then
      echo "error: Homebrew archive is not a .tar.gz: ${archive}" >&2
      exit 1
    fi
    local_archive="${archive%.tar.gz}-${HOMEBREW_CHECK_ARCHIVE_TAG}.tar.gz"
    ln -s "${archive_dir}/${archive}" "${archive_work}/${local_archive}"
    line="${line%%url \"*}url \"file://${archive_work}/${local_archive}\""
  fi
  printf '%s\n' "${line}"
done < "${formula}" > "${tap_work}/Formula/vlz.rb"

if grep -q "${RELEASE_URL_PREFIX}" "${tap_work}/Formula/vlz.rb"; then
  echo "error: formula still references a release download URL" >&2
  exit 1
fi

tap_dir="$(brew --repository "${TAP_NAME}")"
mkdir -p "$(dirname "${tap_dir}")"
if [[ -e "${tap_dir}" ]]; then
  echo "error: tap directory already exists: ${tap_dir}" >&2
  tap_dir=""
  exit 1
fi
ln -s "${tap_work}" "${tap_dir}"

export HOMEBREW_NO_AUTO_UPDATE=1
export HOMEBREW_NO_INSTALL_CLEANUP=1
brew trust --formula "${FORMULA_NAME}" || true
brew style "${FORMULA_NAME}"
brew audit --strict "${FORMULA_NAME}"
brew install "${FORMULA_NAME}"
brew test "${FORMULA_NAME}"
echo "Homebrew formula check passed" >&2
