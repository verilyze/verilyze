#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Install a pinned gitleaks binary for CI (setup-system-deps / check-fast).
# Keep GITLEAKS_VERSION aligned with the super-linter slim image when
# practical. Callers may override GITLEAKS_VERSION (Cloud Agent bootstrap
# stays on its own pin).
#
# Checksum verification is integrity checking against the same GitHub
# release. It is not equivalent to the in-repo SHA-256 pins used for
# rustup, Flutter, and Dart.
set -euo pipefail

GITLEAKS_VERSION="${GITLEAKS_VERSION:-8.30.1}"

if [[ ! "${GITLEAKS_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "invalid GITLEAKS_VERSION: ${GITLEAKS_VERSION}" >&2
  exit 1
fi

os_name="$(uname -s)"
if [[ "${os_name}" != "Linux" ]]; then
  echo "gitleaks install is Linux-only (found ${os_name})" >&2
  exit 1
fi

machine="$(uname -m)"
case "${machine}" in
  x86_64 | amd64)
    archive_arch="x64"
    ;;
  aarch64 | arm64)
    archive_arch="arm64"
    ;;
  *)
    echo "unsupported architecture: ${machine}" >&2
    exit 1
    ;;
esac

ARCHIVE="gitleaks_${GITLEAKS_VERSION}_linux_${archive_arch}.tar.gz"
CHECKSUMS="gitleaks_${GITLEAKS_VERSION}_checksums.txt"
BASE_URL="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

download() {
  curl --proto '=https' --tlsv1.2 -fsSL "$1" -o "$2"
}

download "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
download "${BASE_URL}/${CHECKSUMS}" "${TMP_DIR}/${CHECKSUMS}"

checksum_line=""
while IFS= read -r line || [[ -n "${line}" ]]; do
  digest="${line%% *}"
  name="${line#"${digest}"}"
  name="${name#"${name%%[![:space:]]*}"}"
  if [[ "${name}" == "*${ARCHIVE}" ]]; then
    name="${name#\*}"
  fi
  if [[ "${name}" == "${ARCHIVE}" ]]; then
    checksum_line="${digest}  ${ARCHIVE}"
    break
  fi
done < "${TMP_DIR}/${CHECKSUMS}"

if [[ -z "${checksum_line}" ]]; then
  echo "missing checksum for ${ARCHIVE}" >&2
  exit 1
fi

(
  cd "${TMP_DIR}"
  printf '%s\n' "${checksum_line}" | sha256sum -c
) || {
  echo "gitleaks archive checksum mismatch" >&2
  exit 1
}

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}" gitleaks
sudo install -m 0755 "${TMP_DIR}/gitleaks" /usr/local/bin/gitleaks

installed_version="$(gitleaks version)"
if [[ "${installed_version}" != "${GITLEAKS_VERSION}" ]]; then
  echo "gitleaks version ${installed_version} does not match pin ${GITLEAKS_VERSION}" >&2
  exit 1
fi
printf '%s\n' "${installed_version}"
