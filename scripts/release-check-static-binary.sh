#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Fail unless a Linux release binary is statically linked (FR-025).
# Accepts fully static and static-pie binaries. Rejects any PT_INTERP header.
# Usage: release-check-static-binary.sh <binary>

set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <binary>" >&2
  exit 2
fi

binary="$1"
if [[ ! -f "${binary}" ]]; then
  echo "error: binary does not exist: ${binary}" >&2
  exit 1
fi

file_out="$(file -b "${binary}")"
case "${file_out}" in
  *"statically linked"* | *"static-pie linked"*) ;;
  *)
    echo "error: ${binary} is not statically linked: ${file_out}" >&2
    exit 1
    ;;
esac

readelf_out="$(readelf -l "${binary}")"
if grep -q "INTERP" <<<"${readelf_out}"; then
  echo "error: ${binary} is not statically linked: PT_INTERP program header present" >&2
  exit 1
fi

printf '%s: statically linked\n' "${binary}"
