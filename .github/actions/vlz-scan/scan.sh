#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Scan the checkout with vlz for the vlz-scan composite action.
# Writes SARIF and markdown reports and records the scan exit code.
#
# Environment:
#   VLZ_BIN                vlz binary (required)
#   SCAN_PATH              scan root (default: .)
#   PROJECT_ID_INPUT       --project-id; falls back to GITHUB_REPOSITORY
#   VLZ_REACHABILITY_MODE  --reachability-mode
#   VLZ_BASELINE           optional baseline report, read by vlz
#   RUNNER_TEMP            directory for the reports
#   GITHUB_OUTPUT          receives scan_exit, sarif_path, markdown_path

set -euo pipefail

: "${VLZ_BIN:?VLZ_BIN is required}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"

project_id="${PROJECT_ID_INPUT:-}"
if [[ -z "${project_id}" ]]; then
  project_id="${GITHUB_REPOSITORY:-}"
fi
sarif_path="${RUNNER_TEMP}/vlz.sarif"
markdown_path="${RUNNER_TEMP}/vlz.md"

# Keep a non-zero vlz exit from aborting before the outputs are written.
scan_exit=0
"${VLZ_BIN}" scan "${SCAN_PATH:-.}" \
  --project-id "${project_id}" \
  --reachability-mode "${VLZ_REACHABILITY_MODE:-}" \
  --format sarif \
  --output "${sarif_path}" \
  --report "markdown:${markdown_path}" || scan_exit=$?

{
  echo "scan_exit=${scan_exit}"
  echo "sarif_path=${sarif_path}"
  echo "markdown_path=${markdown_path}"
} >> "${GITHUB_OUTPUT}"
exit "${scan_exit}"
