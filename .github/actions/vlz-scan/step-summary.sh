#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Append the vlz markdown report to the GitHub job summary (FR-051).
# A missing or empty report is a no-op so an older vlz that does not
# support --report markdown: does not fail the SARIF upload.
#
# Environment:
#   MARKDOWN_PATH         markdown report path (required for a write)
#   GITHUB_STEP_SUMMARY   job summary file; unset means no-op

set -euo pipefail

report="${MARKDOWN_PATH:-}"
summary="${GITHUB_STEP_SUMMARY:-}"

if [[ -z "${report}" || -z "${summary}" ]]; then
  exit 0
fi
if [[ ! -s "${report}" ]]; then
  exit 0
fi

cat "${report}" >> "${summary}"
