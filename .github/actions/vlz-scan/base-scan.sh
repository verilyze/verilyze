#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Scan a pull request's base commit into a JSON report for
# `vlz scan --baseline` (FR-050). Run from the repository checkout.
#
# Environment:
#   BASE_SHA               40-character lowercase commit SHA (required)
#   VLZ_BIN                vlz binary (required)
#   SCAN_PATH              scan root relative to the checkout (default: .)
#   PROJECT_ID             --project-id for the base scan (required)
#   VLZ_REACHABILITY_MODE  passed through to vlz via the environment
#   RUNNER_TEMP            directory for the worktree and the report
#   GITHUB_OUTPUT          receives baseline_path=<report> when set
#
# Writes "${RUNNER_TEMP}/vlz-baseline.json". The base scan's own exit code
# is ignored (an incomplete base only makes the head gate stricter); only a
# missing report fails. A full clone is never made shallow: a shallow
# fetch there would cut history that other steps rely on.

set -euo pipefail

readonly EXIT_FAILURE=1
readonly EXIT_USAGE=2
readonly FETCH_GUIDANCE="set fetch-depth: 0 on actions/checkout so the base commit is local"

: "${BASE_SHA?BASE_SHA is required}"
: "${VLZ_BIN:?VLZ_BIN is required}"
: "${PROJECT_ID:?PROJECT_ID is required}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
scan_path="${SCAN_PATH:-.}"
worktree="${RUNNER_TEMP}/vlz-base"
report="${RUNNER_TEMP}/vlz-baseline.json"

if [[ ! "${BASE_SHA}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "vlz-scan: baseline-ref must be a 40-character lowercase commit SHA" >&2
  exit "${EXIT_USAGE}"
fi

if ! git cat-file -e "${BASE_SHA}^{commit}" 2>/dev/null; then
  if [[ "$(git rev-parse --is-shallow-repository)" == "true" ]]; then
    fetched=0
    git fetch --no-tags --depth=1 origin "${BASE_SHA}" || fetched=$?
  else
    fetched=0
    git fetch --no-tags origin "${BASE_SHA}" || fetched=$?
  fi
  if [[ "${fetched}" -ne 0 ]]; then
    echo "vlz-scan: cannot fetch baseline-ref ${BASE_SHA}; ${FETCH_GUIDANCE}" >&2
    exit "${EXIT_FAILURE}"
  fi
fi

rm -f "${report}"
git worktree add --quiet --detach "${worktree}" "${BASE_SHA}"
trap 'git worktree remove --force "${worktree}" >/dev/null 2>&1 || true' EXIT

base_root="${worktree}/${scan_path}"
if [[ ! -d "${base_root}" ]]; then
  # The pull request adds the scan root: every finding is new, so scan an
  # empty tree to get a valid, empty baseline report.
  base_root="${RUNNER_TEMP}/vlz-base-empty"
  rm -rf "${base_root}"
  mkdir -p "${base_root}"
  echo "vlz-scan: ${scan_path} does not exist at ${BASE_SHA}; using an empty baseline"
fi

base_exit=0
"${VLZ_BIN}" scan "${base_root}" \
  --project-id "${PROJECT_ID}" \
  --format json \
  --output "${report}" || base_exit=$?
echo "vlz-scan: base scan exited ${base_exit} (ignored for baseline)"

if [[ ! -s "${report}" ]]; then
  echo "vlz-scan: base scan wrote no report at ${report}" >&2
  exit "${EXIT_FAILURE}"
fi
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "baseline_path=${report}" >>"${GITHUB_OUTPUT}"
fi
