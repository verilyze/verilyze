# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Commit range shared by check-dco.sh and check-signatures.sh.
# Sourced by scripts in scripts/; do not execute standalone. Source
# ci-input-validate.sh first (merge queue SHA allow-list, OP-019).
#
# shellcheck shell=bash

readonly VLZ_DEFAULT_BASE_BRANCH=main

# Resolve the commits to check. Accepts two positional refs (base, head),
# or none: then GITHUB_BASE_REF/GITHUB_HEAD_REF (pull request CI), else
# origin/main or main against HEAD. Sets RANGE_BASE and RANGE_HEAD to
# full SHAs; the range is RANGE_BASE..RANGE_HEAD.
#
# The range excludes everything reachable from base, not just one merge
# base: with criss-cross history git picks one of several merge bases and
# merge-base..head would reach commits that are already on base.
# Returns 1 with a message on stderr when the range cannot be resolved.
vlz_resolve_commit_range() {
  local base_ref=${1:-} head_ref=${2:-}
  if [[ -n "$base_ref" ]] && [[ -n "$head_ref" ]]; then
    vlz_require_sha40_pair_if_merge_group "$base_ref" "$head_ref" || return 1
    if [[ -n "${VLZ_MERGE_SHA_BASE:-}" ]]; then
      base_ref=$VLZ_MERGE_SHA_BASE
      head_ref=$VLZ_MERGE_SHA_HEAD
    fi
  elif [[ -n "${GITHUB_BASE_REF:-}" ]] && [[ -n "${GITHUB_HEAD_REF:-}" ]]; then
    base_ref="origin/$GITHUB_BASE_REF"
    head_ref=HEAD
  elif [[ -z "$base_ref" ]] && [[ -z "$head_ref" ]]; then
    if git rev-parse -q --verify "origin/$VLZ_DEFAULT_BASE_BRANCH" >/dev/null; then
      base_ref="origin/$VLZ_DEFAULT_BASE_BRANCH"
    elif git rev-parse -q --verify "$VLZ_DEFAULT_BASE_BRANCH" >/dev/null; then
      base_ref=$VLZ_DEFAULT_BASE_BRANCH
    else
      echo "Error: No base ref. Pass base and head, or run from GitHub Actions." >&2
      return 1
    fi
    head_ref=HEAD
  else
    echo "Error: Pass both base and head, or neither." >&2
    return 1
  fi

  local ref
  for ref in "$base_ref" "$head_ref"; do
    if ! git rev-parse -q --verify "${ref}^{commit}" >/dev/null; then
      echo "Error: Cannot resolve '$ref' to a commit." >&2
      return 1
    fi
  done
  # Read by the scripts that source this file.
  # shellcheck disable=SC2034
  RANGE_BASE=$(git rev-parse "${base_ref}^{commit}")
  # shellcheck disable=SC2034
  RANGE_HEAD=$(git rev-parse "${head_ref}^{commit}")

  # Unrelated or truncated (shallow) history would make the range all of
  # head's history; fail instead. Never fetch with --depth before calling
  # this: it makes a full clone shallow and hides base history.
  if ! git merge-base "$RANGE_BASE" "$RANGE_HEAD" >/dev/null 2>&1; then
    echo "Error: Could not find merge base for $base_ref and $head_ref." >&2
    echo "Fetch $base_ref with full history first." >&2
    return 1
  fi
}

# Print the SHAs in RANGE_BASE..RANGE_HEAD, one per line. Arguments (for
# example --no-merges or --first-parent) are passed to git rev-list. Call
# as an assignment (commits="$(vlz_commit_range_list ...)") so set -e
# stops on a git error instead of checking zero commits.
vlz_commit_range_list() {
  git rev-list "$@" "$RANGE_BASE..$RANGE_HEAD"
}
