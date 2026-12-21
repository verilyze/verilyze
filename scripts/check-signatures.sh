#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Verify that commits in a range are cryptographically signed (GPG or SSH).
#
# Two modes:
#   Strict (default, local make check-signatures and the pre-push hook):
#     verifies first-parent commits with your local keys; git's %G? must
#     be G (good) or U (good, unknown trust). First-parent keeps commits
#     brought in by merges out, so you do not need every author's key.
#   Presence-only (CI): every commit in the range, including commits on
#     merged branches, must carry a signature header. No keys are needed,
#     so SSH and GPG signatures count the same on keyless runners (where
#     %G? reports SSH-signed commits as N).
# GitHub verifies every signature on merge to main (default-renovate
# ruleset, required_signatures); see CONTRIBUTING.md.
#
# Usage:
#   ./scripts/check-signatures.sh [--presence-only] [base_ref] [head_ref]
#
# The range is base..head: commits reachable from head but not from base.
# If base_ref and head_ref are omitted, uses GITHUB_BASE_REF and
# GITHUB_HEAD_REF (or origin/main, else main, and HEAD for local use).
# On GitHub merge queue (GITHUB_EVENT_NAME=merge_group), two positional args
# must each be a full 40-character lowercase hex SHA-1 after trim and lower-case.
# Elsewhere, any ref accepted by git rev-parse is allowed.

set -e

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=lib/ci-input-validate.sh
. "${REPO_ROOT}/scripts/lib/ci-input-validate.sh"
# shellcheck source=lib/commit-range.sh
. "${REPO_ROOT}/scripts/lib/commit-range.sh"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "Error: Not a git repository." >&2
    exit 1
fi

# Parse optional --presence-only flag
PRESENCE_ONLY=0
if [[ "${1:-}" == "--presence-only" ]]; then
    PRESENCE_ONLY=1
    shift
fi

if ! vlz_resolve_commit_range "$@"; then
    exit 1
fi
if [[ "$PRESENCE_ONLY" -eq 1 ]]; then
    COMMITS="$(vlz_commit_range_list)"
else
    COMMITS="$(vlz_commit_range_list --first-parent)"
fi

# True when the commit's header block (before the first blank line) has a
# gpgsig (SHA-1) or gpgsig-sha256 line holding an armored signature. The
# leading newline anchors the match to the start of a header line, so
# author names, continuation lines (embedded mergetag), and the message
# body cannot match.
has_signature_header() {
    local raw header nl=$'\n'
    raw="$(git cat-file commit "$1")"
    header="${nl}${raw%%"${nl}${nl}"*}"
    [[ "$header" == *"${nl}gpgsig -----BEGIN "* ]] \
        || [[ "$header" == *"${nl}gpgsig-sha256 -----BEGIN "* ]]
}

sig_diagnostic() {
    local sha="$1"
    local status="$2"
    local short
    short="$(git log -1 --oneline "$sha")"

    case "$status" in
        N)
            echo "Commit $sha has no signature." >&2
            ;;
        B)
            echo "Commit $sha has a BAD signature." \
                "Re-sign with a valid key." >&2
            ;;
        E)
            echo "Commit $sha signature cannot be verified" \
                "(signing key not in your keyring)." \
                "Import the key or re-sign." >&2
            ;;
        X)
            echo "Commit $sha signature is good but" \
                "EXPIRED." >&2
            ;;
        Y)
            echo "Commit $sha signature was made with" \
                "an EXPIRED key." >&2
            ;;
        R)
            echo "Commit $sha signature was made with" \
                "a REVOKED key." >&2
            ;;
        *)
            echo "Commit $sha has unexpected signature" \
                "status '$status'." >&2
            ;;
    esac
    echo "  $short" >&2
}

FAILED=0
while read -r sha; do
    if [[ -z "$sha" ]]; then
        continue
    fi
    if [[ "$PRESENCE_ONLY" -eq 1 ]]; then
        if ! has_signature_header "$sha"; then
            sig_diagnostic "$sha" N
            FAILED=1
        fi
    else
        status="$(git log -1 --format='%G?' "$sha")"
        if [[ "$status" != "G" ]] && [[ "$status" != "U" ]]; then
            sig_diagnostic "$sha" "$status"
            FAILED=1
        fi
    fi
done <<< "$COMMITS"

if [[ "$FAILED" -eq 1 ]]; then
    echo "" >&2
    echo "All commits must be cryptographically signed" \
        "(GPG or SSH)." >&2
    echo "See CONTRIBUTING.md 'Commit signing setup'." >&2
    if [[ "$PRESENCE_ONLY" -eq 1 ]]; then
        echo "Reproduce locally: ./scripts/check-signatures.sh --presence-only" \
            "origin/${GITHUB_BASE_REF:-$VLZ_DEFAULT_BASE_BRANCH} HEAD" >&2
        echo "To re-sign older commits, see docs/FAQ.md" \
            "(\"fails with 'no signature'\")." >&2
    else
        echo "Run: make check-signatures" >&2
    fi
    exit 1
fi

if [[ "$PRESENCE_ONLY" -eq 1 ]]; then
    echo "Signature presence check passed."
else
    echo "Signature check passed (strict)."
fi
