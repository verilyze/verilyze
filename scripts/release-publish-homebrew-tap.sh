#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Publish a released Homebrew formula to Formula/vlz.rb in the tap repository.
# The formula is verified against SHA256SUMS and its Sigstore bundle before
# it is written. GitHub GraphQL createCommitOnBranch writes a signed commit.
# Prereleases are skipped. A tap formula newer than the release is refused.
# Skips without failing when HOMEBREW_TAP_TOKEN is unset.
# Usage: release-publish-homebrew-tap.sh <formula-path>
#
# The formula directory must also hold SHA256SUMS, SHA256SUMS.sigstore.json,
# and <formula>.sigstore.json from the same published release.
#
# Environment:
#   HOMEBREW_TAP_TOKEN        token allowed to write to the tap
#   EXPECTED_BUILDER_REGEX    Cosign certificate identity regexp
#                             (default: this repository's release.yml at the tag)
#   VLZ_HOMEBREW_TAP_REPO     tap repository (default: verilyze/homebrew-tap)

set -euo pipefail

readonly DEFAULT_TAP_REPO="verilyze/homebrew-tap"
readonly TAP_FORMULA_RELPATH="Formula/vlz.rb"
readonly TAP_BRANCH="main"
readonly RELEASE_REPO="verilyze/verilyze"
readonly OIDC_ISSUER="https://token.actions.githubusercontent.com"
readonly SHA256SUMS_NAME="SHA256SUMS"
readonly SIGSTORE_SUFFIX=".sigstore.json"
# GraphQL variables stay literal; ShellCheck SC2016 is expected here.
# shellcheck disable=SC2016
readonly CREATE_COMMIT_MUTATION='mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid signature { isValid } } } }'

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <formula-path>" >&2
  exit 2
fi

if [[ -z "${HOMEBREW_TAP_TOKEN:-}" ]]; then
  echo "warning: HOMEBREW_TAP_TOKEN is not set; skipping Homebrew tap update" >&2
  exit 0
fi

formula="$1"
if [[ ! -s "${formula}" ]]; then
  echo "error: formula does not exist or is empty: ${formula}" >&2
  exit 1
fi
formula="$(cd "$(dirname "${formula}")" && pwd)/$(basename "${formula}")"
release_dir="$(dirname "${formula}")"
formula_name="$(basename "${formula}")"

# Homebrew scans the version from the release URL, so the formula has no
# explicit version stanza.
formula_version() {
  sed -n 's#.*/releases/download/v\([^/]*\)/vlz-[^/]*".*#\1#p' "$1" | head -n 1
}

version="$(formula_version "${formula}")"
if [[ -z "${version}" ]]; then
  echo "error: formula has no version: ${formula}" >&2
  exit 1
fi
if [[ "${version}" == *-* ]]; then
  echo "Prerelease ${version}; skipping Homebrew tap update" >&2
  exit 0
fi

sums="${release_dir}/${SHA256SUMS_NAME}"
for sidecar in "${sums}" "${sums}${SIGSTORE_SUFFIX}" "${formula}${SIGSTORE_SUFFIX}"; do
  if [[ ! -s "${sidecar}" ]]; then
    echo "error: missing or empty ${sidecar}; cannot verify ${formula_name}" >&2
    exit 1
  fi
done

expected_digest="$(
  awk -v name="${formula_name}" '
    { file = $2; sub(/^\*/, "", file); if (file == name) { print tolower($1); exit } }
  ' "${sums}"
)"
if [[ -z "${expected_digest}" ]]; then
  echo "error: ${SHA256SUMS_NAME} has no entry for ${formula_name}" >&2
  exit 1
fi
actual_digest="$(sha256sum "${formula}" | awk '{print $1}')"
if [[ "${actual_digest}" != "${expected_digest}" ]]; then
  echo "error: ${formula_name} does not match ${SHA256SUMS_NAME}" >&2
  exit 1
fi

escaped_version="${version//./\\.}"
identity="${EXPECTED_BUILDER_REGEX:-^https://github\\.com/${RELEASE_REPO//./\\.}/\\.github/workflows/release\\.yml@refs/tags/v${escaped_version}\$}"
for signed in "${sums}" "${formula}"; do
  if ! cosign verify-blob \
    --bundle "${signed}${SIGSTORE_SUFFIX}" \
    --certificate-identity-regexp "${identity}" \
    --certificate-oidc-issuer "${OIDC_ISSUER}" \
    "${signed}" >/dev/null; then
    echo "error: Sigstore verification failed for $(basename "${signed}")" >&2
    exit 1
  fi
done

tap_repo="${VLZ_HOMEBREW_TAP_REPO:-${DEFAULT_TAP_REPO}}"
export GH_TOKEN="${HOMEBREW_TAP_TOKEN}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

if ! gh api "repos/${tap_repo}/branches/${TAP_BRANCH}" > "${work}/branch.json" 2> "${work}/gh.err"; then
  cat "${work}/gh.err" >&2
  echo "error: ${tap_repo} has no ${TAP_BRANCH} branch; seed the tap from packaging/homebrew/tap/ before publishing" >&2
  exit 1
fi
head_oid="$(jq -r '.commit.sha // empty' "${work}/branch.json")"
if [[ -z "${head_oid}" ]]; then
  echo "error: ${tap_repo} ${TAP_BRANCH} has no commit SHA" >&2
  exit 1
fi

contents_path="repos/${tap_repo}/contents/${TAP_FORMULA_RELPATH}"
if gh api "${contents_path}?ref=${TAP_BRANCH}" > "${work}/existing.json" 2> "${work}/gh.err"; then
  jq -r '.content' "${work}/existing.json" | base64 --decode > "${work}/existing.rb"
  if cmp -s "${work}/existing.rb" "${formula}"; then
    echo "Homebrew tap formula unchanged" >&2
    exit 0
  fi
  current="$(formula_version "${work}/existing.rb")"
  if [[ -n "${current}" ]]; then
    newest="$(printf '%s\n%s\n' "${current}" "${version}" | sort -V | tail -n 1)"
    if [[ "${newest}" == "${current}" && "${current}" != "${version}" ]]; then
      echo "error: tap formula ${current} is newer than ${version}; refusing to downgrade ${tap_repo}" >&2
      exit 1
    fi
  fi
elif ! grep -q "404" "${work}/gh.err"; then
  cat "${work}/gh.err" >&2
  echo "error: cannot read ${TAP_FORMULA_RELPATH} from ${tap_repo}" >&2
  exit 1
fi

base64 < "${formula}" | tr -d '\n' > "${work}/content.b64"
jq -n \
  --arg query "${CREATE_COMMIT_MUTATION}" \
  --arg repo "${tap_repo}" \
  --arg branch "${TAP_BRANCH}" \
  --arg message "vlz ${version}" \
  --arg path "${TAP_FORMULA_RELPATH}" \
  --rawfile content "${work}/content.b64" \
  --arg oid "${head_oid}" \
  '{
    query: $query,
    variables: {
      input: {
        branch: {
          repositoryNameWithOwner: $repo,
          branchName: $branch
        },
        message: {headline: $message},
        fileChanges: {
          additions: [
            {path: $path, contents: ($content | rtrimstr("\n"))}
          ]
        },
        expectedHeadOid: $oid
      }
    }
  }' > "${work}/request.json"

if ! gh api graphql --input "${work}/request.json" > "${work}/response.json"; then
  echo "error: cannot write ${TAP_FORMULA_RELPATH} to ${tap_repo}" >&2
  exit 1
fi
if [[ "$(jq -r '(.errors | length) // 0' "${work}/response.json")" != "0" ]]; then
  echo "error: cannot write ${TAP_FORMULA_RELPATH} to ${tap_repo}" >&2
  exit 1
fi
if [[ "$(jq -r '.data.createCommitOnBranch.commit.signature.isValid // false' "${work}/response.json")" != "true" ]]; then
  echo "error: ${tap_repo} commit for ${TAP_FORMULA_RELPATH} is not signed" >&2
  exit 1
fi
echo "Published Homebrew tap formula ${version}" >&2
