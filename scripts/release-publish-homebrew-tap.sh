#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Publish a released Homebrew formula to Formula/vlz.rb in the tap repository.
# Skips without failing when HOMEBREW_TAP_TOKEN is unset.
# Usage: release-publish-homebrew-tap.sh <formula-path>
#
# Environment:
#   HOMEBREW_TAP_TOKEN        token allowed to push to the tap
#   VLZ_HOMEBREW_TAP_REMOTE   tap git remote (default: GitHub tap repository)

set -euo pipefail

readonly DEFAULT_TAP_REMOTE="https://github.com/verilyze/homebrew-tap.git"
readonly TAP_FORMULA_RELPATH="Formula/vlz.rb"
readonly TAP_BRANCH="main"
readonly TAP_COMMITTER_NAME="verilyze-release"
readonly TAP_COMMITTER_EMAIL="verilyze-release@users.noreply.github.com"

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <formula-path>" >&2
  exit 2
fi

formula="$1"
if [[ ! -s "${formula}" ]]; then
  echo "error: formula does not exist or is empty: ${formula}" >&2
  exit 1
fi
formula="$(cd "$(dirname "${formula}")" && pwd)/$(basename "${formula}")"

if [[ -z "${HOMEBREW_TAP_TOKEN:-}" ]]; then
  echo "warning: HOMEBREW_TAP_TOKEN is not set; skipping Homebrew tap update" >&2
  exit 0
fi

remote="${VLZ_HOMEBREW_TAP_REMOTE:-${DEFAULT_TAP_REMOTE}}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

askpass="${work}/askpass"
cat > "${askpass}" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  Username*) printf 'x-access-token\n' ;;
  *) printf '%s\n' "${HOMEBREW_TAP_TOKEN}" ;;
esac
EOF
chmod 700 "${askpass}"
export GIT_ASKPASS="${askpass}"
export GIT_TERMINAL_PROMPT=0

tap="${work}/tap"
git clone --quiet --branch "${TAP_BRANCH}" "${remote}" "${tap}"
mkdir -p "${tap}/$(dirname "${TAP_FORMULA_RELPATH}")"
cp "${formula}" "${tap}/${TAP_FORMULA_RELPATH}"

git -C "${tap}" add "${TAP_FORMULA_RELPATH}"
if git -C "${tap}" diff --cached --quiet; then
  echo "Homebrew tap formula unchanged" >&2
  exit 0
fi

version="$(awk -F'"' '/^  version "/ {print $2; exit}' "${formula}")"
git -C "${tap}" \
  -c user.name="${TAP_COMMITTER_NAME}" \
  -c user.email="${TAP_COMMITTER_EMAIL}" \
  -c commit.gpgsign=false \
  commit --quiet -m "vlz ${version:-release}"
git -C "${tap}" push --quiet origin "HEAD:${TAP_BRANCH}"
echo "Published Homebrew tap formula ${version:-release}" >&2
