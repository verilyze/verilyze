#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

# Export CI cargo tool pins from .github/ci-tool-versions.env into GITHUB_ENV.
# Run after checkout and before taiki-e/install-action steps.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/ci-tool-versions.sh
source "${SCRIPT_DIR}/lib/ci-tool-versions.sh"

vlz_write_ci_tool_versions_github_env
