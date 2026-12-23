# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""step-summary.sh appends the vlz markdown report to the job summary."""

import os
import subprocess
from pathlib import Path

from tests.scripts.repo_root import repo_root

_SCRIPT = (
    repo_root() / ".github" / "actions" / "vlz-scan" / "step-summary.sh"
)


def _run(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    merged.update(env)
    return subprocess.run(
        ["bash", str(_SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        env=merged,
    )


def test_appends_markdown_when_report_is_present(tmp_path: Path) -> None:
    report = tmp_path / "vlz.md"
    summary = tmp_path / "summary.md"
    report.write_text("# Vulnerability report\n", encoding="utf-8")
    summary.write_text("existing\n", encoding="utf-8")
    result = _run(
        {
            "MARKDOWN_PATH": str(report),
            "GITHUB_STEP_SUMMARY": str(summary),
        }
    )
    assert result.returncode == 0, result.stderr
    assert summary.read_text(encoding="utf-8") == (
        "existing\n# Vulnerability report\n"
    )


def test_missing_report_leaves_summary_unchanged(tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    summary.write_text("existing\n", encoding="utf-8")
    result = _run(
        {
            "MARKDOWN_PATH": str(tmp_path / "missing.md"),
            "GITHUB_STEP_SUMMARY": str(summary),
        }
    )
    assert result.returncode == 0, result.stderr
    assert summary.read_text(encoding="utf-8") == "existing\n"


def test_unset_summary_path_is_a_no_op(tmp_path: Path) -> None:
    report = tmp_path / "vlz.md"
    report.write_text("# Vulnerability report\n", encoding="utf-8")
    env = {"MARKDOWN_PATH": str(report)}
    # Drop a summary path inherited from the test runner, if any.
    merged = os.environ.copy()
    merged.update(env)
    merged.pop("GITHUB_STEP_SUMMARY", None)
    result = subprocess.run(
        ["bash", str(_SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        env=merged,
    )
    assert result.returncode == 0, result.stderr
