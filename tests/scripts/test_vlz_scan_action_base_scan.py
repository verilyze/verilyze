# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""base-scan.sh for the vlz-scan composite action baseline-ref mode (FR-050).

Each test builds a scratch origin with a base and a head commit, clones it
the way ``actions/checkout`` would (full or shallow), and runs the script
with a fake ``vlz`` that records its arguments and writes the JSON report.
"""

import os
import subprocess
from pathlib import Path

import pytest

from tests.scripts.repo_root import repo_root

_SCRIPT = repo_root() / ".github" / "actions" / "vlz-scan" / "base-scan.sh"
_FETCH_GUIDANCE = "fetch-depth: 0"
_EXIT_USAGE = 2
_EXIT_FAILURE = 1
_FAKE_VLZ = """#!/usr/bin/env bash
printf '%s\\n' "$@" > "${FAKE_VLZ_ARGS}"
cat "$2/requirements.txt" > "${FAKE_VLZ_ARGS}.tree" 2>/dev/null || true
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--output" ]]; then out="$2"; shift; fi
  shift
done
if [[ "${FAKE_VLZ_NO_REPORT:-0}" != "1" ]]; then
  printf '{"findings": []}\\n' > "${out}"
fi
exit "${FAKE_VLZ_EXIT:-0}"
"""


def _git_env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GIT_", "GITHUB_"))
    }
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = "Dev"
    env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = "dev@example.invalid"
    return env


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args],
        cwd=cwd,
        env=_git_env(),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


class _Scratch:
    """Origin with base and head commits plus a fake vlz binary."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.origin = tmp_path / "origin.git"
        _git(tmp_path, "init", "-q", "--bare", "-b", "main", str(self.origin))
        _git(self.origin, "config", "uploadpack.allowReachableSHA1InWant", "true")
        seed = tmp_path / "seed"
        seed.mkdir()
        _git(seed, "init", "-q", "-b", "main")
        (seed / "requirements.txt").write_text("pkg==1.0\n", encoding="utf-8")
        _git(seed, "add", ".")
        _git(seed, "commit", "-q", "-m", "base")
        self.base_sha = _git(seed, "rev-parse", "HEAD")
        (seed / "requirements.txt").write_text("pkg==2.0\n", encoding="utf-8")
        _git(seed, "commit", "-q", "-am", "head")
        _git(seed, "push", "-q", str(self.origin), "main")
        self.seed = seed

        self.vlz = tmp_path / "fake-vlz"
        self.vlz.write_text(_FAKE_VLZ, encoding="utf-8")
        self.vlz.chmod(0o755)
        self.args_file = tmp_path / "vlz-args.txt"
        self.runner_temp = tmp_path / "runner-temp"
        self.runner_temp.mkdir()
        self.report = self.runner_temp / "vlz-baseline.json"
        self.github_output = tmp_path / "github-output"

    def clone(self, name: str, *, shallow: bool) -> Path:
        dest = self.tmp / name
        args = ["clone", "-q"]
        if shallow:
            args.append("--depth=1")
        _git(self.tmp, *args, f"file://{self.origin}", str(dest))
        return dest

    def run(
        self,
        checkout: Path,
        *,
        base_sha: str | None = None,
        vlz_exit: int = 0,
        write_report: bool = True,
        scan_path: str = ".",
    ) -> subprocess.CompletedProcess[str]:
        env = _git_env()
        env.update(
            {
                "GITHUB_OUTPUT": str(self.github_output),
                "BASE_SHA": base_sha if base_sha is not None else self.base_sha,
                "VLZ_BIN": str(self.vlz),
                "SCAN_PATH": scan_path,
                "PROJECT_ID": "owner/repo",
                "VLZ_REACHABILITY_MODE": "best-available",
                "RUNNER_TEMP": str(self.runner_temp),
                "FAKE_VLZ_ARGS": str(self.args_file),
                "FAKE_VLZ_EXIT": str(vlz_exit),
                "FAKE_VLZ_NO_REPORT": "0" if write_report else "1",
            }
        )
        return subprocess.run(
            ["bash", str(_SCRIPT)],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def vlz_args(self) -> list[str]:
        return self.args_file.read_text(encoding="utf-8").splitlines()

    def scanned_tree(self) -> str:
        tree = self.args_file.with_name(self.args_file.name + ".tree")
        return tree.read_text(encoding="utf-8")


@pytest.fixture(name="scratch")
def _scratch(tmp_path: Path) -> _Scratch:
    return _Scratch(tmp_path)


def _is_shallow(checkout: Path) -> bool:
    return _git(checkout, "rev-parse", "--is-shallow-repository") == "true"


@pytest.mark.parametrize(
    "bad_sha",
    ["main", "ABCDEF" + "0" * 34, "a" * 39, "a" * 40 + "\nmain", ""],
)
def test_rejects_invalid_sha(scratch: _Scratch, bad_sha: str) -> None:
    checkout = scratch.clone("full", shallow=False)
    result = scratch.run(checkout, base_sha=bad_sha)
    assert result.returncode == _EXIT_USAGE, result.stderr
    assert not scratch.args_file.exists()


def test_local_commit_needs_no_fetch(scratch: _Scratch) -> None:
    checkout = scratch.clone("full", shallow=False)
    _git(checkout, "remote", "set-url", "origin", str(scratch.tmp / "gone.git"))
    result = scratch.run(checkout)
    assert result.returncode == 0, result.stderr
    assert scratch.report.is_file()


def test_scans_base_tree_with_json_output(scratch: _Scratch) -> None:
    checkout = scratch.clone("full", shallow=False)
    result = scratch.run(checkout)
    assert result.returncode == 0, result.stderr
    args = scratch.vlz_args()
    assert args[0] == "scan"
    assert scratch.scanned_tree() == "pkg==1.0\n"
    assert args[args.index("--format") + 1] == "json"
    assert args[args.index("--output") + 1] == str(scratch.report)
    assert args[args.index("--project-id") + 1] == "owner/repo"
    assert "--baseline" not in args


def test_shallow_clone_fetches_base_at_depth_one(scratch: _Scratch) -> None:
    checkout = scratch.clone("shallow", shallow=True)
    with pytest.raises(subprocess.CalledProcessError):
        _git(checkout, "cat-file", "-e", f"{scratch.base_sha}^{{commit}}")
    result = scratch.run(checkout)
    assert result.returncode == 0, result.stderr
    assert scratch.report.is_file()
    assert _is_shallow(checkout)


def test_full_clone_stays_unshallow_after_fetch(scratch: _Scratch) -> None:
    checkout = scratch.clone("full", shallow=False)
    _git(scratch.seed, "checkout", "-q", "-b", "later")
    (scratch.seed / "extra.txt").write_text("x\n", encoding="utf-8")
    _git(scratch.seed, "add", ".")
    _git(scratch.seed, "commit", "-q", "-m", "later")
    later_sha = _git(scratch.seed, "rev-parse", "HEAD")
    _git(scratch.seed, "push", "-q", str(scratch.origin), "later")

    result = scratch.run(checkout, base_sha=later_sha)
    assert result.returncode == 0, result.stderr
    assert not _is_shallow(checkout)


def test_fetch_failure_prints_guidance(scratch: _Scratch) -> None:
    checkout = scratch.clone("shallow", shallow=True)
    _git(checkout, "remote", "set-url", "origin", str(scratch.tmp / "gone.git"))
    result = scratch.run(checkout)
    assert result.returncode == _EXIT_FAILURE
    assert _FETCH_GUIDANCE in result.stderr
    assert not scratch.args_file.exists()


@pytest.mark.parametrize("vlz_exit", [0, 86, 99, 4, 5, 6])
def test_base_exit_code_is_ignored_when_report_exists(
    scratch: _Scratch, vlz_exit: int
) -> None:
    checkout = scratch.clone("full", shallow=False)
    result = scratch.run(checkout, vlz_exit=vlz_exit)
    assert result.returncode == 0, result.stderr
    assert scratch.report.is_file()


def test_publishes_report_path_output(scratch: _Scratch) -> None:
    checkout = scratch.clone("full", shallow=False)
    result = scratch.run(checkout)
    assert result.returncode == 0, result.stderr
    outputs = scratch.github_output.read_text(encoding="utf-8").splitlines()
    assert f"baseline_path={scratch.report}" in outputs


def test_missing_report_fails(scratch: _Scratch) -> None:
    checkout = scratch.clone("full", shallow=False)
    result = scratch.run(checkout, vlz_exit=2, write_report=False)
    assert result.returncode == _EXIT_FAILURE
    assert "report" in result.stderr
    assert not scratch.github_output.exists()


def test_stale_report_is_not_reused(scratch: _Scratch) -> None:
    checkout = scratch.clone("full", shallow=False)
    scratch.report.write_text("{}\n", encoding="utf-8")
    result = scratch.run(checkout, vlz_exit=2, write_report=False)
    assert result.returncode == _EXIT_FAILURE


def test_scan_path_missing_at_base_scans_empty_tree(scratch: _Scratch) -> None:
    checkout = scratch.clone("full", shallow=False)
    result = scratch.run(checkout, scan_path="services/new")
    assert result.returncode == 0, result.stderr
    scanned = Path(scratch.vlz_args()[1])
    assert scanned.is_dir()
    assert not any(scanned.iterdir())
    assert scratch.report.is_file()


def test_worktree_is_removed_after_scan(scratch: _Scratch) -> None:
    checkout = scratch.clone("full", shallow=False)
    result = scratch.run(checkout)
    assert result.returncode == 0, result.stderr
    worktrees = _git(checkout, "worktree", "list", "--porcelain")
    assert worktrees.count("worktree ") == 1
