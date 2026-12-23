# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for publishing the Homebrew formula to the tap repository."""

import os
import subprocess
from pathlib import Path

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_SCRIPT = _ROOT / "scripts" / "release-publish-homebrew-tap.sh"
_FORMULA = "class Vlz < Formula\nend\n"


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout


def _tap_remote(tmp_path: Path) -> Path:
    seed = tmp_path / "seed"
    seed.mkdir()
    _git(seed, "init", "-b", "main")
    _git(seed, "config", "user.email", "tap@example.invalid")
    _git(seed, "config", "user.name", "tap")
    (seed / "README.md").write_text("tap\n", encoding="utf-8")
    _git(seed, "add", "README.md")
    _git(seed, "-c", "commit.gpgsign=false", "commit", "-m", "seed")
    remote = tmp_path / "tap.git"
    _git(tmp_path, "clone", "--bare", str(seed), str(remote))
    return remote


def _env(**overrides: str) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("HOMEBREW_TAP_TOKEN", None)
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env.update(overrides)
    return env


def test_skips_when_token_absent(tmp_path: Path) -> None:
    remote = _tap_remote(tmp_path)
    formula = tmp_path / "vlz.rb"
    formula.write_text(_FORMULA, encoding="utf-8")
    proc = subprocess.run(
        [str(_SCRIPT), str(formula)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=_env(VLZ_HOMEBREW_TAP_REMOTE=str(remote)),
    )
    assert proc.returncode == 0, proc.stderr
    assert "HOMEBREW_TAP_TOKEN" in proc.stderr
    assert _git(remote, "ls-tree", "--name-only", "main") == "README.md\n"


def test_publishes_formula_to_tap(tmp_path: Path) -> None:
    remote = _tap_remote(tmp_path)
    formula = tmp_path / "vlz.rb"
    formula.write_text(_FORMULA, encoding="utf-8")
    env = _env(VLZ_HOMEBREW_TAP_REMOTE=str(remote), HOMEBREW_TAP_TOKEN="token")
    proc = subprocess.run(
        [str(_SCRIPT), str(formula)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    assert _git(remote, "show", "main:Formula/vlz.rb") == _FORMULA

    again = subprocess.run(
        [str(_SCRIPT), str(formula)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert again.returncode == 0, again.stderr
    assert "unchanged" in again.stderr


def test_missing_formula_fails(tmp_path: Path) -> None:
    remote = _tap_remote(tmp_path)
    proc = subprocess.run(
        [str(_SCRIPT), str(tmp_path / "missing.rb")],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=_env(
            VLZ_HOMEBREW_TAP_REMOTE=str(remote), HOMEBREW_TAP_TOKEN="token"
        ),
    )
    assert proc.returncode != 0
