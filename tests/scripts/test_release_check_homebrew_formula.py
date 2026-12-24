# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for checking a rendered Homebrew formula against local archives."""

import os
import subprocess
from pathlib import Path

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_SCRIPT = _ROOT / "scripts" / "release-check-homebrew-formula.sh"
_DOWNLOADS = "https://github.com/verilyze/verilyze/releases/download/v1.2.3"
_ARCHIVES = (
    "vlz-1.2.3-macos-aarch64.tar.gz",
    "vlz-1.2.3-linux-x86_64-musl.tar.gz",
    "vlz-1.2.3-linux-aarch64-musl.tar.gz",
)

_FAKE_BREW = r"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${FAKE_BREW_LOG}"
case "$1" in
  shellenv)
    printf 'export PATH="%s:$PATH"\n' "$(cd "$(dirname "$0")" && pwd)"
    ;;
  --repository)
    printf '%s\n' "${FAKE_TAP_ROOT}/$2"
    ;;
  install)
    if [[ -n "${FAKE_BREW_FAIL:-}" ]]; then
      exit 1
    fi
    tap_dir="${FAKE_TAP_ROOT}/verilyze/tap"
    cp "${tap_dir}/Formula/vlz.rb" "${FAKE_BREW_FORMULA_COPY}"
    while IFS= read -r line; do
      if [[ "${line}" =~ url\ \"file://([^\"]+)\" ]]; then
        if [[ ! -s "${BASH_REMATCH[1]}" ]]; then
          echo "missing rewritten archive ${BASH_REMATCH[1]}" >&2
          exit 1
        fi
      fi
    done < "${tap_dir}/Formula/vlz.rb"
    ;;
esac
"""


def _setup(tmp_path: Path, archives: tuple[str, ...] = _ARCHIVES) -> tuple[Path, Path, dict[str, str]]:
    archive_dir = tmp_path / "archives"
    archive_dir.mkdir()
    lines = ["class Vlz < Formula", '  version "1.2.3"']
    for name in _ARCHIVES:
        lines.append(f'  url "{_DOWNLOADS}/{name}"')
        if name in archives:
            (archive_dir / name).write_bytes(b"archive")
    lines.append("end")
    formula = tmp_path / "vlz.rb"
    formula.write_text("\n".join(lines) + "\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    brew = bin_dir / "brew"
    brew.write_text(_FAKE_BREW, encoding="utf-8")
    brew.chmod(0o755)
    tap_root = tmp_path / "taps"
    tap_root.mkdir()
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["FAKE_BREW_LOG"] = str(tmp_path / "brew.log")
    env["FAKE_TAP_ROOT"] = str(tap_root)
    env["FAKE_BREW_FORMULA_COPY"] = str(tmp_path / "checked.rb")
    return formula, archive_dir, env


def _run(formula: Path, archive_dir: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(_SCRIPT), "--formula", str(formula), "--archive-dir", str(archive_dir)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def test_checks_formula_against_local_archives(tmp_path: Path) -> None:
    formula, archive_dir, env = _setup(tmp_path)
    proc = _run(formula, archive_dir, env)
    assert proc.returncode == 0, proc.stderr
    checked = Path(env["FAKE_BREW_FORMULA_COPY"]).read_text(encoding="utf-8")
    assert _DOWNLOADS not in checked
    rewritten_urls = [
        line.split('url "', 1)[1].rstrip('"')
        for line in checked.splitlines()
        if 'url "file://' in line
    ]
    assert len(rewritten_urls) == len(_ARCHIVES)
    for name, url in zip(_ARCHIVES, rewritten_urls, strict=True):
        local_name = Path(url.removeprefix("file://")).name
        # Homebrew Version.detect reads a trailing arch token such as
        # aarch64 as version 64 once the GitHub download path is gone.
        stem = local_name.removesuffix(".tar.gz")
        assert not stem[-1].isdigit()
        assert name.removesuffix(".tar.gz") in stem
    log = Path(env["FAKE_BREW_LOG"]).read_text(encoding="utf-8")
    assert "style verilyze/tap/vlz" in log
    assert "audit --strict verilyze/tap/vlz" in log
    assert "install verilyze/tap/vlz" in log
    assert "test verilyze/tap/vlz" in log
    # The source formula is left unchanged.
    assert _DOWNLOADS in formula.read_text(encoding="utf-8")


def test_missing_archive_fails(tmp_path: Path) -> None:
    formula, archive_dir, env = _setup(tmp_path, _ARCHIVES[:1])
    proc = _run(formula, archive_dir, env)
    assert proc.returncode != 0
    assert "missing archive" in proc.stderr


def test_brew_failure_fails(tmp_path: Path) -> None:
    formula, archive_dir, env = _setup(tmp_path)
    env["FAKE_BREW_FAIL"] = "1"
    proc = _run(formula, archive_dir, env)
    assert proc.returncode != 0


def test_uses_linuxbrew_when_brew_is_off_path(tmp_path: Path) -> None:
    formula, archive_dir, env = _setup(tmp_path)
    prefix = tmp_path / "linuxbrew"
    brew_bin = prefix / "bin"
    brew_bin.mkdir(parents=True)
    (tmp_path / "bin" / "brew").rename(brew_bin / "brew")
    env["PATH"] = "/usr/bin:/bin"
    env["VLZ_LINUXBREW_PREFIX"] = str(prefix)
    proc = _run(formula, archive_dir, env)
    assert proc.returncode == 0, proc.stderr
    log = Path(env["FAKE_BREW_LOG"]).read_text(encoding="utf-8")
    assert "test verilyze/tap/vlz" in log
