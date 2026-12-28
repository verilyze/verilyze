# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Behavioral tests: CI cargo tool pins load from one env file."""

import os
import stat
import subprocess
from pathlib import Path

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_LIB = _ROOT / "scripts" / "lib" / "ci-tool-versions.sh"
_LOADER = _ROOT / "scripts" / "ci-load-tool-versions.sh"
_PIN_FILE = _ROOT / ".github" / "ci-tool-versions.env"
_REQUIRED_KEYS = (
    "CARGO_LLVM_COV_VERSION",
    "CARGO_DENY_VERSION",
    "CARGO_ABOUT_VERSION",
    "CARGO_AFL_VERSION",
    "AFL_PLUSPLUS_TAG",
)


def _run_lib(
    command: str,
    *,
    pin_file: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if pin_file is not None:
        env["VLZ_CI_TOOL_VERSIONS"] = str(pin_file)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [
            "bash",
            "-c",
            "set -euo pipefail; "
            f'source "{_LIB}"; '
            f"{command}",
        ],
        cwd=_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _write_pin_file(path: Path, values: dict[str, str]) -> None:
    lines = [f"{key}={value}" for key, value in values.items()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _valid_pins() -> dict[str, str]:
    return {
        "CARGO_LLVM_COV_VERSION": "0.9.0",
        "CARGO_DENY_VERSION": "0.22.0",
        "CARGO_ABOUT_VERSION": "0.9.0",
        "CARGO_AFL_VERSION": "0.19.2",
        "AFL_PLUSPLUS_TAG": "v5.03c",
    }


def _pin_file_values() -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in _PIN_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        assert sep == "=", f"pin file line must be KEY=VALUE: {raw}"
        values[key] = value
    return values


def test_repo_pin_file_exposes_required_keys() -> None:
    assert _PIN_FILE.is_file()
    expected = _pin_file_values()
    result = _run_lib(
        "for key in "
        + " ".join(_REQUIRED_KEYS)
        + '; do vlz_ci_tool_version "$key"; done'
    )
    assert result.returncode == 0, result.stderr
    values = result.stdout.strip().splitlines()
    assert values == [expected[key] for key in _REQUIRED_KEYS]


def test_loader_reads_supplied_pin_file(tmp_path: Path) -> None:
    pin_file = tmp_path / "pins.env"
    pins = _valid_pins()
    pins["CARGO_AFL_VERSION"] = "1.2.3"
    pins["AFL_PLUSPLUS_TAG"] = "v9.01a"
    _write_pin_file(pin_file, pins)
    result = _run_lib(
        "vlz_ci_tool_version CARGO_AFL_VERSION; "
        "vlz_ci_tool_version AFL_PLUSPLUS_TAG",
        pin_file=pin_file,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["1.2.3", "v9.01a"]


def test_loader_fails_when_pin_file_is_missing(tmp_path: Path) -> None:
    result = _run_lib(
        "vlz_ci_tool_version CARGO_AFL_VERSION",
        pin_file=tmp_path / "missing.env",
    )
    assert result.returncode != 0
    assert "pin file missing" in result.stderr


def test_loader_fails_when_required_key_is_missing(tmp_path: Path) -> None:
    pin_file = tmp_path / "pins.env"
    pins = _valid_pins()
    del pins["CARGO_AFL_VERSION"]
    _write_pin_file(pin_file, pins)
    result = _run_lib(
        "vlz_ci_tool_version CARGO_AFL_VERSION",
        pin_file=pin_file,
    )
    assert result.returncode != 0
    assert "CARGO_AFL_VERSION" in result.stderr


def test_loader_rejects_invalid_crate_version(tmp_path: Path) -> None:
    pin_file = tmp_path / "pins.env"
    pins = _valid_pins()
    pins["CARGO_DENY_VERSION"] = "latest"
    _write_pin_file(pin_file, pins)
    result = _run_lib(
        "vlz_ci_tool_version CARGO_DENY_VERSION",
        pin_file=pin_file,
    )
    assert result.returncode != 0
    assert "CARGO_DENY_VERSION" in result.stderr


def test_loader_rejects_invalid_afl_tag(tmp_path: Path) -> None:
    pin_file = tmp_path / "pins.env"
    pins = _valid_pins()
    pins["AFL_PLUSPLUS_TAG"] = "stable"
    _write_pin_file(pin_file, pins)
    result = _run_lib(
        "vlz_ci_tool_version AFL_PLUSPLUS_TAG",
        pin_file=pin_file,
    )
    assert result.returncode != 0
    assert "AFL_PLUSPLUS_TAG" in result.stderr


def test_github_env_loader_exports_all_pins(tmp_path: Path) -> None:
    github_env = tmp_path / "github.env"
    github_env.write_text("", encoding="utf-8")
    result = subprocess.run(
        ["bash", str(_LOADER)],
        cwd=_ROOT,
        env={**os.environ, "GITHUB_ENV": str(github_env)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    exported = github_env.read_text(encoding="utf-8")
    pins = _run_lib(
        "for key in "
        + " ".join(_REQUIRED_KEYS)
        + '; do printf "%s=%s\\n" "$key" "$(vlz_ci_tool_version "$key")"; done'
    )
    assert pins.returncode == 0, pins.stderr
    for line in pins.stdout.splitlines():
        assert line in exported


def test_github_env_loader_requires_github_env() -> None:
    env = dict(os.environ)
    env.pop("GITHUB_ENV", None)
    result = subprocess.run(
        ["bash", str(_LOADER)],
        cwd=_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "GITHUB_ENV" in result.stderr


def test_loader_script_is_executable() -> None:
    mode = _LOADER.stat().st_mode
    assert mode & stat.S_IXUSR
