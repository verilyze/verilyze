# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Behavioral tests: cargo-afl bootstrap follows the shared pin file."""

import os
import stat
import subprocess
from pathlib import Path

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_ENSURE_LIB = _ROOT / "scripts" / "lib" / "ensure-cargo-afl.sh"
_VERSIONS_LIB = _ROOT / "scripts" / "lib" / "ci-tool-versions.sh"
_FUZZ_SH = _ROOT / "scripts" / "fuzz.sh"


def _ci_cargo_afl_pin() -> str:
    result = subprocess.run(
        [
            "bash",
            "-c",
            "set -euo pipefail; "
            f'source "{_VERSIONS_LIB}"; '
            "vlz_ci_tool_version CARGO_AFL_VERSION",
        ],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _stub_toolchain(
    tmp_path: Path,
    *,
    cargo_afl_version: str | None,
    install_exit: int = 0,
) -> tuple[Path, Path]:
    """Return stub bin dir and cargo-install log path."""
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    install_log = tmp_path / "cargo-install.log"
    real_cargo = subprocess.check_output(
        ["bash", "-lc", "command -v cargo"],
        text=True,
    ).strip()
    _write_exec(
        stub_dir / "cargo",
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'if [[ "${1:-}" == "install" ]]; then\n'
        f'  printf "%s\\n" "$*" >> "{install_log}"\n'
        f"  exit {install_exit}\n"
        "fi\n"
        f'exec "{real_cargo}" "$@"\n',
    )
    if cargo_afl_version is not None:
        _write_exec(
            stub_dir / "cargo-afl",
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'if [[ "${1:-}" == "afl" ]]; then\n'
            "  shift\n"
            "fi\n"
            'if [[ "${1:-}" == "--version" ]]; then\n'
            f'  echo "cargo-afl {cargo_afl_version} (AFL++ version 5.03c)"\n'
            "  exit 0\n"
            "fi\n"
            'echo "unexpected cargo-afl args: $*" >&2\n'
            "exit 1\n",
        )
    return stub_dir, install_log


def _stub_env(stub_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["PATH"] = f"{stub_dir}:/usr/bin:/bin"
    return env


def _run_ensure(
    stub_dir: Path,
    pin_file: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = _stub_env(stub_dir)
    if pin_file is not None:
        env["VLZ_CI_TOOL_VERSIONS"] = str(pin_file)
    return subprocess.run(
        [
            "bash",
            "-c",
            "set -euo pipefail; "
            f'source "{_ENSURE_LIB}"; '
            "vlz_ensure_cargo_afl",
        ],
        cwd=_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_ensure_skips_install_when_cargo_afl_matches_ci_pin(
    tmp_path: Path,
) -> None:
    pin = _ci_cargo_afl_pin()
    stub_dir, install_log = _stub_toolchain(tmp_path, cargo_afl_version=pin)
    result = _run_ensure(stub_dir)
    assert result.returncode == 0, result.stderr
    assert not install_log.exists()


def test_ensure_reinstalls_when_cargo_afl_version_mismatches(
    tmp_path: Path,
) -> None:
    pin = _ci_cargo_afl_pin()
    stub_dir, install_log = _stub_toolchain(
        tmp_path,
        cargo_afl_version="0.0.1",
    )
    result = _run_ensure(stub_dir)
    assert result.returncode == 0, result.stderr
    logged = install_log.read_text(encoding="utf-8")
    assert f"install cargo-afl --locked --version {pin} --force" in logged


def test_ensure_installs_when_cargo_afl_is_missing(tmp_path: Path) -> None:
    pin = _ci_cargo_afl_pin()
    stub_dir, install_log = _stub_toolchain(tmp_path, cargo_afl_version=None)
    result = _run_ensure(stub_dir)
    assert result.returncode == 0, result.stderr
    logged = install_log.read_text(encoding="utf-8")
    assert f"install cargo-afl --locked --version {pin} --force" in logged


def test_ensure_reads_pin_from_supplied_pin_file(tmp_path: Path) -> None:
    pin_file = tmp_path / "pins.env"
    pin_file.write_text(
        "CARGO_LLVM_COV_VERSION=0.9.0\n"
        "CARGO_DENY_VERSION=0.22.0\n"
        "CARGO_ABOUT_VERSION=0.9.0\n"
        "CARGO_AFL_VERSION=1.2.3\n"
        "AFL_PLUSPLUS_TAG=v5.03c\n",
        encoding="utf-8",
    )
    stub_dir, install_log = _stub_toolchain(
        tmp_path,
        cargo_afl_version="0.0.1",
    )
    result = _run_ensure(stub_dir, pin_file)
    assert result.returncode == 0, result.stderr
    logged = install_log.read_text(encoding="utf-8")
    assert "install cargo-afl --locked --version 1.2.3 --force" in logged


def test_ensure_fails_when_ci_pin_is_missing(tmp_path: Path) -> None:
    pin_file = tmp_path / "pins.env"
    pin_file.write_text(
        "CARGO_LLVM_COV_VERSION=0.9.0\n"
        "CARGO_DENY_VERSION=0.22.0\n"
        "CARGO_ABOUT_VERSION=0.9.0\n"
        "AFL_PLUSPLUS_TAG=v5.03c\n",
        encoding="utf-8",
    )
    stub_dir, install_log = _stub_toolchain(
        tmp_path,
        cargo_afl_version="0.0.1",
    )
    result = _run_ensure(stub_dir, pin_file)
    assert result.returncode != 0
    assert "CARGO_AFL_VERSION" in result.stderr
    assert not install_log.exists()


def test_fuzz_sh_reinstalls_mismatched_cargo_afl(tmp_path: Path) -> None:
    pin = _ci_cargo_afl_pin()
    stub_dir, install_log = _stub_toolchain(
        tmp_path,
        cargo_afl_version="0.0.1",
        install_exit=42,
    )
    result = subprocess.run(
        ["bash", str(_FUZZ_SH), "--targets=config_toml"],
        cwd=_ROOT,
        env=_stub_env(stub_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 42, result.stderr
    logged = install_log.read_text(encoding="utf-8")
    assert f"install cargo-afl --locked --version {pin} --force" in logged
