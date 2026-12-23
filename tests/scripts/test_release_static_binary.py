# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for the static musl release binary check (FR-025)."""

import os
import subprocess
from pathlib import Path

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_CHECK = _ROOT / "scripts" / "release-check-static-binary.sh"


def _fake_tools(
    tmp_path: Path, file_out: str, readelf_out: str
) -> dict[str, str]:
    tools = tmp_path / "tools"
    tools.mkdir()
    for name, body in (("file", file_out), ("readelf", readelf_out)):
        tool = tools / name
        tool.write_text(
            "#!/usr/bin/env bash\n" f"cat <<'EOF'\n{body}\nEOF\n",
            encoding="utf-8",
        )
        tool.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{tools}{os.pathsep}{env.get('PATH', '')}"
    return env


def _run(
    tmp_path: Path, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    binary = tmp_path / "vlz"
    binary.write_bytes(b"elf")
    return subprocess.run(
        [str(_CHECK), str(binary)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def test_accepts_statically_linked_binary(tmp_path: Path) -> None:
    env = _fake_tools(
        tmp_path,
        "vlz: ELF 64-bit LSB executable, x86-64, statically linked, stripped",
        "  LOAD           0x000000 0x0000000000400000",
    )
    proc = _run(tmp_path, env)
    assert proc.returncode == 0, proc.stderr


def test_accepts_static_pie_binary(tmp_path: Path) -> None:
    env = _fake_tools(
        tmp_path,
        "vlz: ELF 64-bit LSB pie executable, ARM aarch64, static-pie linked, stripped",
        "  LOAD           0x000000 0x0000000000000000",
    )
    proc = _run(tmp_path, env)
    assert proc.returncode == 0, proc.stderr


def test_rejects_dynamic_binary(tmp_path: Path) -> None:
    env = _fake_tools(
        tmp_path,
        "vlz: ELF 64-bit LSB pie executable, x86-64, dynamically linked",
        "  INTERP         0x000318 0x0000000000000318",
    )
    proc = _run(tmp_path, env)
    assert proc.returncode != 0
    assert "not statically linked" in proc.stderr


def test_rejects_interp_even_if_file_claims_static(tmp_path: Path) -> None:
    env = _fake_tools(
        tmp_path,
        "vlz: ELF 64-bit LSB executable, x86-64, statically linked",
        "  INTERP         0x000318 0x0000000000400318",
    )
    proc = _run(tmp_path, env)
    assert proc.returncode != 0
    assert "PT_INTERP" in proc.stderr


def test_rejects_missing_binary(tmp_path: Path) -> None:
    proc = subprocess.run(
        [str(_CHECK), str(tmp_path / "missing")],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
