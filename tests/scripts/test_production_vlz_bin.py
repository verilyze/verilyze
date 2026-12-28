# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Production vlz discovery for live OSV schema scans."""

import os
import stat
from pathlib import Path

import pytest

from tests.scripts.workspace_helpers import (
    TESTING_PROVIDER_MARKER,
    is_production_vlz_bin,
    resolve_production_vlz_bin,
)

_PRODUCTION_PROVIDERS = "osv"
_TESTING_PROVIDERS = (
    "osv, failing, counting, cve_returning, panicking, "
    "tier_c_reachability, low_score"
)


def _write_fake_vlz(path: Path, *, testing: bool) -> Path:
    providers = _TESTING_PROVIDERS if testing else _PRODUCTION_PROVIDERS
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "print(\n"
        "    \"error: invalid value 'vlz-production-probe' for "
        "'--provider <PROVIDER>'  \"\n"
        f"    \"[possible values: {providers}]\",\n"
        "    file=sys.stderr,\n"
        ")\n"
        "raise SystemExit(2)\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_testing_provider_marker_matches_cli_mock_name() -> None:
    assert TESTING_PROVIDER_MARKER == "cve_returning"


def test_production_binary_is_accepted(tmp_path: Path) -> None:
    binary = _write_fake_vlz(tmp_path / "vlz", testing=False)
    assert is_production_vlz_bin(binary) is True


def test_testing_featured_binary_is_rejected(tmp_path: Path) -> None:
    binary = _write_fake_vlz(tmp_path / "vlz", testing=True)
    assert is_production_vlz_bin(binary) is False


def test_llvm_cov_tree_is_rejected_even_if_binary_looks_production(
    tmp_path: Path,
) -> None:
    binary = _write_fake_vlz(
        tmp_path / "llvm-cov-52348781242" / "debug" / "vlz",
        testing=False,
    )
    assert is_production_vlz_bin(binary) is False


def test_missing_binary_is_rejected(tmp_path: Path) -> None:
    assert is_production_vlz_bin(tmp_path / "missing-vlz") is False


def test_resolve_skips_testing_vlz_bin_and_uses_production_debug(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    testing_bin = _write_fake_vlz(tmp_path / "testing" / "vlz", testing=True)
    production_debug = _write_fake_vlz(
        tmp_path / "target" / "debug" / "vlz",
        testing=False,
    )
    monkeypatch.setenv("VLZ_BIN", str(testing_bin))
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setattr(
        "tests.scripts.workspace_helpers.production_vlz_search_paths",
        lambda: [testing_bin, production_debug],
    )
    monkeypatch.setattr(
        "tests.scripts.workspace_helpers.build_production_vlz",
        lambda: (_ for _ in ()).throw(AssertionError("should not rebuild")),
    )
    assert resolve_production_vlz_bin() == production_debug


def test_resolve_skips_llvm_cov_fallback_and_rebuilds_when_needed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    llvm_cov_bin = _write_fake_vlz(
        tmp_path / "llvm-cov" / "debug" / "vlz",
        testing=True,
    )
    rebuilt = tmp_path / "rebuilt" / "vlz"
    monkeypatch.delenv("VLZ_BIN", raising=False)
    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path / "llvm-cov"))
    monkeypatch.setattr(
        "tests.scripts.workspace_helpers.production_vlz_search_paths",
        lambda: [llvm_cov_bin],
    )

    def _rebuild() -> Path:
        return _write_fake_vlz(rebuilt, testing=False)

    monkeypatch.setattr(
        "tests.scripts.workspace_helpers.build_production_vlz",
        _rebuild,
    )
    assert resolve_production_vlz_bin() == rebuilt
    assert is_production_vlz_bin(rebuilt) is True


def test_resolve_rejects_leftover_testing_debug_binary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    testing_debug = _write_fake_vlz(
        tmp_path / "target" / "debug" / "vlz",
        testing=True,
    )
    rebuilt = tmp_path / "production" / "vlz"
    monkeypatch.delenv("VLZ_BIN", raising=False)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setattr(
        "tests.scripts.workspace_helpers.production_vlz_search_paths",
        lambda: [testing_debug],
    )
    monkeypatch.setattr(
        "tests.scripts.workspace_helpers.build_production_vlz",
        lambda: _write_fake_vlz(rebuilt, testing=False),
    )
    chosen = resolve_production_vlz_bin()
    assert chosen == rebuilt
    assert is_production_vlz_bin(chosen) is True
    assert os.access(chosen, os.X_OK)
