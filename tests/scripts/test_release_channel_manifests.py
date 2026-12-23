# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for Homebrew, Scoop, and winget release manifest generation."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import release_channel_manifests as manifests
from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_SCRIPT = _ROOT / "scripts" / "release_channel_manifests.py"
_VERSION = "1.2.3"
_DIGESTS = {
    "linux-x86_64": "a" * 64,
    "linux-aarch64": "b" * 64,
    "linux-x86_64-musl": "c" * 64,
    "linux-aarch64-musl": "d" * 64,
    "macos-aarch64": "e" * 64,
    "windows-x86_64": "f" * 64,
}


def _archive(platform: str) -> str:
    ext = "zip" if platform.startswith("windows-") else "tar.gz"
    return f"vlz-{_VERSION}-{platform}.{ext}"


def _write_sums(path: Path, platforms: tuple[str, ...] | None = None) -> Path:
    selected = platforms if platforms is not None else tuple(_DIGESTS)
    lines = [f"{_DIGESTS[p]}  {_archive(p)}" for p in selected]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(_SCRIPT), *args],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_renders_all_channel_manifests(tmp_path: Path) -> None:
    sums = _write_sums(tmp_path / "SHA256SUMS")
    out = tmp_path / "out"
    proc = _run(
        [
            "--version",
            _VERSION,
            "--checksums",
            str(sums),
            "--output-dir",
            str(out),
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert sorted(p.name for p in out.iterdir()) == sorted(
        manifests.CHANNEL_MANIFEST_NAMES
    )

    formula = (out / manifests.HOMEBREW_ASSET).read_text(encoding="utf-8")
    base = f"{manifests.RELEASE_DOWNLOADS}/v{_VERSION}"
    # Linux Homebrew installs the static musl archives so older glibc hosts
    # can run vlz; the glibc archives are not referenced.
    for platform in ("linux-x86_64-musl", "linux-aarch64-musl", "macos-aarch64"):
        assert f"{base}/{_archive(platform)}" in formula
        assert _DIGESTS[platform] in formula
    for platform in ("linux-x86_64", "linux-aarch64"):
        assert f"{base}/{_archive(platform)}" not in formula
        assert _DIGESTS[platform] not in formula
    assert "class Vlz < Formula" in formula
    assert "  test do" in formula
    assert 'shell_output("#{bin}/vlz --version")' in formula
    assert "livecheck" in formula
    assert "Intel macOS" in formula
    assert not manifests.unresolved_placeholders(formula)

    scoop = json.loads(
        (out / manifests.SCOOP_ASSET).read_text(encoding="utf-8")
    )
    assert scoop["version"] == _VERSION
    win = scoop["architecture"]["64bit"]
    assert win["url"] == f"{base}/{_archive('windows-x86_64')}"
    assert win["hash"] == _DIGESTS["windows-x86_64"]
    assert win["extract_dir"] == f"vlz-{_VERSION}-windows-x86_64"
    assert scoop["bin"] == "vlz.exe"

    installer = (out / manifests.WINGET_INSTALLER_ASSET).read_text(
        encoding="utf-8"
    )
    assert f"InstallerUrl: {base}/{_archive('windows-x86_64')}" in installer
    assert (
        f"InstallerSha256: {_DIGESTS['windows-x86_64'].upper()}" in installer
    )
    assert "InstallerType: zip" in installer
    assert "NestedInstallerType: portable" in installer
    assert f"vlz-{_VERSION}-windows-x86_64\\vlz.exe" in installer
    for name in manifests.WINGET_ASSETS:
        text = (out / name).read_text(encoding="utf-8")
        assert f"PackageVersion: {_VERSION}" in text
        assert f"ManifestVersion: {manifests.WINGET_MANIFEST_VERSION}" in text
        assert not manifests.unresolved_placeholders(text)


def test_missing_checksum_fails(tmp_path: Path) -> None:
    sums = _write_sums(
        tmp_path / "SHA256SUMS",
        ("linux-x86_64-musl", "linux-aarch64-musl", "macos-aarch64"),
    )
    out = tmp_path / "out"
    proc = _run(
        [
            "--version",
            _VERSION,
            "--checksums",
            str(sums),
            "--output-dir",
            str(out),
        ]
    )
    assert proc.returncode != 0
    assert _archive("windows-x86_64") in proc.stderr
    assert not out.exists() or not any(out.iterdir())


def test_missing_musl_checksum_fails(tmp_path: Path) -> None:
    sums = _write_sums(
        tmp_path / "SHA256SUMS",
        ("linux-x86_64", "linux-aarch64", "macos-aarch64", "windows-x86_64"),
    )
    proc = _run(
        [
            "--version",
            _VERSION,
            "--checksums",
            str(sums),
            "--output-dir",
            str(tmp_path / "out"),
        ]
    )
    assert proc.returncode != 0
    assert _archive("linux-x86_64-musl") in proc.stderr


def test_invalid_version_fails(tmp_path: Path) -> None:
    sums = _write_sums(tmp_path / "SHA256SUMS")
    proc = _run(
        [
            "--version",
            "latest",
            "--checksums",
            str(sums),
            "--output-dir",
            str(tmp_path / "out"),
        ]
    )
    assert proc.returncode != 0
    assert "version" in proc.stderr.lower()


def test_malformed_checksum_fails(tmp_path: Path) -> None:
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(
        f"not-a-digest  {_archive('linux-x86_64')}\n", encoding="utf-8"
    )
    proc = _run(
        [
            "--version",
            _VERSION,
            "--checksums",
            str(sums),
            "--output-dir",
            str(tmp_path / "out"),
        ]
    )
    assert proc.returncode != 0
    assert "checksum" in proc.stderr.lower()


def test_unresolved_placeholder_fails(tmp_path: Path) -> None:
    with pytest.raises(manifests.ManifestError, match="placeholder"):
        manifests.render_template("x @UNKNOWN@", {"@VERSION@": _VERSION})


def test_in_process_manifest_generation(tmp_path: Path) -> None:
    sums = _write_sums(tmp_path / "SHA256SUMS")
    sums.write_text("\n" + sums.read_text(encoding="utf-8"), encoding="utf-8")
    out = tmp_path / "out"
    assert (
        manifests.main(
            [
                "--version",
                _VERSION,
                "--checksums",
                str(sums),
                "--output-dir",
                str(out),
            ]
        )
        == 0
    )
    assert (
        manifests.main(
            [
                "--version",
                _VERSION,
                "--checksums",
                str(tmp_path / "absent"),
                "--output-dir",
                str(out),
            ]
        )
        == 1
    )
    assert (
        manifests.main(
            [
                "--version",
                _VERSION,
                "--checksums",
                str(sums),
                "--output-dir",
                str(out),
                "--templates-dir",
                str(tmp_path / "no-templates"),
            ]
        )
        == 1
    )
    with pytest.raises(manifests.ManifestError, match="malformed"):
        manifests.parse_checksums("only-one-field\n")


def test_in_process_manifest_errors(tmp_path: Path) -> None:
    with pytest.raises(manifests.ManifestError, match="invalid checksum"):
        manifests.parse_checksums("zz  file\n")
    with pytest.raises(
        manifests.ManifestError, match="invalid release version"
    ):
        manifests.template_values("nope", {})
    with pytest.raises(manifests.ManifestError, match="missing checksum"):
        manifests.template_values(_VERSION, {})
    assert tmp_path.is_dir()


def test_module_entry_point(monkeypatch: pytest.MonkeyPatch) -> None:
    import runpy

    monkeypatch.setattr(sys, "argv", ["release_channel_manifests.py"])
    with pytest.raises(SystemExit):
        runpy.run_path(str(_SCRIPT), run_name="__main__")
