# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for the consumer pre-commit vlz installer."""

import hashlib
import io
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts import pre_commit_vlz
from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_SCRIPT = _ROOT / "scripts" / "pre_commit_vlz.py"
_VERSION = "1.2.3"


def _archive_bytes(platform: str, binary: bytes) -> bytes:
    buf = io.BytesIO()
    wrapper = f"vlz-{_VERSION}-{platform}"
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(f"{wrapper}/bin/vlz")
        info.size = len(binary)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(binary))
    return buf.getvalue()


def _release_dir(tmp_path: Path, platform: str, binary: bytes) -> Path:
    release = tmp_path / "release"
    release.mkdir()
    archive = _archive_bytes(platform, binary)
    name = f"vlz-{_VERSION}-{platform}.tar.gz"
    (release / name).write_bytes(archive)
    digest = hashlib.sha256(archive).hexdigest()
    (release / "SHA256SUMS").write_text(
        f"{digest}  {name}\n", encoding="utf-8"
    )
    return release


def _fake_vlz(tmp_path: Path) -> Path:
    binary = tmp_path / "fake-vlz"
    binary.write_text(
        "#!/bin/sh\n"
        'printf "args:%s\\n" "$*"\n'
        'exit "${FAKE_VLZ_EXIT:-0}"\n',
        encoding="utf-8",
    )
    binary.chmod(0o755)
    return binary


def _run(
    tmp_path: Path, env_extra: dict[str, str], args: list[str]
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("VLZ_BIN", None)
    env["VLZ_PRE_COMMIT_CACHE"] = str(tmp_path / "cache")
    env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(_SCRIPT), *args],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


@pytest.mark.parametrize(
    ("system", "machine", "libc", "expected"),
    [
        ("Linux", "x86_64", "glibc", "linux-x86_64"),
        ("Linux", "aarch64", "glibc", "linux-aarch64"),
        ("Linux", "x86_64", "musl", "linux-x86_64-musl"),
        ("Linux", "aarch64", "musl", "linux-aarch64-musl"),
        ("Darwin", "arm64", "", "macos-aarch64"),
        ("Windows", "AMD64", "", "windows-x86_64"),
    ],
)
def test_platform_selection(
    system: str, machine: str, libc: str, expected: str
) -> None:
    assert pre_commit_vlz.select_platform(system, machine, libc) == expected


def test_unsupported_platform_fails() -> None:
    with pytest.raises(pre_commit_vlz.HookError, match="unsupported"):
        pre_commit_vlz.select_platform("Darwin", "x86_64", "")


def test_vlz_bin_override_runs_scan(tmp_path: Path) -> None:
    binary = _fake_vlz(tmp_path)
    proc = _run(tmp_path, {"VLZ_BIN": str(binary)}, ["--offline"])
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "args:scan . --offline"


def test_vlz_exit_code_is_forwarded(tmp_path: Path) -> None:
    binary = _fake_vlz(tmp_path)
    proc = _run(
        tmp_path,
        {"VLZ_BIN": str(binary), "FAKE_VLZ_EXIT": "86"},
        [],
    )
    assert proc.returncode == 86


def test_downloads_verified_archive(tmp_path: Path) -> None:
    platform = pre_commit_vlz.host_platform()
    if platform.startswith("windows-"):
        pytest.skip("unix archive fixture")
    binary = _fake_vlz(tmp_path)
    release = _release_dir(tmp_path, platform, binary.read_bytes())
    proc = _run(
        tmp_path,
        {
            "VLZ_PRE_COMMIT_RELEASE_BASE": release.as_uri(),
            "VLZ_PRE_COMMIT_VERSION": _VERSION,
        },
        [],
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "args:scan ."


def test_checksum_mismatch_fails(tmp_path: Path) -> None:
    platform = pre_commit_vlz.host_platform()
    if platform.startswith("windows-"):
        pytest.skip("unix archive fixture")
    binary = _fake_vlz(tmp_path)
    release = _release_dir(tmp_path, platform, binary.read_bytes())
    name = f"vlz-{_VERSION}-{platform}.tar.gz"
    (release / "SHA256SUMS").write_text(
        f"{'0' * 64}  {name}\n", encoding="utf-8"
    )
    proc = _run(
        tmp_path,
        {
            "VLZ_PRE_COMMIT_RELEASE_BASE": release.as_uri(),
            "VLZ_PRE_COMMIT_VERSION": _VERSION,
        },
        [],
    )
    assert proc.returncode != 0
    assert "checksum" in proc.stderr.lower()


def test_missing_archive_fails(tmp_path: Path) -> None:
    release = tmp_path / "release"
    release.mkdir()
    (release / "SHA256SUMS").write_text("", encoding="utf-8")
    proc = _run(
        tmp_path,
        {
            "VLZ_PRE_COMMIT_RELEASE_BASE": release.as_uri(),
            "VLZ_PRE_COMMIT_VERSION": _VERSION,
        },
        [],
    )
    assert proc.returncode != 0
    assert "missing" in proc.stderr.lower()


def test_cached_binary_is_reverified(tmp_path: Path) -> None:
    platform = pre_commit_vlz.host_platform()
    if platform.startswith("windows-"):
        pytest.skip("unix archive fixture")
    binary = _fake_vlz(tmp_path)
    release = _release_dir(tmp_path, platform, binary.read_bytes())
    env = {
        "VLZ_PRE_COMMIT_RELEASE_BASE": release.as_uri(),
        "VLZ_PRE_COMMIT_VERSION": _VERSION,
    }
    first = _run(tmp_path, env, [])
    assert first.returncode == 0, first.stderr
    cached = next((tmp_path / "cache").rglob("vlz"))
    cached.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (release / f"vlz-{_VERSION}-{platform}.tar.gz").unlink()
    second = _run(tmp_path, env, [])
    assert second.returncode != 0
    assert "cache" in second.stderr.lower()


def test_in_process_installer_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VLZ_PRE_COMMIT_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("VLZ_PRE_COMMIT_VERSION", _VERSION)
    monkeypatch.delenv("VLZ_BIN", raising=False)
    monkeypatch.setattr(pre_commit_vlz.shutil, "which", lambda _name: None)
    plat = pre_commit_vlz.host_platform()
    if plat.startswith("windows-"):
        pytest.skip("unix archive fixture")
    binary = _fake_vlz(tmp_path)
    release = _release_dir(tmp_path, plat, binary.read_bytes())
    monkeypatch.setenv("VLZ_PRE_COMMIT_RELEASE_BASE", release.as_uri())
    assert pre_commit_vlz.main([]) == 0
    assert pre_commit_vlz.main([]) == 0

    monkeypatch.setenv("VLZ_BIN", str(binary))
    assert pre_commit_vlz.main([]) == 0
    monkeypatch.setenv("VLZ_BIN", str(tmp_path / "missing"))
    assert pre_commit_vlz.main([]) == 1
    monkeypatch.delenv("VLZ_BIN")

    monkeypatch.delenv("VLZ_PRE_COMMIT_VERSION")
    assert pre_commit_vlz.hook_version()
    monkeypatch.delenv("VLZ_PRE_COMMIT_CACHE")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert pre_commit_vlz.cache_dir(_VERSION, plat).is_relative_to(
        tmp_path / "xdg"
    )

    with pytest.raises(
        pre_commit_vlz.HookError, match="unsupported release URL"
    ):
        pre_commit_vlz.download("http://example.invalid/x", tmp_path / "x")
    with pytest.raises(
        pre_commit_vlz.HookError, match="missing release asset"
    ):
        pre_commit_vlz.download((tmp_path / "absent").as_uri(), tmp_path / "y")


def test_in_process_remaining_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        pre_commit_vlz.Path, "glob", lambda _self, _pat: [Path("/lib/ld-musl")]
    )
    assert pre_commit_vlz.detect_libc() == "musl"
    monkeypatch.setattr(pre_commit_vlz.Path, "glob", lambda _self, _pat: [])
    monkeypatch.setattr(
        pre_commit_vlz.platform, "libc_ver", lambda: ("musl", "1.2")
    )
    assert pre_commit_vlz.detect_libc() == "musl"
    monkeypatch.setattr(
        pre_commit_vlz.platform, "libc_ver", lambda: ("glibc", "2.39")
    )
    assert pre_commit_vlz.detect_libc() == "glibc"
    monkeypatch.undo()

    assert pre_commit_vlz.binary_relpath(_VERSION, "windows-x86_64") == Path(
        f"vlz-{_VERSION}-windows-x86_64/vlz.exe"
    )
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("VLZ_PRE_COMMIT_CACHE", raising=False)
    assert pre_commit_vlz.cache_dir(_VERSION, "windows-x86_64") == (
        tmp_path / "vlz-pre-commit" / _VERSION / "windows-x86_64"
    )
    monkeypatch.undo()

    sums = tmp_path / "SHA256SUMS"
    sums.write_text("abc  other\n", encoding="utf-8")
    with pytest.raises(pre_commit_vlz.HookError, match="missing SHA256SUMS"):
        pre_commit_vlz.expected_checksum(sums, "wanted")

    archive = tmp_path / "vlz.zip"
    member = Path("root/vlz.exe")
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(member.as_posix(), b"exe")
    extracted = pre_commit_vlz.extract_binary(archive, tmp_path / "z", member)
    assert extracted.read_bytes() == b"exe"

    dir_tar = tmp_path / "dir.tar.gz"
    with tarfile.open(dir_tar, "w:gz") as tf:
        info = tarfile.TarInfo("folder")
        info.type = tarfile.DIRTYPE
        tf.addfile(info)
    with pytest.raises(pre_commit_vlz.HookError, match="missing"):
        pre_commit_vlz.extract_binary(dir_tar, tmp_path / "t", Path("folder"))

    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "vlz").write_bytes(b"bin")
    (cache / "vlz.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
    with pytest.raises(pre_commit_vlz.HookError, match="cache"):
        pre_commit_vlz.cached_binary(cache, "vlz")

    plat = "linux-x86_64"
    release = tmp_path / "release-mismatch"
    release.mkdir()
    name = pre_commit_vlz.archive_name(_VERSION, plat)
    archive = release / name
    archive.write_bytes(_archive_bytes(plat, b"bin"))
    (release / "SHA256SUMS").write_text(
        f"{'0' * 64}  {name}\n", encoding="utf-8"
    )
    monkeypatch.setenv("VLZ_PRE_COMMIT_RELEASE_BASE", release.as_uri())
    with pytest.raises(pre_commit_vlz.HookError, match="checksum mismatch"):
        pre_commit_vlz.install_release(_VERSION, plat, tmp_path / "c2")

    (release / "SHA256SUMS").write_text(
        f"{pre_commit_vlz.sha256_file(archive)}  {name}\n", encoding="utf-8"
    )
    (release / f"{name}.sigstore.json").write_text("bundle", encoding="utf-8")
    monkeypatch.setattr(pre_commit_vlz.shutil, "which", lambda _name: "cosign")
    monkeypatch.setattr(pre_commit_vlz, "verify_cosign", lambda *_args: None)
    existing = tmp_path / "c3"
    existing.mkdir()
    pre_commit_vlz.install_release(_VERSION, plat, existing)
    assert (existing / "vlz").is_file()


def test_cosign_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "a.tar.gz"
    bundle = tmp_path / "a.sigstore.json"
    archive.write_bytes(b"a")
    bundle.write_bytes(b"b")
    monkeypatch.setattr(pre_commit_vlz.shutil, "which", lambda _name: "cosign")

    def ok(
        *_args: object, **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], 0)

    def bad(
        *_args: object, **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], 1)

    monkeypatch.setattr(pre_commit_vlz.subprocess, "run", ok)
    pre_commit_vlz.verify_cosign(archive, bundle, _VERSION)
    monkeypatch.setattr(pre_commit_vlz.subprocess, "run", bad)
    with pytest.raises(pre_commit_vlz.HookError, match="cosign"):
        pre_commit_vlz.verify_cosign(archive, bundle, _VERSION)
    monkeypatch.setattr(pre_commit_vlz.shutil, "which", lambda _name: None)
    pre_commit_vlz.verify_cosign(archive, bundle, _VERSION)


def test_module_entry_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import runpy

    monkeypatch.setattr(sys, "argv", ["pre_commit_vlz.py"])
    monkeypatch.setenv("VLZ_BIN", str(tmp_path / "missing"))
    with pytest.raises(SystemExit):
        runpy.run_path(str(_SCRIPT), run_name="__main__")
