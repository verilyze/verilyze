#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Install a verified vlz release binary and run `vlz scan .`."""

import hashlib
import os
import platform
import shutil
import subprocess  # nosec B404
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

RELEASE_DOWNLOADS = "https://github.com/verilyze/verilyze/releases/download"
COSIGN_ISSUER = "https://token.actions.githubusercontent.com"
COSIGN_IDENTITY = (
    "^https://github\\.com/verilyze/verilyze/\\.github/workflows/"
    "release\\.yml@refs/tags/v{version}$"
)
SHA256SUMS = "SHA256SUMS"
SIGSTORE_SUFFIX = ".sigstore.json"


class HookError(Exception):
    """The installer could not provide a verified vlz binary."""


def repo_root() -> Path:
    """Return the hook checkout root."""
    return Path(__file__).resolve().parent.parent


def detect_libc() -> str:
    """Return musl when the host C library is musl, otherwise glibc."""
    if list(Path("/lib").glob("ld-musl-*")):
        return "musl"
    libc, _ = platform.libc_ver()
    if libc == "musl":
        return "musl"
    return "glibc"


def select_platform(system: str, machine: str, libc: str) -> str:
    """Map a host OS, architecture, and libc to a release platform token."""
    os_name = system.lower()
    arch = machine.lower()
    if arch in {"x86_64", "amd64", "x64"}:
        arch = "x86_64"
    elif arch in {"aarch64", "arm64"}:
        arch = "aarch64"
    if os_name == "linux" and arch in {"x86_64", "aarch64"}:
        if libc == "musl":
            return f"linux-{arch}-musl"
        return f"linux-{arch}"
    if os_name == "darwin" and arch == "aarch64":
        return "macos-aarch64"
    if os_name == "windows" and arch == "x86_64":
        return "windows-x86_64"
    raise HookError(f"unsupported platform: {system} {machine}")


def host_platform() -> str:
    """Return the release platform token for this host."""
    system = platform.system()
    libc = detect_libc() if system == "Linux" else ""
    return select_platform(system, platform.machine(), libc)


def hook_version() -> str:
    """Return the vlz version from the hook checkout."""
    override = os.environ.get("VLZ_PRE_COMMIT_VERSION")
    if override:
        return override
    with (repo_root() / "Cargo.toml").open("rb") as handle:
        data = tomllib.load(handle)
    return str(data["workspace"]["package"]["version"])


def archive_name(version: str, plat: str) -> str:
    """Published archive basename."""
    ext = "zip" if plat.startswith("windows-") else "tar.gz"
    return f"vlz-{version}-{plat}.{ext}"


def binary_relpath(version: str, plat: str) -> Path:
    """Executable path inside the extracted archive."""
    wrapper = Path(f"vlz-{version}-{plat}")
    if plat.startswith("windows-"):
        return wrapper / "vlz.exe"
    return wrapper / "bin" / "vlz"


def cache_dir(version: str, plat: str) -> Path:
    """User cache directory for this version and platform."""
    override = os.environ.get("VLZ_PRE_COMMIT_CACHE")
    if override:
        base = Path(override)
    elif plat.startswith("windows-"):
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
        base = base / "vlz-pre-commit"
    else:
        base = Path(
            os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))
        )
        base = base / "vlz-pre-commit"
    return base / version / plat


def sha256_file(path: Path) -> str:
    """SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: Path) -> None:
    """Download url to dest."""
    scheme = urllib.parse.urlparse(url).scheme
    if scheme not in {"https", "file"}:
        raise HookError(f"unsupported release URL scheme: {scheme}")
    try:
        with (
            urllib.request.urlopen(url) as response,  # nosec B310
            dest.open("wb") as out,
        ):
            shutil.copyfileobj(response, out)
    except (urllib.error.URLError, OSError) as exc:
        raise HookError(f"missing release asset {url}: {exc}") from exc


def expected_checksum(sums: Path, name: str) -> str:
    """Return the SHA256SUMS digest for name."""
    for line in sums.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == name:
            return parts[0].lower()
    raise HookError(f"missing SHA256SUMS entry for {name}")


def verify_cosign(archive: Path, bundle: Path, version: str) -> None:
    """Verify the archive Sigstore bundle when cosign is available."""
    cosign = shutil.which("cosign")
    if cosign is None:
        return
    identity = COSIGN_IDENTITY.format(version=version.replace(".", "\\."))
    proc = subprocess.run(  # nosec B603
        [
            cosign,
            "verify-blob",
            "--bundle",
            str(bundle),
            "--certificate-identity-regexp",
            identity,
            "--certificate-oidc-issuer",
            COSIGN_ISSUER,
            str(archive),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise HookError(f"cosign verification failed for {archive.name}")


def extract_binary(archive: Path, dest: Path, member: Path) -> Path:
    """Extract only the vlz executable from the archive."""
    target = dest / member
    target.parent.mkdir(parents=True, exist_ok=True)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            with zf.open(member.as_posix()) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)
    else:
        with tarfile.open(archive, "r:gz") as tf:
            member_file = tf.extractfile(member.as_posix())
            if member_file is None:
                raise HookError(f"missing {member} in {archive.name}")
            with member_file, target.open("wb") as out:
                shutil.copyfileobj(member_file, out)
    target.chmod(0o755)
    return target


def cached_binary(cache: Path, binary_name: str) -> Path | None:
    """Return a cached binary when its stored digest still matches."""
    binary = cache / binary_name
    stamp = cache / f"{binary_name}.sha256"
    if not binary.is_file() or not stamp.is_file():
        return None
    if sha256_file(binary) != stamp.read_text(encoding="utf-8").strip():
        raise HookError(f"cached vlz binary failed checksum recheck: {binary}")
    return binary


def install_release(version: str, plat: str, cache: Path) -> Path:
    """Download, verify, and cache the release binary."""
    base = os.environ.get(
        "VLZ_PRE_COMMIT_RELEASE_BASE", f"{RELEASE_DOWNLOADS}/v{version}"
    )
    name = archive_name(version, plat)
    member = binary_relpath(version, plat)
    cache.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache.parent) as tmp:
        tmp_dir = Path(tmp)
        sums = tmp_dir / SHA256SUMS
        archive = tmp_dir / name
        download(f"{base}/{SHA256SUMS}", sums)
        expected = expected_checksum(sums, name)
        download(f"{base}/{name}", archive)
        if sha256_file(archive) != expected:
            raise HookError(f"checksum mismatch for {name}")
        if shutil.which("cosign") is not None:
            bundle = tmp_dir / f"{name}{SIGSTORE_SUFFIX}"
            download(f"{base}/{name}{SIGSTORE_SUFFIX}", bundle)
            verify_cosign(archive, bundle, version)
        staged = extract_binary(archive, tmp_dir / "extract", member)
        staged_cache = tmp_dir / "cache"
        staged_cache.mkdir()
        binary = staged_cache / member.name
        shutil.copy2(staged, binary)
        (staged_cache / f"{member.name}.sha256").write_text(
            sha256_file(binary) + "\n", encoding="utf-8"
        )
        if cache.exists():
            shutil.rmtree(cache)
        staged_cache.rename(cache)
    return cache / member.name


def resolve_binary() -> Path:
    """Return VLZ_BIN or a verified cached release binary."""
    override = os.environ.get("VLZ_BIN")
    if override:
        binary = Path(override)
        if not binary.is_file():
            raise HookError(f"VLZ_BIN does not exist: {binary}")
        return binary
    version = hook_version()
    plat = host_platform()
    cache = cache_dir(version, plat)
    binary_name = binary_relpath(version, plat).name
    existing = cached_binary(cache, binary_name)
    if existing is not None:
        return existing
    return install_release(version, plat, cache)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = sys.argv[1:] if argv is None else argv
    try:
        binary = resolve_binary()
    except HookError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    proc = subprocess.run(  # nosec B603
        [str(binary), "scan", ".", *args], check=False
    )
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
