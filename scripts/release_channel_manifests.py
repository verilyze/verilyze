#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Render Homebrew, Scoop, and winget manifests for a tagged release.

Usage:
  release_channel_manifests.py --version X.Y.Z \\
    --checksums SHA256SUMS --output-dir DIR
"""

import argparse
import re
import sys
from pathlib import Path

RELEASE_DOWNLOADS = "https://github.com/verilyze/verilyze/releases/download"
WINGET_MANIFEST_VERSION = "1.6.0"

HOMEBREW_ASSET = "vlz.rb"
SCOOP_ASSET = "vlz.json"
WINGET_VERSION_ASSET = "verilyze.vlz.yaml"
WINGET_INSTALLER_ASSET = "verilyze.vlz.installer.yaml"
WINGET_LOCALE_ASSET = "verilyze.vlz.locale.en-US.yaml"
WINGET_ASSETS = (
    WINGET_VERSION_ASSET,
    WINGET_INSTALLER_ASSET,
    WINGET_LOCALE_ASSET,
)
CHANNEL_MANIFEST_NAMES = (HOMEBREW_ASSET, SCOOP_ASSET, *WINGET_ASSETS)

# Platform token -> archive extension for archives the manifests reference.
_ARCHIVE_PLATFORMS = {
    # Homebrew on Linux uses the static musl archives (no glibc floor).
    "linux-x86_64-musl": "tar.gz",
    "linux-aarch64-musl": "tar.gz",
    "macos-aarch64": "tar.gz",
    "windows-x86_64": "zip",
}
_TEMPLATES = {
    HOMEBREW_ASSET: Path("homebrew") / "vlz.rb.in",
    SCOOP_ASSET: Path("scoop") / "vlz.json.in",
    WINGET_VERSION_ASSET: Path("winget") / "verilyze.vlz.yaml.in",
    WINGET_INSTALLER_ASSET: Path("winget") / "verilyze.vlz.installer.yaml.in",
    WINGET_LOCALE_ASSET: Path("winget") / "verilyze.vlz.locale.en-US.yaml.in",
}

_SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_PLACEHOLDER = re.compile(r"@[A-Z0-9_]+@")


class ManifestError(Exception):
    """Invalid release inputs or an unresolved template placeholder."""


def repo_root() -> Path:
    """Return the repository root."""
    return Path(__file__).resolve().parent.parent


def archive_name(version: str, platform: str) -> str:
    """Published archive basename for a platform token."""
    return f"vlz-{version}-{platform}.{_ARCHIVE_PLATFORMS[platform]}"


def placeholder_for(platform: str) -> str:
    """Checksum placeholder name for a platform token."""
    return "@SHA256_" + platform.upper().replace("-", "_") + "@"


def parse_checksums(text: str) -> dict[str, str]:
    """Parse SHA256SUMS lines into basename -> lowercase digest."""
    checksums: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ManifestError(f"malformed checksum line: {line}")
        digest, name = parts
        name = name.lstrip("*").strip()
        if not _SHA256.fullmatch(digest):
            raise ManifestError(f"invalid checksum for {name}: {digest}")
        checksums[name] = digest.lower()
    return checksums


def unresolved_placeholders(text: str) -> list[str]:
    """Return leftover @NAME@ placeholders in rendered text."""
    return _PLACEHOLDER.findall(text)


def render_template(template: str, values: dict[str, str]) -> str:
    """Replace @NAME@ placeholders and reject any that remain."""
    rendered = template
    for key, value in values.items():
        rendered = rendered.replace(key, value)
    leftover = unresolved_placeholders(rendered)
    if leftover:
        raise ManifestError(f"unresolved placeholder {leftover[0]}")
    return rendered


def template_values(version: str, checksums: dict[str, str]) -> dict[str, str]:
    """Build placeholder values for one release version."""
    if not _SEMVER.fullmatch(version):
        raise ManifestError(f"invalid release version: {version}")
    values = {
        "@VERSION@": version,
        "@RELEASE_BASE@": f"{RELEASE_DOWNLOADS}/v{version}",
        "@RELEASE_DOWNLOADS@": RELEASE_DOWNLOADS,
        "@MANIFEST_VERSION@": WINGET_MANIFEST_VERSION,
    }
    for platform in _ARCHIVE_PLATFORMS:
        name = archive_name(version, platform)
        digest = checksums.get(name)
        if digest is None:
            raise ManifestError(f"missing checksum for {name}")
        values[placeholder_for(platform)] = digest
        if platform == "windows-x86_64":
            values["@SHA256_WINDOWS_X86_64_UPPER@"] = digest.upper()
    return values


def generate(
    version: str,
    checksums_path: Path,
    output_dir: Path,
    templates_dir: Path,
) -> list[Path]:
    """Render every channel manifest into output_dir."""
    if not checksums_path.is_file():
        raise ManifestError(f"checksums file does not exist: {checksums_path}")
    values = template_values(
        version, parse_checksums(checksums_path.read_text(encoding="utf-8"))
    )
    rendered: dict[str, str] = {}
    for asset, rel in _TEMPLATES.items():
        template_path = templates_dir / rel
        if not template_path.is_file():
            raise ManifestError(f"template does not exist: {template_path}")
        rendered[asset] = render_template(
            template_path.read_text(encoding="utf-8"), values
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for asset, text in rendered.items():
        dest = output_dir / asset
        dest.write_text(text, encoding="utf-8")
        written.append(dest)
    return written


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--checksums", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument(
        "--templates-dir",
        type=Path,
        default=repo_root() / "packaging",
    )
    args = parser.parse_args(argv)
    try:
        written = generate(
            args.version, args.checksums, args.output_dir, args.templates_dir
        )
    except ManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
