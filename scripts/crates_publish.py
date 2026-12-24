#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""crates.io publish order and manifest validation.

Publishable crates are discovered automatically from ``crates/**/Cargo.toml``
(omit ``publish = false``). There is no manual allowlist. Internal dependency
edges use the discovered set plus ``vlz`` / ``vlz-*`` manifest names. Run
``make check-crates-publish`` after adding a production crate.
"""

import argparse
import hashlib
import json
import math
import os
import re
import subprocess  # nosec B404
import sys
import time
import tomllib
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

from scripts.rust_version import parse_rust_version, read_toolchain_channel

VLZ_INSTALL_BINARIES = frozenset({"vlz"})
REGISTRY_INHERIT_FIELDS = ("keywords", "categories", "readme", "rust-version")
VERILYZE_CRATE_NAME_RE = re.compile(r"^vlz(?:-|$)")

PUBLISH_RATE_LIMIT_MAX_RETRIES = 5
PUBLISH_RATE_LIMIT_FALLBACK_SECS = 600
PUBLISH_RATE_LIMIT_MAX_WAIT_SECS = 3600
PUBLISH_RATE_LIMIT_SKEW_SECS = 5

PUBLISH_RETRY_AFTER_BODY_RE = re.compile(
    r"try again after\s+"
    r"([A-Za-z]{3},\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+"
    r"\d{2}:\d{2}:\d{2}\s+(?:GMT|UTC))",
    re.IGNORECASE,
)
PUBLISH_RETRY_AFTER_HEADER_RE = re.compile(
    r"^[\t ]*retry-after:\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_PUBLISH_RATE_LIMIT_RE = re.compile(
    r"status 429|\bgot 429\b",
    re.IGNORECASE,
)


def get_repo_root() -> Path:
    """Return repository root (parent of scripts/)."""
    return Path(__file__).resolve().parent.parent


def read_workspace_version(cargo_toml: Path) -> str:
    """Read [workspace.package].version from the root Cargo.toml."""
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    version = data["workspace"]["package"]["version"]
    if not isinstance(version, str):
        msg = f"invalid workspace version in {cargo_toml}"
        raise ValueError(msg)
    return version


def package_is_publishable(data: dict[str, object]) -> bool:
    """Return True when a manifest declares a crates.io-publishable package."""
    package = data.get("package")
    if not isinstance(package, dict):
        return False
    name = package.get("name")
    if not isinstance(name, str) or not name.strip():
        return False
    publish = package.get("publish")
    if publish is False:
        return False
    if isinstance(publish, list) and not publish:
        return False
    return True


def discover_crate_manifests(repo_root: Path) -> dict[str, Path]:
    """Map publishable crate name -> Cargo.toml path under crates/."""
    manifests: dict[str, Path] = {}
    crates_root = repo_root / "crates"
    if not crates_root.is_dir():
        msg = "missing crates/ directory"
        raise ValueError(msg)
    for manifest in sorted(crates_root.rglob("Cargo.toml")):
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        if not package_is_publishable(data):
            continue
        package = data["package"]
        if not isinstance(package, dict):
            continue
        name = package["name"]
        if not isinstance(name, str):
            continue
        if name in manifests:
            msg = f"duplicate package name {name!r} under crates/"
            raise ValueError(msg)
        manifests[name] = manifest
    if not manifests:
        msg = "no publishable crates found under crates/"
        raise ValueError(msg)
    return manifests


def is_verilyze_crate_name(name: str) -> bool:
    """Return True for the binary crate and published library name prefix."""
    return VERILYZE_CRATE_NAME_RE.match(name) is not None


def parse_internal_dependencies(
    manifest_path: Path, published_names: set[str]
) -> set[str]:
    """Return verilyze workspace crate names declared in a manifest."""
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    deps: set[str] = set()
    for section in ("dependencies", "build-dependencies"):
        table = data.get(section, {})
        if not isinstance(table, dict):
            continue
        for dep_name in table:
            if dep_name in published_names or is_verilyze_crate_name(dep_name):
                deps.add(dep_name)
    return deps


def publish_order(manifests: dict[str, Path]) -> list[str]:
    """Topological sort: dependencies before dependents."""
    published_names = set(manifests)
    internal_deps = {
        name: parse_internal_dependencies(path, published_names)
        for name, path in manifests.items()
    }
    in_degree = {name: 0 for name in manifests}
    dependents: dict[str, list[str]] = {name: [] for name in manifests}
    for name, deps in internal_deps.items():
        for dep in deps:
            if dep not in manifests:
                msg = f"{name} depends on unknown crate {dep}"
                raise ValueError(msg)
            in_degree[name] += 1
            dependents[dep].append(name)

    queue: deque[str] = deque(
        sorted(name for name, degree in in_degree.items() if degree == 0)
    )
    ordered: list[str] = []
    while queue:
        current = queue.popleft()
        ordered.append(current)
        for child in sorted(dependents[current]):
            in_degree[child] -= 1
            if in_degree[child] == 0:
                queue.append(child)

    if len(ordered) != len(manifests):
        msg = "cycle detected in workspace crate dependency graph"
        raise ValueError(msg)
    return ordered


def workspace_internal_dep_versions(cargo_toml: Path) -> dict[str, str]:
    """Return workspace path dependency name -> version."""
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    deps = data.get("workspace", {}).get("dependencies", {})
    versions: dict[str, str] = {}
    if not isinstance(deps, dict):
        return versions
    for name, spec in deps.items():
        if not isinstance(spec, dict):
            continue
        path = spec.get("path")
        if not isinstance(path, str) or not path.startswith("crates/"):
            continue
        version = spec.get("version")
        if isinstance(version, str):
            versions[name] = version
    return versions


def validate_workspace_dep_versions(repo_root: Path) -> list[str]:
    """Ensure internal dep versions match workspace.package.version."""
    cargo_toml = repo_root / "Cargo.toml"
    workspace_version = read_workspace_version(cargo_toml)
    dep_versions = workspace_internal_dep_versions(cargo_toml)
    errors: list[str] = []
    for name, version in sorted(dep_versions.items()):
        if version != workspace_version:
            errors.append(
                f"workspace.dependencies.{name}.version is {version!r}, "
                f"expected {workspace_version!r}"
            )
    return errors


def inherits_workspace_field(package: dict[str, object], field: str) -> bool:
    """Return True when package.<field> is inherited from the workspace."""
    value = package.get(field)
    return isinstance(value, dict) and value.get("workspace") is True


def read_workspace_package_table(cargo_toml: Path) -> dict[str, object]:
    """Return [workspace.package] from the root Cargo.toml."""
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    package = data.get("workspace", {}).get("package", {})
    if isinstance(package, dict):
        return package
    return {}


def validate_workspace_rust_version(
    repo_root: Path, workspace_package: dict[str, object]
) -> list[str]:
    """Require the dev toolchain to be at least the workspace MSRV.

    The toolchain may lead the MSRV (Renovate tracks latest stable); the MSRV
    is held at the lowest Rust shipped by enabled distro targets (see
    CONTRIBUTING "Rust toolchain and MSRV policy").
    """
    channel = read_toolchain_channel(repo_root)
    if channel is None:
        return []
    try:
        toolchain = parse_rust_version(channel)
    except ValueError:
        return []
    actual = workspace_package.get("rust-version")
    try:
        msrv = parse_rust_version(actual) if isinstance(actual, str) else None
    except ValueError:
        msrv = None
    if msrv is None:
        return [
            f"workspace.package.rust-version is {actual!r}, "
            "expected a numeric version such as '1.98'"
        ]
    if msrv <= toolchain:
        return []
    return [
        f"workspace.package.rust-version {actual!r} is newer than "
        f"toolchain channel {channel!r}"
    ]


def validate_registry_metadata(
    repo_root: Path, manifests: dict[str, Path]
) -> list[str]:
    """Ensure published crates inherit crates.io discovery metadata."""
    errors: list[str] = []
    workspace_package = read_workspace_package_table(repo_root / "Cargo.toml")
    for field in REGISTRY_INHERIT_FIELDS:
        if field not in workspace_package:
            errors.append(
                f"workspace.package.{field} is missing (needed for crates.io)"
            )
    errors.extend(
        validate_workspace_rust_version(repo_root, workspace_package)
    )

    for name, path in sorted(manifests.items()):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        package = data.get("package", {})
        if not isinstance(package, dict):
            errors.append(f"{name}: missing [package] table")
            continue
        for field in REGISTRY_INHERIT_FIELDS:
            if not inherits_workspace_field(package, field):
                errors.append(f"{name}: {field}.workspace = true is required")
    return errors


def validate_crate_descriptions(manifests: dict[str, Path]) -> list[str]:
    """Require verilyze in crate descriptions; reject en/em dashes."""
    errors: list[str] = []
    en_dash = "\u2013"
    em_dash = "\u2014"
    for name, path in sorted(manifests.items()):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        package = data.get("package", {})
        description = (
            package.get("description") if isinstance(package, dict) else None
        )
        if not isinstance(description, str) or not description.strip():
            errors.append(f"{name}: missing package.description")
            continue
        if "verilyze" not in description.casefold():
            errors.append(f"{name}: description must mention verilyze")
        if en_dash in description or em_dash in description:
            errors.append(
                f"{name}: description has an en/em dash; use -- or -"
            )
    return errors


def validate_manifest_publish_flags(manifests: dict[str, Path]) -> list[str]:
    """Fail when a production crate still sets publish = false."""
    errors: list[str] = []
    for name, path in sorted(manifests.items()):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        package = data.get("package", {})
        if package.get("publish") is False:
            errors.append(f"{name}: publish = false blocks crates.io")
    return errors


def discover_workspace_crate_names(repo_root: Path) -> dict[str, Path]:
    """Map every package name under crates/ to its Cargo.toml path."""
    manifests: dict[str, Path] = {}
    crates_root = repo_root / "crates"
    if not crates_root.is_dir():
        return manifests
    for manifest in sorted(crates_root.rglob("Cargo.toml")):
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        name = data.get("package", {}).get("name")
        if isinstance(name, str):
            manifests[name] = manifest
    return manifests


def validate_all_workspace_crates_published(
    repo_root: Path, manifests: dict[str, Path]
) -> list[str]:
    """Fail when a crates/ package is omitted from auto-discovery.

    Crates that set ``publish = false`` are excluded (e.g. fuzz helpers).
    """
    errors: list[str] = []
    publishable = set(manifests)
    discovered = discover_workspace_crate_names(repo_root)
    for name, path in sorted(discovered.items()):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        should_publish = package_is_publishable(data)
        if should_publish and name not in publishable:
            errors.append(
                f"{name}: present under crates/ but missing from publish set"
            )
        elif not should_publish and name in publishable:
            errors.append(
                f"{name}: marked private but included in publish set"
            )
    return errors


def validate_vlz_assets(repo_root: Path) -> list[str]:
    """Ensure vlz crate assets match repo sources of truth."""
    errors: list[str] = []
    config_src = repo_root / "scripts" / "config-comments.toml"
    config_dst = (
        repo_root
        / "crates"
        / "core"
        / "vlz"
        / "assets"
        / "config-comments.toml"
    )
    man_src = repo_root / "man" / "vlz.1"
    man_dst = repo_root / "crates" / "core" / "vlz" / "assets" / "vlz.1"
    pairs = ((config_src, config_dst), (man_src, man_dst))
    for src, dst in pairs:
        if not dst.is_file():
            errors.append(f"missing vlz asset: {dst.relative_to(repo_root)}")
            continue
        if src.read_text(encoding="utf-8") != dst.read_text(encoding="utf-8"):
            rel = dst.relative_to(repo_root)
            errors.append(
                f"{rel} is out of sync; run make sync-vlz-crate-assets"
            )
    return errors


def default_feature_set(manifest_path: Path) -> set[str]:
    """Return default Cargo features for the crate manifest."""
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    features = data.get("features", {})
    if not isinstance(features, dict):
        return set()
    default = features.get("default", [])
    if isinstance(default, list):
        return {str(item) for item in default}
    return set()


def list_vlz_package_binaries(crate_name: str, repo_root: Path) -> set[str]:
    """Return binary names installed by default (default features only)."""
    if crate_name != "vlz":
        return set()
    manifest = repo_root / "crates" / "core" / "vlz" / "Cargo.toml"
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    default_features = default_feature_set(manifest)
    binaries: set[str] = set()
    for entry in data.get("bin", []):
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str):
            continue
        required = entry.get("required-features", [])
        if isinstance(required, list) and required:
            if not all(str(item) in default_features for item in required):
                continue
        binaries.add(name)
    return binaries


def validate_vlz_install_binaries(repo_root: Path) -> list[str]:
    """Ensure only the vlz binary installs by default."""
    binaries = list_vlz_package_binaries("vlz", repo_root)
    extra = sorted(binaries - VLZ_INSTALL_BINARIES)
    if extra:
        return [f"vlz package exposes extra binaries: {', '.join(extra)}"]
    if "vlz" not in binaries:
        return ["vlz package is missing the vlz binary target"]
    return []


def run_cargo_package(
    crate: str, repo_root: Path
) -> subprocess.CompletedProcess[str]:
    """Run cargo package --locked for one workspace crate."""
    cmd = ["cargo", "package", "--locked", "-p", crate]
    if os.environ.get("VLZ_ALLOW_DIRTY_PACKAGE", "1") != "0":
        cmd.append("--allow-dirty")
    return subprocess.run(  # nosec B603
        cmd,
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )


def leaf_crates(manifests: dict[str, Path]) -> list[str]:
    """Return published crates with no internal workspace dependencies."""
    published_names = set(manifests)
    leaves = [
        name
        for name, path in sorted(manifests.items())
        if not parse_internal_dependencies(path, published_names)
    ]
    return leaves


def crate_registry_search_query(crate: str, version: str) -> str:
    """Return a cargo search query for an exact crate version."""
    return f"{crate} ={version}"


def is_publish_duplicate_error(output: str) -> bool:
    """Return True when cargo publish failed because the version exists."""
    lowered = output.casefold()
    return (
        "already uploaded" in lowered
        or "already exists on crates.io" in lowered
    )


def is_publish_rate_limit_error(output: str) -> bool:
    """Return True when cargo publish failed due to HTTP 429 rate limiting."""
    return _PUBLISH_RATE_LIMIT_RE.search(output) is not None


def _wait_secs_until_retry_at(retry_at: datetime, *, now: datetime) -> int:
    """Return seconds to wait for a retry timestamp, with clock-skew buffer."""
    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    diff_secs = (retry_at - now).total_seconds()
    if diff_secs <= 0:
        return PUBLISH_RATE_LIMIT_SKEW_SECS
    return math.ceil(diff_secs) + PUBLISH_RATE_LIMIT_SKEW_SECS


def _wait_secs_from_retry_after_value(
    value: str, *, now: datetime
) -> int | None:
    """Parse a Retry-After header value (seconds or HTTP-date)."""
    stripped = value.strip()
    if stripped.isdigit():
        seconds = int(stripped)
        if seconds <= 0:
            return PUBLISH_RATE_LIMIT_SKEW_SECS
        return seconds + PUBLISH_RATE_LIMIT_SKEW_SECS
    try:
        retry_at = parsedate_to_datetime(stripped)
    except (TypeError, ValueError):
        return None
    return _wait_secs_until_retry_at(retry_at, now=now)


def parse_publish_retry_after_secs(
    output: str, *, now: datetime
) -> int | None:
    """Return seconds to wait before retrying a crates.io publish 429.

    crates.io sets ``Retry-After`` to the same HTTP-date as the JSON error
    body. Modern cargo surfaces the body in compact errors; legacy cargo may
    dump response headers instead. Prefer the body, then header lines.
    """
    body_match = PUBLISH_RETRY_AFTER_BODY_RE.search(output)
    if body_match:
        parsed = _wait_secs_from_retry_after_value(
            body_match.group(1).strip(),
            now=now,
        )
        if parsed is not None:
            return parsed
    header_match = PUBLISH_RETRY_AFTER_HEADER_RE.search(output)
    if header_match:
        return _wait_secs_from_retry_after_value(
            header_match.group(1).strip(),
            now=now,
        )
    return None


def run_cargo_registry_search(
    crate: str, version: str, repo_root: Path
) -> subprocess.CompletedProcess[str]:
    """Run cargo search for an exact crate version."""
    return subprocess.run(  # nosec B603 B607
        [
            "cargo",
            "search",
            crate_registry_search_query(crate, version),
            "--limit",
            "1",
        ],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )


def crate_already_on_registry(
    crate: str, version: str, repo_root: Path
) -> bool:
    """Return True when crates.io already lists the given crate version.

    A failed registry lookup raises instead of treating the crate as
    unpublished.
    """
    result = run_cargo_registry_search(crate, version, repo_root)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        msg = f"crates.io lookup failed for {crate} {version}"
        if detail:
            msg = f"{msg}: {detail}"
        raise RuntimeError(msg)
    needle = f'= "{version}"'
    return needle in result.stdout


def crates_io_checksum(crate: str, version: str) -> str:
    """Return the crates.io sha256 checksum for one published crate version."""
    url = f"https://crates.io/api/v1/crates/{crate}/{version}"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "verilyze-release (crates.io checksum check)"},
    )
    try:
        with urllib.request.urlopen(  # nosec B310
            request, timeout=30
        ) as response:
            payload = json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        msg = f"crates.io checksum lookup failed for {crate} {version}: {exc}"
        raise RuntimeError(msg) from exc
    version_info = payload.get("version")
    if not isinstance(version_info, dict):
        msg = f"crates.io checksum lookup failed for {crate} {version}"
        raise RuntimeError(msg)
    checksum = version_info.get("checksum")
    if not isinstance(checksum, str) or not checksum:
        msg = f"crates.io checksum missing for {crate} {version}"
        raise RuntimeError(msg)
    return checksum


def local_crate_checksum(crate: str, version: str, repo_root: Path) -> str:
    """Return the sha256 of the locally packaged crate archive."""
    result = run_cargo_package(crate, repo_root)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        msg = f"cargo package -p {crate} failed"
        if detail:
            msg = f"{msg}: {detail}"
        raise RuntimeError(msg)
    archive = repo_root / "target" / "package" / f"{crate}-{version}.crate"
    if not archive.is_file():
        msg = f"missing packaged crate archive {archive}"
        raise RuntimeError(msg)
    digest = hashlib.sha256()
    with archive.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def published_crate_matches_local(
    crate: str, version: str, repo_root: Path
) -> bool:
    """Return True when the published crate matches the local package."""
    return crates_io_checksum(crate, version) == local_crate_checksum(
        crate, version, repo_root
    )


def run_cargo_publish(
    crate: str, repo_root: Path
) -> subprocess.CompletedProcess[str]:
    """Run cargo publish --locked for one workspace crate."""
    return subprocess.run(  # nosec B603 B607
        ["cargo", "publish", "--locked", "-p", crate],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )


def _utc_now() -> datetime:
    return datetime.now(UTC)


def publish_crate_with_retry(
    crate: str,
    repo_root: Path,
    *,
    max_retries: int = PUBLISH_RATE_LIMIT_MAX_RETRIES,
    sleep_fn: Callable[[float], None] | None = None,
    now_fn: Callable[[], datetime] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Publish one crate, retrying on crates.io HTTP 429 rate limits."""
    current_time = now_fn if now_fn is not None else _utc_now
    do_sleep = sleep_fn if sleep_fn is not None else time.sleep
    retries = max(0, max_retries)
    result: subprocess.CompletedProcess[str] | None = None
    for attempt in range(retries + 1):
        result = run_cargo_publish(crate, repo_root)
        if result.returncode == 0:
            return result
        combined = f"{result.stdout}\n{result.stderr}"
        if not is_publish_rate_limit_error(combined):
            return result
        if attempt >= retries:
            return result
        wait_secs = parse_publish_retry_after_secs(
            combined, now=current_time()
        )
        if wait_secs is None:
            wait_secs = PUBLISH_RATE_LIMIT_FALLBACK_SECS
        if wait_secs > PUBLISH_RATE_LIMIT_MAX_WAIT_SECS:
            print(
                f"cargo-publish-release: rate limited publishing {crate}; "
                f"server requested {wait_secs}s wait "
                f"(exceeds {PUBLISH_RATE_LIMIT_MAX_WAIT_SECS}s cap); "
                "re-run the release job after the throttle clears",
                flush=True,
            )
            return result
        print(
            f"cargo-publish-release: rate limited publishing {crate}; "
            f"retry {attempt + 1}/{retries} in {wait_secs}s",
            flush=True,
        )
        do_sleep(float(wait_secs))
    if result is None:
        msg = "publish_crate_with_retry did not invoke cargo publish"
        raise RuntimeError(msg)
    return result


def publish_release_crates(
    repo_root: Path,
    *,
    version: str | None = None,
) -> list[str]:
    """Publish workspace crates in order; return fatal error messages."""
    cargo_toml = repo_root / "Cargo.toml"
    workspace_version = version or read_workspace_version(cargo_toml)
    manifests = discover_crate_manifests(repo_root)
    errors: list[str] = []
    for crate in publish_order(manifests):
        try:
            already = crate_already_on_registry(
                crate, workspace_version, repo_root
            )
        except RuntimeError as exc:
            errors.append(str(exc))
            return errors
        if already:
            mismatch = _published_checksum_error(
                crate, workspace_version, repo_root
            )
            if mismatch:
                errors.append(mismatch)
                return errors
            print(
                f"cargo-publish-release: skip {crate} {workspace_version} "
                "(already published)"
            )
            continue
        print(f"cargo-publish-release: publishing {crate} {workspace_version}")
        result = publish_crate_with_retry(crate, repo_root)
        if result.returncode == 0:
            continue
        combined = f"{result.stdout}\n{result.stderr}"
        if is_publish_duplicate_error(combined):
            mismatch = _published_checksum_error(
                crate, workspace_version, repo_root
            )
            if mismatch:
                errors.append(mismatch)
                return errors
            print(
                f"cargo-publish-release: skip {crate} {workspace_version} "
                "(already published; registry index lag)"
            )
            continue
        errors.append(f"cargo publish -p {crate} failed:\n{combined.strip()}")
        return errors
    return errors


def _published_checksum_error(
    crate: str, version: str, repo_root: Path
) -> str | None:
    """Return an error when a published crate does not match local sources."""
    try:
        matches = published_crate_matches_local(crate, version, repo_root)
    except RuntimeError as exc:
        return str(exc)
    if matches:
        return None
    return (
        f"published crate {crate} {version} checksum does not match "
        "the local package"
    )


def check_crates_publish(
    repo_root: Path,
    *,
    package_leaves: bool = True,
) -> list[str]:
    """Run manifest validation and optional leaf-only cargo package checks."""
    errors: list[str] = []
    errors.extend(validate_workspace_dep_versions(repo_root))
    manifests = discover_crate_manifests(repo_root)
    errors.extend(
        validate_all_workspace_crates_published(repo_root, manifests)
    )
    errors.extend(validate_manifest_publish_flags(manifests))
    errors.extend(validate_registry_metadata(repo_root, manifests))
    errors.extend(validate_crate_descriptions(manifests))
    errors.extend(validate_vlz_assets(repo_root))
    errors.extend(validate_vlz_install_binaries(repo_root))
    if errors:
        return errors

    if package_leaves:
        for crate in leaf_crates(manifests):
            result = run_cargo_package(crate, repo_root)
            if result.returncode != 0:
                stderr = result.stderr.strip()
                errors.append(f"cargo package -p {crate} failed:\n{stderr}")
    return errors


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="crates.io publish helpers for the verilyze workspace"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate manifests and run cargo package / publish --dry-run",
    )
    parser.add_argument(
        "--list-order",
        action="store_true",
        help="Print bottom-up crates.io publish order",
    )
    parser.add_argument(
        "--manifest-only",
        action="store_true",
        help="With --check, skip cargo package and publish --dry-run",
    )
    parser.add_argument(
        "--publish",
        action="store_true",
        help="Publish workspace crates to crates.io in dependency order",
    )
    args = parser.parse_args(argv)
    repo_root = get_repo_root()

    if args.publish:
        errors = publish_release_crates(repo_root)
        if errors:
            for err in errors:
                print(f"error: {err}", file=sys.stderr)
            return 1
        print("cargo-publish-release: OK")
        return 0

    if args.list_order:
        manifests = discover_crate_manifests(repo_root)
        for name in publish_order(manifests):
            print(name)
        return 0

    if args.check:
        errors = check_crates_publish(
            repo_root,
            package_leaves=not args.manifest_only,
        )
        if errors:
            for err in errors:
                print(f"error: {err}", file=sys.stderr)
            return 1
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
