#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Report whether a tag move is blocked by a published channel."""

import argparse
import json
import subprocess  # nosec B404
import sys
import urllib.error
import urllib.request
from enum import Enum
from pathlib import Path

from scripts.crates_publish import discover_crate_manifests
from scripts.obs_repositories import (
    parse_package_disabled_repositories,
    parse_project_repository_paths,
)

USER_AGENT = "verilyze-release (channel state)"
DEFAULT_GHCR_REPOSITORY = "verilyze/verilyze"


class ChannelQueryError(RuntimeError):
    """A publish channel could not be queried."""


class PublishedChannel(Enum):
    """Channels that make a tag move unsafe."""

    CRATES_IO = "crates.io"
    OBS = "obs"
    GHCR = "ghcr"
    RELEASE_RUN = "release-run"


def get_repo_root() -> Path:
    """Return repository root (parent of scripts/)."""
    return Path(__file__).resolve().parent.parent


def _read_obs_coordinates(repo_root: Path) -> tuple[str, str]:
    project = ""
    package = ""
    env_path = repo_root / "packaging" / "obs" / "obs-project.env"
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("OBS_PROJECT="):
            project = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("OBS_PACKAGE="):
            package = line.split("=", 1)[1].strip().strip('"')
    if not project or not package:
        msg = "OBS project coordinates are missing"
        raise ChannelQueryError(msg)
    return project, package


def _http_get(url: str) -> tuple[int, bytes]:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(  # nosec B310
            request, timeout=30
        ) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        msg = f"query failed for {url}: {exc}"
        raise ChannelQueryError(msg) from exc


def crates_io_has_version(version: str, repo_root: Path) -> bool:
    """Return True when any publishable crate version is on crates.io."""
    for crate in discover_crate_manifests(repo_root):
        status, _body = _http_get(
            f"https://crates.io/api/v1/crates/{crate}/{version}"
        )
        if status == 404:
            continue
        if status != 200:
            msg = (
                f"crates.io lookup failed for {crate} {version}: "
                f"HTTP {status}"
            )
            raise ChannelQueryError(msg)
        return True
    return False


def _obs_build_targets(repo_root: Path) -> list[tuple[str, str]]:
    project_meta = (
        repo_root / "packaging" / "obs" / "project" / "_meta"
    ).read_text(encoding="utf-8")
    package_meta = (
        repo_root / "packaging" / "obs" / "rpm" / "_meta"
    ).read_text(encoding="utf-8")
    disabled = parse_package_disabled_repositories(package_meta)
    targets: list[tuple[str, str]] = []
    for name, path in parse_project_repository_paths(project_meta).items():
        if name in disabled:
            continue
        for arch in path.arches:
            targets.append((name, arch))
    return targets


def _obs_has_published_build(
    version: str, project: str, package: str, repo_root: Path
) -> bool:
    needle = f"verilyze-{version}-".encode()
    try:
        targets = _obs_build_targets(repo_root)
    except (OSError, ValueError) as exc:
        msg = f"OBS build target lookup failed: {exc}"
        raise ChannelQueryError(msg) from exc
    for repository, arch in targets:
        status, body = _http_get(
            "https://api.opensuse.org/public/build/"
            f"{project}/{repository}/{arch}/{package}"
        )
        if status == 404:
            continue
        if status != 200:
            msg = (
                "OBS published build lookup failed for "
                f"{repository}/{arch}: HTTP {status}"
            )
            raise ChannelQueryError(msg)
        if needle in body:
            return True
    return False


def obs_has_version(version: str, repo_root: Path) -> bool:
    """Return True when OBS has sources or a published build."""
    project, package = _read_obs_coordinates(repo_root)
    status, body = _http_get(
        f"https://api.opensuse.org/public/source/{project}/{package}"
    )
    if status not in {200, 404}:
        msg = f"OBS source lookup failed: HTTP {status}"
        raise ChannelQueryError(msg)
    if status == 200 and f"verilyze-{version}.tar.xz".encode() in body:
        return True
    return _obs_has_published_build(version, project, package, repo_root)


def ghcr_has_version_tag(version: str) -> bool:
    """Return True when GHCR already has the user-facing version tag."""
    token_status, token_body = _http_get(
        "https://ghcr.io/token?scope="
        f"repository:{DEFAULT_GHCR_REPOSITORY}:pull"
    )
    if token_status != 200:
        msg = f"GHCR token lookup failed: HTTP {token_status}"
        raise ChannelQueryError(msg)
    try:
        token = json.loads(token_body.decode())["token"]
    except (KeyError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        msg = "GHCR token lookup failed"
        raise ChannelQueryError(msg) from exc
    request = urllib.request.Request(
        f"https://ghcr.io/v2/{DEFAULT_GHCR_REPOSITORY}/manifests/{version}",
        headers={
            "User-Agent": USER_AGENT,
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.oci.image.index.v1+json, "
            "application/vnd.docker.distribution.manifest.v2+json",
        },
        method="HEAD",
    )
    try:
        with urllib.request.urlopen(  # nosec B310
            request, timeout=30
        ) as response:
            return bool(response.status == 200)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        msg = f"GHCR manifest lookup failed: HTTP {exc.code}"
        raise ChannelQueryError(msg) from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        msg = f"GHCR manifest lookup failed: {exc}"
        raise ChannelQueryError(msg) from exc


def release_run_in_progress(tag: str) -> bool:
    """Return True when a release workflow run for this tag is still active."""
    result = subprocess.run(  # nosec B603 B607
        [
            "gh",
            "run",
            "list",
            "--workflow=release.yml",
            "--limit",
            "30",
            "--json",
            "status,headBranch,event",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        msg = "could not list release workflow runs"
        if detail:
            msg = f"{msg}: {detail}"
        raise ChannelQueryError(msg)
    try:
        runs = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        msg = "could not parse release workflow runs"
        raise ChannelQueryError(msg) from exc
    if not isinstance(runs, list):
        msg = "could not parse release workflow runs"
        raise ChannelQueryError(msg)
    for run in runs:
        if not isinstance(run, dict):
            continue
        if run.get("headBranch") != tag:
            continue
        if run.get("status") in {
            "queued",
            "in_progress",
            "waiting",
            "pending",
        }:
            return True
    return False


def tag_move_blockers(tag: str, repo_root: Path) -> list[PublishedChannel]:
    """Return channels that already published this tag's version."""
    if not tag.startswith("v"):
        msg = f"release tag must start with v (got: {tag})"
        raise ValueError(msg)
    version = tag[1:]
    blockers: list[PublishedChannel] = []
    if crates_io_has_version(version, repo_root):
        blockers.append(PublishedChannel.CRATES_IO)
    if obs_has_version(version, repo_root):
        blockers.append(PublishedChannel.OBS)
    if ghcr_has_version_tag(version):
        blockers.append(PublishedChannel.GHCR)
    if release_run_in_progress(tag):
        blockers.append(PublishedChannel.RELEASE_RUN)
    return blockers


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Refuse a tag move after a release channel has published"
    )
    parser.add_argument("--tag", required=True, help="Release tag vX.Y.Z")
    args = parser.parse_args(argv)
    try:
        blockers = tag_move_blockers(args.tag, get_repo_root())
    except (ChannelQueryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not blockers:
        return 0
    names = ", ".join(channel.value for channel in blockers)
    print(
        f"error: refuse to move {args.tag}; already published or in progress: "
        f"{names}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
