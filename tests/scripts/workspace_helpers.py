# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared version and OBS constants for script tests (DRY with Cargo.toml)."""

import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

from tests.scripts.repo_root import repo_root

_REPO_ROOT = repo_root()
_OBS_ENV = _REPO_ROOT / "packaging" / "obs" / "obs-project.env"
_PYTEST_OBS_WORK_ROOT = _REPO_ROOT / "target" / "pytest-obs-work"
_CHANGES_HEADER_VERSION_RE = re.compile(r" - (\d+\.\d+\.\d+)\s*$")
_PYTEST_XDIST_WORKER_ENV = "PYTEST_XDIST_WORKER"


def _pytest_worker_segment() -> str:
    """Isolate OBS work dirs per pytest-xdist worker when parallelized."""
    worker = os.environ.get(_PYTEST_XDIST_WORKER_ENV, "")
    if not worker or worker == "master":
        return "master"
    safe_worker = re.sub(r"[^\w.-]+", "_", worker).strip("_")
    return safe_worker or "worker"


def pytest_obs_work_root() -> Path:
    return _PYTEST_OBS_WORK_ROOT


def _resolved_under_pytest_obs_work(path: Path) -> Path:
    resolved = path.resolve()
    root = _PYTEST_OBS_WORK_ROOT.resolve()
    if resolved == root:
        raise ValueError(
            f"path must be a subdirectory of {root}, not the root itself: {path}"
        )
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"path is outside {root}: {path}") from exc
    return resolved


def safe_rmtree_obs_work(path: Path) -> None:
    """Remove a per-test OBS work directory under ``target/pytest-obs-work/``."""
    if not str(path).strip():
        raise ValueError("path must be non-empty")
    if path.is_symlink():
        raise ValueError(f"path must not be a symlink: {path}")
    resolved = _resolved_under_pytest_obs_work(path)
    forbidden = {
        _REPO_ROOT.resolve(),
        (_REPO_ROOT / "target").resolve(),
        _PYTEST_OBS_WORK_ROOT.resolve(),
    }
    if resolved in forbidden:
        raise ValueError(f"refusing to remove forbidden path: {path}")
    if resolved.exists():
        shutil.rmtree(resolved)


def safe_rmtree_pytest_obs_work_root(path: Path | None = None) -> None:
    """Remove the entire ``target/pytest-obs-work/`` tree."""
    root = _PYTEST_OBS_WORK_ROOT.resolve()
    target = (path or _PYTEST_OBS_WORK_ROOT).resolve()
    if (path or _PYTEST_OBS_WORK_ROOT).is_symlink():
        raise ValueError(f"path must not be a symlink: {path or _PYTEST_OBS_WORK_ROOT}")
    if target != root:
        raise ValueError(f"path must be the exact pytest obs work root: {root}")
    if target.exists():
        shutil.rmtree(target)


def workspace_semver(cargo_toml: Path | None = None) -> str:
    """Read [workspace.package].version from the root Cargo.toml."""
    path = cargo_toml or (_REPO_ROOT / "Cargo.toml")
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    return str(data["workspace"]["package"]["version"])


def obs_package_name(env_path: Path | None = None) -> str:
    """Read OBS_PACKAGE from obs-project.env."""
    path = env_path or _OBS_ENV
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() == "OBS_PACKAGE":
            return value.strip()
    raise ValueError(f"OBS_PACKAGE is missing in {path}")


def obs_enabled_build_repositories(repo_root: Path | None = None) -> tuple[str, ...]:
    """Derive enabled OBS build repositories from committed _meta files."""
    from scripts.obs_repositories import load_enabled_build_repositories

    root = repo_root or _REPO_ROOT
    return load_enabled_build_repositories(root)


def obs_changes_version_marker(version: str) -> str:
    """Return the version token used in OBS .changes entry headers."""
    return f" - {version}\n"


def top_obs_changes_version(changes_text: str) -> str | None:
    """Return the version from the newest .changes entry header."""
    stripped = changes_text.lstrip("\n")
    if not stripped:
        return None
    header_block = stripped.split("-------------------------------------------------------------------\n", 2)
    if len(header_block) < 2:
        return None
    for line in header_block[1].splitlines():
        match = _CHANGES_HEADER_VERSION_RE.search(line)
        if match:
            return match.group(1)
    return None


def obs_dry_run_work_dir(test_key: str) -> Path:
    """Staging directory for OBS dry-run tests that run ``cargo vendor``.

    Uses ``target/pytest-obs-work/`` under the repo instead of pytest's default
    ``tmp_path`` (often ``/tmp``) so vendoring is less likely to hit disk quotas.
    """
    safe_key = re.sub(r"[^\w.-]+", "_", test_key).strip("_") or "obs-work"
    worker = _pytest_worker_segment()
    work = _PYTEST_OBS_WORK_ROOT / worker / safe_key
    if work.exists():
        safe_rmtree_obs_work(work)
    work.mkdir(parents=True)
    return work


# Mock CVE provider registered only by vlz/testing builds.
TESTING_PROVIDER_MARKER = "cve_returning"
PRODUCTION_PROBE_PROVIDER = "vlz-production-probe"
_LLVM_COV_DIR_PREFIX = "llvm-cov"
_LLVM_COV_ENV_KEYS = (
    "CARGO_TARGET_DIR",
    "LLVM_PROFILE_FILE",
    "CARGO_LLVM_COV",
    "CARGO_LLVM_COV_TARGET_DIR",
    "CARGO_LLVM_COV_BUILD_DIR",
    "__CARGO_LLVM_COV_RUSTC_WRAPPER",
    "__CARGO_LLVM_COV_RUSTC_WRAPPER_CRATE_NAMES",
    "__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS",
)


def _path_is_llvm_cov_tree(path: Path) -> bool:
    return any(part.startswith(_LLVM_COV_DIR_PREFIX) for part in path.parts)


def _strip_instrument_coverage_flags(rustflags: str) -> str:
    tokens = rustflags.split()
    kept: list[str] = []
    skip_next = False
    for index, token in enumerate(tokens):
        if skip_next:
            skip_next = False
            continue
        if token in {"-C", "--codegen"} and index + 1 < len(tokens):
            nxt = tokens[index + 1]
            if "instrument-coverage" in nxt or "llvm-cov" in nxt:
                skip_next = True
                continue
        if "instrument-coverage" in token or "llvm-cov" in token:
            continue
        kept.append(token)
    return " ".join(kept)


def production_vlz_build_env(
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return an environment that builds uninstrumented production vlz."""
    env = dict(os.environ if base_env is None else base_env)
    for key in _LLVM_COV_ENV_KEYS:
        env.pop(key, None)
    wrapper = env.get("RUSTC_WRAPPER", "")
    if "llvm-cov" in wrapper:
        env.pop("RUSTC_WRAPPER", None)
    rustflags = env.get("RUSTFLAGS")
    if rustflags:
        cleaned = _strip_instrument_coverage_flags(rustflags)
        if cleaned:
            env["RUSTFLAGS"] = cleaned
        else:
            env.pop("RUSTFLAGS", None)
    rustdocflags = env.get("RUSTDOCFLAGS")
    if rustdocflags:
        cleaned = _strip_instrument_coverage_flags(rustdocflags)
        if cleaned:
            env["RUSTDOCFLAGS"] = cleaned
        else:
            env.pop("RUSTDOCFLAGS", None)
    return env


def _absolute_target_dir(raw: str) -> Path:
    path = Path(raw)
    if path.is_absolute():
        return path
    return _REPO_ROOT / path


def production_vlz_search_paths() -> list[Path]:
    """Candidate vlz binaries for live OSV scans, in preference order."""
    paths: list[Path] = []
    env_bin = os.environ.get("VLZ_BIN")
    if env_bin:
        paths.append(Path(env_bin))
    paths.append(_REPO_ROOT / "target" / "release" / "vlz")
    paths.append(_REPO_ROOT / "target" / "debug" / "vlz")
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        target_dir = _absolute_target_dir(cargo_target)
        paths.append(target_dir / "release" / "vlz")
        paths.append(target_dir / "debug" / "vlz")
    unique: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        if path in seen:
            continue
        seen.add(path)
        unique.append(path)
    return unique


def is_production_vlz_bin(path: Path) -> bool:
    """Return True when path is a vlz binary that queries live OSV."""
    if not path.is_file() or _path_is_llvm_cov_tree(path):
        return False
    try:
        proc = subprocess.run(
            [
                str(path),
                "scan",
                os.devnull,
                "--offline",
                "--provider",
                PRODUCTION_PROBE_PROVIDER,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    output = f"{proc.stdout}\n{proc.stderr}"
    if "possible values:" not in output:
        return False
    return TESTING_PROVIDER_MARKER not in output


def build_production_vlz() -> Path:
    """Build vlz without the testing feature into the default target dir."""
    cargo = shutil.which("cargo")
    if cargo is None:
        msg = "vlz binary not found; cargo not on PATH"
        raise RuntimeError(msg)
    subprocess.run(
        [cargo, "build", "-p", "vlz", "--locked"],
        cwd=_REPO_ROOT,
        check=True,
        env=production_vlz_build_env(),
    )
    candidate = _REPO_ROOT / "target" / "debug" / "vlz"
    if not is_production_vlz_bin(candidate):
        msg = f"production vlz build did not produce a usable binary: {candidate}"
        raise RuntimeError(msg)
    return candidate


def resolve_production_vlz_bin() -> Path:
    """Return a vlz binary that queries the real OSV provider."""
    for candidate in production_vlz_search_paths():
        if is_production_vlz_bin(candidate):
            return candidate
    return build_production_vlz()


def resolve_vlz_bin_for_tests() -> Path:
    """Locate vlz for subprocess smoke tests (honors CARGO_TARGET_DIR)."""
    env_bin = os.environ.get("VLZ_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return candidate

    cargo = shutil.which("cargo")
    if cargo is None:
        msg = "vlz binary not found; cargo not on PATH"
        raise RuntimeError(msg)

    proc = subprocess.run(
        [cargo, "metadata", "--format-version", "1", "--no-deps"],
        cwd=_REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    target_dir = Path(json.loads(proc.stdout)["target_directory"])
    search_dirs = [target_dir]
    default_target = _REPO_ROOT / "target"
    if default_target != target_dir:
        search_dirs.append(default_target)
    for base in search_dirs:
        for sub in ("release", "debug"):
            candidate = base / sub / "vlz"
            if candidate.is_file():
                return candidate
    msg = "vlz binary not found; run make release or set VLZ_BIN"
    raise RuntimeError(msg)
