#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""W5-4 public-repo proof harness (findings, coverage honesty, scan time)."""

import argparse
import json
import os
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import time
import tomllib
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema  # type: ignore[import-untyped]

COVERAGE_LOCK_FIRST = "lock-first"
COVERAGE_HONESTY = "lock-less-fail-closed"
ALLOWED_COVERAGES = frozenset({COVERAGE_LOCK_FIRST, COVERAGE_HONESTY})

DEFAULT_PIN_FILE = Path("tests/benchmark/public-repos.toml")
SYSTEM_CONFIG_PATH = Path("/etc/verilyze.conf")
SCHEMA_REL = Path("schemas/v1/report.json")
ALLOW_FILE_URL_ENV = "VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL"

FETCH_TIMEOUT_SECS = 180
SCAN_TIMEOUT_SECS = 300
MAX_CHECKOUT_BYTES = 80 * 1024 * 1024

LOCK_FIRST_OK_EXITS = frozenset({0, 86})
HARNESS_FAIL_EXITS = frozenset({1, 2, 3, 5, 6})
HONESTY_OK_EXIT = 4

REQUIRED_PIN_KEYS = ("name", "url", "sha", "coverage", "license", "notes")

SCAN_EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "__pycache__",
        ".tox",
        ".eggs",
        "dist",
        "build",
        "site-packages",
        "vendor",
        ".bundle",
        ".dart_tool",
    }
)
JS_LOCK_NAMES = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
)
PYTHON_LOCK_NAMES = (
    "pylock.toml",
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "Pipfile.lock",
)
PYTHON_MANIFEST_NAMES = frozenset(
    {"pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "requirements.txt"}
)
JAVA_MANIFEST_NAMES = frozenset(
    {"pom.xml", "build.gradle", "build.gradle.kts"}
)
RUBY_MANIFEST_NAMES = frozenset({"Gemfile", "gems.rb"})
DOTNET_EXTENSIONS = (".csproj", ".fsproj", ".vbproj")

EXPECTED_CORPUS: dict[str, dict[str, str]] = {
    "fd": {
        "url": "https://github.com/sharkdp/fd",
        "coverage": COVERAGE_LOCK_FIRST,
        "license": "MIT OR Apache-2.0",
    },
    "starlette": {
        "url": "https://github.com/Kludex/starlette",
        "coverage": COVERAGE_LOCK_FIRST,
        "license": "BSD-3-Clause",
    },
    "commander.js": {
        "url": "https://github.com/tj/commander.js",
        "coverage": COVERAGE_LOCK_FIRST,
        "license": "MIT",
    },
    "cobra": {
        "url": "https://github.com/spf13/cobra",
        "coverage": COVERAGE_LOCK_FIRST,
        "license": "Apache-2.0",
    },
    "symfony-demo": {
        "url": "https://github.com/symfony/demo",
        "coverage": COVERAGE_LOCK_FIRST,
        "license": "MIT",
    },
    "express": {
        "url": "https://github.com/expressjs/express",
        "coverage": COVERAGE_HONESTY,
        "license": "MIT",
    },
}

_GITHUB_URL_PREFIX = "https://github.com/"
_SHA_LEN = 40


@dataclass(frozen=True)
class RepoPin:
    """One SHA-pinned public repository in the proof corpus."""

    name: str
    url: str
    sha: str
    coverage: str
    license: str
    notes: str


def get_repo_root() -> Path:
    """Return repository root (parent of scripts/)."""
    return Path(__file__).resolve().parent.parent


def _is_hex_sha(value: str) -> bool:
    if len(value) != _SHA_LEN:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _github_url_ok(url: str) -> bool:
    if not url.startswith(_GITHUB_URL_PREFIX):
        return False
    rest = url[len(_GITHUB_URL_PREFIX) :]
    parts = rest.split("/")
    if len(parts) != 2:
        return False
    owner, repo = parts
    if not owner or not repo:
        return False
    allowed = set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
    )
    return set(owner) <= allowed and set(repo) <= allowed


def validate_pin(pin: RepoPin) -> list[str]:
    """Return shape errors for one pin."""
    errors: list[str] = []
    if not pin.name.strip():
        errors.append("pin name is empty")
    if not _github_url_ok(pin.url):
        errors.append(
            f"{pin.name}: url must be https://github.com/<owner>/<repo>"
        )
    if not _is_hex_sha(pin.sha):
        errors.append(f"{pin.name}: sha must be a 40-char lowercase hex SHA")
    if pin.coverage not in ALLOWED_COVERAGES:
        errors.append(
            f"{pin.name}: coverage must be {COVERAGE_LOCK_FIRST} or "
            f"{COVERAGE_HONESTY}"
        )
    if not pin.license.strip():
        errors.append(f"{pin.name}: license is empty")
    if not pin.notes.strip():
        errors.append(f"{pin.name}: notes is empty")
    return errors


def load_pins(path: Path) -> list[RepoPin]:
    """Load and validate the pin file."""
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as err:
        raise ValueError(f"cannot read pin file {path}: {err}") from err
    repos = raw.get("repos")
    if not isinstance(repos, list) or not repos:
        raise ValueError(f"{path}: missing [[repos]] entries")
    pins: list[RepoPin] = []
    seen: set[str] = set()
    for index, item in enumerate(repos):
        if not isinstance(item, dict):
            raise ValueError(f"{path}: repos[{index}] is not a table")
        missing = [key for key in REQUIRED_PIN_KEYS if key not in item]
        if missing:
            joined = ", ".join(missing)
            raise ValueError(f"{path}: repos[{index}] missing keys: {joined}")
        pin = RepoPin(
            name=str(item["name"]),
            url=str(item["url"]),
            sha=str(item["sha"]),
            coverage=str(item["coverage"]),
            license=str(item["license"]),
            notes=str(item["notes"]),
        )
        errors = validate_pin(pin)
        if errors:
            raise ValueError("; ".join(errors))
        if pin.name in seen:
            raise ValueError(f"{path}: duplicate pin name {pin.name!r}")
        seen.add(pin.name)
        pins.append(pin)
    return pins


def isolated_git_env(
    base: dict[str, str] | os._Environ[str] | None = None,
) -> dict[str, str]:
    """Return a Git environment that ignores host config, hooks, and LFS."""
    env = dict(base if base is not None else os.environ)
    for key in list(env):
        if key.startswith("GIT_"):
            env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GIT_ASKPASS"] = "echo"
    env["GCM_INTERACTIVE"] = "never"
    return env


def _file_url_allowed() -> bool:
    return os.environ.get(ALLOW_FILE_URL_ENV) == "1"


def _assert_checkout_url(url: str) -> None:
    if _github_url_ok(url):
        return
    if _file_url_allowed() and url.startswith("file://"):
        return
    raise ValueError("checkout url must be https://github.com/<owner>/<repo>")


def _git_isolation_args(hooks_dir: Path, *, allow_file: bool) -> list[str]:
    args = [
        "-c",
        f"core.hooksPath={hooks_dir}",
        "-c",
        "credential.helper=",
        "-c",
        "submodule.recurse=false",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.clean=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "filter.lfs.required=false",
    ]
    if allow_file:
        args.extend(["-c", "protocol.file.allow=always"])
    return args


def _run_git(  # pylint: disable=too-many-arguments
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
    hooks_dir: Path,
    allow_file: bool,
) -> subprocess.CompletedProcess[str]:
    cmd = ["git", *_git_isolation_args(hooks_dir, allow_file=allow_file)]
    cmd.extend(args)
    try:
        return subprocess.run(  # nosec B603
            cmd,
            cwd=cwd,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as err:
        joined = " ".join(args)
        raise RuntimeError(f"git {joined} timed out after {timeout}s") from err


def checkout_pin(
    pin: RepoPin,
    dest: Path,
    *,
    extra_env: dict[str, str] | None = None,
    timeout: int = FETCH_TIMEOUT_SECS,
) -> None:
    """Fetch ``pin.sha`` into ``dest`` with isolated Git settings."""
    _assert_checkout_url(pin.url)
    allow_file = pin.url.startswith("file://")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise RuntimeError(f"checkout dest already exists: {dest}")
    dest.mkdir()
    hooks_dir = dest.parent / f"{dest.name}-empty-hooks"
    hooks_dir.mkdir(exist_ok=True)
    env = isolated_git_env(os.environ)
    if extra_env:
        env.update(extra_env)
    env.update(isolated_git_env(env))
    init = _run_git(
        ["init"],
        cwd=dest,
        env=env,
        timeout=timeout,
        hooks_dir=hooks_dir,
        allow_file=allow_file,
    )
    if init.returncode != 0:
        raise RuntimeError(f"git init failed: {init.stderr.strip()}")
    remote = _run_git(
        ["remote", "add", "origin", pin.url],
        cwd=dest,
        env=env,
        timeout=timeout,
        hooks_dir=hooks_dir,
        allow_file=allow_file,
    )
    if remote.returncode != 0:
        raise RuntimeError(f"git remote add failed: {remote.stderr.strip()}")
    fetch = _run_git(
        ["fetch", "--no-tags", "--depth", "1", "origin", pin.sha],
        cwd=dest,
        env=env,
        timeout=timeout,
        hooks_dir=hooks_dir,
        allow_file=allow_file,
    )
    if fetch.returncode != 0:
        fetch = _run_git(
            ["fetch", "--no-tags", "origin", pin.sha],
            cwd=dest,
            env=env,
            timeout=timeout,
            hooks_dir=hooks_dir,
            allow_file=allow_file,
        )
    if fetch.returncode != 0:
        raise RuntimeError(
            f"git fetch of {pin.sha} failed: {fetch.stderr.strip()}"
        )
    checkout = _run_git(
        ["checkout", "--detach", "FETCH_HEAD"],
        cwd=dest,
        env=env,
        timeout=timeout,
        hooks_dir=hooks_dir,
        allow_file=allow_file,
    )
    if checkout.returncode != 0:
        raise RuntimeError(f"git checkout failed: {checkout.stderr.strip()}")
    head = _run_git(
        ["rev-parse", "HEAD"],
        cwd=dest,
        env=env,
        timeout=timeout,
        hooks_dir=hooks_dir,
        allow_file=allow_file,
    )
    got = head.stdout.strip()
    if got != pin.sha:
        raise RuntimeError(f"HEAD {got} does not match pinned SHA {pin.sha}")


def _walk_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            name for name in dirnames if name not in SCAN_EXCLUDE_DIRS
        ]
        for name in filenames:
            files.append(Path(dirpath) / name)
    return files


def checkout_size_bytes(root: Path) -> int:
    """Return checkout size in bytes, skipping discovery exclude dirs."""
    total = 0
    for path in _walk_files(root):
        try:
            total += path.stat().st_size
        except OSError:
            continue
    return total


def _has_lfs_attributes(root: Path) -> bool:
    for path in _walk_files(root):
        if path.name != ".gitattributes":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "filter=lfs" in text:
            return True
    return False


def _is_sbom_name(name: str) -> bool:
    if name in {"bom.json", "sbom.json"}:
        return True
    return name.endswith(".cdx.json") or name.endswith(".spdx.json")


def _is_requirements_name(name: str) -> bool:
    if name == "requirements.txt":
        return True
    if name.startswith("constraints"):
        return False
    return name.startswith("requirements") and name.endswith(".txt")


def _is_python_manifest(name: str) -> bool:
    return name in PYTHON_MANIFEST_NAMES or _is_requirements_name(name)


def _is_dotnet_manifest(name: str) -> bool:
    lower = name.lower()
    if lower == "packages.config":
        return True
    return any(lower.endswith(ext) for ext in DOTNET_EXTENSIONS)


def _has_named_file(
    start: Path,
    root: Path,
    names: tuple[str, ...] | frozenset[str],
) -> bool:
    current = start
    root_res = root.resolve()
    while True:
        for name in names:
            if (current / name).is_file():
                return True
        if current.resolve() == root_res:
            return False
        parent = current.parent
        if parent == current:
            return False
        current = parent


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _lock_first_manifest_error(  # pylint: disable=too-many-return-statements
    path: Path, root: Path
) -> str | None:
    """Return an error when a lock-first manifest lacks its lock file."""
    name = path.name
    parent = path.parent
    rel = _rel(path, root)
    if name == "Cargo.toml" and not _has_named_file(
        parent, root, ("Cargo.lock",)
    ):
        return f"Cargo.toml without Cargo.lock at {rel}"
    if name == "go.mod":
        return None
    if _is_python_manifest(name):
        if name == "Pipfile":
            if not (parent / "Pipfile.lock").is_file():
                return f"lock-less Pipfile at {rel}"
            return None
        if not _has_named_file(parent, root, PYTHON_LOCK_NAMES):
            return f"lock-less Python manifest at {rel}"
        return None
    if name == "composer.json" and not _has_named_file(
        parent, root, ("composer.lock",)
    ):
        return f"lock-less composer.json at {rel}"
    if name in RUBY_MANIFEST_NAMES and not _has_named_file(
        parent, root, ("Gemfile.lock",)
    ):
        return f"lock-less Ruby manifest at {rel}"
    if name in JAVA_MANIFEST_NAMES and not _has_named_file(
        parent, root, ("gradle.lockfile",)
    ):
        return f"lock-less Java manifest at {rel}"
    if _is_dotnet_manifest(name) and not _has_named_file(
        parent, root, ("packages.lock.json",)
    ):
        return f"lock-less .NET manifest at {rel}"
    if name == "pubspec.yaml" and not (parent / "pubspec.lock").is_file():
        return f"lock-less pubspec.yaml at {rel}"
    return None


def _is_lock_first_manifest(name: str) -> bool:
    if name in {"Cargo.toml", "go.mod", "composer.json", "pubspec.yaml"}:
        return True
    if name in RUBY_MANIFEST_NAMES or name in JAVA_MANIFEST_NAMES:
        return True
    return _is_python_manifest(name) or _is_dotnet_manifest(name)


def tree_coverage_errors(root: Path, coverage: str) -> list[str]:
    """Return errors when discovered manifests do not match ``coverage``."""
    errors: list[str] = []
    honesty_hits = 0
    lock_first_hits = 0
    for path in _walk_files(root):
        name = path.name
        parent = path.parent
        rel = _rel(path, root)
        if _is_sbom_name(name):
            errors.append(f"unexpected SBOM {rel}")
            continue
        if name == "package.json":
            locked = _has_named_file(parent, root, JS_LOCK_NAMES)
            if coverage == COVERAGE_LOCK_FIRST:
                lock_first_hits += 1
                if not locked:
                    errors.append(f"lock-less package.json at {rel}")
            elif not locked:
                honesty_hits += 1
            else:
                errors.append(
                    f"honesty pin has a JavaScript lock next to {rel}"
                )
            continue
        if coverage != COVERAGE_LOCK_FIRST:
            continue
        if not _is_lock_first_manifest(name):
            continue
        lock_first_hits += 1
        err = _lock_first_manifest_error(path, root)
        if err is not None:
            errors.append(err)
    if coverage == COVERAGE_LOCK_FIRST and lock_first_hits == 0:
        errors.append("lock-first pin discovered no language manifests")
    if coverage == COVERAGE_HONESTY and honesty_hits == 0:
        errors.append("honesty pin needs a lock-less package.json")
    return errors


def inspect_checkout_tree(root: Path, coverage: str) -> list[str]:
    """Inspect LFS, size, and coverage class for a checkout."""
    errors: list[str] = []
    if _has_lfs_attributes(root):
        errors.append("checkout uses Git LFS filters")
    size = checkout_size_bytes(root)
    if size > MAX_CHECKOUT_BYTES:
        errors.append(
            f"checkout size {size} exceeds {MAX_CHECKOUT_BYTES} bytes"
        )
    errors.extend(tree_coverage_errors(root, coverage))
    return errors


def _coverage_statuses(report: dict[str, Any]) -> list[str]:
    entries = report.get("manifest_coverage")
    if not isinstance(entries, list):
        return []
    statuses: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if "status" not in entry:
            continue
        statuses.append(str(entry["status"]))
    return statuses


def classify_measurement(
    coverage: str,
    exit_code: int,
    report: dict[str, Any] | None,
) -> list[str]:
    """Return errors for a scan that is not a successful measurement."""
    errors: list[str] = []
    if report is None:
        errors.append("missing JSON report")
        return errors
    statuses = _coverage_statuses(report)
    if exit_code in HARNESS_FAIL_EXITS:
        errors.append(f"harness or environment exit {exit_code}")
    if coverage == COVERAGE_LOCK_FIRST:
        if exit_code not in LOCK_FIRST_OK_EXITS:
            errors.append(
                f"lock-first scan exited {exit_code}, expected 0 or 86"
            )
        if not statuses:
            errors.append("lock-first report has no manifest_coverage")
        for status in statuses:
            if status != "scanned_transitive":
                errors.append(
                    "lock-first coverage status "
                    f"{status} is not scanned_transitive"
                )
        return errors
    if coverage == COVERAGE_HONESTY:
        if exit_code != HONESTY_OK_EXIT:
            errors.append(f"honesty scan exited {exit_code}, expected 4")
        if "failed_resolution" not in statuses:
            errors.append("honesty report lacks failed_resolution")
        if "scanned_direct_only" in statuses:
            errors.append(
                "honesty report used scanned_direct_only without opt-in"
            )
        return errors
    errors.append(f"unknown coverage class {coverage}")
    return errors


def summarize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Count findings, CVEs, classes, severities, and coverage."""
    findings = report.get("findings")
    if not isinstance(findings, list):
        findings = []
    finding_class: Counter[str] = Counter()
    severity: Counter[str] = Counter()
    cve_count = 0
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        cves = finding.get("cves")
        if not isinstance(cves, list):
            continue
        for cve in cves:
            if not isinstance(cve, dict):
                continue
            cve_count += 1
            finding_class[str(cve.get("finding_class", "vulnerability"))] += 1
            severity[str(cve.get("severity", "UNKNOWN"))] += 1
    coverage = Counter(_coverage_statuses(report))
    return {
        "finding_count": len(findings),
        "cve_count": cve_count,
        "finding_class": dict(finding_class),
        "severity": dict(severity),
        "coverage": dict(coverage),
    }


def host_isolation_errors(
    *,
    system_config: Path = SYSTEM_CONFIG_PATH,
    euid: int | None = None,
) -> list[str]:
    """Return errors when the host would leak config or privileged paths."""
    errors: list[str] = []
    uid = os.geteuid() if euid is None else euid
    if uid == 0:
        errors.append(
            "public-repo benchmark must run unprivileged, not as root"
        )
    if system_config.is_file():
        errors.append(
            f"system config {system_config} is present; refuse to scan"
        )
    return errors


def isolated_scan_env(work: Path) -> dict[str, str]:
    """Return an environment with empty XDG dirs and no VLZ_* overrides."""
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("VLZ_")
    }
    config_home = work / "xdg-config"
    cache_home = work / "xdg-cache"
    data_home = work / "xdg-data"
    for path in (config_home, cache_home, data_home):
        path.mkdir(parents=True, exist_ok=True)
    env["XDG_CONFIG_HOME"] = str(config_home)
    env["XDG_CACHE_HOME"] = str(cache_home)
    env["XDG_DATA_HOME"] = str(data_home)
    env["HOME"] = str(work / "home")
    Path(env["HOME"]).mkdir(parents=True, exist_ok=True)
    return env


def scan_argv(  # pylint: disable=too-many-arguments
    *,
    vlz: Path,
    root: Path,
    report: Path,
    cache_db: Path,
    ignore_db: Path,
    config: Path,
) -> list[str]:
    """Build the isolated default JSON scan command."""
    return [
        str(vlz),
        "-c",
        str(config),
        "scan",
        str(root),
        "--format",
        "json",
        "--output",
        str(report),
        "--cache-db",
        str(cache_db),
        "--ignore-db",
        str(ignore_db),
    ]


def go_resolution_path(*, go_on_path: bool) -> str:
    """Record whether a default Go scan can use ``go list`` or ``go.sum``."""
    if go_on_path:
        return "go_list"
    return "go_sum"


def validate_report(report: dict[str, Any], schema_path: Path) -> None:
    """Validate ``report`` against the committed JSON schema."""
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(report, schema)


def _vlz_version(vlz: Path, env: dict[str, str]) -> str:
    proc = subprocess.run(  # nosec B603
        [str(vlz), "--version"],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    text = (proc.stdout or proc.stderr).strip()
    if text:
        return text.splitlines()[0]
    return "unknown"


def _default_vlz(root: Path) -> Path:
    release = root / "target" / "release" / "vlz"
    debug = root / "target" / "debug" / "vlz"
    if release.is_file():
        return release
    if debug.is_file():
        return debug
    raise FileNotFoundError("vlz binary not found; run make release")


def _scan_checkout(  # pylint: disable=too-many-arguments,too-many-locals
    *,
    vlz: Path,
    checkout: Path,
    work: Path,
    output_dir: Path,
    pin: RepoPin,
    schema_path: Path,
) -> tuple[int, int, dict[str, Any] | None, str]:
    """Run an isolated scan and return exit, ms, report, stderr."""
    config = work / "empty.conf"
    config.write_text("# isolated public-repo scan\n", encoding="utf-8")
    report_path = work / "report.json"
    env = isolated_scan_env(work)
    argv = scan_argv(
        vlz=vlz,
        root=checkout,
        report=report_path,
        cache_db=work / "cache.redb",
        ignore_db=work / "ignore.json",
        config=config,
    )
    started = time.perf_counter()
    try:
        proc = subprocess.run(  # nosec B603
            argv,
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=SCAN_TIMEOUT_SECS,
        )
    except subprocess.TimeoutExpired as err:
        raise RuntimeError(
            f"scan timed out after {SCAN_TIMEOUT_SECS}s"
        ) from err
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    report: dict[str, Any] | None = None
    if report_path.is_file():
        loaded = json.loads(report_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            report = loaded
            validate_report(report, schema_path)
            dest_report = output_dir / f"{pin.name}.json"
            dest_report.write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )
    return proc.returncode, elapsed_ms, report, proc.stderr


def _measure_one_pin(  # pylint: disable=too-many-locals
    *,
    pin: RepoPin,
    vlz: Path,
    output_dir: Path,
    schema_path: Path,
    go_on_path: bool,
) -> tuple[dict[str, Any], bool]:
    """Checkout, scan, and classify one pin. Second value is success."""
    pin_result: dict[str, Any] = {
        "name": pin.name,
        "url": pin.url,
        "sha": pin.sha,
        "coverage": pin.coverage,
        "license": pin.license,
    }
    try:
        with tempfile.TemporaryDirectory(prefix=f"vlz-pub-{pin.name}-") as tmp:
            work = Path(tmp)
            checkout = work / "src"
            checkout_pin(pin, checkout)
            tree_errors = inspect_checkout_tree(checkout, pin.coverage)
            if tree_errors:
                raise RuntimeError("; ".join(tree_errors))
            exit_code, elapsed_ms, report, stderr = _scan_checkout(
                vlz=vlz,
                checkout=checkout,
                work=work,
                output_dir=output_dir,
                pin=pin,
                schema_path=schema_path,
            )
            errors = classify_measurement(pin.coverage, exit_code, report)
            pin_result["exit_code"] = exit_code
            pin_result["scan_ms"] = elapsed_ms
            pin_result["osv_dated"] = True
            if pin.name == "cobra":
                pin_result["go_resolution"] = go_resolution_path(
                    go_on_path=go_on_path
                )
            if report is not None:
                pin_result["summary"] = summarize_report(report)
            if errors:
                pin_result["errors"] = errors
                if stderr:
                    pin_result["stderr"] = stderr[-4000:]
                joined = "; ".join(errors)
                print(
                    f"FAIL {pin.name} exit={exit_code} {elapsed_ms}ms: "
                    f"{joined}",
                    file=sys.stderr,
                )
                return pin_result, False
            summary = pin_result.get("summary", {})
            print(
                f"OK {pin.name} exit={exit_code} "
                f"findings={summary.get('finding_count', 0)} "
                f"cves={summary.get('cve_count', 0)} {elapsed_ms}ms"
            )
            return pin_result, True
    except (
        OSError,
        RuntimeError,
        ValueError,
        json.JSONDecodeError,
        jsonschema.ValidationError,
    ) as err:
        pin_result["errors"] = [str(err)]
        print(f"FAIL {pin.name}: {err}", file=sys.stderr)
        return pin_result, False


def run_live(  # pylint: disable=too-many-locals
    *,
    pins: list[RepoPin],
    vlz: Path,
    output_dir: Path,
    repo_root: Path,
) -> int:
    """Clone, scan, and summarize every pin. Return process exit code."""
    isolation = host_isolation_errors()
    if isolation:
        for err in isolation:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    output_dir.mkdir(parents=True, exist_ok=True)
    schema_path = repo_root / SCHEMA_REL
    go_on_path = shutil.which("go") is not None
    results: list[dict[str, Any]] = []
    failed = 0
    measured_at = datetime.now(UTC).replace(microsecond=0).isoformat()
    with tempfile.TemporaryDirectory(prefix="vlz-ver-") as tmp:
        version_env = isolated_scan_env(Path(tmp))
        vlz_version = _vlz_version(vlz, version_env)
    for pin in pins:
        pin_result, ok = _measure_one_pin(
            pin=pin,
            vlz=vlz,
            output_dir=output_dir,
            schema_path=schema_path,
            go_on_path=go_on_path,
        )
        if not ok:
            failed += 1
        results.append(pin_result)
    summary_doc = {
        "measured_at_utc": measured_at,
        "vlz_version": vlz_version,
        "osv_dated": True,
        "repos": results,
    }
    summary_path = output_dir / "summary.json"
    summary_path.write_text(
        json.dumps(summary_doc, indent=2) + "\n", encoding="utf-8"
    )
    if failed:
        print(f"{failed}/{len(pins)} pins failed", file=sys.stderr)
        return 1
    print(f"{len(pins)} pins measured; wrote {summary_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry: offline pin check or live public-repo measurement."""
    parser = argparse.ArgumentParser(
        description="W5-4 public-repo proof harness"
    )
    parser.add_argument(
        "--check-pins",
        action="store_true",
        help="Validate the pin file without cloning",
    )
    parser.add_argument(
        "--pins",
        type=Path,
        default=None,
        help="Pin file (default: tests/benchmark/public-repos.toml)",
    )
    parser.add_argument(
        "--vlz",
        type=Path,
        default=None,
        help="Path to the vlz binary",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory for JSON reports and summary",
    )
    args = parser.parse_args(argv)
    root = get_repo_root()
    pin_path = args.pins if args.pins is not None else root / DEFAULT_PIN_FILE
    try:
        pins = load_pins(pin_path)
    except ValueError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 1
    if args.check_pins:
        for pin in pins:
            print(f"{pin.name} {pin.sha} {pin.coverage}")
        return 0
    vlz = args.vlz if args.vlz is not None else _default_vlz(root)
    output_dir = args.output_dir or (
        root / "reports" / "public-repo-benchmark"
    )
    return run_live(pins=pins, vlz=vlz, output_dir=output_dir, repo_root=root)


if __name__ == "__main__":
    raise SystemExit(main())
