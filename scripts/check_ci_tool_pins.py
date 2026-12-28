#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Fail when CI cargo tool pins drift from the shared pin file.

Required keys come from scripts/lib/ci-tool-versions.sh. Values are read
through vlz_ci_tool_version so this checker does not reimplement the pin
parser. Consumers must load those keys instead of copying version literals.
"""

import argparse
import json
import os
import re
import subprocess  # nosec B404
import sys
from pathlib import Path

PIN_FILE = Path(".github/ci-tool-versions.env")
HELPER = Path("scripts/lib/ci-tool-versions.sh")
ENSURE_AFL = Path("scripts/lib/ensure-cargo-afl.sh")
FUZZ_SH = Path("scripts/fuzz.sh")
CONTRIBUTING = Path("CONTRIBUTING.md")
MAKEFILE = Path("Makefile")
RENOVATE = Path("renovate.json")
WORKFLOW_DIR = Path(".github/workflows")
LOADER = "scripts/ci-load-tool-versions.sh"
PIN_FILE_NAME = ".github/ci-tool-versions.env"

TOOL_BY_KEY = {
    "CARGO_LLVM_COV_VERSION": "cargo-llvm-cov",
    "CARGO_DENY_VERSION": "cargo-deny",
    "CARGO_ABOUT_VERSION": "cargo-about",
    "CARGO_AFL_VERSION": "cargo-afl",
}
AFL_KEY = "AFL_PLUSPLUS_TAG"
KNOWN_KEYS = frozenset({*TOOL_BY_KEY, AFL_KEY})

SETUP_TARGETS = {
    "setup-cargo-deny": "vlz_ci_tool_version CARGO_DENY_VERSION",
    "setup-cargo-about": "vlz_ci_tool_version CARGO_ABOUT_VERSION",
    "setup-cargo-llvm-cov": "vlz_ci_tool_version CARGO_LLVM_COV_VERSION",
    "setup-cargo-afl": "vlz_ensure_cargo_afl",
}
RENOVATE_PACKAGES = frozenset(
    {*TOOL_BY_KEY.values(), "AFLplusplus/AFLplusplus"}
)
HOOKS = (
    Path("scripts/renovate-post-upgrade-licenses.sh"),
    Path("scripts/renovate-post-upgrade-deny-skips.sh"),
)

_TOOL_REF_RE = re.compile(
    r"(cargo-(?:llvm-cov|deny|about|afl))@"
    r"(\$\{\{\s*env\.[A-Za-z0-9_]+\s*\}\}|[^\s,]*)"
)
_LOADER_RUN_RE = re.compile(
    r"(?m)^\s*(?:-\s+)?run:\s+(?:\./)?scripts/ci-load-tool-versions\.sh\s*$"
)
_JOB_ID_RE = re.compile(r"^  ([A-Za-z_][A-Za-z0-9_-]*):\s*(?:#.*)?$")
_DENY_LITERAL_RE = re.compile(r'CARGO_DENY_VERSION:\s*"[^"]+"')
_AFL_TAG_RE = re.compile(r"\bv[0-9]+\.[0-9]+[A-Za-z][A-Za-z0-9._-]*\b")
_INSTALL_VERSION_LITERAL_RE = re.compile(
    r"cargo install cargo-(?:llvm-cov|deny|about|afl)\b"
    r"[^\n]*--version\s+[0-9]"
)
_CI_YML_SCRAPE_RE = re.compile(r"\.github/workflows/ci\.yml")


def get_repo_root() -> Path:
    """Return repository root (parent of scripts/)."""
    return Path(__file__).resolve().parent.parent


def _bash(root: Path, command: str) -> subprocess.CompletedProcess[str]:
    helper = root / HELPER
    env = dict(os.environ)
    env["VLZ_CI_TOOL_VERSIONS"] = str(root / PIN_FILE)
    return subprocess.run(  # nosec B603 B607
        [
            "bash",
            "-c",
            'set -euo pipefail; source "$1"; ' + command,
            "bash",
            str(helper),
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def load_required_keys(root: Path) -> tuple[list[str], list[str]]:
    """Return loader keys, or errors when the pin file cannot be read."""
    errors: list[str] = []
    helper = root / HELPER
    if not helper.is_file():
        return [], [f"pin helper missing: {HELPER}"]
    listed = _bash(
        root,
        'printf "%s\\n" "${VLZ_CI_TOOL_VERSION_KEYS[@]}"',
    )
    if listed.returncode != 0:
        detail = listed.stderr.strip() or "failed to list pin keys"
        return [], [detail]
    keys = [line for line in listed.stdout.splitlines() if line]
    if not keys:
        return [], ["pin helper listed no required keys"]
    for key in keys:
        loaded = _bash(root, f'vlz_ci_tool_version "{key}"')
        if loaded.returncode != 0:
            detail = loaded.stderr.strip() or f"{key} failed to load"
            errors.append(detail)
        if key not in KNOWN_KEYS:
            errors.append(
                f"{key} is required by the pin helper but has no "
                "consumer check; update scripts/check_ci_tool_pins.py"
            )
    return keys, errors


def _read(root: Path, rel: Path) -> str | None:
    path = root / rel
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8")


def _makefile_recipe(text: str, target: str) -> str | None:
    lines = text.splitlines()
    start = None
    prefix = f"{target}:"
    for index, line in enumerate(lines):
        if line.startswith(prefix):
            start = index + 1
            break
    if start is None:
        return None
    recipe: list[str] = []
    for line in lines[start:]:
        if line.startswith("\t"):
            recipe.append(line)
            continue
        if line.strip() == "":
            continue
        break
    return "\n".join(recipe)


def _workflow_jobs(text: str) -> list[tuple[str, str]]:
    """Return (job id, job body) pairs from a workflow file."""
    jobs: list[tuple[str, str]] = []
    in_jobs = False
    name: str | None = None
    body: list[str] = []
    for raw in text.splitlines():
        if not in_jobs:
            if raw.split("#", 1)[0].strip() == "jobs:":
                in_jobs = True
            continue
        if raw and not raw[0].isspace() and not raw.startswith("#"):
            break
        match = _JOB_ID_RE.match(raw)
        if match is not None:
            if name is not None:
                jobs.append((name, "\n".join(body)))
            name = match.group(1)
            body = [raw]
            continue
        if name is not None:
            body.append(raw)
    if name is not None:
        jobs.append((name, "\n".join(body)))
    return jobs


def _check_workflow_job(rel: str, job: str, text: str) -> list[str]:
    """Require one job to load pins before interpolating cargo tools."""
    errors: list[str] = []
    matches = list(_TOOL_REF_RE.finditer(text))
    if not matches:
        return errors
    prefix = f"{rel} job {job}"
    loader = _LOADER_RUN_RE.search(text)
    first_tool_at = matches[0].start()
    if loader is None:
        errors.append(f"{prefix}: cargo tool install requires {LOADER}")
    elif loader.start() > first_tool_at:
        errors.append(f"{prefix}: {LOADER} must run before cargo tool install")
    for match in matches:
        tool = match.group(1)
        ref = match.group(2)
        key = next(
            (name for name, crate in TOOL_BY_KEY.items() if crate == tool),
            None,
        )
        expected = "${{ env." + str(key) + " }}"
        if ref != expected:
            errors.append(
                f"{prefix}: {tool}@ must interpolate {expected}, "
                f"found {tool}@{ref}"
            )
    return errors


def check_workflows(root: Path) -> list[str]:
    """Require workflow installs to load pins before interpolating them."""
    errors: list[str] = []
    workflow_dir = root / WORKFLOW_DIR
    if not workflow_dir.is_dir():
        return [f"workflow directory missing: {WORKFLOW_DIR}"]
    for path in sorted(workflow_dir.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(root).as_posix()
        if _DENY_LITERAL_RE.search(text):
            errors.append(
                f"{rel}: CARGO_DENY_VERSION must not be a quoted literal"
            )
        matches = list(_TOOL_REF_RE.finditer(text))
        if not matches:
            continue
        jobs = _workflow_jobs(text)
        if not jobs:
            errors.append(f"{rel}: cargo tool install requires workflow jobs")
            continue
        job_matches = 0
        for job_name, job_text in jobs:
            job_matches += len(list(_TOOL_REF_RE.finditer(job_text)))
            errors.extend(_check_workflow_job(rel, job_name, job_text))
        if job_matches != len(matches):
            errors.append(
                f"{rel}: cargo tool install must stay inside a workflow job"
            )
    return errors


def check_makefile(root: Path) -> list[str]:
    """Require Makefile setup targets to read the shared pin helper."""
    text = _read(root, MAKEFILE)
    if text is None:
        return [f"missing {MAKEFILE}"]
    errors: list[str] = []
    for target, needle in SETUP_TARGETS.items():
        recipe = _makefile_recipe(text, target)
        if recipe is None:
            errors.append(f"Makefile: missing {target}")
            continue
        if needle not in recipe:
            errors.append(f"Makefile: {target} must read pins via {needle}")
        if _CI_YML_SCRAPE_RE.search(recipe):
            errors.append(
                f"Makefile: {target} must not scrape "
                ".github/workflows/ci.yml"
            )
        if _INSTALL_VERSION_LITERAL_RE.search(recipe):
            errors.append(
                f"Makefile: {target} must not hard-code a tool version"
            )
        if (
            target != "setup-cargo-afl"
            and "cargo install" in recipe
            and "--version" not in recipe
        ):
            errors.append(f"Makefile: {target} must install a pinned version")
    return errors


def _check_ensure_afl(root: Path) -> list[str]:
    """Require ensure-cargo-afl.sh to read the cargo-afl pin."""
    ensure = _read(root, ENSURE_AFL)
    if ensure is None:
        return [f"missing {ENSURE_AFL}"]
    errors: list[str] = []
    if "ci-tool-versions.sh" not in ensure:
        errors.append(f"{ENSURE_AFL}: must source ci-tool-versions.sh")
    if "vlz_ci_tool_version CARGO_AFL_VERSION" not in ensure:
        errors.append(
            f"{ENSURE_AFL}: must read CARGO_AFL_VERSION from the pin file"
        )
    if _INSTALL_VERSION_LITERAL_RE.search(ensure):
        errors.append(f"{ENSURE_AFL}: must not hard-code cargo-afl version")
    if _CI_YML_SCRAPE_RE.search(ensure):
        errors.append(f"{ENSURE_AFL}: must not scrape ci.yml")
    return errors


def _check_fuzz(root: Path) -> list[str]:
    """Require fuzz.sh to read the AFL++ tag and cargo-afl helper."""
    fuzz = _read(root, FUZZ_SH)
    if fuzz is None:
        return [f"missing {FUZZ_SH}"]
    errors: list[str] = []
    if "vlz_ci_tool_version AFL_PLUSPLUS_TAG" not in fuzz:
        errors.append(
            f"{FUZZ_SH}: must read AFL_PLUSPLUS_TAG from the pin file"
        )
    if "vlz_ensure_cargo_afl" not in fuzz:
        errors.append(f"{FUZZ_SH}: must install cargo-afl via the helper")
    tag = _AFL_TAG_RE.search(fuzz)
    if tag is not None:
        errors.append(
            f"{FUZZ_SH}: must not hard-code AFL++ tag {tag.group(0)}"
        )
    if _INSTALL_VERSION_LITERAL_RE.search(fuzz):
        errors.append(f"{FUZZ_SH}: must not hard-code cargo-afl version")
    return errors


def _check_hooks(root: Path) -> list[str]:
    """Require Renovate post-upgrade hooks to read the pin helper."""
    errors: list[str] = []
    for hook in HOOKS:
        text = _read(root, hook)
        if text is None:
            errors.append(f"missing {hook}")
            continue
        if "vlz_ci_tool_version" not in text:
            errors.append(f"{hook}: must read pins via vlz_ci_tool_version")
        if _CI_YML_SCRAPE_RE.search(text):
            errors.append(f"{hook}: must not scrape ci.yml")
        if _INSTALL_VERSION_LITERAL_RE.search(text):
            errors.append(f"{hook}: must not hard-code a tool version")
    return errors


def check_shell_consumers(root: Path) -> list[str]:
    """Require local helpers and Renovate hooks to read the pin file."""
    errors = _check_ensure_afl(root)
    errors.extend(_check_fuzz(root))
    errors.extend(_check_hooks(root))
    return errors


def check_docs(root: Path) -> list[str]:
    """Require CONTRIBUTING to name the AFL pin key, not a tag literal."""
    text = _read(root, CONTRIBUTING)
    if text is None:
        return [f"missing {CONTRIBUTING}"]
    errors: list[str] = []
    if AFL_KEY not in text:
        errors.append(f"{CONTRIBUTING}: must name {AFL_KEY}")
    tag = _AFL_TAG_RE.search(text)
    if tag is not None:
        errors.append(
            f"{CONTRIBUTING}: must not hard-code AFL++ tag {tag.group(0)}"
        )
    return errors


def _manager_packages(manager: dict[str, object]) -> set[str]:
    names: set[str] = set()
    dep = manager.get("depNameTemplate")
    package = manager.get("packageNameTemplate")
    if isinstance(dep, str):
        names.add(dep)
    if isinstance(package, str):
        names.add(package)
    return names


def check_renovate(root: Path) -> list[str]:
    """Require Renovate managers for these tools to target the pin file."""
    text = _read(root, RENOVATE)
    if text is None:
        return [f"missing {RENOVATE}"]
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [f"{RENOVATE}: invalid JSON ({exc})"]
    managers = data.get("customManagers")
    if not isinstance(managers, list):
        return [f"{RENOVATE}: customManagers missing"]
    errors: list[str] = []
    seen: set[str] = set()
    for manager in managers:
        if not isinstance(manager, dict):
            continue
        packages = _manager_packages(manager) & RENOVATE_PACKAGES
        if not packages:
            continue
        seen.update(packages)
        patterns = manager.get("managerFilePatterns")
        joined = " ".join(patterns) if isinstance(patterns, list) else ""
        label = ",".join(sorted(packages))
        if "ci-tool-versions" not in joined:
            errors.append(f"{RENOVATE}: {label} must match {PIN_FILE_NAME}")
        if "workflows" in joined:
            errors.append(f"{RENOVATE}: {label} must not match workflow files")
    missing = RENOVATE_PACKAGES - seen
    for package in sorted(missing):
        errors.append(f"{RENOVATE}: missing custom manager for {package}")
    return errors


def collect_errors(root: Path) -> list[str]:
    """Return every pin-consumer contract failure for root."""
    _keys, errors = load_required_keys(root)
    errors.extend(check_workflows(root))
    errors.extend(check_makefile(root))
    errors.extend(check_shell_consumers(root))
    errors.extend(check_docs(root))
    errors.extend(check_renovate(root))
    return errors


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Verify CI cargo tool consumers read "
            ".github/ci-tool-versions.env"
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Repository root to check (default: this checkout)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    root = args.root.resolve() if args.root is not None else get_repo_root()
    errors = collect_errors(root)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
