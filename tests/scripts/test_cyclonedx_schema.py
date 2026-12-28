# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Validate emitted CycloneDX BOMs against official 1.6 and 1.7 schemas."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

import jsonschema

from tests.scripts.repo_root import repo_root
from tests.scripts.workspace_helpers import resolve_vlz_bin_for_tests

SCHEMA_DIR = repo_root() / "tests" / "scripts" / "fixtures" / "cyclonedx"
SCHEMA_1_6 = SCHEMA_DIR / "bom-1.6.schema.json"
SCHEMA_1_7 = SCHEMA_DIR / "bom-1.7.schema.json"
WORKSPACE_SBOM = repo_root() / "sbom" / "v1" / "verilyze.cdx.json"
SPEC_1_6 = "1.6"
SPEC_1_7 = "1.7"
FINDING_PACKAGE = "urllib3"
FINDING_VERSION = "1.26.4"


def _production_vlz_bin() -> Path:
    """Return a vlz binary that queries the real OSV provider.

    ``make coverage-quick`` leaves ``CARGO_TARGET_DIR`` at
    ``target/llvm-cov``. That tree builds ``vlz`` with the ``testing``
    feature, which replaces OSV with a mock that returns no findings.
    Prefer the workspace release or debug binary used by ``make debug``.
    """
    env_bin = os.environ.get("VLZ_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return candidate
    root = repo_root()
    for candidate in (
        root / "target" / "release" / "vlz",
        root / "target" / "debug" / "vlz",
    ):
        if candidate.is_file():
            return candidate
    return resolve_vlz_bin_for_tests()


def _load_json(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def _validator(schema_path: Path) -> jsonschema.Draft7Validator:
    schema = _load_json(schema_path)
    jsonschema.Draft7Validator.check_schema(schema)
    return jsonschema.Draft7Validator(schema)


def _xdg_env(tmp: Path) -> dict[str, str]:
    base = str(tmp)
    return {
        "XDG_CACHE_HOME": base,
        "XDG_DATA_HOME": base,
        "XDG_CONFIG_HOME": base,
    }


def _write_python_lock_fixture(root: Path) -> None:
    (root / "requirements.txt").write_text(
        f"{FINDING_PACKAGE}=={FINDING_VERSION}\n",
        encoding="utf-8",
    )
    (root / "pylock.toml").write_text(
        "lock-version = \"1.0\"\n"
        "created-by = \"test\"\n\n"
        "[[packages]]\n"
        f"name = \"{FINDING_PACKAGE}\"\n"
        f"version = \"{FINDING_VERSION}\"\n",
        encoding="utf-8",
    )


def _run_vlz(
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    expect_codes: set[int],
) -> None:
    proc = subprocess.run(
        args,
        cwd=cwd,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode in expect_codes, (
        f"vlz exited {proc.returncode}: {proc.stderr}"
    )


class TestCycloneDxSchema:
    """Official CycloneDX JSON Schema checks for emitted BOMs."""

    def test_schema_files_are_valid_draft7(self) -> None:
        _validator(SCHEMA_1_6)
        _validator(SCHEMA_1_7)

    def test_default_scan_bom_with_findings_validates_against_1_7(
        self,
    ) -> None:
        vlz = _production_vlz_bin()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            root.mkdir()
            _write_python_lock_fixture(root)
            report = Path(tmp) / "scan.cdx.json"
            env = {**os.environ, **_xdg_env(Path(tmp) / "xdg")}
            _run_vlz(
                [
                    str(vlz),
                    "scan",
                    str(root),
                    "--format",
                    "cyclonedx",
                    "--output",
                    str(report),
                ],
                cwd=root,
                env=env,
                expect_codes={0, 86},
            )
            document = _load_json(report)
            assert document["specVersion"] == SPEC_1_7
            vulns = document.get("vulnerabilities") or []
            assert vulns, "scan BOM must include findings for schema check"
            severity = vulns[0]["ratings"][0]["severity"]
            assert severity == severity.lower()
            _validator(SCHEMA_1_7).validate(document)

    def test_opt_in_1_6_scan_bom_validates_against_1_6(self) -> None:
        vlz = _production_vlz_bin()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            root.mkdir()
            _write_python_lock_fixture(root)
            report = Path(tmp) / "scan16.cdx.json"
            env = {**os.environ, **_xdg_env(Path(tmp) / "xdg")}
            _run_vlz(
                [
                    str(vlz),
                    "scan",
                    str(root),
                    "--format",
                    "cyclonedx",
                    "--cyclonedx-spec",
                    SPEC_1_6,
                    "--output",
                    str(report),
                ],
                cwd=root,
                env=env,
                expect_codes={0, 86},
            )
            document = _load_json(report)
            assert document["specVersion"] == SPEC_1_6
            vulns = document.get("vulnerabilities") or []
            assert vulns, "scan BOM must include findings for schema check"
            _validator(SCHEMA_1_6).validate(document)

    def test_workspace_sbom_validates_against_1_7(self) -> None:
        document = _load_json(WORKSPACE_SBOM)
        assert document["specVersion"] == SPEC_1_7
        _validator(SCHEMA_1_7).validate(document)
