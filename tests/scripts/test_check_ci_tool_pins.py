# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Behavioral tests: CI cargo tool pins stay on one source file."""

import json
import shutil
import subprocess
import sys
from io import StringIO
from pathlib import Path

from scripts.check_ci_tool_pins import get_repo_root, main
from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_SCRIPT = _ROOT / "scripts" / "check_ci_tool_pins.py"
_CONSUMER_FILES = (
    ".github/ci-tool-versions.env",
    ".github/workflows/ci.yml",
    ".github/workflows/coverage-nightly.yml",
    "Makefile",
    "CONTRIBUTING.md",
    "renovate.json",
    "scripts/fuzz.sh",
    "scripts/lib/ci-tool-versions.sh",
    "scripts/lib/ensure-cargo-afl.sh",
    "scripts/renovate-post-upgrade-licenses.sh",
    "scripts/renovate-post-upgrade-deny-skips.sh",
)


def _run_checker(root: Path) -> subprocess.CompletedProcess[str]:
    stdout = StringIO()
    stderr = StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    try:
        sys.stdout = stdout
        sys.stderr = stderr
        code = main(["--root", str(root)])
    finally:
        sys.stdout = old_out
        sys.stderr = old_err
    return subprocess.CompletedProcess(
        args=["check_ci_tool_pins", "--root", str(root)],
        returncode=code,
        stdout=stdout.getvalue(),
        stderr=stderr.getvalue(),
    )


def _copy_consumers(dest: Path) -> None:
    for rel in _CONSUMER_FILES:
        src = _ROOT / rel
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def _write_valid_fixture(root: Path) -> None:
    _copy_consumers(root)
    extra = root / ".github" / "workflows" / "other.yml"
    extra.write_text("name: other\non: push\njobs: {}\n", encoding="utf-8")


def test_repo_consumers_read_shared_pin_file() -> None:
    result = _run_checker(_ROOT)
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    cli = subprocess.run(
        [sys.executable, str(_SCRIPT), "--root", str(_ROOT)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli.returncode == 0, cli.stderr
    assert cli.stdout == ""
    assert get_repo_root() == _ROOT


def test_valid_fixture_passes(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    result = _run_checker(tmp_path)
    assert result.returncode == 0, result.stderr


def test_missing_pin_file_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    (tmp_path / ".github" / "ci-tool-versions.env").unlink()
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "pin file missing" in result.stderr


def test_invalid_pin_value_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    pin = tmp_path / ".github" / "ci-tool-versions.env"
    lines = []
    for raw in pin.read_text(encoding="utf-8").splitlines():
        if raw.startswith("CARGO_AFL_VERSION="):
            lines.append("CARGO_AFL_VERSION=latest")
        else:
            lines.append(raw)
    pin.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "CARGO_AFL_VERSION" in result.stderr


def test_workflow_literal_tool_version_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "other.yml"
    workflow.write_text(
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        "      - run: ./scripts/ci-load-tool-versions.sh\n"
        "      - uses: taiki-e/install-action@abc\n"
        "        with:\n"
        "          tool: cargo-afl@1.2.3\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "cargo-afl@" in result.stderr
    assert "other.yml" in result.stderr


def test_workflow_install_without_loader_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8").replace(
        "./scripts/ci-load-tool-versions.sh",
        "echo skip-load",
    )
    workflow.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "ci-load-tool-versions.sh" in result.stderr


def test_workflow_tool_install_without_jobs_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "other.yml"
    workflow.write_text(
        "name: other\n"
        "on: push\n"
        "steps:\n"
        "  - run: ./scripts/ci-load-tool-versions.sh\n"
        "  - uses: taiki-e/install-action@abc\n"
        "    with:\n"
        "      tool: cargo-afl@${{ env.CARGO_AFL_VERSION }}\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "requires workflow jobs" in result.stderr


def test_workflow_tool_install_outside_job_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "other.yml"
    workflow.write_text(
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        "      - run: ./scripts/ci-load-tool-versions.sh\n"
        "env:\n"
        "  NOTE: cargo-afl@${{ env.CARGO_AFL_VERSION }}\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "inside a workflow job" in result.stderr


def test_workflow_later_job_install_without_loader_fails(
    tmp_path: Path,
) -> None:
    _write_valid_fixture(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "other.yml"
    workflow.write_text(
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        "      - run: ./scripts/ci-load-tool-versions.sh\n"
        "      - uses: taiki-e/install-action@abc\n"
        "        with:\n"
        "          tool: cargo-afl@${{ env.CARGO_AFL_VERSION }}\n"
        "  later:\n"
        "    steps:\n"
        "      - uses: taiki-e/install-action@abc\n"
        "        with:\n"
        "          tool: cargo-deny@${{ env.CARGO_DENY_VERSION }}\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "later" in result.stderr
    assert "ci-load-tool-versions.sh" in result.stderr


def test_workflow_loader_after_install_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "other.yml"
    workflow.write_text(
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        "      - uses: taiki-e/install-action@abc\n"
        "        with:\n"
        "          tool: cargo-afl@${{ env.CARGO_AFL_VERSION }}\n"
        "      - run: ./scripts/ci-load-tool-versions.sh\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "before" in result.stderr


def test_workflow_quoted_deny_literal_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8") + (
        '\n      CARGO_DENY_VERSION: "1.2.3"\n'
    )
    workflow.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "CARGO_DENY_VERSION" in result.stderr


def test_makefile_unpinned_setup_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    makefile = tmp_path / "Makefile"
    text = makefile.read_text(encoding="utf-8")
    start = text.index("setup-cargo-afl:")
    end = text.index("\n# ---- Headers ----", start)
    text = (
        text[:start]
        + "setup-cargo-afl:\n"
        + "\tcargo install cargo-afl --locked\n"
        + text[end:]
    )
    makefile.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "setup-cargo-afl" in result.stderr


def test_makefile_scrape_ci_yml_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    makefile = tmp_path / "Makefile"
    text = makefile.read_text(encoding="utf-8")
    start = text.index("setup-cargo-about:")
    end = text.index("setup-cargo-llvm-cov:", start)
    text = (
        text[:start]
        + "setup-cargo-about:\n"
        + "\tgrep cargo-about@ .github/workflows/ci.yml\n"
        + text[end:]
    )
    makefile.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "ci.yml" in result.stderr


def test_fuzz_sh_hardcoded_afl_tag_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    fuzz = tmp_path / "scripts" / "fuzz.sh"
    text = fuzz.read_text(encoding="utf-8") + '\n_afl_tag="v9.01a"\n'
    fuzz.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "AFL" in result.stderr or "v9.01a" in result.stderr


def test_contributing_hardcoded_afl_tag_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    contrib = tmp_path / "CONTRIBUTING.md"
    text = (
        contrib.read_text(encoding="utf-8")
        + "\nDefault AFL++ tag v9.01a.\n"
    )
    contrib.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "CONTRIBUTING.md" in result.stderr


def test_renovate_workflow_manager_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    renovate_path = tmp_path / "renovate.json"
    data = json.loads(renovate_path.read_text(encoding="utf-8"))
    for manager in data["customManagers"]:
        if manager.get("depNameTemplate") == "cargo-afl":
            manager["managerFilePatterns"] = [
                "/^\\.github\\/workflows\\/ci\\.yml$/"
            ]
    renovate_path.write_text(json.dumps(data), encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "cargo-afl" in result.stderr


def test_renovate_hook_scrape_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    hook = tmp_path / "scripts" / "renovate-post-upgrade-licenses.sh"
    hook.write_text(
        "#!/usr/bin/env bash\n"
        "grep -oE 'cargo-about@[0-9]+' .github/workflows/ci.yml\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "renovate-post-upgrade-licenses.sh" in result.stderr


def test_unknown_loader_key_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    helper = tmp_path / "scripts" / "lib" / "ci-tool-versions.sh"
    text = helper.read_text(encoding="utf-8").replace(
        "    AFL_PLUSPLUS_TAG\n",
        "    AFL_PLUSPLUS_TAG\n    CARGO_NEWTOOL_VERSION\n",
    )
    helper.write_text(text, encoding="utf-8")
    pin = tmp_path / ".github" / "ci-tool-versions.env"
    pin.write_text(
        pin.read_text(encoding="utf-8") + "CARGO_NEWTOOL_VERSION=1.0.0\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "CARGO_NEWTOOL_VERSION" in result.stderr


def test_missing_helper_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    (tmp_path / "scripts" / "lib" / "ci-tool-versions.sh").unlink()
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "pin helper missing" in result.stderr


def test_helper_list_failure_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    helper = tmp_path / "scripts" / "lib" / "ci-tool-versions.sh"
    helper.write_text("echo boom >&2\nexit 1\n", encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "boom" in result.stderr


def test_helper_empty_key_list_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    helper = tmp_path / "scripts" / "lib" / "ci-tool-versions.sh"
    helper.write_text(
        "VLZ_CI_TOOL_VERSION_KEYS=()\n"
        "vlz_ci_tool_version() { return 0; }\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "no required keys" in result.stderr


def test_missing_workflow_dir_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    workflows = tmp_path / ".github" / "workflows"
    for path in workflows.iterdir():
        path.unlink()
    workflows.rmdir()
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "workflow directory missing" in result.stderr


def test_missing_makefile_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    (tmp_path / "Makefile").unlink()
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "missing Makefile" in result.stderr


def test_missing_setup_target_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    makefile = tmp_path / "Makefile"
    text = makefile.read_text(encoding="utf-8").replace(
        "setup-cargo-llvm-cov:",
        "setup-cargo-llvm-cov-disabled:",
    )
    makefile.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "missing setup-cargo-llvm-cov" in result.stderr


def test_makefile_hardcoded_install_version_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    makefile = tmp_path / "Makefile"
    text = makefile.read_text(encoding="utf-8")
    start = text.index("setup-cargo-deny:")
    end = text.index("setup-cargo-about:", start)
    text = (
        text[:start]
        + "setup-cargo-deny:\n"
        + "\tsource scripts/lib/ci-tool-versions.sh && "
        + "vlz_ci_tool_version CARGO_DENY_VERSION && "
        + "cargo install cargo-deny --locked --version 1.2.3\n"
        + text[end:]
    )
    makefile.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "hard-code a tool version" in result.stderr


def test_makefile_unpinned_deny_install_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    makefile = tmp_path / "Makefile"
    text = makefile.read_text(encoding="utf-8")
    start = text.index("setup-cargo-deny:")
    end = text.index("setup-cargo-about:", start)
    text = (
        text[:start]
        + "setup-cargo-deny:\n"
        + "\tsource scripts/lib/ci-tool-versions.sh && "
        + "vlz_ci_tool_version CARGO_DENY_VERSION && "
        + "cargo install cargo-deny --locked\n"
        + text[end:]
    )
    makefile.write_text(text, encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "must install a pinned version" in result.stderr


def test_ensure_afl_missing_helper_read_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    ensure = tmp_path / "scripts" / "lib" / "ensure-cargo-afl.sh"
    ensure.write_text(
        "cargo install cargo-afl --locked --version 1.2.3\n"
        "grep cargo-afl@ .github/workflows/ci.yml\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "ensure-cargo-afl.sh" in result.stderr


def test_missing_shell_consumers_fail(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    (tmp_path / "scripts" / "lib" / "ensure-cargo-afl.sh").unlink()
    (tmp_path / "scripts" / "fuzz.sh").unlink()
    (tmp_path / "scripts" / "renovate-post-upgrade-licenses.sh").unlink()
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "missing scripts/lib/ensure-cargo-afl.sh" in result.stderr
    assert "missing scripts/fuzz.sh" in result.stderr
    assert "missing scripts/renovate-post-upgrade-licenses.sh" in (
        result.stderr
    )


def test_fuzz_and_hook_contract_breaks_fail(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    fuzz = tmp_path / "scripts" / "fuzz.sh"
    fuzz.write_text(
        "cargo install cargo-afl --locked --version 1.2.3\n",
        encoding="utf-8",
    )
    hook = tmp_path / "scripts" / "renovate-post-upgrade-deny-skips.sh"
    hook.write_text(
        "vlz_ci_tool_version CARGO_DENY_VERSION\n"
        "cargo install cargo-deny --locked --version 1.2.3\n",
        encoding="utf-8",
    )
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "scripts/fuzz.sh" in result.stderr
    assert "renovate-post-upgrade-deny-skips.sh" in result.stderr


def test_contributing_missing_or_unnamed_key_fails(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    contrib = tmp_path / "CONTRIBUTING.md"
    contrib.write_text("No AFL pin key here.\n", encoding="utf-8")
    result = _run_checker(tmp_path)
    assert result.returncode != 0
    assert "must name AFL_PLUSPLUS_TAG" in result.stderr
    contrib.unlink()
    missing = _run_checker(tmp_path)
    assert missing.returncode != 0
    assert "missing CONTRIBUTING.md" in missing.stderr


def test_renovate_parse_and_manager_gaps_fail(tmp_path: Path) -> None:
    _write_valid_fixture(tmp_path)
    renovate = tmp_path / "renovate.json"
    renovate.write_text("{", encoding="utf-8")
    invalid = _run_checker(tmp_path)
    assert invalid.returncode != 0
    assert "invalid JSON" in invalid.stderr

    renovate.write_text("{}", encoding="utf-8")
    missing_managers = _run_checker(tmp_path)
    assert missing_managers.returncode != 0
    assert "customManagers missing" in missing_managers.stderr

    _write_valid_fixture(tmp_path)
    data = json.loads(renovate.read_text(encoding="utf-8"))
    data["customManagers"] = [
        manager
        for manager in data["customManagers"]
        if manager.get("depNameTemplate") != "cargo-about"
    ]
    data["customManagers"].append("skip-me")
    renovate.write_text(json.dumps(data), encoding="utf-8")
    dropped = _run_checker(tmp_path)
    assert dropped.returncode != 0
    assert "missing custom manager for cargo-about" in dropped.stderr

    renovate.unlink()
    missing_file = _run_checker(tmp_path)
    assert missing_file.returncode != 0
    assert "missing renovate.json" in missing_file.stderr


def test_default_root_cli_passes() -> None:
    stdout = StringIO()
    stderr = StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    try:
        sys.stdout = stdout
        sys.stderr = stderr
        code = main([])
    finally:
        sys.stdout = old_out
        sys.stderr = old_err
    assert code == 0, stderr.getvalue()
    assert stdout.getvalue() == ""
