# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Forge scan steps keep the vlz exit code under GitHub's errexit shell.

GitHub Actions runs ``shell: bash`` as ``bash -eo pipefail`` and the default
Linux shell as ``bash -e``. A non-zero ``vlz scan`` must still record its
exit code and leave the markdown summary available (FR-010, FR-051).
"""

import os
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.scripts.repo_root import repo_root

_ACTION_DIR = repo_root() / ".github" / "actions" / "vlz-scan"
_GITHUB_EXAMPLE = repo_root() / "examples" / "github-action-vlz-scan.yml"
_GITLAB_EXAMPLE = repo_root() / "examples" / "gitlab-ci-vlz-scan.yml"
_CVE_EXIT = 86
_MARKDOWN_BODY = "# Vulnerability report\n"
_FAKE_VLZ = f"""#!/usr/bin/env bash
if [[ "${{1:-}}" == "scan" && "${{2:-}}" == "--help" ]]; then
  printf 'Output format (plain, json, sarif, markdown, gitlab)\\n'
  exit 0
fi
out=""
md=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output) out="$2"; shift 2 ;;
    --report)
      case "$2" in
        markdown:*) md="${{2#markdown:}}" ;;
      esac
      shift 2 ;;
    *) shift ;;
  esac
done
if [[ -n "${{out}}" ]]; then printf 'report\\n' > "${{out}}"; fi
if [[ -n "${{md}}" ]]; then printf '%s' '{_MARKDOWN_BODY}' > "${{md}}"; fi
exit "${{FAKE_VLZ_EXIT:-0}}"
"""

# GitHub Actions shell invocations.
_BASH_SHELL = ["bash", "--noprofile", "--norc", "-eo", "pipefail"]
_DEFAULT_SHELL = ["bash", "-e"]


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _fake_vlz(directory: Path) -> Path:
    binary = directory / "vlz"
    binary.write_text(_FAKE_VLZ, encoding="utf-8")
    binary.chmod(0o755)
    return binary


def _outputs(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    pairs: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            pairs[key] = value
    return pairs


def _env(tmp_path: Path, exit_code: int) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GITHUB_", "RUNNER_", "VLZ_"))
    }
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir(exist_ok=True)
    env.update(
        {
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_OUTPUT": str(tmp_path / "github-output"),
            "GITHUB_REPOSITORY": "owner/repo",
            "FAKE_VLZ_EXIT": str(exit_code),
            "ACTION_PATH": str(_ACTION_DIR),
        }
    )
    return env


def _run_body(
    body: str, tmp_path: Path, env: dict[str, str], shell: list[str]
) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "step.sh"
    script.write_text(body, encoding="utf-8")
    return subprocess.run(
        [*shell, str(script)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _action_step(step_id: str) -> dict:
    for step in _load(_ACTION_DIR / "action.yml")["runs"]["steps"]:
        if step.get("id") == step_id:
            return step
    raise AssertionError(f"missing action step {step_id}")


@pytest.mark.parametrize("exit_code", [0, _CVE_EXIT])
def test_action_scan_records_outputs_when_vlz_exits(
    tmp_path: Path, exit_code: int
) -> None:
    env = _env(tmp_path, exit_code)
    env.update(
        {
            "VLZ_BIN": str(_fake_vlz(tmp_path)),
            "VLZ_BASELINE": "",
            "VLZ_REACHABILITY_MODE": "off",
            "SCAN_PATH": ".",
            "PROJECT_ID_INPUT": "",
        }
    )
    result = _run_body(
        _action_step("vlz-scan")["run"], tmp_path, env, _BASH_SHELL
    )
    assert result.returncode == exit_code, result.stderr
    outputs = _outputs(Path(env["GITHUB_OUTPUT"]))
    assert outputs.get("scan_exit") == str(exit_code)
    assert outputs.get("sarif_path") == str(
        Path(env["RUNNER_TEMP"]) / "vlz.sarif"
    )
    markdown = outputs.get("markdown_path", "")
    assert markdown == str(Path(env["RUNNER_TEMP"]) / "vlz.md")
    assert Path(markdown).read_text(encoding="utf-8") == _MARKDOWN_BODY


def _example_job(job_id: str) -> dict:
    return _load(_GITHUB_EXAMPLE)["jobs"][job_id]


def _expand(body: str, runner_temp: str) -> str:
    return body.replace("${{ runner.temp }}", runner_temp).replace(
        "${{ github.repository }}", "owner/repo"
    )


def _step_env(step: dict, env: dict[str, str]) -> dict[str, str]:
    merged = dict(env)
    for key, value in (step.get("env") or {}).items():
        merged[key] = _expand(str(value), env["RUNNER_TEMP"])
    return merged


@pytest.mark.parametrize(
    "job_id", ["scan-release-binary", "scan-build-from-source"]
)
def test_github_example_keeps_exit_and_summary(
    tmp_path: Path, job_id: str
) -> None:
    env = _env(tmp_path, _CVE_EXIT)
    summary = tmp_path / "summary.md"
    summary.write_text("", encoding="utf-8")
    # The autouse fixture drops an inherited summary; this file is private.
    env["GITHUB_STEP_SUMMARY"] = str(summary)
    binary = _fake_vlz(tmp_path)
    env["VLZ_BIN"] = str(binary)
    source_bin = tmp_path / "target" / "release" / "vlz"
    source_bin.parent.mkdir(parents=True)
    source_bin.write_text(_FAKE_VLZ, encoding="utf-8")
    source_bin.chmod(0o755)

    steps = _example_job(job_id)["steps"]
    scan = next(step for step in steps if step.get("id") == "vlz-scan")
    scan_env = _step_env(scan, env)
    scan_env["VLZ_BIN"] = str(binary)
    result = _run_body(
        _expand(scan["run"], env["RUNNER_TEMP"]),
        tmp_path,
        scan_env,
        _DEFAULT_SHELL,
    )
    assert result.returncode == _CVE_EXIT, result.stderr
    outputs = _outputs(Path(env["GITHUB_OUTPUT"]))
    assert outputs.get("scan_exit") == str(_CVE_EXIT)

    for step in steps:
        body = step.get("run")
        if step is scan or not body or "GITHUB_STEP_SUMMARY" not in body:
            continue
        summary_result = _run_body(
            _expand(body, env["RUNNER_TEMP"]),
            tmp_path,
            _step_env(step, env),
            _DEFAULT_SHELL,
        )
        assert summary_result.returncode == 0, summary_result.stderr
    assert summary.read_text(encoding="utf-8") == _MARKDOWN_BODY


_FAKE_CURL = """#!/usr/bin/env bash
# Record the requested URL; the archive itself is supplied by fake tar.
url="${@: -1}"
name="${url##*/}"
if [[ "${name}" == "SHA256SUMS" ]]; then
  printf '%s  %s\\n' "${FAKE_DIGEST}" "${FAKE_ARCHIVE}" > SHA256SUMS
else
  printf 'archive\\n' > "${name}"
fi
"""

_FAKE_SHA256SUM = """#!/usr/bin/env bash
printf '%s  %s\\n' "${FAKE_DIGEST}" "${1}"
"""

_FAKE_TAR = """#!/usr/bin/env bash
mkdir -p "${FAKE_BIN_DIR}"
cp "${FAKE_VLZ_SRC}" "${FAKE_BIN_DIR}/vlz"
"""


def _gitlab_release_install(tmp_path: Path, help_text: str) -> subprocess.CompletedProcess[str]:
    doc = _load(_GITLAB_EXAMPLE)
    job = doc["vlz-scan-release-binary"]
    version = doc["variables"]["VLZ_VERSION"]
    archive = f"vlz-{version}-linux-x86_64-musl.tar.gz"
    tools = tmp_path / "tools"
    tools.mkdir()
    for name, body in (
        ("curl", _FAKE_CURL),
        ("sha256sum", _FAKE_SHA256SUM),
        ("tar", _FAKE_TAR),
    ):
        tool = tools / name
        tool.write_text(body, encoding="utf-8")
        tool.chmod(0o755)
    fake = tmp_path / "fake-vlz"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' '{help_text}'\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    env = _env(tmp_path, 0)
    env.update(
        {
            "PATH": f"{tools}{os.pathsep}{env.get('PATH', '')}",
            "VLZ_VERSION": version,
            "FAKE_DIGEST": "abc123",
            "FAKE_ARCHIVE": archive,
            "FAKE_BIN_DIR": f"vlz-{version}-linux-x86_64-musl/bin",
            "FAKE_VLZ_SRC": str(fake),
        }
    )
    return _run_body(job["script"][0], tmp_path, env, _BASH_SHELL)


def test_gitlab_release_job_rejects_vlz_without_gitlab_report(
    tmp_path: Path,
) -> None:
    result = _gitlab_release_install(
        tmp_path, "Output format (plain, json, sarif)"
    )
    assert result.returncode == 2, result.stderr
    assert "does not support --report gitlab" in result.stderr


def test_gitlab_release_job_accepts_vlz_with_gitlab_report(
    tmp_path: Path,
) -> None:
    result = _gitlab_release_install(
        tmp_path, "Output format (plain, json, sarif, markdown, gitlab)"
    )
    assert result.returncode == 0, result.stderr
