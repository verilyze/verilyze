# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Pull-request commit range of check-dco.sh and check-signatures.sh.

Each test builds a scratch origin plus a full clone checked out at a
GitHub-style test merge (base tip + PR head), the layout ``ci.yml``
produces with ``fetch-depth: 0`` and its "Fetch base branch" step.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_GATE_SCRIPTS = ("check-dco.sh", "check-signatures.sh")
_LIB_SCRIPT = Path("lib") / "ci-input-validate.sh"
_BASE_BRANCH = "main"
_PR_BRANCH = "pr"
_EMAIL = "dev@example.invalid"

pytestmark = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None,
    reason="ssh-keygen is required to sign scratch commits",
)

_GATES = [
    pytest.param(["check-dco.sh"], id="dco"),
    pytest.param(["check-signatures.sh"], id="signatures-strict"),
    pytest.param(
        ["check-signatures.sh", "--presence-only"], id="signatures-presence"
    ),
]


def _isolated_env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GIT_", "GITHUB_"))
    }
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _configure_signing(repo: Path, key: Path, allowed: Path) -> None:
    for name, value in (
        ("user.email", _EMAIL),
        ("user.name", "Dev"),
        ("gpg.format", "ssh"),
        ("user.signingkey", str(key)),
        ("gpg.ssh.allowedSignersFile", str(allowed)),
        ("commit.gpgsign", "true"),
    ):
        _git(repo, "config", name, value)


def _commit(repo: Path, message: str, *, signoff: bool = True) -> None:
    args = ["commit", "-q", "--allow-empty", "-m", message]
    if signoff:
        args.append("-s")
    _git(repo, *args)


def _build_pr_checkout(
    tmp_path: Path,
    *,
    base_moves_after_merge: bool = False,
    base_history_without_signoff: bool = False,
) -> Path:
    """Return a full clone checked out at the PR test merge commit."""
    key = tmp_path / "signing-key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
    )
    allowed = tmp_path / "allowed-signers"
    pub = key.with_name(key.name + ".pub").read_text(encoding="utf-8")
    allowed.write_text(f"{_EMAIL} {pub}", encoding="utf-8")

    seed = tmp_path / "seed"
    seed.mkdir()
    _git(seed, "init", "-q", "-b", _BASE_BRANCH)
    _configure_signing(seed, key, allowed)
    _commit(seed, "base 1", signoff=not base_history_without_signoff)
    _commit(seed, "base 2")
    _git(seed, "switch", "-q", "-c", _PR_BRANCH)
    _commit(seed, "pr 1")
    _git(seed, "switch", "-q", _BASE_BRANCH)
    _commit(seed, "base 3")

    origin = tmp_path / "origin.git"
    _git(tmp_path, "clone", "-q", "--bare", str(seed), str(origin))
    work = tmp_path / "work"
    _git(tmp_path, "clone", "-q", origin.as_uri(), str(work))
    _configure_signing(work, key, allowed)
    for name in (*_GATE_SCRIPTS, str(_LIB_SCRIPT)):
        dest = work / "scripts" / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(_ROOT / "scripts" / name, dest)

    _git(work, "checkout", "-q", "--detach", f"origin/{_BASE_BRANCH}")
    _git(
        work,
        "merge",
        "-q",
        "--no-ff",
        "-m",
        "test merge",
        f"origin/{_PR_BRANCH}",
    )

    if base_moves_after_merge:
        _commit(seed, "base 4")
        _git(seed, "push", "-q", str(origin), _BASE_BRANCH)
        _git(work, "fetch", "-q", "origin", _BASE_BRANCH)
    return work


def _run_gate(work: Path, argv: list[str]) -> subprocess.CompletedProcess[str]:
    env = _isolated_env()
    env["GITHUB_BASE_REF"] = _BASE_BRANCH
    env["GITHUB_HEAD_REF"] = _PR_BRANCH
    script, *args = argv
    return subprocess.run(
        ["bash", str(work / "scripts" / script), *args],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("argv", _GATES)
def test_passes_when_base_moved_after_test_merge(
    tmp_path: Path, argv: list[str]
) -> None:
    work = _build_pr_checkout(tmp_path, base_moves_after_merge=True)
    proc = _run_gate(work, argv)
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("argv", _GATES)
def test_leaves_full_clone_unshallow(tmp_path: Path, argv: list[str]) -> None:
    work = _build_pr_checkout(tmp_path)
    proc = _run_gate(work, argv)
    assert proc.returncode == 0, proc.stderr
    assert _git(work, "rev-parse", "--is-shallow-repository") == "false"


def test_dco_ignores_base_history_before_fork_point(tmp_path: Path) -> None:
    work = _build_pr_checkout(tmp_path, base_history_without_signoff=True)
    proc = _run_gate(work, ["check-dco.sh"])
    assert proc.returncode == 0, proc.stderr
