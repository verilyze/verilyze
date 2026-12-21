# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Commit range and signature presence of check-dco.sh and check-signatures.sh.

Each test builds a scratch origin, a seed repository that writes its
history, and a full clone laid out like ``ci.yml`` leaves it
(``fetch-depth: 0`` plus the "Fetch base branch" step), usually checked
out at a GitHub-style test merge (base tip + PR head).
"""

import itertools
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_GATE_SCRIPTS = ("check-dco.sh", "check-signatures.sh")
_BASE_BRANCH = "main"
_PR_BRANCH = "pr"
_SIDE_BRANCH = "side"
_EMAIL = "dev@example.invalid"
_EPOCH = 1_700_000_000
_PRESENCE = "--presence-only"
_REPRO_COMMAND = f"check-signatures.sh {_PRESENCE} origin/{_BASE_BRANCH} HEAD"

pytestmark = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None,
    reason="ssh-keygen is required to sign scratch commits",
)

_GATES = [
    pytest.param(["check-dco.sh"], id="dco"),
    pytest.param(["check-signatures.sh"], id="signatures-strict"),
    pytest.param(["check-signatures.sh", _PRESENCE], id="signatures-presence"),
]
_PRESENCE_GATE = ["check-signatures.sh", _PRESENCE]


def _isolated_env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GIT_", "GITHUB_"))
    }
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


class _Scratch:
    """Scratch origin, seed repository, and CI-style clones."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self._clock = itertools.count(_EPOCH, 60)
        self.key = tmp_path / "signing-key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
            check=True,
        )
        self.allowed = tmp_path / "allowed-signers"
        pub = self.key.with_name(self.key.name + ".pub").read_text(
            encoding="utf-8"
        )
        self.allowed.write_text(f"{_EMAIL} {pub}", encoding="utf-8")

        self.origin = tmp_path / "origin.git"
        self.run(tmp_path, "init", "-q", "--bare", str(self.origin))
        self.seed = tmp_path / "seed"
        self.seed.mkdir()
        self.run(self.seed, "init", "-q", "-b", _BASE_BRANCH)
        self._configure(self.seed, allowed_signers=True)
        self.run(self.seed, "remote", "add", "origin", str(self.origin))

    def run(self, cwd: Path, *args: str) -> str:
        """Run git with a strictly increasing commit clock."""
        env = _isolated_env()
        stamp = f"{next(self._clock)} +0000"
        env["GIT_AUTHOR_DATE"] = stamp
        env["GIT_COMMITTER_DATE"] = stamp
        return subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def _configure(self, repo: Path, *, allowed_signers: bool) -> None:
        settings = [
            ("user.email", _EMAIL),
            ("user.name", "Dev"),
            ("gpg.format", "ssh"),
            ("user.signingkey", str(self.key)),
            ("commit.gpgsign", "true"),
        ]
        if allowed_signers:
            settings.append(("gpg.ssh.allowedSignersFile", str(self.allowed)))
        for name, value in settings:
            self.run(repo, "config", name, value)

    def commit(
        self, message: str, *, signed: bool = True, signoff: bool = True
    ) -> str:
        args = ["commit", "-q", "--allow-empty", "-m", message]
        if signoff:
            args.append("-s")
        if not signed:
            args.append("--no-gpg-sign")
        self.run(self.seed, *args)
        return self.run(self.seed, "rev-parse", "HEAD")

    def switch(self, branch: str, *, create: bool = False) -> None:
        args = ["switch", "-q"]
        if create:
            args.append("-c")
        self.run(self.seed, *args, branch)

    def merge(self, ref: str, message: str) -> str:
        self.run(
            self.seed, "merge", "-q", "--no-ff", "--signoff", "-m", message, ref
        )
        return self.run(self.seed, "rev-parse", "HEAD")

    def publish(self) -> None:
        self.run(self.seed, "push", "-q", "--force", "origin", "--all")

    def clone(self, *, allowed_signers: bool = True) -> Path:
        """Full clone with the gate scripts, like the CI checkout."""
        self.publish()
        work = self.tmp / "work"
        self.run(self.tmp, "clone", "-q", self.origin.as_uri(), str(work))
        self._configure(work, allowed_signers=allowed_signers)
        scripts = work / "scripts"
        shutil.copytree(_ROOT / "scripts" / "lib", scripts / "lib")
        for name in _GATE_SCRIPTS:
            shutil.copy2(_ROOT / "scripts" / name, scripts / name)
        return work

    def test_merge(self, work: Path, message: str = "test merge") -> str:
        """Check out base tip + PR head merged, as GitHub does for a PR."""
        self.run(work, "checkout", "-q", "--detach", f"origin/{_BASE_BRANCH}")
        self.run(
            work, "merge", "-q", "--no-ff", "-m", message, f"origin/{_PR_BRANCH}"
        )
        return self.run(work, "rev-parse", "HEAD")


def _pr_layout(
    s: _Scratch,
    *,
    pr_signed: bool = True,
    base_history_signoff: bool = True,
) -> None:
    """Base history, a PR branch forked from it, then one more base commit."""
    s.commit("base 1", signoff=base_history_signoff)
    s.commit("base 2")
    s.switch(_PR_BRANCH, create=True)
    s.commit("pr 1", signed=pr_signed)
    s.switch(_BASE_BRANCH)
    s.commit("base 3")


def _run_gate(
    work: Path,
    argv: list[str],
    *,
    positional: tuple[str, ...] = (),
    event: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a gate in pull-request mode, or with explicit base and head."""
    env = _isolated_env()
    if positional:
        if event:
            env["GITHUB_EVENT_NAME"] = event
    else:
        env["GITHUB_BASE_REF"] = _BASE_BRANCH
        env["GITHUB_HEAD_REF"] = _PR_BRANCH
    script, *flags = argv
    return subprocess.run(
        ["bash", str(work / "scripts" / script), *flags, *positional],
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
    s = _Scratch(tmp_path)
    _pr_layout(s)
    work = s.clone()
    s.test_merge(work)
    s.commit("base 4")
    s.publish()
    s.run(work, "fetch", "-q", "origin", _BASE_BRANCH)
    proc = _run_gate(work, argv)
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("argv", _GATES)
def test_leaves_full_clone_unshallow(tmp_path: Path, argv: list[str]) -> None:
    s = _Scratch(tmp_path)
    _pr_layout(s)
    work = s.clone()
    s.test_merge(work)
    proc = _run_gate(work, argv)
    assert proc.returncode == 0, proc.stderr
    assert s.run(work, "rev-parse", "--is-shallow-repository") == "false"


def test_dco_ignores_base_history_before_fork_point(tmp_path: Path) -> None:
    s = _Scratch(tmp_path)
    _pr_layout(s, base_history_signoff=False)
    work = s.clone()
    s.test_merge(work)
    proc = _run_gate(work, ["check-dco.sh"])
    assert proc.returncode == 0, proc.stderr


def test_presence_rejects_unsigned_pr_commit(tmp_path: Path) -> None:
    s = _Scratch(tmp_path)
    _pr_layout(s, pr_signed=False)
    work = s.clone()
    s.test_merge(work)
    proc = _run_gate(work, _PRESENCE_GATE)
    assert proc.returncode == 1
    assert "has no signature" in proc.stderr


def test_presence_rejects_unsigned_commit_on_merged_side_branch(
    tmp_path: Path,
) -> None:
    s = _Scratch(tmp_path)
    s.commit("base 1")
    s.switch(_PR_BRANCH, create=True)
    s.commit("pr 1")
    s.switch(_SIDE_BRANCH, create=True)
    s.commit("side 1", signed=False)
    s.switch(_PR_BRANCH)
    s.merge(_SIDE_BRANCH, "merge side")
    work = s.clone()
    s.test_merge(work)
    proc = _run_gate(work, _PRESENCE_GATE)
    assert proc.returncode == 1
    assert "has no signature" in proc.stderr


def test_presence_rejects_unsigned_pr_commit_in_merge_queue(
    tmp_path: Path,
) -> None:
    s = _Scratch(tmp_path)
    _pr_layout(s, pr_signed=False)
    work = s.clone()
    base_sha = s.run(work, "rev-parse", f"origin/{_BASE_BRANCH}")
    head_sha = s.test_merge(work, "queue merge")
    proc = _run_gate(
        work, _PRESENCE_GATE, positional=(base_sha, head_sha), event="merge_group"
    )
    assert proc.returncode == 1
    assert "has no signature" in proc.stderr


def test_presence_failure_prints_local_reproduction_command(
    tmp_path: Path,
) -> None:
    s = _Scratch(tmp_path)
    _pr_layout(s, pr_signed=False)
    work = s.clone()
    s.test_merge(work)
    proc = _run_gate(work, _PRESENCE_GATE)
    assert proc.returncode == 1
    assert _REPRO_COMMAND in proc.stderr


def test_presence_skips_base_commits_merged_into_pr_branch(
    tmp_path: Path,
) -> None:
    s = _Scratch(tmp_path)
    s.commit("base 1")
    s.switch(_PR_BRANCH, create=True)
    s.commit("pr 1")
    s.switch(_BASE_BRANCH)
    s.commit("base 2", signed=False)
    s.switch(_PR_BRANCH)
    s.merge(_BASE_BRANCH, "merge base into pr")
    work = s.clone()
    s.test_merge(work)
    proc = _run_gate(work, _PRESENCE_GATE)
    assert proc.returncode == 0, proc.stderr


def _criss_cross(
    s: _Scratch, *, base_signed: bool, base_signoff: bool
) -> tuple[str, str]:
    """Base and PR tips that share two merge bases.

    The base-only commit is older than the PR commit, so ``git merge-base
    <base> <head>`` picks the PR commit and ``merge-base..head`` would
    reach the base-only commit.
    """
    s.commit("root")
    s.switch(_PR_BRANCH, create=True)
    s.switch(_BASE_BRANCH)
    base_only = s.commit("base only", signed=base_signed, signoff=base_signoff)
    s.switch(_PR_BRANCH)
    s.commit("pr 1")
    s.switch(_BASE_BRANCH)
    base_tip = s.merge(_PR_BRANCH, "base merges pr")
    s.switch(_PR_BRANCH)
    head_tip = s.merge(base_only, "pr merges base")
    bases = s.run(s.seed, "merge-base", "--all", base_tip, head_tip).split()
    assert len(bases) == 2
    return base_tip, head_tip


def test_presence_skips_base_history_behind_second_merge_base(
    tmp_path: Path,
) -> None:
    s = _Scratch(tmp_path)
    base_tip, head_tip = _criss_cross(s, base_signed=False, base_signoff=True)
    work = s.clone()
    proc = _run_gate(work, _PRESENCE_GATE, positional=(base_tip, head_tip))
    assert proc.returncode == 0, proc.stderr


def test_dco_skips_base_history_behind_second_merge_base(
    tmp_path: Path,
) -> None:
    s = _Scratch(tmp_path)
    base_tip, head_tip = _criss_cross(s, base_signed=True, base_signoff=False)
    work = s.clone()
    proc = _run_gate(work, ["check-dco.sh"], positional=(base_tip, head_tip))
    assert proc.returncode == 0, proc.stderr


def test_presence_accepts_ssh_signatures_without_allowed_signers(
    tmp_path: Path,
) -> None:
    s = _Scratch(tmp_path)
    s.commit("base 1")
    s.switch(_PR_BRANCH, create=True)
    s.commit("pr 1")
    s.switch(_SIDE_BRANCH, create=True)
    s.commit("side 1")
    s.switch(_PR_BRANCH)
    s.merge(_SIDE_BRANCH, "merge side")
    work = s.clone(allowed_signers=False)
    s.test_merge(work)
    proc = _run_gate(work, _PRESENCE_GATE)
    assert proc.returncode == 0, proc.stderr
