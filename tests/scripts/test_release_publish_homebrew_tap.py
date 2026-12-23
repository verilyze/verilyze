# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for publishing the Homebrew formula to the tap repository."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_SCRIPT = _ROOT / "scripts" / "release-publish-homebrew-tap.sh"
_TAP_REPO = "verilyze/homebrew-tap"
_COSIGN_ISSUER = "https://token.actions.githubusercontent.com"

# Fake gh: serves the tap branch and Formula/vlz.rb from FAKE_TAP_STATE.
_FAKE_GH = r"""#!/usr/bin/env python3
import base64
import json
import os
import sys
from pathlib import Path

state = Path(os.environ["FAKE_TAP_STATE"])
args = sys.argv[1:]
with (state / "calls").open("a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\n")
if args[0] != "api":
    sys.exit(2)
method = "GET"
path = ""
body_file = ""
i = 1
while i < len(args):
    if args[i] == "--method":
        method = args[i + 1]
        i += 2
        continue
    if args[i] == "--input":
        body_file = args[i + 1]
        i += 2
        continue
    if args[i] in ("--jq", "-q", "-H"):
        i += 2
        continue
    if args[i].startswith("-"):
        i += 1
        continue
    path = args[i]
    i += 1
if os.environ.get("GH_TOKEN") != "token":
    sys.stderr.write("HTTP 401\n")
    sys.exit(1)
repo = "repos/verilyze/homebrew-tap"
formula = state / "vlz.rb"
if path == f"{repo}/branches/main":
    if (state / "no-main").exists():
        sys.stderr.write("gh: Branch not found (HTTP 404)\n")
        sys.exit(1)
    print(json.dumps({"name": "main", "commit": {"sha": "headsha"}}))
    sys.exit(0)
if path.split("?")[0] == f"{repo}/contents/Formula/vlz.rb" and method == "GET":
    if not formula.exists():
        sys.stderr.write("gh: Not Found (HTTP 404)\n")
        sys.exit(1)
    data = formula.read_bytes()
    print(json.dumps({
        "sha": "oldsha",
        "encoding": "base64",
        "content": base64.encodebytes(data).decode(),
    }))
    sys.exit(0)
if path == "graphql":
    body = json.loads(Path(body_file).read_text(encoding="utf-8"))
    variables = body["variables"]["input"]
    if variables["expectedHeadOid"] != "headsha":
        sys.stderr.write("gh: expected head mismatch\n")
        sys.exit(1)
    branch = variables["branch"]
    if branch.get("repositoryNameWithOwner") != "verilyze/homebrew-tap":
        sys.exit(1)
    if branch.get("branchName") != "main":
        sys.exit(1)
    addition = variables["fileChanges"]["additions"][0]
    if addition.get("path") != "Formula/vlz.rb":
        sys.exit(1)
    formula.write_bytes(base64.b64decode(addition["contents"]))
    (state / "message").write_text(
        variables["message"]["headline"], encoding="utf-8"
    )
    verified = not (state / "unsigned").exists()
    print(json.dumps({
        "data": {
            "createCommitOnBranch": {
                "commit": {
                    "oid": "newsha",
                    "signature": {"isValid": verified},
                }
            }
        }
    }))
    sys.exit(0)
sys.stderr.write(f"unexpected gh call {args}\n")
sys.exit(2)
"""

# Fake cosign: records the verified file and fails when FAKE_COSIGN_FAIL is set.
_FAKE_COSIGN = r"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${FAKE_TAP_STATE}/cosign-calls"
if [[ -n "${FAKE_COSIGN_FAIL:-}" ]]; then
  echo "cosign: verification failed" >&2
  exit 1
fi
"""


def _formula(version: str) -> str:
    return (
        "class Vlz < Formula\n"
        "  url \"https://github.com/verilyze/verilyze/releases/download/"
        f'v{version}/vlz-{version}-macos-aarch64.tar.gz"\n'
        "end\n"
    )


class _Env:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.state = tmp_path / "state"
        self.state.mkdir()
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        gh = self.bin / "gh"
        gh.write_text(_FAKE_GH.replace("#!/usr/bin/env python3", f"#!{sys.executable}"), encoding="utf-8")
        gh.chmod(0o755)
        cosign = self.bin / "cosign"
        cosign.write_text(_FAKE_COSIGN, encoding="utf-8")
        cosign.chmod(0o755)
        self.release = tmp_path / "release"
        self.release.mkdir()

    def formula(self, version: str = "1.2.3", *, signed: bool = True) -> Path:
        formula = self.release / "vlz.rb"
        formula.write_text(_formula(version), encoding="utf-8")
        digest = hashlib.sha256(formula.read_bytes()).hexdigest()
        (self.release / "SHA256SUMS").write_text(
            f"{digest}  vlz.rb\n", encoding="utf-8"
        )
        if signed:
            (self.release / "vlz.rb.sigstore.json").write_text("{}", encoding="utf-8")
            (self.release / "SHA256SUMS.sigstore.json").write_text(
                "{}", encoding="utf-8"
            )
        return formula

    def tap_formula(self) -> Path:
        return self.state / "vlz.rb"

    def run(self, formula: Path, **overrides: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("HOMEBREW_TAP_TOKEN", None)
        env.pop("EXPECTED_BUILDER_REGEX", None)
        env["PATH"] = f"{self.bin}{os.pathsep}{env['PATH']}"
        env["FAKE_TAP_STATE"] = str(self.state)
        env["HOMEBREW_TAP_TOKEN"] = "token"
        env.update(overrides)
        for key, value in list(env.items()):
            if value == "":
                env.pop(key)
        return subprocess.run(
            [str(_SCRIPT), str(formula)],
            cwd=_ROOT,
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )

    def calls(self) -> list[list[str]]:
        log = self.state / "calls"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def cosign_calls(self) -> list[str]:
        log = self.state / "cosign-calls"
        if not log.exists():
            return []
        return log.read_text().splitlines()


def test_skips_when_token_absent(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    proc = env.run(env.formula(), HOMEBREW_TAP_TOKEN="")
    assert proc.returncode == 0, proc.stderr
    assert "HOMEBREW_TAP_TOKEN" in proc.stderr
    assert not env.tap_formula().exists()
    assert env.calls() == []


def test_publishes_formula_to_tap(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    formula = env.formula("1.2.3")
    proc = env.run(formula)
    assert proc.returncode == 0, proc.stderr
    assert env.tap_formula().read_text(encoding="utf-8") == _formula("1.2.3")
    assert (env.state / "message").read_text(encoding="utf-8") == "vlz 1.2.3"
    assert any(call and call[0] == "api" and "graphql" in call for call in env.calls())

    again = env.run(formula)
    assert again.returncode == 0, again.stderr
    assert "unchanged" in again.stderr


def test_updates_existing_older_formula(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    env.tap_formula().write_text(_formula("1.2.2"), encoding="utf-8")
    proc = env.run(env.formula("1.2.10"))
    assert proc.returncode == 0, proc.stderr
    assert env.tap_formula().read_text(encoding="utf-8") == _formula("1.2.10")


def test_refuses_downgrade(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    env.tap_formula().write_text(_formula("1.3.0"), encoding="utf-8")
    proc = env.run(env.formula("1.2.3"))
    assert proc.returncode != 0
    assert "newer" in proc.stderr
    assert env.tap_formula().read_text(encoding="utf-8") == _formula("1.3.0")


def test_skips_prerelease(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    env.tap_formula().write_text(_formula("1.2.2"), encoding="utf-8")
    proc = env.run(env.formula("1.3.0-rc.1"))
    assert proc.returncode == 0, proc.stderr
    assert "prerelease" in proc.stderr.lower()
    assert env.tap_formula().read_text(encoding="utf-8") == _formula("1.2.2")


def test_verifies_formula_and_checksums_signatures(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    proc = env.run(env.formula("1.2.3"))
    assert proc.returncode == 0, proc.stderr
    calls = env.cosign_calls()
    assert any(call.endswith("/vlz.rb") for call in calls)
    assert any(call.endswith("/SHA256SUMS") for call in calls)
    for call in calls:
        assert "verify-blob" in call
        assert "release\\.yml@refs/tags/v1\\.2\\.3$" in call
        args = call.split()
        issuer = args[args.index("--certificate-oidc-issuer") + 1]
        assert issuer == _COSIGN_ISSUER


def test_signature_failure_blocks_publish(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    proc = env.run(env.formula("1.2.3"), FAKE_COSIGN_FAIL="1")
    assert proc.returncode != 0
    assert not env.tap_formula().exists()


def test_missing_signature_bundle_blocks_publish(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    proc = env.run(env.formula("1.2.3", signed=False))
    assert proc.returncode != 0
    assert "sigstore" in proc.stderr
    assert not env.tap_formula().exists()


def test_checksum_mismatch_blocks_publish(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    formula = env.formula("1.2.3")
    formula.write_text(_formula("1.2.3") + "# tampered\n", encoding="utf-8")
    proc = env.run(formula)
    assert proc.returncode != 0
    assert "SHA256SUMS" in proc.stderr
    assert not env.tap_formula().exists()


def test_missing_checksum_entry_blocks_publish(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    formula = env.formula("1.2.3")
    (env.release / "SHA256SUMS").write_text(
        f"{'0' * 64}  other.tar.gz\n", encoding="utf-8"
    )
    proc = env.run(formula)
    assert proc.returncode != 0
    assert "SHA256SUMS" in proc.stderr
    assert not env.tap_formula().exists()


def test_missing_tap_main_branch_fails(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    (env.state / "no-main").write_text("", encoding="utf-8")
    proc = env.run(env.formula("1.2.3"))
    assert proc.returncode != 0
    assert "main" in proc.stderr
    assert _TAP_REPO in proc.stderr


def test_unsigned_tap_commit_fails(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    (env.state / "unsigned").write_text("", encoding="utf-8")
    proc = env.run(env.formula("1.2.3"))
    assert proc.returncode != 0
    assert "signed" in proc.stderr


def test_missing_formula_fails(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    proc = env.run(env.release / "missing.rb")
    assert proc.returncode != 0


def test_formula_without_version_fails(tmp_path: Path) -> None:
    env = _Env(tmp_path)
    formula = env.formula("1.2.3")
    formula.write_text("class Vlz < Formula\nend\n", encoding="utf-8")
    digest = hashlib.sha256(formula.read_bytes()).hexdigest()
    (env.release / "SHA256SUMS").write_text(f"{digest}  vlz.rb\n", encoding="utf-8")
    proc = env.run(formula)
    assert proc.returncode != 0
    assert "version" in proc.stderr