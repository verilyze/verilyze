# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Subprocess tests for scripts/ci-install-gitleaks.sh."""

import hashlib
import os
import stat
import subprocess
import tarfile
from pathlib import Path

from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_INSTALL_SCRIPT = _ROOT / "scripts" / "ci-install-gitleaks.sh"
_VERSION = "8.30.1"


def _write_exec(path: Path, contents: str) -> None:
    path.write_text(contents, encoding="utf-8")
    path.chmod(
        path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    )


def _archive_name(arch: str) -> str:
    return f"gitleaks_{_VERSION}_linux_{arch}.tar.gz"


def _build_archive(tmp_path: Path, reported_version: str) -> Path:
    payload = tmp_path / "payload"
    payload.mkdir()
    binary = payload / "gitleaks"
    _write_exec(
        binary,
        "#!/usr/bin/env bash\n"
        'if [[ "${1:-}" == "version" ]]; then\n'
        f'  printf "%s\\n" "{reported_version}"\n'
        "  exit 0\n"
        "fi\n"
        'echo "unexpected gitleaks args: $*" >&2\n'
        "exit 1\n",
    )
    archive = tmp_path / "gitleaks.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(binary, arcname="gitleaks")
    return archive


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def _prepare_release(
    tmp_path: Path,
    *,
    arch: str,
    checksum: str | None,
    include_checksum_line: bool = True,
    reported_version: str = _VERSION,
) -> Path:
    release = tmp_path / "release"
    release.mkdir()
    archive_src = _build_archive(tmp_path, reported_version)
    archive_name = _archive_name(arch)
    archive_dest = release / archive_name
    archive_dest.write_bytes(archive_src.read_bytes())
    digest = checksum if checksum is not None else _sha256(archive_dest)
    lines = [
        f"{'0' * 64}  gitleaks_{_VERSION}_linux_x32.tar.gz",
    ]
    if include_checksum_line:
        lines.append(f"{digest}  {archive_name}")
    checksums_name = f"gitleaks_{_VERSION}_checksums.txt"
    (release / checksums_name).write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )
    return release


def _write_stubs(tmp_path: Path, *, uname_m: str) -> dict[str, str]:
    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    curl_log = tmp_path / "curl.log"
    install_dir = tmp_path / "install"
    install_dir.mkdir()

    _write_exec(
        stub_bin / "uname",
        "#!/usr/bin/env bash\n"
        'if [[ "${1:-}" == "-s" ]]; then\n'
        '  printf "%s\\n" "Linux"\n'
        "  exit 0\n"
        "fi\n"
        'if [[ "${1:-}" == "-m" ]]; then\n'
        f'  printf "%s\\n" "{uname_m}"\n'
        "  exit 0\n"
        "fi\n"
        'exec /usr/bin/uname "$@"\n',
    )
    _write_exec(
        stub_bin / "curl",
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'out=""\n'
        'url=""\n'
        "while [[ $# -gt 0 ]]; do\n"
        '  case "$1" in\n'
        "    -o|--output)\n"
        '      out="$2"\n'
        "      shift 2\n"
        "      ;;\n"
        "    --proto)\n"
        "      shift 2\n"
        "      ;;\n"
        "    --tlsv1.2)\n"
        "      shift\n"
        "      ;;\n"
        "    -*)\n"
        "      shift\n"
        "      ;;\n"
        "    *)\n"
        '      url="$1"\n'
        "      shift\n"
        "      ;;\n"
        "  esac\n"
        "done\n"
        'printf "%s\\n" "${url}" >> "${CURL_LOG}"\n'
        'base="$(basename "${url}")"\n'
        'src="${RELEASE_DIR}/${base}"\n'
        'if [[ ! -f "${src}" ]]; then\n'
        '  echo "missing fixture for ${base}" >&2\n'
        "  exit 22\n"
        "fi\n"
        'cp "${src}" "${out}"\n',
    )
    _write_exec(
        stub_bin / "sudo",
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "args=()\n"
        'for arg in "$@"; do\n'
        '  if [[ "${arg}" == "/usr/local/bin/gitleaks" ]]; then\n'
        '    args+=("${INSTALL_DIR}/gitleaks")\n'
        "  else\n"
        '    args+=("${arg}")\n'
        "  fi\n"
        "done\n"
        'exec "${args[@]}"\n',
    )

    env = os.environ.copy()
    env["PATH"] = f"{stub_bin}:{install_dir}:{env['PATH']}"
    env["CURL_LOG"] = str(curl_log)
    env["INSTALL_DIR"] = str(install_dir)
    env["RELEASE_DIR"] = str(tmp_path / "release")
    env["GITLEAKS_VERSION"] = _VERSION
    return env


def _run_install(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(_INSTALL_SCRIPT)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _curl_urls(tmp_path: Path) -> list[str]:
    log = tmp_path / "curl.log"
    if not log.is_file():
        return []
    text = log.read_text(encoding="utf-8")
    return [line for line in text.splitlines() if line]


class TestCiInstallGitleaks:
    def test_x86_64_downloads_linux_x64_archive(self, tmp_path: Path) -> None:
        _prepare_release(tmp_path, arch="x64", checksum=None)
        env = _write_stubs(tmp_path, uname_m="x86_64")
        proc = _run_install(env)
        assert proc.returncode == 0, proc.stderr
        urls = _curl_urls(tmp_path)
        assert any(url.endswith(_archive_name("x64")) for url in urls)
        assert not any(url.endswith(_archive_name("arm64")) for url in urls)
        assert (tmp_path / "install" / "gitleaks").is_file()

    def test_aarch64_downloads_linux_arm64_archive(
        self, tmp_path: Path
    ) -> None:
        _prepare_release(tmp_path, arch="arm64", checksum=None)
        env = _write_stubs(tmp_path, uname_m="aarch64")
        proc = _run_install(env)
        assert proc.returncode == 0, proc.stderr
        urls = _curl_urls(tmp_path)
        assert any(url.endswith(_archive_name("arm64")) for url in urls)
        assert not any(url.endswith(_archive_name("x64")) for url in urls)
        assert (tmp_path / "install" / "gitleaks").is_file()

    def test_unsupported_arch_fails_before_download(
        self, tmp_path: Path
    ) -> None:
        _prepare_release(tmp_path, arch="x64", checksum=None)
        env = _write_stubs(tmp_path, uname_m="ppc64le")
        proc = _run_install(env)
        assert proc.returncode != 0
        assert "unsupported architecture" in proc.stderr
        assert _curl_urls(tmp_path) == []
        assert not (tmp_path / "install" / "gitleaks").exists()

    def test_invalid_version_fails_before_download(
        self, tmp_path: Path
    ) -> None:
        _prepare_release(tmp_path, arch="x64", checksum=None)
        env = _write_stubs(tmp_path, uname_m="x86_64")
        env["GITLEAKS_VERSION"] = "8.30.1/../../evil"
        proc = _run_install(env)
        assert proc.returncode != 0
        assert "invalid GITLEAKS_VERSION" in proc.stderr
        assert _curl_urls(tmp_path) == []

    def test_missing_checksum_line_fails_closed(self, tmp_path: Path) -> None:
        _prepare_release(
            tmp_path,
            arch="x64",
            checksum=None,
            include_checksum_line=False,
        )
        env = _write_stubs(tmp_path, uname_m="x86_64")
        proc = _run_install(env)
        assert proc.returncode != 0
        assert "missing checksum" in proc.stderr
        assert not (tmp_path / "install" / "gitleaks").exists()

    def test_checksum_mismatch_fails_closed(self, tmp_path: Path) -> None:
        _prepare_release(tmp_path, arch="x64", checksum="f" * 64)
        env = _write_stubs(tmp_path, uname_m="x86_64")
        proc = _run_install(env)
        assert proc.returncode != 0
        assert not (tmp_path / "install" / "gitleaks").exists()
