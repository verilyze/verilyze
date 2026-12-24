# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Unit tests for the W5-4 public-repo proof harness."""

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from scripts import public_repo_benchmark as harness
from scripts.public_repo_benchmark import (
    COVERAGE_HONESTY,
    COVERAGE_LOCK_FIRST,
    DEFAULT_PIN_FILE,
    EXPECTED_CORPUS,
    FETCH_TIMEOUT_SECS,
    MAX_CHECKOUT_BYTES,
    SCAN_TIMEOUT_SECS,
    SYSTEM_CONFIG_PATH,
    RepoPin,
    checkout_pin,
    classify_measurement,
    go_resolution_path,
    host_isolation_errors,
    inspect_checkout_tree,
    isolated_git_env,
    isolated_scan_env,
    load_pins,
    main,
    run_live,
    scan_argv,
    summarize_report,
    tree_coverage_errors,
    validate_pin,
    validate_report,
)
from tests.scripts.repo_root import repo_root

_ROOT = repo_root()
_MAKEFILE = _ROOT / "Makefile"
_WORKFLOW = (
    _ROOT / ".github" / "workflows" / "public-repo-benchmark-nightly.yml"
)
_SHA_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
_SHA_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _pin(**overrides: str) -> RepoPin:
    data = {
        "name": "fd",
        "url": "https://github.com/sharkdp/fd",
        "sha": _SHA_A,
        "coverage": COVERAGE_LOCK_FIRST,
        "license": "MIT OR Apache-2.0",
        "notes": "lock-first rust",
    }
    data.update(overrides)
    return RepoPin(**data)


def _write_pin_file(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


def _git(
    cwd: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    merged.update(
        {
            "GIT_AUTHOR_NAME": "vlz-test",
            "GIT_AUTHOR_EMAIL": "vlz-test@example.invalid",
            "GIT_COMMITTER_NAME": "vlz-test",
            "GIT_COMMITTER_EMAIL": "vlz-test@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    if env:
        merged.update(env)
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        env=merged,
    )


def _init_repo(path: Path) -> str:
    path.mkdir(parents=True)
    _git(path, "init")
    _git(path, "config", "user.name", "vlz-test")
    _git(path, "config", "user.email", "vlz-test@example.invalid")
    (path / "README").write_text("ok\n", encoding="utf-8")
    (path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (path / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
    _git(path, "add", ".")
    _git(path, "commit", "-m", "init")
    sha = _git(path, "rev-parse", "HEAD").stdout.strip()
    return sha


def _lock_first_report(
    statuses: list[str] | None = None,
) -> dict[str, object]:
    if statuses is None:
        statuses = ["scanned_transitive"]
    return {
        "$schema": (
            "https://github.com/verilyze/verilyze/schemas/v1/report.json"
        ),
        "findings": [
            {
                "package": {"name": "foo", "version": "1.0.0"},
                "manifest_paths": ["Cargo.toml"],
                "upgrade_plan": {
                    "minimal_fixed_version": "1.0.1",
                    "dependency_kind": "direct",
                    "apply_strategy": "cargo",
                    "confidence": "high",
                },
                "cves": [
                    {
                        "id": "CVE-1",
                        "description": "d",
                        "severity": "HIGH",
                        "finding_class": "vulnerability",
                    },
                    {
                        "id": "MAL-1",
                        "description": "d",
                        "severity": "CRITICAL",
                        "finding_class": "malicious",
                    },
                ],
            }
        ],
        "manifest_coverage": [
            {
                "path": f"m{i}",
                "language": "rust",
                "status": status,
            }
            for i, status in enumerate(statuses)
        ],
    }


_VALID_REPORT: dict[str, object] = {
    "$schema": "https://github.com/verilyze/verilyze/schemas/v1/report.json",
    "findings": [],
    "manifest_coverage": [
        {
            "path": "Cargo.toml",
            "language": "rust",
            "status": "scanned_transitive",
        }
    ],
}


class TestLoadPins:
    def test_load_valid_pin_file(self, tmp_path: Path) -> None:
        pin_file = _write_pin_file(
            tmp_path / "pins.toml",
            '[[repos]]\nname = "fd"\nurl = "https://github.com/sharkdp/fd"\n'
            f'sha = "{_SHA_A}"\ncoverage = "lock-first"\n'
            'license = "MIT OR Apache-2.0"\nnotes = "rust"\n',
        )
        pins = load_pins(pin_file)
        assert len(pins) == 1
        assert pins[0].name == "fd"
        assert pins[0].sha == _SHA_A

    def test_reject_short_sha(self, tmp_path: Path) -> None:
        pin_file = _write_pin_file(
            tmp_path / "pins.toml",
            '[[repos]]\nname = "fd"\nurl = "https://github.com/sharkdp/fd"\n'
            'sha = "abc"\ncoverage = "lock-first"\nlicense = "MIT"\n'
            'notes = "x"\n',
        )
        with pytest.raises(ValueError, match="40-char"):
            load_pins(pin_file)

    def test_reject_http_url(self, tmp_path: Path) -> None:
        pin_file = _write_pin_file(
            tmp_path / "pins.toml",
            '[[repos]]\nname = "fd"\nurl = "http://github.com/sharkdp/fd"\n'
            f'sha = "{_SHA_A}"\ncoverage = "lock-first"\nlicense = "MIT"\n'
            'notes = "x"\n',
        )
        with pytest.raises(ValueError, match="https://github.com"):
            load_pins(pin_file)

    def test_reject_unknown_coverage(self, tmp_path: Path) -> None:
        del tmp_path
        pin = _pin(coverage="direct-only")
        errors = validate_pin(pin)
        assert any("coverage" in err for err in errors)

    def test_reject_duplicate_names(self, tmp_path: Path) -> None:
        pin_file = _write_pin_file(
            tmp_path / "pins.toml",
            '[[repos]]\nname = "fd"\nurl = "https://github.com/sharkdp/fd"\n'
            f'sha = "{_SHA_A}"\ncoverage = "lock-first"\nlicense = "MIT"\n'
            'notes = "x"\n[[repos]]\nname = "fd"\n'
            'url = "https://github.com/sharkdp/fd"\n'
            f'sha = "{_SHA_B}"\ncoverage = "lock-first"\nlicense = "MIT"\n'
            'notes = "y"\n',
        )
        with pytest.raises(ValueError, match="duplicate"):
            load_pins(pin_file)

    def test_reject_missing_keys(self, tmp_path: Path) -> None:
        pin_file = _write_pin_file(
            tmp_path / "pins.toml", '[[repos]]\nname = "fd"\n'
        )
        with pytest.raises(ValueError, match="missing"):
            load_pins(pin_file)

    def test_committed_pin_file_matches_corpus(self) -> None:
        pins = load_pins(_ROOT / DEFAULT_PIN_FILE)
        by_name = {pin.name: pin for pin in pins}
        assert set(by_name) == set(EXPECTED_CORPUS)
        for name, expected in EXPECTED_CORPUS.items():
            pin = by_name[name]
            assert pin.url == expected["url"]
            assert pin.coverage == expected["coverage"]
            assert pin.license == expected["license"]
            assert len(pin.sha) == 40


class TestCheckout:
    def test_checkout_local_sha(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = tmp_path / "src"
        sha = _init_repo(src)
        dest = tmp_path / "dest"
        pin = _pin(url=src.as_uri(), sha=sha)
        monkeypatch.setenv("VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL", "1")
        checkout_pin(pin, dest)
        assert (dest / "Cargo.toml").is_file()
        head = _git(dest, "rev-parse", "HEAD").stdout.strip()
        assert head == sha

    def test_sha_mismatch_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = tmp_path / "src"
        _init_repo(src)
        dest = tmp_path / "dest"
        pin = _pin(url=src.as_uri(), sha=_SHA_B)
        monkeypatch.setenv("VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL", "1")
        with pytest.raises(RuntimeError, match="SHA|fetch|HEAD"):
            checkout_pin(pin, dest)

    def test_file_url_rejected_without_test_flag(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        sha = _init_repo(src)
        pin = _pin(url=src.as_uri(), sha=sha)
        with pytest.raises(ValueError, match="https://github.com"):
            checkout_pin(pin, tmp_path / "dest")

    def test_isolated_git_env_disables_hooks_and_lfs(
        self, tmp_path: Path
    ) -> None:
        env = isolated_git_env({"PATH": os.environ.get("PATH", "")})
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["GIT_LFS_SKIP_SMUDGE"] == "1"
        assert "GIT_DIR" not in env
        marker = tmp_path / "hook-ran"
        hooks = tmp_path / "hooks"
        hooks.mkdir()
        hook = hooks / "post-checkout"
        hook.write_text(f"#!/bin/sh\necho ran > {marker}\n", encoding="utf-8")
        hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
        global_cfg = tmp_path / "gitconfig"
        global_cfg.write_text(
            f"[core]\n\thooksPath = {hooks}\n", encoding="utf-8"
        )
        src = tmp_path / "src"
        sha = _init_repo(src)
        dest = tmp_path / "dest"
        pin = _pin(url=src.as_uri(), sha=sha)
        env_full = isolated_git_env(os.environ)
        env_full["GIT_CONFIG_GLOBAL"] = str(global_cfg)
        env_full["VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL"] = "1"
        os.environ["VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL"] = "1"
        try:
            checkout_pin(
                pin,
                dest,
                extra_env={"GIT_CONFIG_GLOBAL": str(global_cfg)},
            )
        finally:
            os.environ.pop("VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL", None)
        assert not marker.exists()

    def test_lfs_gitattributes_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = tmp_path / "src"
        _init_repo(src)
        (src / ".gitattributes").write_text(
            "*.bin filter=lfs diff=lfs merge=lfs -text\n", encoding="utf-8"
        )
        _git(src, "add", ".gitattributes")
        _git(src, "commit", "-m", "lfs")
        sha = _git(src, "rev-parse", "HEAD").stdout.strip()
        dest = tmp_path / "dest"
        pin = _pin(url=src.as_uri(), sha=sha)
        monkeypatch.setenv("VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL", "1")
        checkout_pin(pin, dest)
        errors = inspect_checkout_tree(dest, COVERAGE_LOCK_FIRST)
        assert any("LFS" in err or "lfs" in err for err in errors)


class TestTreeInspection:
    def test_lock_first_rust_tree_ok(self, tmp_path: Path) -> None:
        (tmp_path / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        (tmp_path / "Cargo.lock").write_text("", encoding="utf-8")
        assert tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST) == []

    def test_lock_first_rejects_lockless_package_json(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        (tmp_path / "Cargo.lock").write_text("", encoding="utf-8")
        nested = tmp_path / "examples" / "app"
        nested.mkdir(parents=True)
        (nested / "package.json").write_text("{}\n", encoding="utf-8")
        errors = tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST)
        assert any("package.json" in err for err in errors)

    def test_honesty_requires_lockless_package_json(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
        assert tree_coverage_errors(tmp_path, COVERAGE_HONESTY) == []

    def test_honesty_rejects_committed_lock(self, tmp_path: Path) -> None:
        (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
        (tmp_path / "package-lock.json").write_text("{}\n", encoding="utf-8")
        errors = tree_coverage_errors(tmp_path, COVERAGE_HONESTY)
        assert errors

    def test_unexpected_sbom_rejected(self, tmp_path: Path) -> None:
        (tmp_path / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        (tmp_path / "Cargo.lock").write_text("", encoding="utf-8")
        (tmp_path / "bom.json").write_text("{}\n", encoding="utf-8")
        errors = tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST)
        assert any("SBOM" in err or "bom.json" in err for err in errors)

    def test_vendor_dirs_are_skipped(self, tmp_path: Path) -> None:
        (tmp_path / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        (tmp_path / "Cargo.lock").write_text("", encoding="utf-8")
        vendor = tmp_path / "vendor" / "dep"
        vendor.mkdir(parents=True)
        (vendor / "package.json").write_text("{}\n", encoding="utf-8")
        assert tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST) == []

    def test_checkout_size_bound(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        (tmp_path / "Cargo.lock").write_text("", encoding="utf-8")
        monkeypatch.setattr(
            "scripts.public_repo_benchmark.MAX_CHECKOUT_BYTES", 1
        )
        errors = inspect_checkout_tree(tmp_path, COVERAGE_LOCK_FIRST)
        assert any("size" in err.lower() for err in errors)


class TestClassification:
    def test_lock_first_exit_0_transitive_ok(self) -> None:
        errors = classify_measurement(
            COVERAGE_LOCK_FIRST, 0, _lock_first_report()
        )
        assert errors == []

    def test_lock_first_exit_86_transitive_ok(self) -> None:
        errors = classify_measurement(
            COVERAGE_LOCK_FIRST, 86, _lock_first_report()
        )
        assert errors == []

    def test_lock_first_exit_4_fails(self) -> None:
        errors = classify_measurement(
            COVERAGE_LOCK_FIRST,
            4,
            _lock_first_report(["failed_resolution"]),
        )
        assert errors

    def test_lock_first_direct_only_fails(self) -> None:
        errors = classify_measurement(
            COVERAGE_LOCK_FIRST,
            0,
            _lock_first_report(["scanned_direct_only"]),
        )
        assert errors

    def test_honesty_exit_4_failed_resolution_ok(self) -> None:
        report = _lock_first_report(["failed_resolution"])
        errors = classify_measurement(COVERAGE_HONESTY, 4, report)
        assert errors == []

    def test_honesty_exit_0_fails(self) -> None:
        errors = classify_measurement(
            COVERAGE_HONESTY, 0, _lock_first_report()
        )
        assert errors

    def test_honesty_direct_only_fails(self) -> None:
        errors = classify_measurement(
            COVERAGE_HONESTY,
            4,
            _lock_first_report(["scanned_direct_only", "failed_resolution"]),
        )
        assert errors

    def test_missing_report_fails(self) -> None:
        errors = classify_measurement(COVERAGE_LOCK_FIRST, 0, None)
        assert any("report" in err.lower() for err in errors)

    def test_harness_exit_codes_fail(self) -> None:
        for code in (1, 2, 3, 5, 6):
            errors = classify_measurement(
                COVERAGE_LOCK_FIRST, code, _lock_first_report()
            )
            assert errors


class TestSummary:
    def test_summarize_counts_findings_and_coverage(self) -> None:
        summary = summarize_report(_lock_first_report())
        assert summary["finding_count"] == 1
        assert summary["cve_count"] == 2
        assert summary["finding_class"]["vulnerability"] == 1
        assert summary["finding_class"]["malicious"] == 1
        assert summary["severity"]["HIGH"] == 1
        assert summary["severity"]["CRITICAL"] == 1
        assert summary["coverage"]["scanned_transitive"] == 1


class TestIsolation:
    def test_system_config_present_fails(self, tmp_path: Path) -> None:
        conf = tmp_path / "verilyze.conf"
        conf.write_text("# host\n", encoding="utf-8")
        errors = host_isolation_errors(system_config=conf, euid=1000)
        assert any("verilyze.conf" in err for err in errors)

    def test_privileged_run_fails(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.conf"
        errors = host_isolation_errors(system_config=missing, euid=0)
        assert any("unprivileged" in err or "root" in err for err in errors)

    def test_clean_host_ok(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.conf"
        assert host_isolation_errors(system_config=missing, euid=1000) == []

    def test_isolated_scan_env_clears_vlz_and_sets_xdg(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("VLZ_CACHE_DB", "/host/cache.redb")
        monkeypatch.setenv("VLZ_CONFIG", "/host/verilyze.conf")
        env = isolated_scan_env(tmp_path)
        assert "VLZ_CACHE_DB" not in env
        assert env["XDG_CONFIG_HOME"] == str(tmp_path / "xdg-config")
        assert env["XDG_CACHE_HOME"] == str(tmp_path / "xdg-cache")
        assert env["XDG_DATA_HOME"] == str(tmp_path / "xdg-data")
        assert Path(env["XDG_CONFIG_HOME"]).is_dir()

    def test_scan_argv_is_isolated_json(self, tmp_path: Path) -> None:
        argv = scan_argv(
            vlz=Path("/bin/vlz"),
            root=tmp_path / "src",
            report=tmp_path / "report.json",
            cache_db=tmp_path / "cache.redb",
            ignore_db=tmp_path / "ignore.json",
            config=tmp_path / "empty.conf",
        )
        joined = " ".join(str(part) for part in argv)
        assert "--format" in argv and "json" in argv
        assert "--cache-db" in argv
        assert "--ignore-db" in argv
        assert "--output" in argv
        assert "-c" in argv
        assert "--config" not in argv
        assert "--allow-dependency-code-execution" not in joined
        assert "--benchmark" not in joined
        assert "--offline" not in joined
        assert str(tmp_path / "empty.conf") in joined

    def test_default_system_config_path(self) -> None:
        assert SYSTEM_CONFIG_PATH == Path("/etc/verilyze.conf")


class TestGoPath:
    def test_go_on_path_records_go_list(self) -> None:
        assert go_resolution_path(go_on_path=True) == "go_list"

    def test_go_missing_records_go_sum(self) -> None:
        assert go_resolution_path(go_on_path=False) == "go_sum"


class TestMain:
    def test_check_pins_ok_on_committed_file(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main(["--check-pins"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "fd" in out

    def test_check_pins_fails_on_bad_file(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        pin_file = _write_pin_file(
            tmp_path / "bad.toml",
            '[[repos]]\nname = "fd"\nurl = "https://github.com/sharkdp/fd"\n'
            'sha = "nope"\ncoverage = "lock-first"\nlicense = "MIT"\n'
            'notes = "x"\n',
        )
        rc = main(["--check-pins", "--pins", str(pin_file)])
        assert rc == 1
        err = capsys.readouterr().err
        assert "40-char" in err or "sha" in err.lower()


class TestQuietPinCheck:
    def test_shell_sources_quiet_env(self) -> None:
        text = (_ROOT / "scripts" / "public-repo-benchmark.sh").read_text(
            encoding="utf-8"
        )
        assert "check-quiet-env.sh" in text
        assert (
            "VLZ_CHECK_VERBOSE" in text or "vlz_check_verbose_enabled" in text
        )

    def test_check_pins_quiet_on_success(self) -> None:
        env = dict(os.environ)
        env.pop("VLZ_CHECK_VERBOSE", None)
        env.pop("VLZ_COVERAGE_VERBOSE", None)
        proc = subprocess.run(
            [
                "bash",
                str(_ROOT / "scripts" / "public-repo-benchmark.sh"),
                "--check-pins",
            ],
            check=False,
            capture_output=True,
            text=True,
            cwd=_ROOT,
            env=env,
        )
        assert proc.returncode == 0
        assert proc.stdout.strip() == ""
        assert proc.stderr.strip() == ""

    def test_check_pins_verbose_streams_names(self) -> None:
        env = dict(os.environ)
        env["VLZ_CHECK_VERBOSE"] = "1"
        proc = subprocess.run(
            [
                "bash",
                str(_ROOT / "scripts" / "public-repo-benchmark.sh"),
                "--check-pins",
            ],
            check=False,
            capture_output=True,
            text=True,
            cwd=_ROOT,
            env=env,
        )
        assert proc.returncode == 0
        assert "fd" in proc.stdout


class TestMakefileAndWorkflow:
    def test_live_target_excluded_from_default_ci(self) -> None:
        text = _MAKEFILE.read_text(encoding="utf-8")
        assert "public-repo-benchmark:" in text
        assert "MAKE_RUN_LEAF) public-repo-benchmark" in text
        fast_start = text.index("check-fast-parallel:")
        fast_end = text.index("\ncheck:", fast_start)
        assert "public-repo-benchmark" not in text[fast_start:fast_end]
        par_start = text.index("check-parallel:")
        par_end = text.index("\n# ----", par_start)
        assert "public-repo-benchmark" not in text[par_start:par_end]

    def test_offline_pin_check_is_in_check_fast(self) -> None:
        text = _MAKEFILE.read_text(encoding="utf-8")
        fast_start = text.index("check-fast-parallel:")
        fast_end = text.index("\ncheck:", fast_start)
        assert "check-public-repo-pins" in text[fast_start:fast_end]
        assert "MAKE_RUN_LEAF) check-public-repo-pins" in text

    def test_nightly_workflow_runs_live_harness(self) -> None:
        text = _WORKFLOW.read_text(encoding="utf-8")
        assert "make public-repo-benchmark" in text
        assert "permissions: {}" in text
        assert "persist-credentials: false" in text
        assert "timeout-minutes:" in text
        assert "retention-days: 90" in text


class TestBounds:
    def test_timeouts_and_size_are_positive(self) -> None:
        assert FETCH_TIMEOUT_SECS > 0
        assert SCAN_TIMEOUT_SECS > 0
        assert MAX_CHECKOUT_BYTES > 0


class TestMorePinAndGitErrors:
    def test_github_url_rejects_extra_path(self) -> None:
        errors = validate_pin(_pin(url="https://github.com/sharkdp/fd/extra"))
        assert errors

    def test_github_url_rejects_empty_owner(self) -> None:
        errors = validate_pin(_pin(url="https://github.com//fd"))
        assert errors

    def test_empty_name_license_notes(self) -> None:
        errors = validate_pin(_pin(name=" ", license=" ", notes=" "))
        assert len(errors) >= 3

    def test_load_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="cannot read"):
            load_pins(tmp_path / "missing.toml")

    def test_load_invalid_toml(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.toml"
        path.write_text("[[repos]\n", encoding="utf-8")
        with pytest.raises(ValueError, match="cannot read"):
            load_pins(path)

    def test_load_repos_not_list(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.toml"
        path.write_text("repos = 1\n", encoding="utf-8")
        with pytest.raises(ValueError, match="missing"):
            load_pins(path)

    def test_load_repo_not_table(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.toml"
        path.write_text('repos = ["fd"]\n', encoding="utf-8")
        with pytest.raises(ValueError, match="not a table"):
            load_pins(path)

    def test_checkout_dest_exists(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dest = tmp_path / "dest"
        dest.mkdir()
        monkeypatch.setenv("VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL", "1")
        with pytest.raises(RuntimeError, match="already exists"):
            checkout_pin(_pin(url="file:///tmp/x", sha=_SHA_A), dest)

    def test_git_timeout_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*_a: object, **_k: object) -> None:
            raise subprocess.TimeoutExpired(cmd="git", timeout=1)

        monkeypatch.setattr(harness.subprocess, "run", _boom)
        with pytest.raises(RuntimeError, match="timed out"):
            harness._run_git(
                ["status"],
                cwd=tmp_path,
                env=isolated_git_env(),
                timeout=1,
                hooks_dir=tmp_path,
                allow_file=False,
            )

    def test_git_init_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fail(
            *_a: object, **_k: object
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                args="git", returncode=1, stdout="", stderr="init boom"
            )

        monkeypatch.setattr(harness, "_run_git", _fail)
        with pytest.raises(RuntimeError, match="git init failed"):
            checkout_pin(_pin(), tmp_path / "dest")

    def test_fetch_retries_without_depth(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = tmp_path / "src"
        sha = _init_repo(src)
        dest = tmp_path / "dest"
        real = harness._run_git
        seen = {"n": 0}

        def _wrap(
            args: list[str], **kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            if args[:3] == ["fetch", "--no-tags", "--depth"]:
                seen["n"] += 1
                return subprocess.CompletedProcess(
                    args=args,
                    returncode=1,
                    stdout="",
                    stderr="no depth",
                )
            return real(args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setenv("VLZ_PUBLIC_REPO_BENCHMARK_ALLOW_FILE_URL", "1")
        monkeypatch.setattr(harness, "_run_git", _wrap)
        checkout_pin(_pin(url=src.as_uri(), sha=sha), dest)
        assert seen["n"] == 1
        assert (dest / "Cargo.toml").is_file()


class TestMoreTreeAndClassify:
    def test_lock_first_python_php_ruby_java_dotnet_dart(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pyproject.toml").write_text(
            "[project]\n", encoding="utf-8"
        )
        (tmp_path / "uv.lock").write_text("", encoding="utf-8")
        (tmp_path / "requirements-dev.txt").write_text("x\n", encoding="utf-8")
        php = tmp_path / "php"
        php.mkdir()
        (php / "composer.json").write_text("{}\n", encoding="utf-8")
        (php / "composer.lock").write_text("{}\n", encoding="utf-8")
        (tmp_path / "Gemfile").write_text("source 'x'\n", encoding="utf-8")
        (tmp_path / "Gemfile.lock").write_text("", encoding="utf-8")
        (tmp_path / "pom.xml").write_text("<project/>\n", encoding="utf-8")
        (tmp_path / "gradle.lockfile").write_text("", encoding="utf-8")
        (tmp_path / "app.csproj").write_text("<Project/>\n", encoding="utf-8")
        (tmp_path / "packages.lock.json").write_text("{}\n", encoding="utf-8")
        (tmp_path / "pubspec.yaml").write_text("name: x\n", encoding="utf-8")
        (tmp_path / "pubspec.lock").write_text("", encoding="utf-8")
        (tmp_path / "go.mod").write_text("module x\n", encoding="utf-8")
        (tmp_path / "constraints.txt").write_text("x\n", encoding="utf-8")
        assert tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST) == []

    def test_lock_first_rejects_unlocked_ecosystems(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Pipfile").write_text("", encoding="utf-8")
        (tmp_path / "composer.json").write_text("{}\n", encoding="utf-8")
        (tmp_path / "Gemfile").write_text("", encoding="utf-8")
        (tmp_path / "build.gradle").write_text("", encoding="utf-8")
        (tmp_path / "packages.config").write_text("", encoding="utf-8")
        (tmp_path / "pubspec.yaml").write_text("", encoding="utf-8")
        (tmp_path / "Cargo.toml").write_text("", encoding="utf-8")
        errors = tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST)
        assert len(errors) >= 6

    def test_lock_first_empty_tree(self, tmp_path: Path) -> None:
        errors = tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST)
        assert any("no language manifests" in err for err in errors)

    def test_honesty_empty_tree(self, tmp_path: Path) -> None:
        errors = tree_coverage_errors(tmp_path, COVERAGE_HONESTY)
        assert any("lock-less package.json" in err for err in errors)

    def test_parent_js_lock_counts(self, tmp_path: Path) -> None:
        nested = tmp_path / "pkg"
        nested.mkdir()
        (nested / "package.json").write_text("{}\n", encoding="utf-8")
        (tmp_path / "package-lock.json").write_text("{}\n", encoding="utf-8")
        assert tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST) == []

    def test_classify_empty_coverage_and_unknown(self) -> None:
        report = {
            "$schema": _VALID_REPORT["$schema"],
            "findings": [],
            "manifest_coverage": [],
        }
        errors = classify_measurement(COVERAGE_LOCK_FIRST, 0, report)
        assert any("no manifest_coverage" in err for err in errors)
        unknown = classify_measurement("other", 0, _VALID_REPORT)
        assert any("unknown coverage" in err for err in unknown)

    def test_honesty_missing_failed_resolution(self) -> None:
        errors = classify_measurement(
            COVERAGE_HONESTY, 4, _lock_first_report()
        )
        assert any("failed_resolution" in err for err in errors)

    def test_summarize_skips_malformed_entries(self) -> None:
        summary = summarize_report(
            {
                "findings": [
                    "x",
                    {"cves": "nope"},
                    {"cves": ["x", {"id": "CVE-1"}]},
                ],
                "manifest_coverage": [],
            }
        )
        assert summary["finding_count"] == 3
        assert summary["cve_count"] == 1

    def test_validate_report_accepts_minimal(self) -> None:
        validate_report(
            _VALID_REPORT, _ROOT / "schemas" / "v1" / "report.json"
        )

    def test_default_vlz_prefers_release_then_debug(
        self, tmp_path: Path
    ) -> None:
        debug = tmp_path / "target" / "debug" / "vlz"
        debug.parent.mkdir(parents=True)
        debug.write_text("", encoding="utf-8")
        assert harness._default_vlz(tmp_path) == debug
        release = tmp_path / "target" / "release" / "vlz"
        release.parent.mkdir(parents=True)
        release.write_text("", encoding="utf-8")
        assert harness._default_vlz(tmp_path) == release

    def test_default_vlz_missing(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            harness._default_vlz(tmp_path)

    def test_vlz_version_unknown(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def _empty(
            *_a: object, **_k: object
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                args="vlz", returncode=0, stdout="", stderr=""
            )

        monkeypatch.setattr(harness.subprocess, "run", _empty)
        assert harness._vlz_version(tmp_path / "vlz", {}) == "unknown"

    def test_host_isolation_uses_geteuid(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        errors = host_isolation_errors(system_config=tmp_path / "nope")
        assert any("root" in err for err in errors)

    def test_coverage_statuses_ignore_bad_entries(self) -> None:
        report = {
            "manifest_coverage": [
                "x",
                {"path": "a"},
                {"status": "failed_parse"},
            ]
        }
        assert harness._coverage_statuses(report) == ["failed_parse"]

    def test_requirements_txt_needs_lock(self, tmp_path: Path) -> None:
        (tmp_path / "requirements.txt").write_text("x\n", encoding="utf-8")
        errors = tree_coverage_errors(tmp_path, COVERAGE_LOCK_FIRST)
        assert any("Python" in err for err in errors)

    def test_summarize_non_list_findings(self) -> None:
        summary = summarize_report(
            {"findings": "nope", "manifest_coverage": []}
        )
        assert summary["finding_count"] == 0

    def test_gitattributes_without_lfs_ok(self, tmp_path: Path) -> None:
        (tmp_path / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        (tmp_path / "Cargo.lock").write_text("", encoding="utf-8")
        (tmp_path / ".gitattributes").write_text("* -text\n", encoding="utf-8")
        assert inspect_checkout_tree(tmp_path, COVERAGE_LOCK_FIRST) == []


class TestRunLive:
    def test_isolation_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            harness,
            "host_isolation_errors",
            lambda **_k: ["system config present"],
        )
        rc = run_live(
            pins=[_pin()],
            vlz=tmp_path / "vlz",
            output_dir=tmp_path / "out",
            repo_root=_ROOT,
        )
        assert rc == 1

    def test_success_and_cobra_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(harness, "host_isolation_errors", lambda **_k: [])
        monkeypatch.setattr(harness.shutil, "which", lambda _n: "/usr/bin/go")

        def _checkout(_pin: RepoPin, dest: Path, **_k: object) -> None:
            dest.mkdir()
            (dest / "go.mod").write_text("module x\n", encoding="utf-8")

        monkeypatch.setattr(harness, "checkout_pin", _checkout)
        monkeypatch.setattr(
            harness, "inspect_checkout_tree", lambda *_a, **_k: []
        )

        def _run(
            argv: list[str], **_k: object
        ) -> subprocess.CompletedProcess[str]:
            if "--version" in argv:
                return subprocess.CompletedProcess(
                    args=argv,
                    returncode=0,
                    stdout="vlz 0.16.0\n",
                    stderr="",
                )
            report = Path(argv[argv.index("--output") + 1])
            report.write_text(json.dumps(_VALID_REPORT), encoding="utf-8")
            return subprocess.CompletedProcess(
                args=argv, returncode=0, stdout="", stderr=""
            )

        monkeypatch.setattr(harness.subprocess, "run", _run)
        out = tmp_path / "out"
        pin = RepoPin(
            name="cobra",
            url="https://github.com/spf13/cobra",
            sha=_SHA_A,
            coverage=COVERAGE_LOCK_FIRST,
            license="Apache-2.0",
            notes="go",
        )
        rc = run_live(
            pins=[pin],
            vlz=tmp_path / "vlz",
            output_dir=out,
            repo_root=_ROOT,
        )
        assert rc == 0
        summary = json.loads(
            (out / "summary.json").read_text(encoding="utf-8")
        )
        assert summary["repos"][0]["go_resolution"] == "go_list"
        assert summary["vlz_version"] == "vlz 0.16.0"

    def test_scan_timeout_and_classify_fail(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(harness, "host_isolation_errors", lambda **_k: [])
        calls = {"n": 0}

        def _checkout(_pin: RepoPin, dest: Path, **_k: object) -> None:
            dest.mkdir()

        monkeypatch.setattr(harness, "checkout_pin", _checkout)
        monkeypatch.setattr(
            harness, "inspect_checkout_tree", lambda *_a, **_k: []
        )

        def _run(
            argv: list[str], **_k: object
        ) -> subprocess.CompletedProcess[str]:
            if "--version" in argv:
                return subprocess.CompletedProcess(
                    args=argv, returncode=0, stdout="vlz\n", stderr=""
                )
            calls["n"] += 1
            if calls["n"] == 1:
                raise subprocess.TimeoutExpired(cmd=argv, timeout=1)
            report = dict(_VALID_REPORT)
            report["manifest_coverage"] = [
                {
                    "path": "package.json",
                    "language": "javascript",
                    "status": "failed_resolution",
                }
            ]
            Path(argv[argv.index("--output") + 1]).write_text(
                json.dumps(report), encoding="utf-8"
            )
            return subprocess.CompletedProcess(
                args=argv,
                returncode=4,
                stdout="",
                stderr="resolve failed",
            )

        monkeypatch.setattr(harness.subprocess, "run", _run)
        rc = run_live(
            pins=[_pin(name="one"), _pin(name="two")],
            vlz=tmp_path / "vlz",
            output_dir=tmp_path / "out",
            repo_root=_ROOT,
        )
        assert rc == 1

    def test_tree_inspect_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(harness, "host_isolation_errors", lambda **_k: [])
        monkeypatch.setattr(
            harness,
            "checkout_pin",
            lambda _p, dest, **_k: dest.mkdir(),
        )
        monkeypatch.setattr(
            harness,
            "inspect_checkout_tree",
            lambda *_a, **_k: ["Git LFS"],
        )
        monkeypatch.setattr(harness, "_vlz_version", lambda *_a, **_k: "vlz")
        rc = run_live(
            pins=[_pin()],
            vlz=tmp_path / "vlz",
            output_dir=tmp_path / "out",
            repo_root=_ROOT,
        )
        assert rc == 1

    def test_main_live_invokes_run_live(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: dict[str, object] = {}

        def _live(**kwargs: object) -> int:
            seen.update(kwargs)
            return 0

        monkeypatch.setattr(harness, "run_live", _live)
        rc = main(
            [
                "--vlz",
                str(tmp_path / "vlz"),
                "--output-dir",
                str(tmp_path / "out"),
            ]
        )
        assert rc == 0
        assert seen["output_dir"] == tmp_path / "out"
