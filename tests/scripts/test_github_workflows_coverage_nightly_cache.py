# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Contract: coverage-nightly rust-cache aligns with ci.yml check job."""

from tests.scripts.repo_root import repo_root

_COVERAGE_NIGHTLY = repo_root() / ".github" / "workflows" / "coverage-nightly.yml"


def _coverage_job_block() -> str:
    text = _COVERAGE_NIGHTLY.read_text(encoding="utf-8")
    start = text.index("  coverage-wiki-badges:")
    end = text.index("      - name: Set up Python", start)
    return text[start:end]


def test_coverage_nightly_job_sets_linker_env_at_job_level() -> None:
    block = _coverage_job_block()
    assert "env:" in block
    assert "CC: gcc" in block
    assert "RUSTFLAGS: -Clink-arg=-fuse-ld=bfd" in block


def test_coverage_nightly_rust_cache_uses_shared_key_check() -> None:
    text = _COVERAGE_NIGHTLY.read_text(encoding="utf-8")
    assert "shared-key: check" in text


def test_coverage_nightly_publish_badges_passes_step_outcome() -> None:
    text = _COVERAGE_NIGHTLY.read_text(encoding="utf-8")
    start = text.index("      - name: Publish coverage badges to wiki")
    end = text.index("      - name: Fail job when coverage did not succeed", start)
    block = text[start:end]
    assert "COVERAGE_STEP_OUTCOME: ${{ steps.coverage.outcome }}" in block


def test_coverage_nightly_loads_shared_tool_pins_before_install() -> None:
    """Nightly and ci.yml must install cargo tools from the shared pin file."""
    ci = (repo_root() / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    nightly = _COVERAGE_NIGHTLY.read_text(encoding="utf-8")
    assert "./scripts/ci-load-tool-versions.sh" in ci
    assert "./scripts/ci-load-tool-versions.sh" in nightly
    load = nightly.index("Load CI tool versions")
    install = nightly.index("Install cargo tooling")
    deny = nightly.index("Install cargo-deny")
    afl = nightly.index("Install cargo-afl")
    assert load < install < deny < afl
    for tool_env in (
        "cargo-llvm-cov@${{ env.CARGO_LLVM_COV_VERSION }}",
        "cargo-deny@${{ env.CARGO_DENY_VERSION }}",
        "cargo-afl@${{ env.CARGO_AFL_VERSION }}",
        "cargo-about@${{ env.CARGO_ABOUT_VERSION }}",
    ):
        assert tool_env in nightly
    assert "cargo-llvm-cov@0." not in nightly
    assert "cargo-deny@0." not in nightly
    assert "cargo-afl@0." not in nightly
    assert "cargo-about@0." not in nightly


def test_coverage_nightly_sets_afl_verbose_on_coverage_step() -> None:
    text = _COVERAGE_NIGHTLY.read_text(encoding="utf-8")
    start = text.index(
        "      - name: Run make coverage-extended (fuzz + optional features + Cobertura)"
    )
    end = text.index("      - name: Publish coverage badges to wiki", start)
    block = text[start:end]
    assert 'VLZ_AFL_VERBOSE: "1"' in block


def test_coverage_nightly_apt_installs_llvm_dev() -> None:
    text = _COVERAGE_NIGHTLY.read_text(encoding="utf-8")
    start = text.index("      - name: Install ShellCheck and AFL++")
    end = text.index("      - name: Install gitleaks", start)
    block = text[start:end]
    assert "llvm-dev" in block
    assert "afl++" in block
