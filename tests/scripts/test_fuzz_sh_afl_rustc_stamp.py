# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later
#
# REUSE-IgnoreStart

"""Contract: fuzz.sh keeps cargo-afl LLVM runtime in sync with the active rustc (NFR-020)."""

import re
from pathlib import Path

import pytest

from tests.scripts.repo_root import repo_root


def _fuzz_sh_text() -> str:
    return (repo_root() / "scripts" / "fuzz.sh").read_text(encoding="utf-8")


def test_fuzz_sh_defines_dry_afl_rs_data_dir() -> None:
    """AFLplusplus and the rustc stamp must share one XDG afl.rs base path."""
    text = _fuzz_sh_text()
    assert "_afl_rs_data=" in text, (
        "fuzz.sh must set _afl_rs_data for DRY path to ~/.local/share/afl.rs (or XDG)"
    )
    assert "${_afl_rs_data}/AFLplusplus" in text or '"$_afl_rs_data/AFLplusplus"' in text, (
        "AFLplusplus clone path must be under _afl_rs_data"
    )


def test_fuzz_sh_uses_rustc_stamp_file_under_afl_rs() -> None:
    text = _fuzz_sh_text()
    assert "rustc-stamp-for-afl" in text
    assert "${_afl_rs_data}/rustc-stamp-for-afl" in text or (
        '"$_afl_rs_data/rustc-stamp-for-afl"' in text
    ), "Stamp path must live next to AFLplusplus under _afl_rs_data"


def test_fuzz_sh_compares_rustc_identity_for_stamp() -> None:
    text = _fuzz_sh_text()
    assert "rustc -vV" in text, "fuzz.sh must capture rustc identity (rustc -vV) for the stamp"


def test_fuzz_sh_rebuilds_afl_when_stamp_mismatches() -> None:
    text = _fuzz_sh_text()
    assert "_cargo_afl_config --build" in text
    assert "--force" in text, (
        "fuzz.sh must fall back to cargo afl config --build --force when plain --build fails"
    )


def test_fuzz_sh_rustflags_default_after_sourced_nounset() -> None:
    """panic=unwind append must tolerate unset RUSTFLAGS (lib uses set -u)."""
    text = _fuzz_sh_text()
    assert 'export RUSTFLAGS="${RUSTFLAGS:-} -C panic=unwind"' in text, (
        "fuzz.sh must default RUSTFLAGS before panic=unwind (fuzz-resolve-targets sets -u)"
    )


def test_fuzz_sh_resolves_targets_before_afl_bootstrap() -> None:
    text = _fuzz_sh_text()
    resolve_pos = text.index("fuzz_resolve_changed_targets")
    afl_install_pos = text.index("vlz_ensure_cargo_afl")
    assert resolve_pos < afl_install_pos, (
        "fuzz.sh must resolve --changed targets before cargo-afl / AFL bootstrap"
    )


def test_fuzz_sh_pins_aflplusplus_release_tag_on_bootstrap() -> None:
    """Bootstrap must pin AFL++ via --tag (not origin/stable tip)."""
    text = _fuzz_sh_text()
    assert "AFL_PLUSPLUS_TAG" in text, (
        "fuzz.sh must default the AFL++ tag from the shared pin file"
    )
    assert "v5.03c" not in text, (
        "fuzz.sh must not hardcode the AFL++ tag"
    )
    assert "VLZ_AFL_TAG" in text, (
        "fuzz.sh must still allow VLZ_AFL_TAG to override the pin"
    )
    assert '--build --update --tag "$_afl_tag"' in text, (
        "fuzz.sh must pass --build --update --tag on AFLplusplus bootstrap"
    )
    assert "afl-tag-stamp" in text, (
        "fuzz.sh must stamp the pinned AFL++ tag so existing clones re-pin on change"
    )
    assert "_cargo_afl_config" in text, (
        "fuzz.sh must wrap cargo afl config to isolate CI linker env"
    )
    assert "env -u CC" in text and "RUSTFLAGS" in text, (
        "AFL++ bootstrap must unset CC and RUSTFLAGS so job env cannot poison config"
    )
    # Require RUSTFLAGS cleared in the config wrapper (not only elsewhere in the file).
    wrapper_start = text.index("_cargo_afl_config()")
    wrapper_end = text.index("}", wrapper_start)
    wrapper = text[wrapper_start:wrapper_end]
    assert "-u RUSTFLAGS" in wrapper or "env -u CC -u RUSTFLAGS" in wrapper


def test_fuzz_sh_ensures_cargo_afl_from_ci_pin() -> None:
    """Local bootstrap must follow the shared pin file instead of a second copy."""
    text = _fuzz_sh_text()
    assert "ensure-cargo-afl.sh" in text, (
        "fuzz.sh must source the shared cargo-afl pin helper"
    )
    assert "vlz_ensure_cargo_afl" in text, (
        "fuzz.sh must install or refresh cargo-afl through vlz_ensure_cargo_afl"
    )
    assert re.search(
        r"cargo install cargo-afl --locked --version [0-9]",
        text,
    ) is None, "fuzz.sh must not hardcode a cargo-afl version"


def test_fuzz_sh_disables_cargo_afl_update_check() -> None:
    text = _fuzz_sh_text()
    assert 'AFLRS_NO_UPDATE_CHECK="${AFLRS_NO_UPDATE_CHECK:-1}"' in text, (
        "fuzz.sh must default AFLRS_NO_UPDATE_CHECK so cargo-afl stays quiet"
    )


def test_fuzz_sh_unsets_bazel_fallback_before_afl_fuzz() -> None:
    text = _fuzz_sh_text()
    unset_pos = text.index("unset USE_BAZEL_FALLBACK_VERSION")
    fuzz_pos = text.index("cargo afl fuzz")
    assert unset_pos < fuzz_pos, (
        "fuzz.sh must unset USE_BAZEL_FALLBACK_VERSION before cargo afl fuzz"
    )


def test_fuzz_sh_keeps_missing_crashes_override() -> None:
    text = _fuzz_sh_text()
    assert (
        'AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="${AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES:-1}"'
        in text
    )
    assert "/proc/sys/kernel/core_pattern" not in text, (
        "fuzz.sh must leave host core_pattern unchanged"
    )

