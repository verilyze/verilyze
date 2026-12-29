# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Release image must add the musl target for the pinned toolchain."""

from tests.scripts.repo_root import repo_root

DOCKERFILE = repo_root() / "packaging" / "docker" / "Dockerfile"
MUSL_TARGET = "x86_64-unknown-linux-musl"
MUSL_TARGET_ADD = f"rustup target add {MUSL_TARGET}"
CONTEXT_COPY = "COPY . ."


def _dockerfile_instructions(text: str) -> list[str]:
    """Return Dockerfile instructions with comments and continuations joined."""
    instructions: list[str] = []
    pending = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not pending and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            pending += stripped[:-1].rstrip() + " "
            continue
        pending += stripped
        instructions.append(pending)
        pending = ""
    if pending:
        instructions.append(pending)
    return instructions


def test_musl_target_is_added_after_toolchain_file_is_copied() -> None:
    """rust-toolchain.toml can select a rustc newer than the base image.

    Adding the musl std before COPY . . installs it on the image default
    toolchain only. cargo then follows rust-toolchain.toml and fails with
    E0463 when that pinned compiler has no musl target.
    """
    instructions = _dockerfile_instructions(
        DOCKERFILE.read_text(encoding="utf-8")
    )
    copy_indexes = [
        index
        for index, instruction in enumerate(instructions)
        if instruction == CONTEXT_COPY
        or instruction.startswith("COPY rust-toolchain.toml")
    ]
    target_indexes = [
        index
        for index, instruction in enumerate(instructions)
        if MUSL_TARGET_ADD in instruction
    ]
    assert copy_indexes, "Dockerfile must copy the workspace or rust-toolchain.toml"
    assert target_indexes, f"Dockerfile must run `{MUSL_TARGET_ADD}`"
    assert max(target_indexes) > min(copy_indexes), (
        f"`{MUSL_TARGET_ADD}` must run after rust-toolchain.toml is in the "
        "image so cargo builds with the pinned compiler's musl std"
    )
