# SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
#
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for scripts/release_channel_state.py."""

import io
import urllib.error
from email.message import Message
from pathlib import Path

import pytest

from scripts.release_channel_state import (
    ChannelQueryError,
    PublishedChannel,
    _http_get,
    _read_obs_coordinates,
    crates_io_has_version,
    ghcr_has_version_tag,
    main,
    obs_has_version,
    release_run_in_progress,
    tag_move_blockers,
)
from tests.scripts.repo_root import repo_root

_ROOT = repo_root()


def test_tag_move_allowed_when_no_channel_has_published(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.crates_io_has_version",
        lambda _version, _root: False,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.obs_has_version",
        lambda _version, _root: False,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.ghcr_has_version_tag",
        lambda _version: False,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.release_run_in_progress",
        lambda _tag: False,
    )
    assert tag_move_blockers("v0.16.0", _ROOT) == []


def test_tag_move_blocked_when_any_crate_is_published(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.crates_io_has_version",
        lambda _version, _root: True,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.obs_has_version",
        lambda _version, _root: False,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.ghcr_has_version_tag",
        lambda _version: False,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.release_run_in_progress",
        lambda _tag: False,
    )
    blockers = tag_move_blockers("v0.16.0", _ROOT)
    assert blockers == [PublishedChannel.CRATES_IO]


def test_tag_move_fails_closed_when_crates_io_cannot_be_queried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(_version: str, _root: Path) -> bool:
        raise ChannelQueryError("crates.io")

    monkeypatch.setattr(
        "scripts.release_channel_state.crates_io_has_version", boom
    )
    with pytest.raises(ChannelQueryError, match="crates.io"):
        tag_move_blockers("v0.16.0", _ROOT)


def test_tag_move_blocked_by_obs_ghcr_or_in_progress_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.crates_io_has_version",
        lambda _version, _root: False,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.obs_has_version",
        lambda _version, _root: True,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.ghcr_has_version_tag",
        lambda _version: True,
    )
    monkeypatch.setattr(
        "scripts.release_channel_state.release_run_in_progress",
        lambda _tag: True,
    )
    blockers = tag_move_blockers("v0.16.0", _ROOT)
    assert PublishedChannel.OBS in blockers
    assert PublishedChannel.GHCR in blockers
    assert PublishedChannel.RELEASE_RUN in blockers


def test_crates_io_has_version_treats_404_as_unpublished(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.discover_crate_manifests",
        lambda _root: {"vlz": Path("Cargo.toml")},
    )
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (404, b""),
    )
    assert crates_io_has_version("0.16.0", _ROOT) is False


def test_crates_io_has_version_fails_closed_on_http_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.discover_crate_manifests",
        lambda _root: {"vlz": Path("Cargo.toml")},
    )
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (503, b""),
    )
    with pytest.raises(ChannelQueryError, match="crates.io"):
        crates_io_has_version("0.16.0", _ROOT)


def test_obs_has_version_detects_source_tarball(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (200, b"<entry name=\"verilyze-0.16.0.tar.xz\"/>"),
    )
    assert obs_has_version("0.16.0", _ROOT) is True


def test_ghcr_has_version_tag_false_on_missing_manifest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (200, b'{"token":"t"}'),
    )

    def fake_urlopen(request: object, timeout: int = 30) -> object:
        raise urllib.error.HTTPError(
            "https://ghcr.io", 404, "missing", Message(), io.BytesIO(b"")
        )

    monkeypatch.setattr(
        "scripts.release_channel_state.urllib.request.urlopen",
        fake_urlopen,
    )
    assert ghcr_has_version_tag("0.16.0") is False


def test_release_run_in_progress_detects_active_tag_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.subprocess.run",
        lambda *_a, **_k: type(
            "P",
            (),
            {
                "returncode": 0,
                "stdout": (
                    '[{"status":"in_progress","headBranch":"v0.16.0",'
                    '"event":"push"}]'
                ),
                "stderr": "",
            },
        )(),
    )
    assert release_run_in_progress("v0.16.0") is True


def test_main_reports_blockers(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.tag_move_blockers",
        lambda _tag, _root: [PublishedChannel.CRATES_IO],
    )
    assert main(["--tag", "v0.16.0"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("error: refuse to move v0.16.0;")
    assert "already published or in progress" in err
    assert err.rstrip().endswith(PublishedChannel.CRATES_IO.value)


def test_main_fails_closed_on_query_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(_tag: str, _root: Path) -> list[PublishedChannel]:
        raise ChannelQueryError("crates.io")

    monkeypatch.setattr(
        "scripts.release_channel_state.tag_move_blockers", boom
    )
    assert main(["--tag", "v0.16.0"]) == 2


def test_main_allows_clear_tag_move(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.tag_move_blockers",
        lambda _tag, _root: [],
    )
    assert main(["--tag", "v0.16.0"]) == 0


def test_crates_io_has_version_true_when_any_crate_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.discover_crate_manifests",
        lambda _root: {"vlz": Path("Cargo.toml")},
    )
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (200, b"{}"),
    )
    assert crates_io_has_version("0.16.0", _ROOT) is True


def test_obs_has_version_false_when_package_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (404, b""),
    )
    assert obs_has_version("0.16.0", _ROOT) is False


def test_obs_has_version_detects_published_rpm_without_source_tarball(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_get(url: str) -> tuple[int, bytes]:
        if "/public/source/" in url:
            return 200, b'<entry name="verilyze-0.15.0.tar.xz"/>'
        if "/public/build/" in url:
            return (
                200,
                b'<binary filename="verilyze-0.16.0-2.1.x86_64.rpm"/>',
            )
        raise AssertionError(url)

    monkeypatch.setattr(
        "scripts.release_channel_state._http_get", fake_get
    )
    assert obs_has_version("0.16.0", _ROOT) is True


def test_obs_published_build_lookup_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_get(url: str) -> tuple[int, bytes]:
        if "/public/source/" in url:
            return 200, b'<entry name="verilyze-0.15.0.tar.xz"/>'
        return 503, b""

    monkeypatch.setattr(
        "scripts.release_channel_state._http_get", fake_get
    )
    with pytest.raises(ChannelQueryError, match="OBS"):
        obs_has_version("0.16.0", _ROOT)


def test_obs_has_version_fails_closed_on_http_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (500, b""),
    )
    with pytest.raises(ChannelQueryError, match="OBS"):
        obs_has_version("0.16.0", _ROOT)


def test_ghcr_has_version_tag_true_on_manifest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (200, b'{"token":"t"}'),
    )

    class _Resp:
        status = 200

        def __enter__(self) -> "_Resp":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    monkeypatch.setattr(
        "scripts.release_channel_state.urllib.request.urlopen",
        lambda _request, timeout=30: _Resp(),
    )
    assert ghcr_has_version_tag("0.16.0") is True


def test_ghcr_token_body_must_contain_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (200, b"{}"),
    )
    with pytest.raises(ChannelQueryError, match="GHCR token"):
        ghcr_has_version_tag("0.16.0")


def test_ghcr_manifest_non_404_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (200, b'{"token":"t"}'),
    )

    def boom(_request: object, timeout: int = 30) -> object:
        raise urllib.error.HTTPError(
            "https://ghcr.io",
            503,
            "unavailable",
            Message(),
            io.BytesIO(b""),
        )

    monkeypatch.setattr(
        "scripts.release_channel_state.urllib.request.urlopen", boom
    )
    with pytest.raises(ChannelQueryError, match="GHCR manifest"):
        ghcr_has_version_tag("0.16.0")


def test_ghcr_manifest_network_error_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (200, b'{"token":"t"}'),
    )

    def boom(_request: object, timeout: int = 30) -> object:
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(
        "scripts.release_channel_state.urllib.request.urlopen", boom
    )
    with pytest.raises(ChannelQueryError, match="GHCR manifest"):
        ghcr_has_version_tag("0.16.0")


def test_ghcr_token_lookup_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state._http_get",
        lambda _url: (401, b""),
    )
    with pytest.raises(ChannelQueryError, match="GHCR token"):
        ghcr_has_version_tag("0.16.0")


def test_release_run_in_progress_ignores_completed_or_other_tags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.subprocess.run",
        lambda *_a, **_k: type(
            "P",
            (),
            {
                "returncode": 0,
                "stdout": (
                    '["skip", {"status":"completed","headBranch":"v0.16.0"},'
                    '{"status":"in_progress","headBranch":"v0.15.0"}]'
                ),
                "stderr": "",
            },
        )(),
    )
    assert release_run_in_progress("v0.16.0") is False


def test_release_run_in_progress_fails_closed_on_bad_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.subprocess.run",
        lambda *_a, **_k: type(
            "P",
            (),
            {"returncode": 0, "stdout": "not-json", "stderr": ""},
        )(),
    )
    with pytest.raises(ChannelQueryError, match="parse"):
        release_run_in_progress("v0.16.0")


def test_release_run_in_progress_fails_closed_when_payload_is_not_a_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.subprocess.run",
        lambda *_a, **_k: type(
            "P",
            (),
            {"returncode": 0, "stdout": '{"status":"ok"}', "stderr": ""},
        )(),
    )
    with pytest.raises(ChannelQueryError, match="parse"):
        release_run_in_progress("v0.16.0")


def test_release_run_in_progress_fails_closed_on_gh_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.release_channel_state.subprocess.run",
        lambda *_a, **_k: type(
            "P",
            (),
            {"returncode": 1, "stdout": "", "stderr": "gh auth"},
        )(),
    )
    with pytest.raises(ChannelQueryError, match="release workflow"):
        release_run_in_progress("v0.16.0")


def test_http_get_returns_status_and_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Resp:
        status = 200

        def read(self) -> bytes:
            return b"ok"

        def __enter__(self) -> "_Resp":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    monkeypatch.setattr(
        "scripts.release_channel_state.urllib.request.urlopen",
        lambda _request, timeout=30: _Resp(),
    )
    assert _http_get("https://example.test") == (200, b"ok")


def test_http_get_returns_http_error_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(_request: object, timeout: int = 30) -> object:
        raise urllib.error.HTTPError(
            "https://example.test",
            404,
            "missing",
            Message(),
            io.BytesIO(b""),
        )

    monkeypatch.setattr(
        "scripts.release_channel_state.urllib.request.urlopen", boom
    )
    status, _body = _http_get("https://example.test")
    assert status == 404


def test_http_get_fails_closed_on_network_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(_request: object, timeout: int = 30) -> object:
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(
        "scripts.release_channel_state.urllib.request.urlopen", boom
    )
    with pytest.raises(ChannelQueryError, match="query failed"):
        _http_get("https://example.test")


def test_read_obs_coordinates_requires_project_and_package(
    tmp_path: Path,
) -> None:
    env_dir = tmp_path / "packaging" / "obs"
    env_dir.mkdir(parents=True)
    (env_dir / "obs-project.env").write_text(
        "OBS_PROJECT=\nOBS_PACKAGE=verilyze\n", encoding="utf-8"
    )
    with pytest.raises(ChannelQueryError, match="OBS project"):
        _read_obs_coordinates(tmp_path)


def test_tag_move_blockers_rejects_tag_without_v_prefix() -> None:
    with pytest.raises(ValueError, match="must start with v"):
        tag_move_blockers("0.16.0", _ROOT)
