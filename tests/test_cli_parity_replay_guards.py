from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.cli_parity_replay import (
    _assert_files_match,
    _capture_replay_trace,
    _capture_scan,
    _cmp_status,
    _prepare_apply,
    _prepare_preview_set_event,
    _prepare_preview_set_event_setpoint,
    _prepare_preview_timer,
    _read_recorded_difference,
    execute,
    normalize_result,
    run_helper,
    unified_diff,
)

_OFFLINE_PREPARES = (
    _prepare_apply,
    _prepare_preview_timer,
    _prepare_preview_set_event,
    _prepare_preview_set_event_setpoint,
)


def _repo() -> Path:
    return Path(__file__).resolve().parents[1]


def _transport_kwargs() -> dict[str, object]:
    return {
        "transport_protocol": "tcp",
        "host": "127.0.0.1",
        "port": 8888,
        "source_address": 0xF7,
        "trace_file": None,
    }


@pytest.mark.parametrize("prepare", _OFFLINE_PREPARES)
def test_offline_b524_transport_factory_raises(prepare, monkeypatch: pytest.MonkeyPatch) -> None:
    import helianthus_vrc_explorer.commands.b524 as command_mod

    monkeypatch.setattr(command_mod, "_make_transport", command_mod._make_transport)
    prepare(Path("."), {})
    with pytest.raises(AssertionError, match="transport must remain unused"):
        command_mod._make_transport(**_transport_kwargs())


def test_preview_write_timer_factory_call_changes_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import helianthus_vrc_explorer.commands.b524 as command_mod

    original = command_mod._preview_output

    def _call_factory(operation: str, opcode: int, payload: bytes) -> None:
        command_mod._make_transport(**_transport_kwargs())
        original(operation, opcode, payload)

    monkeypatch.setattr(command_mod, "_preview_output", _call_factory)
    monkeypatch.setattr(command_mod, "_make_transport", command_mod._make_transport)
    repo = _repo()
    result = tmp_path / "result"
    execute(repo, repo / "fixtures" / "parity", "b524-preview-write-timer", result)
    stderr = (result / "stderr").read_text(encoding="utf-8")
    assert "transport must remain unused" in stderr
    normalized = normalize_result(result)
    expected = repo / "fixtures" / "parity" / "b524-preview-write-timer" / "expected" / "stdout"
    assert _cmp_status(normalized / "stdout", expected) != 0


def test_scan_capture_keeps_crlf_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    work = tmp_path / "work"
    out = work / "scan" / "out"
    out.mkdir(parents=True)
    json_payload = b'{"schema_version": "2.3"}\r\n'
    html_payload = b"<html>\r\n<body>line</body>\r\n</html>\r\n"
    (out / "b524_scan_0x15.json").write_bytes(json_payload)
    (out / "b524_scan_0x15.html").write_bytes(html_payload)
    monkeypatch.chdir(work)
    result = tmp_path / "result"
    state: dict[str, dict[str, str]] = {"produced": {}}
    _capture_scan(result, state)
    assert (result / "artifact.json").read_bytes() == json_payload
    assert (result / "artifact.html").read_bytes() == html_payload


def test_scan_captured_crlf_is_not_the_recorded_difference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    artifact = "b524_scan_0x15_1970-01-01T000000Z.json"
    work = tmp_path / "work"
    out = work / "scan" / "out"
    out.mkdir(parents=True)
    for source_name, dest_name in (
        ("artifact.json", artifact),
        ("artifact.html", "b524_scan_0x15_1970-01-01T000000Z.html"),
    ):
        original = (expected_dir / source_name).read_bytes()
        assert b"\n" in original
        assert b"\r\n" not in original
        (out / dest_name).write_bytes(original.replace(b"\n", b"\r\n"))
    monkeypatch.chdir(work)
    result = tmp_path / "result"
    _capture_scan(result, {"produced": {}})
    for name in ("exit_code", "stdout", "stderr"):
        (result / name).write_bytes((expected_dir / name).read_bytes())
    (result / "meta.json").write_text(_scan_stderr_meta(artifact), encoding="utf-8")
    normalized = normalize_result(result)
    assert b"\r\n" in (normalized / "artifact.json").read_bytes()
    assert b"\r\n" in (normalized / "artifact.html").read_bytes()
    with pytest.raises(AssertionError, match="difference changed"):
        _assert_files_match("scan", normalized, expected_dir)


def test_replay_html_capture_keeps_crlf_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    html = work / "replay-trace" / "replay.html"
    html.parent.mkdir(parents=True)
    payload = b"<html>\r\n<body>line</body>\r\n</html>\r\n"
    html.write_bytes(payload)
    (work / "replay-trace" / "replay.json").write_bytes(b"{}\n")
    monkeypatch.chdir(work)
    result = tmp_path / "result"
    _capture_replay_trace(result, {})
    assert (result / "artifact.html").read_bytes() == payload


def _write_same(directory: Path, name: str, payload: bytes) -> None:
    (directory / name).write_bytes(payload)


def test_scan_replaced_stderr_is_compared(tmp_path: Path) -> None:
    expected = tmp_path / "expected"
    actual = tmp_path / "actual"
    expected.mkdir()
    actual.mkdir()
    for name in ("exit_code", "stdout", "artifact.json", "artifact.html"):
        _write_same(expected, name, b"same\n")
        _write_same(actual, name, b"same\n")
    _write_same(expected, "stderr", b"tag diagnostic\n")
    _write_same(actual, "stderr", b"replaced diagnostic stream\n")
    with pytest.raises(AssertionError, match="head output differs"):
        _assert_files_match("scan", actual, expected)


def test_scan_stderr_clock_and_wrapped_path_normalize(tmp_path: Path) -> None:
    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_bytes()
    text = expected.decode("utf-8")
    artifact = "b524_scan_0x15_1970-01-01T000000Z.json"
    absolute = "/var/folders/" + ("n" * 80) + f"/cli-parity-abcdefgh/fixture/scan/out/{artifact}"
    raw_line = f"artifact={absolute}"
    assert len(raw_line) > 80
    wrapped = raw_line[:80] + "\n" + raw_line[80:]
    raw = text.replace("Started: 1970-01-01 00:00:00Z", "Started: 2026-11-28 19:36:38Z", 1)
    raw = raw.replace(f"artifact=scan/out/{artifact}", wrapped, 1)
    result = tmp_path / "result"
    result.mkdir()
    (result / "stderr").write_bytes(raw.encode("utf-8"))
    (result / "meta.json").write_text(
        json.dumps(
            {
                "case_id": "scan",
                "replacements": [],
                "produced": {"artifact_name": artifact},
            }
        ),
        encoding="utf-8",
    )
    normalized = normalize_result(result)
    assert (normalized / "stderr").read_bytes() == expected
    mutated = raw.replace("groups=1", "groups=9", 1)
    (result / "stderr").write_bytes(mutated.encode("utf-8"))
    renormalized = normalize_result(result)
    assert renormalized.joinpath("stderr").read_bytes() != expected
    assert b"groups=9" in renormalized.joinpath("stderr").read_bytes()


def _scan_stderr_meta(artifact: str) -> str:
    return json.dumps(
        {
            "case_id": "scan",
            "replacements": [],
            "produced": {"artifact_name": artifact},
        }
    )


def test_scan_stderr_wrong_artifact_directory_is_not_rewritten(tmp_path: Path) -> None:
    repo = _repo()
    expected_path = repo / "fixtures" / "parity" / "scan" / "expected" / "stderr"
    expected = expected_path.read_bytes()
    artifact = "b524_scan_0x15_1970-01-01T000000Z.json"
    result = tmp_path / "result"
    result.mkdir()
    (result / "meta.json").write_text(_scan_stderr_meta(artifact), encoding="utf-8")
    wrong = expected.replace(b"artifact=scan/out/", b"artifact=wrong-directory/", 1)
    assert wrong != expected
    (result / "stderr").write_bytes(wrong)
    normalized = normalize_result(result)
    assert b"wrong-directory/" in (normalized / "stderr").read_bytes()
    assert _cmp_status(normalized / "stderr", expected_path) != 0
    wrapped_absolute = "/var/folders/" + ("n" * 40) + f"/other-out/{artifact}"
    wrapped_line = f"artifact={wrapped_absolute}"
    wrapped = wrapped_line[:80] + "\n" + wrapped_line[80:]
    raw = expected.decode("utf-8").replace(f"artifact=scan/out/{artifact}", wrapped, 1)
    (result / "stderr").write_bytes(raw.encode("utf-8"))
    renormalized = normalize_result(result)
    body = renormalized.joinpath("stderr").read_bytes()
    assert b"other-out/" in body
    assert _cmp_status(renormalized / "stderr", expected_path) != 0


def test_replay_absolute_artifact_stdout_is_not_rewritten(tmp_path: Path) -> None:
    repo = _repo()
    result = tmp_path / "result"
    completed = run_helper(repo, repo / "fixtures" / "parity", "replay-trace", result)
    assert completed.returncode == 0, completed.stderr
    meta = json.loads((result / "meta.json").read_text(encoding="utf-8"))
    fixture_root = next(old for old, new in meta["replacements"] if new == ".")
    absolute = f"{fixture_root}/replay-trace/replay.json\n".encode()
    (result / "stdout").write_bytes(absolute)
    normalized = normalize_result(result)
    expected_dir = repo / "fixtures" / "parity" / "replay-trace" / "expected"
    assert (normalized / "stdout").read_bytes() == absolute
    assert _cmp_status(normalized / "stdout", expected_dir / "stdout") != 0
    with pytest.raises(AssertionError, match="head output differs"):
        _assert_files_match("replay-trace", normalized, expected_dir)


def test_replay_html_crlf_is_not_the_recorded_difference(tmp_path: Path) -> None:
    repo = _repo()
    result = tmp_path / "result"
    completed = run_helper(repo, repo / "fixtures" / "parity", "replay-trace", result)
    assert completed.returncode == 0, completed.stderr
    html = result / "artifact.html"
    original = html.read_bytes()
    assert b"\n" in original
    assert b"\r\n" not in original
    html.write_bytes(original.replace(b"\n", b"\r\n"))
    normalized = normalize_result(result)
    normalized_html = normalized / "artifact.html"
    assert b"\r\n" in normalized_html.read_bytes()
    expected_dir = repo / "fixtures" / "parity" / "replay-trace" / "expected"
    live = unified_diff("artifact.html", expected_dir / "artifact.html", normalized_html)
    stored = _read_recorded_difference(expected_dir.parent / "recorded-difference", "artifact.html")
    assert live != stored
    with pytest.raises(AssertionError, match="difference changed"):
        _assert_files_match("replay-trace", normalized, expected_dir)
