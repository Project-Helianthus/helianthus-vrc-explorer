from __future__ import annotations

from pathlib import Path

import pytest

from tests.cli_parity_replay import (
    _assert_files_match,
    _capture_replay_trace,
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
