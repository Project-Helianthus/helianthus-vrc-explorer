from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest
from rich.cells import cell_len
from rich.console import Console
from typer.testing import CliRunner, Result

from tests.cli_parity_replay import (
    CASE_FILES,
    _assert_files_match,
    _capture_replay_trace,
    _capture_scan,
    _classify_outputs,
    _cmp_status,
    _prepare_apply,
    _prepare_preview_set_event,
    _prepare_preview_set_event_setpoint,
    _prepare_preview_timer,
    _read_recorded_difference,
    _store_invocation,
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
    released_stderr = (expected_dir / "stderr").read_bytes()
    (result / "stderr").write_bytes(released_stderr.replace(b"v0.6.2", b"v0.7.0", 1))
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


def test_scan_stderr_clock_normalizes(tmp_path: Path) -> None:
    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_bytes()
    text = expected.decode("utf-8")
    artifact = "b524_scan_0x15_1970-01-01T000000Z.json"
    raw = text.replace("Started: 1970-01-01 00:00:00Z", "Started: 2026-11-28 19:36:38Z", 1)
    assert raw != text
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


def _scan_stderr_meta(
    artifact: str,
    replacements: list[list[str]] | None = None,
) -> str:
    return json.dumps(
        {
            "case_id": "scan",
            "replacements": [] if replacements is None else replacements,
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


def _crlf_variant(payload: bytes) -> bytes:
    assert b"\n" in payload
    assert b"\r\n" not in payload
    variant = payload.replace(b"\n", b"\r\n")
    assert variant != payload
    return variant


def _invocation(stdout: bytes, stderr: bytes, exit_code: int) -> Result:
    """Build a Typer result whose text properties translate CRLF to LF."""

    return Result(
        runner=CliRunner(),
        stdout_bytes=stdout,
        stderr_bytes=stderr,
        output_bytes=stdout + stderr,
        return_value=None,
        exit_code=exit_code,
        exception=None,
    )


def _compare_captured_streams(
    tmp_path: Path,
    case_id: str,
    stdout: bytes,
    stderr: bytes,
) -> tuple[list[str], Path]:
    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / case_id / "expected"
    exit_code = int((expected_dir / "exit_code").read_text(encoding="utf-8"))
    result = tmp_path / "result"
    result.mkdir(parents=True)
    _store_invocation(result, _invocation(stdout, stderr, exit_code))
    for name in CASE_FILES[case_id]:
        if name in {"stdout", "stderr", "exit_code"}:
            continue
        (result / name).write_bytes((expected_dir / name).read_bytes())
    (result / "meta.json").write_text(
        json.dumps({"case_id": case_id, "replacements": [], "produced": {}}),
        encoding="utf-8",
    )
    normalized = normalize_result(result)
    missing, unequal = _classify_outputs(case_id, normalized, expected_dir)
    assert missing == []
    return unequal, normalized


def test_crlf_stdout_and_stderr_mismatch_committed_fixtures(tmp_path: Path) -> None:
    """CRLF on stdout and CRLF on stderr each mismatch the committed fixture.

    Stream fields are the two captured streams. Reading Typer's ``stdout`` or
    ``stderr`` text property translates CRLF to LF and would report a match.
    """

    repo = _repo()
    stdout_case = "b524"
    stderr_case = "replay-trace"
    stdout_dir = repo / "fixtures" / "parity" / stdout_case / "expected"
    stderr_dir = repo / "fixtures" / "parity" / stderr_case / "expected"
    recorded_stdout = (stdout_dir / "stdout").read_bytes()
    recorded_stderr = (stdout_dir / "stderr").read_bytes()
    replay_stdout = (stderr_dir / "stdout").read_bytes()
    replay_stderr = (stderr_dir / "stderr").read_bytes()

    stdout_unequal, stdout_normalized = _compare_captured_streams(
        tmp_path / "stdout",
        stdout_case,
        _crlf_variant(recorded_stdout),
        recorded_stderr,
    )
    assert b"\r\n" in (stdout_normalized / "stdout").read_bytes()
    assert stdout_unequal == ["stdout"]
    with pytest.raises(AssertionError, match="stdout cmp exit 1"):
        _assert_files_match(stdout_case, stdout_normalized, stdout_dir)

    stderr_unequal, stderr_normalized = _compare_captured_streams(
        tmp_path / "stderr",
        stderr_case,
        replay_stdout,
        _crlf_variant(replay_stderr),
    )
    assert b"\r\n" in (stderr_normalized / "stderr").read_bytes()
    assert stderr_unequal == ["stderr"]
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match(stderr_case, stderr_normalized, stderr_dir)


_SCAN_ARTIFACT = "b524_scan_0x15_1970-01-01T000000Z.json"


def _scan_stderr_comparison(
    tmp_path: Path,
    stderr: bytes,
    replacements: list[list[str]] | None = None,
) -> tuple[list[str], bytes]:
    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    result = tmp_path / "result"
    result.mkdir(parents=True)
    for name in CASE_FILES["scan"]:
        payload = stderr if name == "stderr" else (expected_dir / name).read_bytes()
        (result / name).write_bytes(payload)
    (result / "meta.json").write_text(
        _scan_stderr_meta(_SCAN_ARTIFACT, replacements),
        encoding="utf-8",
    )
    normalized = normalize_result(result)
    missing, unequal = _classify_outputs("scan", normalized, expected_dir)
    assert missing == []
    return unequal, (normalized / "stderr").read_bytes()


def _rich_artifact_line(path: str) -> str:
    """Render one artifact line the way the scan summary does, at 80 columns.

    Color and highlighting stay off, matching the parity run. The width still
    wraps a long path, and that wrap is a plain line feed.
    """

    buffer = StringIO()
    console = Console(
        file=buffer,
        width=80,
        force_terminal=True,
        color_system=None,
        highlight=False,
        markup=False,
    )
    console.print(f"artifact={path}", style="dim")
    return buffer.getvalue()


def test_scan_stderr_relative_prefix_before_scan_out_is_not_exact(tmp_path: Path) -> None:
    """A relative prefix before ``scan/out`` mismatches; the recorded root still matches.

    Path fields are the prefix, the ``scan`` segment, the ``out`` segment, and
    the filename. Accepting any ``/scan/out/<file>`` suffix would exact-match
    the wrong prefix.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"scan/out/{_SCAN_ARTIFACT}"
    assert f"artifact={recorded}" in text
    absolute_prefix = "/var/folders/" + ("n" * 24) + "/cli-parity-abcdefgh/fixture"
    absolute = f"{absolute_prefix}/scan/out/{_SCAN_ARTIFACT}"
    replacements = [[f"{absolute_prefix}/scan/out", "scan/out"], [absolute_prefix, "."]]
    # (field, artifact path written after artifact=, exact match against the fixture)
    variants = (
        ("relative", recorded, True),
        ("absolute", absolute, True),
        ("unrecorded-root", f"/elsewhere/scan/out/{_SCAN_ARTIFACT}", False),
        ("prefix", f"wrong-relative/scan/out/{_SCAN_ARTIFACT}", False),
        ("prefix-value", f"other-prefix/scan/out/{_SCAN_ARTIFACT}", False),
        ("scan-segment", f"wrong-relative/other/out/{_SCAN_ARTIFACT}", False),
        ("out-segment", f"wrong-relative/scan/other/{_SCAN_ARTIFACT}", False),
        ("filename", "wrong-relative/scan/out/other-file.json", False),
        ("absolute-scan-segment", f"{absolute_prefix}/other/out/{_SCAN_ARTIFACT}", False),
        ("absolute-out-segment", f"{absolute_prefix}/scan/other/{_SCAN_ARTIFACT}", False),
        ("absolute-filename", f"{absolute_prefix}/scan/out/other-file.json", False),
    )
    for label, path, matches in variants:
        raw = text.replace(f"artifact={recorded}", f"artifact={path}", 1)
        assert raw != text or matches
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode("utf-8"), replacements)
        if matches:
            assert unequal == [], label
            assert body == expected, label
            continue
        assert unequal == ["stderr"], label
        kept = path.replace(f"{absolute_prefix}/scan/out", "scan/out")
        kept = kept.replace(absolute_prefix, ".")
        assert kept.encode("utf-8") in body, label


def _compare_captured_scan_stderr(
    directory: Path,
    stderr: bytes,
    replacements: list[list[str]] | None = None,
) -> tuple[list[str], bytes, Path]:
    """Store one scan stderr through capture, then normalize and classify it."""

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    directory.mkdir(parents=True)
    exit_code = int((expected_dir / "exit_code").read_text(encoding="utf-8"))
    _store_invocation(
        directory,
        _invocation((expected_dir / "stdout").read_bytes(), stderr, exit_code),
    )
    assert (directory / "stderr").read_bytes() == stderr
    for name in CASE_FILES["scan"]:
        if name in {"stdout", "stderr", "exit_code"}:
            continue
        (directory / name).write_bytes((expected_dir / name).read_bytes())
    (directory / "meta.json").write_text(
        _scan_stderr_meta(_SCAN_ARTIFACT, replacements),
        encoding="utf-8",
    )
    normalized = normalize_result(directory)
    missing, unequal = _classify_outputs("scan", normalized, expected_dir)
    assert missing == []
    return unequal, (normalized / "stderr").read_bytes(), normalized


def test_scan_stderr_crlf_after_artifact_line_is_not_exact(tmp_path: Path) -> None:
    """CRLF only after the final artifact= line stays a stderr mismatch.

    Capture keeps those bytes. Replacing the recorded root and restoring LF would
    match the committed fixture, so the scan parity gate would stay on its recorded
    artifact failure.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"scan/out/{_SCAN_ARTIFACT}"
    marker = f"artifact={recorded}"
    assert text.endswith(f"{marker}\n")
    assert b"\r" not in expected
    split = text.rfind(marker)
    prefix, tail = text[:split], text[split:]
    absolute_prefix = "/var/folders/" + ("n" * 24) + "/cli-parity-abcdefgh/fixture"
    absolute = f"{absolute_prefix}/{recorded}"
    replacements = [[f"{absolute_prefix}/scan/out", "scan/out"], [absolute_prefix, "."]]

    def _crlf(value: str) -> str:
        return prefix + value.replace("\n", "\r\n")

    # (field, stderr text, exact match against the fixture)
    variants = (
        ("relative", _crlf(tail), False),
        ("absolute", _crlf(tail.replace(recorded, absolute, 1)), False),
        ("absolute-lf", prefix + tail.replace(recorded, absolute, 1), True),
    )
    for label, raw, matches in variants:
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8"), replacements
        )
        if matches:
            assert unequal == [], label
            assert body == expected, label
            continue
        assert body.endswith(f"{marker}\r\n".encode()), label
        assert unequal == ["stderr"], label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_newline_inside_relative_path_is_not_exact(tmp_path: Path) -> None:
    """A LF that splits ``scan/out`` or the filename, or a blank line, mismatches.

    Stripping LFs after ``artifact=`` rewrites them onto the committed fixture,
    so the scan parity gate stays on its recorded artifact failure. A blank line
    after an absolute path stays after the recorded root is replaced.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"scan/out/{_SCAN_ARTIFACT}"
    marker = f"artifact={recorded}"
    assert text.endswith(f"{marker}\n")
    assert not text.endswith(f"{marker}\n\n")
    absolute_prefix = "/var/folders/" + ("n" * 24) + "/cli-parity-abcdefgh/fixture"
    absolute = f"{absolute_prefix}/{recorded}"
    wrapped_name = _SCAN_ARTIFACT.replace("1970-01", "1970-0\n1", 1)
    assert "\n" in wrapped_name
    replacements = [[f"{absolute_prefix}/scan/out", "scan/out"], [absolute_prefix, "."]]
    # (field, stderr text, exact match, bytes the normalized stream must keep)
    variants = (
        (
            "inside-path",
            text.replace("artifact=scan/out/", "artifact=scan/\nout/", 1),
            False,
            b"artifact=scan/\nout/",
        ),
        ("blank-line", text + "\n", False, f"{marker}\n\n".encode()),
        (
            "absolute-blank-line",
            text.replace(f"artifact={recorded}", f"artifact={absolute}", 1) + "\n",
            False,
            f"{marker}\n\n".encode(),
        ),
        (
            "inside-filename",
            text.replace(f"artifact={recorded}", f"artifact=scan/out/{wrapped_name}", 1),
            False,
            f"artifact=scan/out/{wrapped_name}".encode(),
        ),
    )
    for label, raw, matches, kept in variants:
        assert raw != text, label
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8"), replacements
        )
        assert kept in body, label
        if matches:
            assert unequal == [], label
            assert body == expected, label
            continue
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_warning_after_wrong_artifact_is_not_exact(tmp_path: Path) -> None:
    """A later warning that names the expected file does not erase a wrong path.

    ``artifact=/tmp/wrong.json`` followed by ``Warning: wrote /tmp/scan/out/<file>``
    stays in the normalized stream. Joining that warning as a wrapped absolute
    path would make stderr match the golden and leave the recorded scan failure.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    warning = f"Warning: wrote /tmp/scan/out/{_SCAN_ARTIFACT}\n"
    raw = text.replace(recorded, f"artifact=/tmp/wrong.json\n{warning}", 1)
    unequal, body, normalized = _compare_captured_scan_stderr(
        tmp_path / "warning", raw.encode("utf-8")
    )
    assert b"artifact=/tmp/wrong.json\n" in body
    assert warning.encode("utf-8") in body
    assert unequal == ["stderr"]
    assert body != expected
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_dotted_directory_newline_without_root_replacement_is_not_exact(
    tmp_path: Path,
) -> None:
    """A newline inside literal ``./scan/out`` is not a wrapped absolute path.

    With no fixture-root replacement, ``artifact=./scan/\\nout/<file>`` stays
    unequal to the golden. The ``./`` prefix alone does not show that a Rich
    wrap split an absolute directory.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    raw = text.replace("artifact=scan/out/", "artifact=./scan/\nout/", 1)
    assert raw != text
    unequal, body, normalized = _compare_captured_scan_stderr(
        tmp_path / "dotted", raw.encode("utf-8")
    )
    assert b"artifact=./scan/\nout/" in body
    assert unequal == ["stderr"]
    assert body != expected
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_literal_dot_slash_without_replacement_is_not_exact(tmp_path: Path) -> None:
    """Literal ``artifact=./scan/out/<file>`` mismatches when no root was replaced.

    The ``./`` is a CLI change from ``scan/out/<file>``, not the residue of a
    fixture-root replacement. Unwrapping it would keep the recorded scan failure.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    raw = text.replace("artifact=scan/out/", "artifact=./scan/out/", 1)
    assert raw != text
    unequal, body, normalized = _compare_captured_scan_stderr(
        tmp_path / "dotted", raw.encode("utf-8")
    )
    assert b"artifact=./scan/out/" in body
    assert unequal == ["stderr"]
    assert body != expected
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_separate_line_after_wrong_artifact_is_not_exact(tmp_path: Path) -> None:
    """A later scan/out path does not erase ``artifact=/tmp/wrong.json``.

    Joining the short line ``/tmp/scan/out/<file>`` onto that wrong path returns
    the golden stderr and hides both the wrong path and the extra output. A
    space before the second path is the same join.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    second = f"/tmp/scan/out/{_SCAN_ARTIFACT}\n"
    variants = (
        ("line", f"artifact=/tmp/wrong.json\n{second}"),
        ("space", f"artifact=/tmp/wrong.json {second}"),
    )
    for label, replacement in variants:
        raw = text.replace(recorded, replacement, 1)
        assert raw != text, label
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8")
        )
        assert b"artifact=/tmp/wrong.json" in body, label
        assert second.encode("utf-8") in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_wrong_out_followed_by_expected_line_is_not_exact(tmp_path: Path) -> None:
    """``artifact=/tmp/wrong/out`` followed by the expected path stays a mismatch.

    Fields are the separator and the two paths. The wrong directory does not
    end in ``.json``. Joining that short line, or a space and a second absolute
    path, rewrites stderr onto the golden and hides ``/tmp/wrong/out``.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    wrong = "/tmp/wrong/out"
    second = f"/tmp/scan/out/{_SCAN_ARTIFACT}\n"
    variants = (
        ("line", f"artifact={wrong}\n{second}"),
        ("space", f"artifact={wrong} {second}"),
    )
    for label, replacement in variants:
        raw = text.replace(recorded, replacement, 1)
        assert raw != text, label
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8")
        )
        assert f"artifact={wrong}".encode() in body, label
        assert second.encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_crlf_splits_and_wrong_relative_are_not_exact(tmp_path: Path) -> None:
    """CRLF at the two path splits, and a wrong relative path, stay mismatches.

    Reconstructed inputs, from the two places the normalizer splits a line and
    from a relative path that is not ``scan/out/<file>``:

    - ``/tmp/scan/out`` then CRLF then ``/<file>`` (break before the slash)
    - ``/tmp/scan/out/`` then CRLF then ``<file>`` (break after the slash)
    - ``wrong-relative/scan/out/<file>``

    The same two splits with LF on the relative path are included. Fields are
    the split position, the line ending, and the relative prefix. Flattening
    every CRLF, skipping a LF before the filename, or accepting
    ``wrong-relative`` rewrites the stream onto the golden stderr.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, replacement, bytes the normalized stream must keep)
    variants = (
        (
            "crlf-before-slash",
            f"artifact=/tmp/scan/out\r\n/{_SCAN_ARTIFACT}\n",
            f"/tmp/scan/out\r\n/{_SCAN_ARTIFACT}\n".encode(),
        ),
        (
            "crlf-after-slash",
            f"artifact=/tmp/scan/out/\r\n{_SCAN_ARTIFACT}\n",
            f"/tmp/scan/out/\r\n{_SCAN_ARTIFACT}\n".encode(),
        ),
        (
            "lf-before-slash",
            f"artifact=scan/out\n/{_SCAN_ARTIFACT}\n",
            f"scan/out\n/{_SCAN_ARTIFACT}\n".encode(),
        ),
        (
            "lf-after-slash",
            f"artifact=scan/out/\n{_SCAN_ARTIFACT}\n",
            f"scan/out/\n{_SCAN_ARTIFACT}\n".encode(),
        ),
        (
            "wrong-relative",
            f"artifact=wrong-relative/scan/out/{_SCAN_ARTIFACT}\n",
            f"wrong-relative/scan/out/{_SCAN_ARTIFACT}\n".encode(),
        ),
    )
    for label, replacement, kept in variants:
        raw = text.replace(recorded, replacement, 1)
        assert raw != text, label
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8")
        )
        assert kept in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_full_width_json_then_separate_line_is_not_exact(tmp_path: Path) -> None:
    """A completed ``.json`` line of 80 columns does not absorb the next path.

    The line fills the terminal width and the next line is
    ``/tmp/scan/out/<file>``. Treating that slash as a ``.json/`` directory
    joins the two paths, erases the wrong file, and matches the golden stderr.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    stem = "/tmp/wrong/"
    ending = ".json"
    pad = 80 - len("artifact=") - len(stem) - len(ending)
    completed = stem + ("n" * pad) + ending
    assert len(f"artifact={completed}") == 80
    second = f"/tmp/scan/out/{_SCAN_ARTIFACT}\n"
    raw = text.replace(recorded, f"artifact={completed}\n{second}", 1)
    unequal, body, normalized = _compare_captured_scan_stderr(
        tmp_path / "json-line", raw.encode("utf-8")
    )
    assert f"artifact={completed}\n".encode() in body
    assert second.encode() in body
    assert unequal == ["stderr"]
    assert body != expected
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_full_width_json_then_var_line_is_not_exact(tmp_path: Path) -> None:
    """A full-width ``.json`` file does not absorb a following ``/var`` artifact path.

    The ``/tmp/scan/out/<file>`` line is already a separate path. The same line
    spelled ``/var/scan/out/<file>`` is that path too. Joining it rewrites the
    wrong file onto the golden stderr.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    stem = "/tmp/wrong/"
    ending = ".json"
    pad = 80 - len("artifact=") - len(stem) - len(ending)
    completed = stem + ("n" * pad) + ending
    assert len(f"artifact={completed}") == 80
    second = f"/var/scan/out/{_SCAN_ARTIFACT}\n"
    raw = text.replace(recorded, f"artifact={completed}\n{second}", 1)
    unequal, body, normalized = _compare_captured_scan_stderr(
        tmp_path / "json-var", raw.encode("utf-8")
    )
    assert f"artifact={completed}\n".encode() in body
    assert second.encode() in body
    assert unequal == ["stderr"]
    assert body != expected
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_rich_wrap_after_separating_space_is_not_exact(tmp_path: Path) -> None:
    """Rich wrapping after the space before a second artifact path stays a mismatch.

    The space stays on the first line and the artifact path starts the next.
    Joining those lines rewrites ``artifact=/tmp/wrong/directory/out`` onto the
    golden path. A directory name that ends with a space still unwraps when
    the next line does not finish the artifact.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    wrong = "/tmp/wrong/directory/out"
    for label, root in (("tmp", "/tmp"), ("var", "/var")):
        second = f"{root}/scan/out/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(f"{wrong} {second}")
        assert rendered == f"artifact={wrong} \n{second}\n", label
        raw = text.replace(recorded, rendered, 1)
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8")
        )
        assert f"artifact={wrong} \n".encode() in body, label
        assert f"{second}\n".encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_full_width_out_then_root_artifact_is_not_exact(tmp_path: Path) -> None:
    """A full-width ``/tmp/<62 characters>/out`` line does not absorb the next path.

    The line fills 80 columns and does not end in ``.json``. Joining the
    following ``/tmp/scan/out/<file>`` rewrites both paths onto the golden stderr.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    wrong = "/tmp/" + ("n" * 62) + "/out"
    assert len(f"artifact={wrong}") == 80
    second = f"/tmp/scan/out/{_SCAN_ARTIFACT}\n"
    raw = text.replace(recorded, f"artifact={wrong}\n{second}", 1)
    unequal, body, normalized = _compare_captured_scan_stderr(
        tmp_path / "wide-out", raw.encode("utf-8")
    )
    assert f"artifact={wrong}\n".encode() in body
    assert second.encode() in body
    assert unequal == ["stderr"]
    assert body != expected
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_wrong_out_then_fixture_path_is_not_exact(tmp_path: Path) -> None:
    """A spaced wrong path does not absorb the artifact under ``cli-parity-.../fixture``.

    Rich word-wraps ``artifact=/tmp/wrong/out`` and leaves the space at the end
    of that line. The next lines are another absolute artifact path that ends
    in ``cli-parity-abcdefgh/fixture/scan/out/<file>``, including when that
    path itself wraps. Joining it rewrites both paths onto the golden stderr.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_text(encoding="utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    wrong = "/tmp/wrong/out"
    seconds = (
        (
            "tmp-direct",
            f"/tmp/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}",
        ),
        (
            "tmp-wrapped",
            "/tmp/" + ("w" * 40) + f"/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}",
        ),
        (
            "var-wrapped",
            "/var/folders/"
            + ("n" * 24)
            + f"/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}",
        ),
    )
    for label, second in seconds:
        rendered = _rich_artifact_line(f"{wrong} {second}")
        lines = rendered.splitlines()
        assert lines[0] == f"artifact={wrong} ", label
        assert lines[1].startswith("/"), label
        raw = expected.replace(recorded, rendered, 1)
        unequal, body, normalized = _compare_captured_scan_stderr(tmp_path / label, raw.encode())
        assert f"artifact={wrong} \n".encode() in body, label
        assert second.encode() in body.replace(b"\n", b""), label
        assert unequal == ["stderr"], label
        assert body != expected.encode(), label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_full_width_json_then_cli_parity_line_is_not_exact(tmp_path: Path) -> None:
    """A full-width ``.json`` file does not absorb a separate ``cli-parity`` artifact.

    The first line is 80 columns and ends in ``.json``. The next line is
    ``/tmp/cli-parity-abcdefgh/fixture/scan/out/<file>``, or that artifact under
    ``/var/folders``. Joining either line rewrites the wrong file onto the
    golden stderr and drops the extra line.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    stem = "/tmp/wrong/"
    ending = ".json"
    pad = 80 - len("artifact=") - len(stem) - len(ending)
    completed = stem + ("n" * pad) + ending
    assert len(f"artifact={completed}") == 80
    assert completed.endswith(".json")
    seconds = (
        ("tmp", f"/tmp/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}"),
        (
            "var",
            "/var/folders/"
            + ("n" * 24)
            + f"/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}",
        ),
    )
    for label, second in seconds:
        raw = text.replace(recorded, f"artifact={completed}\n{second}\n", 1)
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8")
        )
        assert f"artifact={completed}\n".encode() in body, label
        assert second.encode() in body.replace(b"\n", b""), label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_short_json_line_then_fixture_path_is_not_exact(tmp_path: Path) -> None:
    """A short line does not join the next line into a recorded scan directory.

    ``artifact=/tmp/old.json`` is 22 columns. The next line is
    ``/cli-parity-abcdefgh/fixture/scan/out/<file>``. The replacement metadata
    records those two pieces as one directory. Skipping the line feed rewrites
    both lines onto the golden stderr.

    Fields are the first-line directory, its width, the ``cli-parity`` token,
    and the work-directory segment. A matcher that skips every line feed, or
    that only refuses one of those strings, still rewrites the other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, first line, cli-parity token, work directory, displayed columns)
    variants = (
        ("base", "/tmp/old.json", "cli-parity-abcdefgh", "fixture", 22),
        ("root", "/var/old.json", "cli-parity-abcdefgh", "fixture", 22),
        ("width", "/tmp/ab.json", "cli-parity-abcdefgh", "fixture", 21),
        ("token", "/tmp/old.json", "cli-parity-zzzzzzzz", "fixture", 22),
        ("workdir", "/tmp/old.json", "cli-parity-abcdefgh", "stage", 22),
    )
    for label, head, token, workdir, columns in variants:
        assert cell_len(f"artifact={head}") == columns, label
        assert cell_len(f"artifact={head}") < 80, label
        continuation = f"/{token}/{workdir}/scan/out/{_SCAN_ARTIFACT}"
        scan_directory = f"{head}/{token}/{workdir}/scan/out"
        rendered = f"artifact={head}\n{continuation}\n"
        assert "\n" in rendered
        raw = text.replace(recorded, rendered, 1)
        replacements = [[scan_directory, "scan/out"]]
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode(), replacements)
        assert f"artifact={head}\n".encode() in body, label
        assert continuation.encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", tmp_path / label / "result" / "normalized", expected_dir)


def test_scan_stderr_wrapped_spaced_second_path_is_not_exact(tmp_path: Path) -> None:
    """A Rich wrap inside a spaced directory does not hide a second artifact path.

    Rich renders ``artifact=/tmp/wrong/out /tmp/My Temp/scan/out/<file>`` with
    the wrap after the space in ``My Temp``. Missing that second path rewrites
    both paths onto the golden stderr. The simple two-path probe, with no
    space in the second path, stays a separate mismatch.

    Fields are the wrong path, the second-path root, and the spaced directory.
    A detector that rejects every space, or that only rejects one of those
    strings, still rewrites the other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, wrong path, second-path root, spaced directory)
    variants = (
        ("base", "/tmp/wrong/out", "tmp", "My Temp"),
        ("wrong", "/var/wrong/out", "tmp", "My Temp"),
        ("root", "/tmp/wrong/out", "var", "My Temp"),
        ("directory", "/tmp/wrong/out", "tmp", "My Data"),
    )
    for label, wrong, root, spaced in variants:
        second = f"/{root}/{spaced}/scan/out/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(f"{wrong} {second}")
        first_word, second_word = spaced.split(" ")
        lines = rendered.splitlines()
        assert lines[0].endswith(f"{first_word} "), label
        assert lines[1].startswith(f"{second_word}/scan/out/{_SCAN_ARTIFACT}"), label
        assert cell_len(lines[0]) < 80, label
        raw = text.replace(recorded, rendered, 1)
        unequal, body, normalized = _compare_captured_scan_stderr(tmp_path / label, raw.encode())
        assert f"artifact={wrong} ".encode() in body, label
        assert second.encode() in body.replace(b"\n", b""), label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_line_break_inside_recorded_root_is_not_exact(tmp_path: Path) -> None:
    """Only the exact recorded root is replaced.

    The parity width never wraps a path, so a line break inside one is command
    output. It stays, whether it is where Rich wraps at 80 columns or not.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert expected.endswith(recorded)
    fixture_root = "/tmp/" + ("n" * 80) + "/cli-parity-abcdefgh/fixture"
    scan_out = f"{fixture_root}/scan/out"
    line = f"artifact={scan_out}/{_SCAN_ARTIFACT}\n"
    replacements = [[scan_out, "scan/out"], [fixture_root, "."]]
    variants = (
        ("rich-80", _rich_artifact_line(f"{scan_out}/{_SCAN_ARTIFACT}")),
        ("lf", line.replace("/cli-parity-", "\n/cli-parity-", 1)),
        ("crlf", line.replace("/cli-parity-", "\r\n/cli-parity-", 1)),
    )
    for label, rendered in variants:
        raw = expected.replace(recorded, rendered, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode(), replacements)
        assert unequal == ["stderr"], label
        assert body == raw.encode(), label
