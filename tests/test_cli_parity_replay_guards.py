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


def test_scan_stderr_rich_wrap_inside_scan_out_matches_after_replacements(
    tmp_path: Path,
) -> None:
    """A Rich wrap inside ``scan/out`` still matches after both scan replacements.

    The helper replaces the absolute ``scan/out`` directory, then the fixture
    root with ``.``. At 80 columns that wrap can split ``scan/out``, so only
    the fixture-root replacement matches and the path is ``./scan/ou\\nt/<file>``.
    An empty replacement list leaves the absolute path and misses this case.
    A relative prefix before ``scan/out`` still mismatches.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    root_prefix = "/var/folders/"
    # These lengths put column 80 inside ``scan/out`` for this artifact name.
    for length in range(63, 70):
        fixture_root = root_prefix + ("n" * (length - len(root_prefix)))
        scan_out = f"{fixture_root}/scan/out"
        rendered = _rich_artifact_line(f"{scan_out}/{_SCAN_ARTIFACT}")
        assert "/scan/out/" not in rendered
        assert fixture_root in rendered
        dotted = rendered.replace(scan_out, "scan/out").replace(fixture_root, ".")
        assert dotted.startswith("artifact=./")
        assert "/scan/out/" not in dotted
        if length == 63:
            assert "scan/ou\nt/" in dotted
        raw = expected.replace(recorded, rendered, 1)
        replacements = [[scan_out, "scan/out"], [fixture_root, "."]]
        unequal, body = _scan_stderr_comparison(
            tmp_path / f"len{length}", raw.encode(), replacements
        )
        assert unequal == [], length
        assert body == expected.encode(), length

    fixture_root = root_prefix + ("n" * (63 - len(root_prefix)))
    scan_out = f"{fixture_root}/scan/out"
    rendered = _rich_artifact_line(f"{scan_out}/{_SCAN_ARTIFACT}")
    wrong = rendered.replace("scan/ou\nt/", "other-prefix/scan/ou\nt/", 1)
    raw = expected.replace(recorded, wrong, 1)
    unequal, body = _scan_stderr_comparison(
        tmp_path / "prefix",
        raw.encode(),
        [[scan_out, "scan/out"], [fixture_root, "."]],
    )
    assert unequal == ["stderr"]
    assert b"other-prefix/scan/ou\nt/" in body


def test_scan_stderr_relative_prefix_before_scan_out_is_not_exact(tmp_path: Path) -> None:
    """A relative prefix before ``scan/out`` mismatches; an absolute path still matches.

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
    wrapped_at = 70
    wrapped = absolute[:wrapped_at] + "\n" + absolute[wrapped_at:]
    assert len(f"artifact={absolute}") > wrapped_at
    # (field, artifact path written after artifact=, exact match against the fixture)
    variants = (
        ("relative", recorded, True),
        ("absolute", absolute, True),
        ("absolute-wrapped", wrapped, True),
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
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode("utf-8"))
        if matches:
            assert unequal == [], label
            assert body == expected, label
            continue
        assert unequal == ["stderr"], label
        assert path.encode("utf-8") in body, label


def _compare_captured_scan_stderr(directory: Path, stderr: bytes) -> tuple[list[str], bytes, Path]:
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
    (directory / "meta.json").write_text(_scan_stderr_meta(_SCAN_ARTIFACT), encoding="utf-8")
    normalized = normalize_result(directory)
    missing, unequal = _classify_outputs("scan", normalized, expected_dir)
    assert missing == []
    return unequal, (normalized / "stderr").read_bytes(), normalized


def test_scan_stderr_crlf_after_artifact_line_is_not_exact(tmp_path: Path) -> None:
    """CRLF only after the final artifact= line stays a stderr mismatch.

    Capture keeps those bytes. Unwrapping the path and restoring LF would match
    the committed fixture, so the scan parity gate would stay on its recorded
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
    wrapped_at = 70
    assert len(absolute) > wrapped_at
    wrapped = absolute[:wrapped_at] + "\n" + absolute[wrapped_at:]
    wrap_only = absolute[:wrapped_at] + "\r\n" + absolute[wrapped_at:]

    def _crlf(value: str) -> str:
        return prefix + value.replace("\n", "\r\n")

    # (field, stderr text, exact match against the fixture)
    variants = (
        ("relative", _crlf(tail), False),
        ("absolute", _crlf(tail.replace(recorded, absolute, 1)), False),
        ("wrapped", _crlf(tail.replace(recorded, wrapped, 1)), False),
        ("wrap-only", prefix + tail.replace(recorded, wrap_only, 1), False),
        ("wrapped-lf", prefix + tail.replace(recorded, wrapped, 1), True),
    )
    for label, raw, matches in variants:
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8")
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
    """A LF that splits short ``scan/out``, or a blank line after it, mismatches.

    Those LFs are not the filename wrap left after an absolute directory is
    replaced. Stripping every LF after ``artifact=`` rewrites them onto the
    committed fixture, so the scan parity gate stays on its recorded artifact
    failure. A LF inside the filename still unwraps. A blank line after an
    absolute path stays after that path is rewritten.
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
            "filename-wrap",
            text.replace(f"artifact={recorded}", f"artifact=scan/out/{wrapped_name}", 1),
            True,
            marker.encode(),
        ),
    )
    for label, raw, matches, kept in variants:
        assert raw != text, label
        unequal, body, normalized = _compare_captured_scan_stderr(
            tmp_path / label, raw.encode("utf-8")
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


def _assert_wrapped_root_matches(tmp_path: Path, fixture_root: str, needle: str) -> None:
    """A Rich wrap that splits ``fixture_root`` still matches the golden stderr."""

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    scan_out = f"{fixture_root}/scan/out"
    rendered = _rich_artifact_line(f"{scan_out}/{_SCAN_ARTIFACT}")
    assert needle in rendered
    assert fixture_root not in rendered
    assert scan_out not in rendered
    raw = expected.replace(recorded, rendered, 1)
    unequal, body = _scan_stderr_comparison(
        tmp_path,
        raw.encode("utf-8"),
        [[scan_out, "scan/out"], [fixture_root, "."]],
    )
    assert unequal == []
    assert body == expected.encode("utf-8")


def test_scan_stderr_space_in_wrapped_fixture_root_matches(tmp_path: Path) -> None:
    """A space in the temporary directory still normalizes when Rich wraps the root.

    The wrap splits the root, so neither recorded replacement is a contiguous
    substring. The absolute path, including the space, still matches.
    """

    fixture_root = "/var/folders/ab/My Temp/" + ("n" * 40) + "/cli-parity-abcdefgh/fixture"
    assert " " in fixture_root
    _assert_wrapped_root_matches(tmp_path / "space", fixture_root, " ")


def test_scan_stderr_non_ascii_wrapped_fixture_root_matches(tmp_path: Path) -> None:
    """A non-ASCII temporary directory still normalizes when Rich wraps the root.

    The root is ``/tmp/é/``, one hundred ``n`` characters, and
    ``/cli-parity-abcdefgh/fixture``, wrapped at column 80. Neither replacement
    matches the split root. An ASCII-only path check would leave the absolute
    path in stderr.
    """

    fixture_root = "/tmp/\u00e9/" + ("n" * 100) + "/cli-parity-abcdefgh/fixture"
    assert "\u00e9" in fixture_root
    _assert_wrapped_root_matches(tmp_path / "accent", fixture_root, "\u00e9")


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


def test_scan_stderr_wrapped_root_with_plus_at_and_json_matches(tmp_path: Path) -> None:
    """Rich-wrapped roots containing ``+``, ``@``, or ``.json`` match the golden stderr.

    Fields are the temporary-root marker and where it sits. ``+`` and ``@`` are
    path characters. ``.json/`` is a directory component, including when the
    wrap lands on that name. Dropping ``+`` or ``@`` from the path-character
    set, or treating every ``.json`` as a finished file, leaves the absolute
    path in stderr.
    """

    roots = (
        ("plus", "/tmp/build+ci/" + ("n" * 80) + "/cli-parity-abcdefgh/fixture", "+"),
        ("at", "/tmp/user@host/" + ("n" * 80) + "/cli-parity-abcdefgh/fixture", "@"),
        (
            "json-dir",
            "/tmp/build.json/" + ("n" * 80) + "/cli-parity-abcdefgh/fixture",
            "build.json/",
        ),
        (
            "json-wrap",
            "/tmp/" + ("n" * 61) + ".json/" + ("n" * 40) + "/cli-parity-abcdefgh/fixture",
            ".json\n",
        ),
    )
    for label, fixture_root, needle in roots:
        assert needle.strip("\n") in fixture_root, label
        _assert_wrapped_root_matches(tmp_path / label, fixture_root, needle)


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


def _column_wrap(text: str, width: int = 80) -> str:
    """Break ``text`` every ``width`` Python characters, the way a hard wrap does."""

    return "\n".join(text[index : index + width] for index in range(0, len(text), width))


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


def test_scan_stderr_wide_character_root_matches_terminal_cells(tmp_path: Path) -> None:
    """A root containing ``界`` fills 80 columns in 47 Python characters.

    The first rendered line is that wide. Counting Python characters treats
    the Rich wrap as a short separate line and leaves the absolute path.
    """

    fixture_root = "/tmp/" + ("界" * 40) + "/" + ("n" * 40) + "/fixture"
    scan_out = f"{fixture_root}/scan/out"
    rendered = _rich_artifact_line(f"{scan_out}/{_SCAN_ARTIFACT}")
    first = rendered.split("\n", 1)[0]
    assert len(first) == 47
    assert cell_len(first) == 80
    assert "界" in first
    _assert_wrapped_root_matches(tmp_path / "wide", fixture_root, "界")


def test_scan_stderr_trailing_space_directory_stays_one_wrapped_path(tmp_path: Path) -> None:
    """``/tmp/folder /short`` is one wrapped root, not two absolute paths.

    The space ends the directory name. A hard wrap at column 80 keeps that
    space and the following slash on one line. Treating every such space as
    a separator leaves the absolute path and misses the golden stderr.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    fixture_root = "/tmp/folder /short/" + ("n" * 80) + "/fixture"
    assert "/tmp/folder /short" in fixture_root
    absolute = f"{fixture_root}/scan/out/{_SCAN_ARTIFACT}"
    wrapped = _column_wrap(f"artifact={absolute}") + "\n"
    assert " /" in wrapped.split("\n", 1)[0]
    raw = expected.replace(recorded, wrapped, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "space-dir", raw.encode("utf-8"))
    assert unequal == []
    assert body == expected.encode("utf-8")


def test_scan_stderr_wrap_on_replaced_scan_out_boundary_matches(tmp_path: Path) -> None:
    """Roots of 61 and 62 characters still match after the scan directory replacement.

    At 80 columns those lengths wrap immediately after ``scan/out/`` and
    immediately before that slash. Replacing the absolute directory leaves
    ``scan/out/\\n<file>`` and ``scan/out\\n/<file>``. Both are the same Rich
    wrap. Lengths 63–69 already cover a wrap inside ``scan/out``.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    root_prefix = "/var/folders/"
    for length in (61, 62):
        fixture_root = root_prefix + ("n" * (length - len(root_prefix)))
        scan_out = f"{fixture_root}/scan/out"
        rendered = _rich_artifact_line(f"{scan_out}/{_SCAN_ARTIFACT}")
        lines = rendered.split("\n")
        if length == 61:
            assert lines[0].endswith("/scan/out/")
            assert lines[1].startswith(_SCAN_ARTIFACT)
        else:
            assert lines[0].endswith("/scan/out")
            assert lines[1].startswith(f"/{_SCAN_ARTIFACT}")
        raw = expected.replace(recorded, rendered, 1)
        replacements = [[scan_out, "scan/out"], [fixture_root, "."]]
        unequal, body = _scan_stderr_comparison(
            tmp_path / f"len{length}", raw.encode(), replacements
        )
        assert unequal == [], length
        assert body == expected.encode(), length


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


def test_scan_stderr_json_wrap_then_fixture_suffix_matches(tmp_path: Path) -> None:
    """A ``.json`` directory wrap matches when the fixture suffix fits on the next line.

    Rich fills column 80 on the ``.json`` name. The next line is
    ``/cli-parity-abcdefgh/fixture/scan/out/<file>``. Treating that line as a
    second artifact path leaves the absolute root in stderr.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    head = "/tmp/" + ("n" * (71 - len("/tmp/") - len(".json"))) + ".json"
    assert len(f"artifact={head}") == 80
    assert head.endswith(".json")
    suffix = f"/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}"
    rendered = _rich_artifact_line(head + suffix)
    lines = rendered.splitlines()
    assert lines[0].endswith(".json")
    assert lines[1] == suffix
    raw = expected.replace(recorded, rendered, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "json-suffix", raw.encode())
    assert unequal == []
    assert body == expected.encode()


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


def test_scan_stderr_space_directory_continues_wrapped_second_path_does_not(
    tmp_path: Path,
) -> None:
    """A trailing-space directory stays one path; a wrapped second path does not.

    Rich word-wraps after the space in ``folder ``. The next line can be the
    rest of that root, including when a hard wrap leaves the space at the start
    of `` /cli-parity-abcdefgh/fixture/scan/out/<file>``. ``artifact=/tmp/wrong/out``
    followed by a space and a second absolute path that itself wraps across two
    lines stays a mismatch. Joining that second path erases both paths.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_text(encoding="utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    suffix = f"/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}"
    short_root = "/tmp/folder /cli-parity-abcdefgh/fixture"
    short = _rich_artifact_line(f"{short_root}/scan/out/{_SCAN_ARTIFACT}")
    assert short.splitlines()[0].endswith(" ")
    assert short.splitlines()[1] == suffix
    long_root = "/tmp/" + ("n" * 139) + "/folder /cli-parity-abcdefgh/fixture"
    long = _rich_artifact_line(f"{long_root}/scan/out/{_SCAN_ARTIFACT}")
    assert long.splitlines()[-1] == f" {suffix}"
    for label, rendered in (("short-space", short), ("leading-space", long)):
        raw = expected.replace(recorded, rendered, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode())
        assert unequal == [], label
        assert body == expected.encode(), label

    second = "/tmp/" + ("w" * 40) + f"/scan/out/{_SCAN_ARTIFACT}"
    rendered = _rich_artifact_line(f"/tmp/wrong/out {second}")
    lines = rendered.splitlines()
    assert lines[0] == "artifact=/tmp/wrong/out "
    assert len(lines) == 3
    assert lines[1].startswith("/tmp/")
    assert not lines[1].endswith(_SCAN_ARTIFACT)
    raw = expected.replace(recorded, rendered, 1)
    unequal, body, normalized = _compare_captured_scan_stderr(
        tmp_path / "wrapped-second", raw.encode()
    )
    assert b"artifact=/tmp/wrong/out \n" in body
    assert second.encode() in body.replace(b"\n", b"")
    assert unequal == ["stderr"]
    assert body != expected.encode()
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match("scan", normalized, expected_dir)


def test_scan_stderr_unicode_space_wrap_matches(tmp_path: Path) -> None:
    """A no-break space in the temporary root still unwraps at Rich's boundary.

    Rich word-wraps after U+00A0 without filling the terminal width. An
    ASCII-only space check leaves that absolute path in stderr.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    fixture_root = "/tmp/" + ("n" * 80) + "/My\u00a0Temp/" + ("k" * 80) + "/fixture"
    rendered = _rich_artifact_line(f"{fixture_root}/scan/out/{_SCAN_ARTIFACT}")
    assert any(line.endswith("\u00a0") and len(line) < 79 for line in rendered.splitlines())
    raw = expected.replace(recorded, rendered, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "nbsp", raw.encode())
    assert unequal == []
    assert body == expected.encode()


def test_scan_stderr_wrap_immediately_before_fixture_matches(tmp_path: Path) -> None:
    """A hard wrap immediately before ``/fixture`` still matches the golden stderr.

    An ASCII work root of length 79 fills column 80 on ``cli-parity-abcdefgh``.
    The next line is ``/fixture/scan/out/<file>``. That tail is the work
    directory, not a second absolute artifact. Neither recorded replacement
    matches the split root.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    fixture_root = "/tmp/" + ("n" * 46) + "/cli-parity-abcdefgh/fixture"
    assert len(fixture_root) == 79
    rendered = _rich_artifact_line(f"{fixture_root}/scan/out/{_SCAN_ARTIFACT}")
    lines = rendered.splitlines()
    assert lines[0].endswith("/cli-parity-abcdefgh")
    assert len(lines[0]) == 80
    assert lines[1] == f"/fixture/scan/out/{_SCAN_ARTIFACT}"
    raw = expected.replace(recorded, rendered, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "before-fixture", raw.encode())
    assert unequal == []
    assert body == expected.encode()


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


def test_scan_stderr_space_wrapped_other_cli_parity_matches(tmp_path: Path) -> None:
    """Rich wrapping after the space in ``/tmp/folder /other/.../fixture`` still matches.

    The recorded scan directory contains that space. The next line starts at
    ``/other/cli-parity-abcdefgh/fixture``. Treating that line as a second
    artifact leaves the absolute path next to the normal replacement metadata.
    The same suffix after ``/tmp/wrong/out``, and a CRLF wrap of the recorded
    path, stay mismatches.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert recorded in expected
    fixture_root = "/tmp/folder /other/cli-parity-abcdefgh/fixture"
    scan_out = f"{fixture_root}/scan/out"
    rendered = _rich_artifact_line(f"{scan_out}/{_SCAN_ARTIFACT}")
    lines = rendered.splitlines()
    assert lines[0] == "artifact=/tmp/folder "
    assert lines[1].startswith("/other/cli-parity-abcdefgh/fixture/scan/out/")
    assert "\n" in rendered
    replacements = [[scan_out, "scan/out"], [fixture_root, "."]]
    raw = expected.replace(recorded, rendered, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "recorded", raw.encode(), replacements)
    assert unequal == []
    assert body == expected.encode()

    wrong = _rich_artifact_line(
        f"/tmp/wrong/out /other/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}"
    )
    assert wrong.splitlines()[0] == "artifact=/tmp/wrong/out "
    assert wrong.splitlines()[1].startswith("/other/cli-parity-abcdefgh/fixture/")
    raw_wrong = expected.replace(recorded, wrong, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "wrong", raw_wrong.encode(), replacements)
    assert b"artifact=/tmp/wrong/out \n" in body
    assert b"/other/cli-parity-abcdefgh/fixture/" in body
    assert unequal == ["stderr"]
    assert body != expected.encode()

    crlf = rendered.replace("\n", "\r\n")
    assert b"\r\n" not in rendered.encode()
    unequal, body = _scan_stderr_comparison(tmp_path / "crlf", crlf.encode(), replacements)
    assert b"\r\n" in body
    assert unequal == ["stderr"]
    assert body != expected.encode()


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


def test_scan_stderr_lf_before_rich_wrap_is_not_exact(tmp_path: Path) -> None:
    """An LF before Rich's wrap point does not join a recorded scan directory.

    The recorded root is ``/tmp/A B C/cli-parity-abcdefgh/fixture/scan/out``.
    Rich at 80 columns wraps after ``B `` because the next word does not fit.
    An LF after ``A `` leaves a line whose next word still fits. Erasing that
    line feed rewrites stderr onto the golden. The same root rendered by Rich
    still matches.

    Fields are the root, the three letters, the ``cli-parity`` token, and the
    work directory. A matcher that skips every trailing space, or that only
    refuses one of those strings, still rewrites the other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, root, letters, cli-parity token, work directory)
    variants = (
        ("base", "tmp", "A B C", "abcdefgh", "fixture"),
        ("root", "var", "A B C", "abcdefgh", "fixture"),
        ("letters", "tmp", "X Y Z", "abcdefgh", "fixture"),
        ("token", "tmp", "A B C", "zzzzzzzz", "fixture"),
        ("workdir", "tmp", "A B C", "abcdefgh", "stage"),
    )
    for label, root, letters, token, workdir in variants:
        first, second, third = letters.split(" ")
        directory = f"/{root}/{first} {second} {third}/cli-parity-{token}/{workdir}/scan/out"
        artifact_path = f"{directory}/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(artifact_path)
        rich_lines = rendered.splitlines()
        assert rich_lines[0] == f"artifact=/{root}/{first} {second} ", label
        assert rich_lines[1].startswith(f"{third}/cli-parity-{token}/{workdir}/"), label
        false_head = f"artifact=/{root}/{first} "
        false_tail = f"{second} {third}/cli-parity-{token}/{workdir}/scan/out/{_SCAN_ARTIFACT}"
        false_render = f"{false_head}\n{false_tail}\n"
        assert cell_len(false_head) < 80, label
        assert false_render != rendered, label
        raw = text.replace(recorded, false_render, 1)
        unequal, body = _scan_stderr_comparison(
            tmp_path / label, raw.encode(), [[directory, "scan/out"]]
        )
        assert false_head.encode() in body, label
        assert false_tail.encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", tmp_path / label / "result" / "normalized", expected_dir)

    directory = "/tmp/A B C/cli-parity-abcdefgh/fixture/scan/out"
    rendered = _rich_artifact_line(f"{directory}/{_SCAN_ARTIFACT}")
    raw = text.replace(recorded, rendered, 1)
    unequal, body = _scan_stderr_comparison(
        tmp_path / "rich-wrap", raw.encode(), [[directory, "scan/out"]]
    )
    assert unequal == []
    assert body == expected


def test_scan_stderr_wrapped_fixture_second_path_is_not_exact(tmp_path: Path) -> None:
    """A Rich wrap does not hide a second path that ends in ``/fixture``.

    Rich renders ``artifact=/tmp/wrong/out /tmp/My Temp/fixture/scan/out/<file>``
    with the wrap after the space in ``My Temp``. That ``/fixture`` component
    belongs to the second path. Treating it as the tail of the first path
    rewrites both paths onto the golden stderr. The same spaced directory as
    the only artifact path still matches.

    Fields are the wrong path, the second-path root, the spaced directory, and
    an extra directory before ``fixture``. A detector that rejects one string,
    or that treats every ``/fixture`` tail as the same root, still rewrites
    the other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, wrong path, second-path root, spaced directory, extra directory)
    variants = (
        ("base", "/tmp/wrong/out", "tmp", "My Temp", ""),
        ("wrong", "/var/wrong/out", "tmp", "My Temp", ""),
        ("root", "/tmp/wrong/out", "var", "My Temp", ""),
        ("directory", "/tmp/wrong/out", "tmp", "My Data", ""),
        ("nested", "/tmp/wrong/out", "tmp", "My Temp", "room"),
    )
    for label, wrong, root, spaced, extra in variants:
        middle = f"{extra}/" if extra else ""
        second = f"/{root}/{spaced}/{middle}fixture/scan/out/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(f"{wrong} {second}")
        first_word, second_word = spaced.split(" ")
        lines = rendered.splitlines()
        assert lines[0].endswith(f"{first_word} "), label
        assert lines[1].startswith(f"{second_word}/{middle}fixture/"), label
        assert cell_len(lines[0]) < 80, label
        raw = text.replace(recorded, rendered, 1)
        unequal, body, normalized = _compare_captured_scan_stderr(tmp_path / label, raw.encode())
        assert f"artifact={wrong} ".encode() in body, label
        assert second.encode() in body.replace(b"\n", b""), label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)

    only_path = "/tmp/My Temp/" + ("n" * 40) + f"/fixture/scan/out/{_SCAN_ARTIFACT}"
    only = _rich_artifact_line(only_path)
    assert only.splitlines()[0] == "artifact=/tmp/My "
    assert only.splitlines()[1].startswith("Temp/" + ("n" * 40) + "/fixture/")
    raw = text.replace(recorded, only, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "only", raw.encode())
    assert unequal == []
    assert body == expected


def test_scan_stderr_lf_after_79_column_json_is_not_exact(tmp_path: Path) -> None:
    """An LF after a 79-column ASCII ``.json`` name is not a Rich wrap.

    ``artifact=`` plus 70 characters ending in ``.json`` fills 79 columns.
    The next line continues the recorded scan directory. Rich keeps the
    following slash on the first line and wraps that path at column 80.
    Erasing the inserted LF rewrites both pieces onto the golden stderr.

    Fields are the root, the padding character, the ``cli-parity`` token, the
    work directory, and whether replacement metadata names that directory.
    A matcher that joins every 79-column line, or that only refuses one of
    those strings, still rewrites the other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, root, padding, cli-parity token, work directory, use metadata)
    variants = (
        ("base", "/tmp/", "x", "abcdefgh", "fixture", True),
        ("root", "/var/", "x", "abcdefgh", "fixture", True),
        ("pad", "/tmp/", "y", "abcdefgh", "fixture", True),
        ("token", "/tmp/", "x", "zzzzzzzz", "fixture", True),
        ("workdir", "/tmp/", "x", "abcdefgh", "stage", True),
        ("nometa", "/tmp/", "x", "abcdefgh", "fixture", False),
    )
    for label, root, pad, token, workdir, use_meta in variants:
        ending = ".json"
        prefix = root + (pad * (70 - len(root) - len(ending))) + ending
        assert cell_len(f"artifact={prefix}") == 79, label
        assert prefix.endswith(ending), label
        rest = f"/cli-parity-{token}/{workdir}/scan/out/{_SCAN_ARTIFACT}"
        directory = f"{prefix}/cli-parity-{token}/{workdir}/scan/out"
        inserted = f"artifact={prefix}\n{rest}\n"
        rich = _rich_artifact_line(prefix + rest)
        rich_lines = rich.splitlines()
        assert cell_len(rich_lines[0]) == 80, label
        assert rich_lines[0].endswith(".json/"), label
        assert rich_lines[1].startswith(f"cli-parity-{token}/{workdir}/"), label
        replacements = [[directory, "scan/out"]] if use_meta else None
        raw = text.replace(recorded, inserted, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode(), replacements)
        assert f"artifact={prefix}\n".encode() in body, label
        assert rest.encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", tmp_path / label / "result" / "normalized", expected_dir)
        rich_raw = text.replace(recorded, rich, 1)
        unequal, body = _scan_stderr_comparison(
            tmp_path / f"{label}-rich", rich_raw.encode(), replacements
        )
        assert unequal == [], label
        assert body == expected, label


def test_scan_stderr_wrapped_other_root_spaced_fixture_is_not_exact(tmp_path: Path) -> None:
    """A Rich wrap does not hide a spaced second path outside ``/tmp`` and ``/var``.

    Rich renders ``artifact=/tmp/wrong/out /opt/My Temp/fixture/scan/out/<file>``
    with the wrap after the space in ``My Temp``. That ``/fixture`` component
    belongs to the second path. Treating every ``/fixture`` tail as the same
    root rewrites both paths onto the golden stderr. The same spaced directory
    as the only artifact path still matches.

    Fields are the wrong path, the second-path root, the spaced directory, and
    an extra directory before ``fixture``. A detector that only rejects
    ``/tmp`` and ``/var``, or that only rejects one of those strings, still
    rewrites the other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, wrong path, second-path root, spaced directory, extra directory)
    variants = (
        ("base", "/tmp/wrong/out", "/opt", "My Temp", ""),
        ("wrong", "/var/wrong/out", "/opt", "My Temp", ""),
        ("root", "/tmp/wrong/out", "/srv", "My Data", ""),
        ("directory", "/tmp/wrong/out", "/home", "My Temp", ""),
        ("nested", "/tmp/wrong/out", "/opt", "My Temp", "room"),
    )
    for label, wrong, root, spaced, extra in variants:
        middle = f"{extra}/" if extra else ""
        second = f"{root}/{spaced}/{middle}fixture/scan/out/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(f"{wrong} {second}")
        first_word, second_word = spaced.split(" ")
        lines = rendered.splitlines()
        assert lines[0].endswith(f"{first_word} "), label
        assert lines[1].startswith(f"{second_word}/{middle}fixture/"), label
        assert cell_len(lines[0]) < 80, label
        raw = text.replace(recorded, rendered, 1)
        unequal, body, normalized = _compare_captured_scan_stderr(tmp_path / label, raw.encode())
        assert f"artifact={wrong} ".encode() in body, label
        assert second.encode() in body.replace(b"\n", b""), label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)

    only_path = "/opt/My Temp/" + ("n" * 40) + f"/fixture/scan/out/{_SCAN_ARTIFACT}"
    only = _rich_artifact_line(only_path)
    assert only.splitlines()[0] == "artifact=/opt/My "
    assert only.splitlines()[1].startswith("Temp/" + ("n" * 40) + "/fixture/")
    raw = text.replace(recorded, only, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "only", raw.encode())
    assert unequal == []
    assert body == expected


def test_scan_stderr_nested_tmp_after_spaced_directory_matches(tmp_path: Path) -> None:
    """A nested ``/tmp/`` component continues a directory name that ends with a space.

    With no replacement metadata, Rich wraps
    ``/tmp/folder /tmp/<40 characters>/fixture/scan/out/<file>`` after
    ``folder ``. Treating that nested ``/tmp/`` as a second artifact path
    leaves the absolute path in stderr.

    Fields are the spaced directory, the nested root, and the padding.
    A detector that rejects every ``/tmp/`` or ``/var/`` tail, or that only
    accepts one of those strings, still misses the other variants.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, path before the space including that space, nested root, padding)
    variants = (
        ("base", "/tmp/folder ", "/tmp/", "n" * 40),
        ("nested-root", "/tmp/folder ", "/var/", "n" * 40),
        ("name", "/tmp/room ", "/tmp/", "a" * 40),
        ("head", "/var/folder ", "/tmp/", "n" * 40),
        ("pad", "/tmp/folder ", "/tmp/", "k" * 40),
        ("short", "/tmp/folder ", "/tmp/", "n" * 10),
    )
    for label, head, nested, pad in variants:
        path = f"{head}{nested}{pad}/fixture/scan/out/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(path)
        lines = rendered.splitlines()
        assert lines[0] == f"artifact={head}", label
        assert lines[1].startswith(f"{nested}{pad}/fixture/"), label
        assert " " not in lines[1], label
        raw = text.replace(recorded, rendered, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode())
        assert unequal == [], label
        assert body == expected, label


def test_scan_stderr_lf_before_cli_parity_slash_is_not_exact(tmp_path: Path) -> None:
    """An LF before the slash Rich keeps at column 80 is not a wrap.

    ``artifact=/tmp/`` plus 65 ASCII ``x`` characters fills 79 columns. The
    next line is ``/cli-parity-abcdefgh/fixture/scan/out/<file>``. Rich puts
    that slash on the first line. Erasing the inserted LF rewrites both
    pieces onto the golden stderr.

    Fields are the root, the padding character, the ``cli-parity`` token, the
    work directory, and whether replacement metadata names that directory.
    A matcher that joins every 79-column line, or that only refuses one of
    those strings, still rewrites the other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, root, padding, cli-parity token, work directory, use metadata)
    variants = (
        ("base", "/tmp/", "x", "abcdefgh", "fixture", True),
        ("root", "/var/", "x", "abcdefgh", "fixture", True),
        ("pad", "/tmp/", "y", "abcdefgh", "fixture", True),
        ("token", "/tmp/", "x", "zzzzzzzz", "fixture", True),
        ("workdir", "/tmp/", "x", "abcdefgh", "stage", True),
        ("nometa", "/tmp/", "x", "abcdefgh", "fixture", False),
    )
    for label, root, pad, token, workdir, use_meta in variants:
        prefix = root + (pad * (70 - len(root)))
        assert cell_len(f"artifact={prefix}") == 79, label
        assert not prefix.endswith(".json"), label
        rest = f"/cli-parity-{token}/{workdir}/scan/out/{_SCAN_ARTIFACT}"
        directory = f"{prefix}/cli-parity-{token}/{workdir}/scan/out"
        inserted = f"artifact={prefix}\n{rest}\n"
        rich = _rich_artifact_line(prefix + rest)
        rich_lines = rich.splitlines()
        assert cell_len(rich_lines[0]) == 80, label
        assert rich_lines[0].endswith(f"{pad}/"), label
        assert rich_lines[1].startswith(f"cli-parity-{token}/{workdir}/"), label
        replacements = [[directory, "scan/out"]] if use_meta else None
        raw = text.replace(recorded, inserted, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode(), replacements)
        assert f"artifact={prefix}\n".encode() in body, label
        assert rest.encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", tmp_path / label / "result" / "normalized", expected_dir)
        rich_raw = text.replace(recorded, rich, 1)
        unequal, body = _scan_stderr_comparison(
            tmp_path / f"{label}-rich", rich_raw.encode(), replacements
        )
        assert unequal == [], label
        assert body == expected, label


def test_scan_stderr_lf_before_fitting_slash_is_not_exact(tmp_path: Path) -> None:
    """An LF before the slash Rich keeps at column 80 is not a recorded wrap.

    ``artifact=/tmp/`` plus 61 ``x`` characters plus ``/out`` fills 79 columns.
    The next line is ``/build/scan/out/<file>``. Replacement metadata names
    ``/tmp/<61 x>/out/build/scan/out``. Rich puts that slash in column 80 and
    wraps after it. Erasing the inserted LF rewrites both pieces onto the
    golden stderr.

    Fields are the root, the padding character, the directory before the
    slash, and the directory after it. A matcher that joins every other
    79-column line, or that only refuses one of those strings, still rewrites
    the other variants. The Rich rendering of the same path still matches.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, root, padding, directory before the slash, directory after it)
    variants = (
        ("base", "/tmp/", "x", "out", "build"),
        ("root", "/var/", "x", "out", "build"),
        ("pad", "/tmp/", "y", "out", "build"),
        ("before", "/tmp/", "x", "lib", "build"),
        ("after", "/tmp/", "x", "out", "stage"),
    )
    for label, root, pad, before, after in variants:
        room = 79 - cell_len("artifact=") - cell_len(root) - 1 - cell_len(before)
        prefix = f"{root}{pad * room}/{before}"
        assert cell_len(f"artifact={prefix}") == 79, label
        rest = f"/{after}/scan/out/{_SCAN_ARTIFACT}"
        directory = f"{prefix}/{after}/scan/out"
        inserted = f"artifact={prefix}\n{rest}\n"
        rich = _rich_artifact_line(prefix + rest)
        rich_lines = rich.splitlines()
        assert cell_len(rich_lines[0]) == 80, label
        assert rich_lines[0].endswith(f"/{before}/"), label
        assert rich_lines[1].startswith(f"{after}/scan/out/"), label
        assert inserted != rich, label
        replacements = [[directory, "scan/out"]]
        raw = text.replace(recorded, inserted, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode(), replacements)
        assert f"artifact={prefix}\n".encode() in body, label
        assert rest.encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", tmp_path / label / "result" / "normalized", expected_dir)
        rich_raw = text.replace(recorded, rich, 1)
        unequal, body = _scan_stderr_comparison(
            tmp_path / f"{label}-rich", rich_raw.encode(), replacements
        )
        assert unequal == [], label
        assert body == expected, label


def test_scan_stderr_lf_before_column_80_character_is_not_exact(tmp_path: Path) -> None:
    """An LF before the character Rich keeps in column 80 is not a recorded wrap.

    ``artifact=/tmp/`` plus 65 ``x`` characters fills 79 columns. The next line
    is ``z/fixture/scan/out/<file>``. Replacement metadata names
    ``/tmp/<65 x>z/fixture/scan/out``. The recorded-path matcher rejects that
    break. Joining it in the absolute-path fallback rewrites both pieces onto
    the golden stderr. Rich puts ``z`` in column 80 and wraps after it.

    Fields are the root, the padding character, the column-80 character, and
    the work directory. A matcher that joins every other 79-column line, or
    that only refuses one of those strings, still rewrites the other variants.
    The Rich rendering of the same path still matches.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, root, padding, column-80 character, work directory)
    variants = (
        ("base", "/tmp/", "x", "z", "fixture"),
        ("root", "/var/", "x", "z", "fixture"),
        ("pad", "/tmp/", "y", "z", "fixture"),
        ("character", "/tmp/", "x", "q", "fixture"),
        ("workdir", "/tmp/", "x", "z", "stage"),
    )
    for label, root, pad, column_char, workdir in variants:
        room = 79 - cell_len("artifact=") - cell_len(root)
        prefix = root + (pad * room)
        assert cell_len(f"artifact={prefix}") == 79, label
        assert not prefix.endswith(".json"), label
        rest = f"{column_char}/{workdir}/scan/out/{_SCAN_ARTIFACT}"
        directory = f"{prefix}{column_char}/{workdir}/scan/out"
        inserted = f"artifact={prefix}\n{rest}\n"
        rich = _rich_artifact_line(prefix + column_char + f"/{workdir}/scan/out/{_SCAN_ARTIFACT}")
        rich_lines = rich.splitlines()
        assert cell_len(rich_lines[0]) == 80, label
        assert rich_lines[0].endswith(column_char), label
        assert rich_lines[1].startswith(f"/{workdir}/scan/out/"), label
        assert inserted != rich, label
        replacements = [[directory, "scan/out"]]
        raw = text.replace(recorded, inserted, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode(), replacements)
        assert f"artifact={prefix}\n".encode() in body, label
        assert rest.encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", tmp_path / label / "result" / "normalized", expected_dir)
        rich_raw = text.replace(recorded, rich, 1)
        unequal, body = _scan_stderr_comparison(
            tmp_path / f"{label}-rich", rich_raw.encode(), replacements
        )
        assert unequal == [], label
        assert body == expected, label


def test_scan_stderr_nested_spaced_directory_matches(tmp_path: Path) -> None:
    """A space in a nested directory stays one path when no replacement is recorded.

    Rich wraps ``/tmp/folder /nested/My Temp/fixture/scan/out/<file>`` after
    ``My``. That space is inside the single path. Classifying
    ``/nested/My Temp/fixture`` as a second artifact leaves the absolute path
    in stderr.

    Fields are the directory that ends with a space, the nested directory, the
    spaced directory, and an extra directory before ``fixture``. A detector
    that rejects every spaced tail, or that only accepts one of those strings,
    still misses the other variants.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, head including the trailing space, nested directory, spaced directory, extra)
    variants = (
        ("base", "/tmp/folder ", "nested", "My Temp", ""),
        ("head", "/var/folder ", "nested", "My Temp", ""),
        ("name", "/tmp/room ", "nested", "My Temp", ""),
        ("nested", "/tmp/folder ", "inner", "My Temp", ""),
        ("directory", "/tmp/folder ", "nested", "My Data", ""),
        ("extra", "/tmp/folder ", "nested", "My Temp", "room"),
    )
    for label, head, nested, spaced, extra in variants:
        middle = f"{extra}/" if extra else ""
        path = f"{head}/{nested}/{spaced}/{middle}fixture/scan/out/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(path)
        first_word, second_word = spaced.split(" ")
        lines = rendered.splitlines()
        assert lines[0].endswith(f"{first_word} "), label
        assert lines[1].startswith(f"{second_word}/{middle}fixture/"), label
        assert " " not in lines[1], label
        raw = text.replace(recorded, rendered, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode())
        assert unequal == [], label
        assert body == expected, label


def test_scan_stderr_lf_past_rich_width_is_not_exact(tmp_path: Path) -> None:
    """An explicit LF past Rich's wrap point does not join a recorded directory.

    An 81-column ASCII line is longer than the terminal. A 47-cell line that
    contains combining accents is shorter: Rich gives those marks no width.
    Neither prefix is a wrap. Erasing the LF rewrites both pieces onto the
    golden stderr. Rich still wraps the same path at column 80, and that
    rendering matches.

    Fields are the root, the padding, the accent, the ``cli-parity`` token,
    and the work directory. A matcher that joins every line of 80 cells or
    more, or that counts a combining accent as one cell, still rewrites the
    other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, root, padding, accent or "", cli-parity token, work directory, rich cells)
    variants = (
        ("ascii-base", "/tmp/", "x", "", "abcdefgh", "fixture", 81),
        ("ascii-root", "/var/", "x", "", "abcdefgh", "fixture", 81),
        ("ascii-pad", "/tmp/", "y", "", "abcdefgh", "fixture", 81),
        ("ascii-token", "/tmp/", "x", "", "zzzzzzzz", "fixture", 81),
        ("ascii-workdir", "/tmp/", "x", "", "abcdefgh", "stage", 81),
        ("accent-base", "/", "n", "\u0301", "abcdefgh", "fixture", 47),
        ("accent-mark", "/", "n", "\u0308", "abcdefgh", "fixture", 47),
        ("accent-char", "/", "o", "\u0301", "abcdefgh", "fixture", 47),
        ("accent-token", "/", "n", "\u0301", "zzzzzzzz", "fixture", 47),
        ("accent-workdir", "/", "n", "\u0301", "abcdefgh", "stage", 47),
    )
    for label, root, pad, accent, token, workdir, width in variants:
        room = width - cell_len("artifact=") - cell_len(root)
        if accent:
            prefix = root + "".join(pad + accent for _ in range(room))
            assert accent in prefix, label
        else:
            prefix = root + (pad * room)
        assert cell_len(f"artifact={prefix}") == width, label
        assert prefix.startswith("/"), label
        rest = f"/cli-parity-{token}/{workdir}/scan/out/{_SCAN_ARTIFACT}"
        directory = f"{prefix}/cli-parity-{token}/{workdir}/scan/out"
        inserted = f"artifact={prefix}\n{rest}\n"
        rich = _rich_artifact_line(prefix + rest)
        assert inserted != rich, label
        assert cell_len(rich.splitlines()[0]) == 80, label
        replacements = [[directory, "scan/out"]]
        raw = text.replace(recorded, inserted, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode(), replacements)
        assert f"artifact={prefix}\n".encode() in body, label
        assert rest.encode() in body, label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", tmp_path / label / "result" / "normalized", expected_dir)
        rich_raw = text.replace(recorded, rich, 1)
        unequal, body = _scan_stderr_comparison(
            tmp_path / f"{label}-rich", rich_raw.encode(), replacements
        )
        assert unequal == [], label
        assert body == expected, label


def test_scan_stderr_wrapped_volumes_second_path_is_not_exact(tmp_path: Path) -> None:
    """A Rich wrap does not hide a spaced second path under the volume-mount root.

    Rich renders ``artifact=/tmp/wrong/out`` followed by that root and
    ``My Temp/fixture/scan/out/<file>``, with the wrap after the space in
    ``My Temp``. Absorbing that second path rewrites both paths onto the
    golden stderr. The same spaced directory as the only artifact path still
    matches.

    Fields are the wrong path, the spaced directory, and an extra directory
    before ``fixture``. A detector that only knows ``/tmp`` and ``/opt``, or
    that only rejects one of those strings, still rewrites the other variants.
    """

    repo = _repo()
    expected_dir = repo / "fixtures" / "parity" / "scan" / "expected"
    expected = (expected_dir / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, wrong path, spaced directory, extra directory)
    variants = (
        ("base", "/tmp/wrong/out", "My Temp", ""),
        ("wrong", "/var/wrong/out", "My Temp", ""),
        ("directory", "/tmp/wrong/out", "My Data", ""),
        ("extra", "/tmp/wrong/out", "My Temp", "room"),
    )
    # Two pieces. One literal would be a private checkout path.
    volume_root = "/" + "Volumes"
    for label, wrong, spaced, extra in variants:
        middle = f"{extra}/" if extra else ""
        second = f"{volume_root}/{spaced}/{middle}fixture/scan/out/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(f"{wrong} {second}")
        first_word, second_word = spaced.split(" ")
        lines = rendered.splitlines()
        assert lines[0].endswith(f"{first_word} "), label
        assert lines[1].startswith(f"{second_word}/{middle}fixture/"), label
        assert cell_len(lines[0]) < 80, label
        raw = text.replace(recorded, rendered, 1)
        unequal, body, normalized = _compare_captured_scan_stderr(tmp_path / label, raw.encode())
        assert f"artifact={wrong} ".encode() in body, label
        assert second.encode() in body.replace(b"\n", b""), label
        assert unequal == ["stderr"], label
        assert body != expected, label
        with pytest.raises(AssertionError, match="stderr cmp exit 1"):
            _assert_files_match("scan", normalized, expected_dir)

    only_path = f"{volume_root}/My Temp/" + ("n" * 40) + f"/fixture/scan/out/{_SCAN_ARTIFACT}"
    only = _rich_artifact_line(only_path)
    assert only.splitlines()[0] == f"artifact={volume_root}/My "
    assert only.splitlines()[1].startswith("Temp/" + ("n" * 40) + "/fixture/")
    raw = text.replace(recorded, only, 1)
    unequal, body = _scan_stderr_comparison(tmp_path / "only", raw.encode())
    assert unequal == []
    assert body == expected


def test_scan_stderr_nested_tmp_spaced_directory_matches(tmp_path: Path) -> None:
    """A spaced directory under a nested ``/tmp`` stays one path.

    Rich wraps ``/tmp/folder /tmp/My Temp/fixture/scan/out/<file>``. The space
    ends the directory ``folder``, and the nested ``/tmp`` continues that
    path. Classifying the nested root as a second artifact leaves the absolute
    path in stderr. The same spaced tail after ``/tmp/wrong/out`` stays two
    paths.

    Fields are the directory that ends with a space, the nested root, the
    spaced directory, and an extra directory before ``fixture``. A detector
    that rejects every spaced ``/tmp`` tail, or that only accepts one of those
    strings, still misses the other variants.
    """

    repo = _repo()
    expected = (repo / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_bytes()
    text = expected.decode("utf-8")
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert text.endswith(recorded)
    # (field, head including the trailing space, nested root, spaced directory, extra)
    variants = (
        ("base", "/tmp/folder ", "/tmp/", "My Temp", ""),
        ("head", "/var/folder ", "/tmp/", "My Temp", ""),
        ("name", "/tmp/room ", "/var/", "My Data", ""),
        ("nested", "/tmp/folder ", "/var/", "My Temp", ""),
        ("directory", "/tmp/folder ", "/tmp/", "My Data", ""),
        ("extra", "/tmp/folder ", "/tmp/", "My Temp", "room"),
    )
    for label, head, nested, spaced, extra in variants:
        middle = f"{extra}/" if extra else ""
        path = f"{head}{nested}{spaced}/{middle}fixture/scan/out/{_SCAN_ARTIFACT}"
        rendered = _rich_artifact_line(path)
        first_word, second_word = spaced.split(" ")
        lines = rendered.splitlines()
        assert lines[0].endswith(f"{first_word} "), label
        assert lines[1].startswith(f"{second_word}/{middle}fixture/"), label
        assert " " not in lines[1], label
        raw = text.replace(recorded, rendered, 1)
        unequal, body = _scan_stderr_comparison(tmp_path / label, raw.encode())
        assert unequal == [], label
        assert body == expected, label

    second = f"/tmp/My Temp/fixture/scan/out/{_SCAN_ARTIFACT}"
    rendered = _rich_artifact_line(f"/tmp/wrong/out {second}")
    raw = text.replace(recorded, rendered, 1)
    unequal, body, normalized = _compare_captured_scan_stderr(tmp_path / "two", raw.encode())
    assert b"artifact=/tmp/wrong/out " in body
    assert second.encode() in body.replace(b"\n", b"")
    assert unequal == ["stderr"]
    assert body != expected
    with pytest.raises(AssertionError, match="stderr cmp exit 1"):
        _assert_files_match(
            "scan",
            normalized,
            repo / "fixtures" / "parity" / "scan" / "expected",
        )
