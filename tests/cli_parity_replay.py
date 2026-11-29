"""Replay one Explorer CLI case against a selected source tree.

Usage:
    python tests/cli_parity_replay.py <source-root> <fixture-root> <case-id> <result-root>

The process prepends ``<source-root>/src`` before importing Explorer, then invokes
that tree's ``cli.app`` with Typer's ``CliRunner``. The run stops when that source
root has no Explorer package, or when the imported module file is outside it. The
case runs in a private copy of ``<fixture-root>``; cleanup deletes only output
files that case creates there.
Relative fixture and output paths are the strings recorded in
``fixtures/parity/README.md``.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import traceback
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import Any

CASE_FILES: dict[str, tuple[str, ...]] = {
    "scan": ("exit_code", "stdout", "stderr", "artifact.json", "artifact.html"),
    "replay-trace": ("exit_code", "stdout", "stderr", "artifact.json", "artifact.html"),
    "browse": ("exit_code", "stdout", "stderr", "handoff.json"),
    "discover": ("exit_code", "stdout", "stderr", "request_log.json"),
    "b524": ("exit_code", "stdout", "stderr"),
    "b524-apply-operation": ("exit_code", "stdout", "stderr"),
    "b524-read-timer": ("exit_code", "stdout", "stderr"),
    "b524-read-event": ("exit_code", "stdout", "stderr"),
    "b524-read-event-setpoint": ("exit_code", "stdout", "stderr"),
    "b524-read-vr91": ("exit_code", "stdout", "stderr"),
    "b524-preview-write-timer": ("exit_code", "stdout", "stderr"),
    "b524-preview-set-event": ("exit_code", "stdout", "stderr"),
    "b524-preview-set-event-setpoint": ("exit_code", "stdout", "stderr"),
}

# Current-tree files that are not byte-identical to the released golden.
# ``expected/`` stays the released output. ``recorded-difference/`` is the
# unified diff of that mismatch, not a replacement golden.
RECORDED_DIFFERENCE_FILES: dict[str, tuple[str, ...]] = {
    "scan": ("artifact.json", "artifact.html"),
    "replay-trace": ("artifact.json", "artifact.html"),
    "browse": ("handoff.json",),
}

_SCAN_OUT = "scan/out"
_ARTIFACT_MARKER = "artifact="
# Parity runs set COLUMNS to 80. A Rich hard wrap fills that width in terminal
# cells. A wide character takes two cells, so the line can be shorter in Python
# characters. The replay suite also records an absolute wrap one cell inside
# that width. An ASCII ``.json`` name at that column is not one, and neither is
# an explicit break before ``/cli-parity-``: the next one-cell character still
# fits, and Rich wraps that path at column 80. A recorded scan directory does
# not keep any other one-cell-short break when that next character still fits,
# and the absolute-path fallback does not erase that break.
_TERMINAL_WIDTH = 80
# ASCII characters always allowed in a scan artifact path. ``+`` and ``@`` occur
# in temporary roots. A space or a non-ASCII temporary-directory character is
# allowed too. A colon belongs to a later diagnostic and cannot continue a
# wrapped path. ``.json`` is allowed as characters; a completed ``.json`` file
# is still a boundary when it is not a directory component.
_ARTIFACT_PATH_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+@/"
)
_TRACE_REL = "replay-trace/input.trace"
_REPLAY_OUT = "replay-trace/replay.json"
_SCAN_STARTED = "Started: 1970-01-01 00:00:00Z"
_SCAN_STARTED_RE = re.compile(r"Started: \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z")
_BROWSE_REL = "browse/demo_browse.json"
_PLAN_REL = "apply-operation/timer_edit.json"
_RUN_ENV = {"COLUMNS": "80", "TERM": "dumb", "NO_COLOR": "1"}


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")


def _read_text_exact(path: Path) -> str:
    with path.open(encoding="utf-8", newline="") as handle:
        return handle.read()


def _copy_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(source.read_bytes())


def _role_token(role_hex: str) -> str:
    return bytes.fromhex(role_hex).decode("ascii")


def _load_transport_fixture(fixture_root: Path, name: str) -> dict[str, Any]:
    return _read_json(fixture_root / name)


def _invoke(app: Any, args: list[str]) -> Any:
    from typer.testing import CliRunner

    return CliRunner().invoke(app, args, color=False, env=_RUN_ENV)


def _install_source(source_root: Path) -> dict[str, str]:
    root = source_root.resolve()
    package_dir = root / "src" / "helianthus_vrc_explorer"
    if not (package_dir / "__init__.py").is_file():
        raise RuntimeError(f"source root has no Explorer package: {package_dir}")
    sys.path.insert(0, str(root / "src"))
    import helianthus_vrc_explorer as package

    module_file = Path(package.__file__).resolve()
    if not module_file.is_relative_to(root):
        raise RuntimeError(f"imported module is outside the source root: {module_file}")
    return {
        "module_file": str(module_file),
        "version": package.__version__,
        "source_root": str(root),
    }


def _patch_scan(output_dir: Path) -> None:
    import helianthus_vrc_explorer.cli as cli
    from helianthus_vrc_explorer.ui.scan_setup import ScanSetup

    selected = ScanSetup(
        preset="recommended",
        planner_ui="disabled",
        dry_run=True,
        output_dir=output_dir,
    )

    def _collect(_preset: str | None, _transport: str) -> ScanSetup:
        return selected

    cli._collect_scan_setup = _collect  # type: ignore[method-assign]


def _force_terminal_console(cli: Any) -> None:
    original = cli.Console

    def _console(*args: Any, **kwargs: Any) -> Any:
        kwargs["force_terminal"] = True
        return original(*args, **kwargs)

    cli.Console = _console


def _patch_browse(relative_artifact: str, captured: dict[str, Any]) -> None:
    import helianthus_vrc_explorer.cli as cli

    _force_terminal_console(cli)

    def _open_modal() -> Path:
        return Path(relative_artifact)

    def _record(
        artifact: dict[str, Any],
        allow_write: bool = False,
        artifact_path: Path | None = None,
        **extra: Any,
    ) -> None:
        captured["artifact"] = artifact
        captured["allow_write"] = allow_write
        captured["artifact_path"] = None if artifact_path is None else os.fspath(artifact_path)
        captured["extra"] = {
            key: os.fspath(value) if isinstance(value, Path) else value
            for key, value in extra.items()
        }

    cli.run_artifact_open_modal = _open_modal
    cli.run_browse_from_artifact = _record


class _ReadTransport:
    def __init__(self, *, device_id: str, reply: bytes) -> None:
        self.device_id = device_id
        self.reply = reply

    @contextmanager
    def session(self) -> Any:
        yield self

    def send_proto(self, dst: int, primary: int, secondary: int, payload: bytes) -> bytes:
        if (dst, primary, secondary, payload) != (0x15, 0x07, 0x04, b""):
            raise AssertionError(
                f"unexpected identification request {(dst, primary, secondary, payload.hex())}"
            )
        prefix = bytes((0xB5,)) + self.device_id.encode("ascii").ljust(5, b" ")
        return prefix + bytes.fromhex("01020304")

    def send_with_attempt_hook(self, dst: int, payload: bytes, attempt_hook: Any) -> bytes:
        del dst, payload
        attempt_hook()
        return self.reply


def _unused_transport(**_kwargs: Any) -> Any:
    raise AssertionError("transport must remain unused")


def _install_b524_transport(transport: Any) -> None:
    import helianthus_vrc_explorer.commands.b524 as command_mod

    if transport is _unused_transport:
        # Returning this callable would not raise, so a factory call could keep the same output.
        command_mod._make_transport = _unused_transport  # type: ignore[method-assign]
        return
    command_mod._make_transport = lambda **_kwargs: transport  # type: ignore[method-assign]


class _DiscoverTransport:
    def __init__(self, spec: dict[str, Any], timeout_type: type[Exception]) -> None:
        self._spec = spec
        self._timeout_type = timeout_type
        self._role = _role_token(spec["role_hex"])
        self.log: list[dict[str, Any]] = []

    @contextmanager
    def session(self) -> Any:
        yield self

    def command_lines(self, command: str, *, read_all: bool = False) -> list[str]:
        self.log.append(
            {
                "call": "command_lines",
                "command": command,
                "read_all": read_all,
                "error": None,
                "unmatched": False,
            }
        )
        if command != "info" or read_all is not True:
            self.log[-1]["unmatched"] = True
            self.log[-1]["error"] = self._timeout_type.__name__
            raise self._timeout_type("unmatched command_lines")
        return [line.replace("{role}", self._role) for line in self._spec["info_lines"]]

    def send_proto(
        self,
        dst: int,
        primary: int,
        secondary: int,
        payload: bytes,
        *,
        expect_response: bool = True,
    ) -> bytes:
        entry: dict[str, Any] = {
            "call": "send_proto",
            "destination": f"0x{dst:02X}",
            "primary": f"0x{primary:02X}",
            "secondary": f"0x{secondary:02X}",
            "payload_hex": payload.hex(),
            "expect_response": expect_response,
            "response_hex": None,
            "error": None,
            "unmatched": False,
        }
        self.log.append(entry)
        try:
            response = self._send_proto_response(dst, primary, secondary, payload, expect_response)
        except Exception as exc:
            if entry["error"] is None:
                entry["error"] = type(exc).__name__
            raise
        entry["response_hex"] = response.hex()
        return response

    def _send_proto_response(
        self,
        dst: int,
        primary: int,
        secondary: int,
        payload: bytes,
        expect_response: bool,
    ) -> bytes:
        if (dst, primary, secondary) == (0xFE, 0x07, 0xFE):
            if expect_response is not False:
                self.log[-1]["unmatched"] = True
                raise self._timeout_type("unmatched request")
            return b""
        if (primary, secondary) == (0x07, 0x04) and payload == b"":
            hex_payload = self._spec["ident_payloads_hex"].get(f"0x{dst:02X}")
            if hex_payload is None:
                self.log[-1]["unmatched"] = True
                raise self._timeout_type("unmatched request")
            return bytes.fromhex(hex_payload)
        if (primary, secondary) == (0xB5, 0x09) and len(payload) == 1:
            hex_payload = self._spec["b509_chunks_hex"].get(f"0x{payload[0]:02X}")
            if hex_payload is None:
                self.log[-1]["unmatched"] = True
                raise self._timeout_type("unmatched request")
            return bytes.fromhex(hex_payload)
        self.log[-1]["unmatched"] = True
        raise self._timeout_type("unmatched request")

    def send(self, dst: int, payload: bytes) -> bytes:
        entry: dict[str, Any] = {
            "call": "send",
            "destination": f"0x{dst:02X}",
            "payload_hex": payload.hex(),
            "response_hex": None,
            "error": None,
            "unmatched": False,
        }
        self.log.append(entry)
        outcome = self._spec["send_outcomes"].get(payload.hex())
        if outcome is None:
            entry["unmatched"] = True
            entry["error"] = self._timeout_type.__name__
            raise self._timeout_type("unmatched request")
        if outcome.get("error"):
            entry["error"] = outcome["error"]
            if outcome["error"] != "TransportTimeout":
                entry["unmatched"] = True
                raise self._timeout_type("unmatched request")
            raise self._timeout_type("recorded timeout")
        response = bytes.fromhex(outcome["response_hex"])
        entry["response_hex"] = response.hex()
        return response


def _patch_discover(fixture_root: Path) -> dict[str, Any]:
    import helianthus_vrc_explorer.cli as cli
    from helianthus_vrc_explorer.transport.base import TransportTimeout

    spec = _load_transport_fixture(fixture_root, "discover/transport.json")
    holder: dict[str, Any] = {}

    class _Factory(_DiscoverTransport):
        def __init__(self, config: Any) -> None:
            super().__init__(spec, TransportTimeout)
            del config
            holder["transport"] = self

    cli.EbusdTcpTransport = _Factory
    return holder


def _prepare_scan(_fixture_root: Path, state: dict[str, Any]) -> None:
    _patch_scan(Path(_SCAN_OUT))
    state["args"] = ["scan"]
    state["replacements"].append([str(Path(_SCAN_OUT).resolve()), _SCAN_OUT])


def _prepare_replay_trace(_fixture_root: Path, state: dict[str, Any]) -> None:
    state["args"] = ["replay-trace", _TRACE_REL, "--output", _REPLAY_OUT]
    # source_path is absolute because the trace argument resolves. The --output
    # string is the scriptable stdout and is compared as recorded.
    state["replacements"].append([str(Path(_TRACE_REL).resolve()), _TRACE_REL])


def _prepare_browse(_fixture_root: Path, state: dict[str, Any]) -> None:
    _patch_browse(_BROWSE_REL, state["browse_captured"])
    state["args"] = ["browse"]


def _prepare_discover(fixture_root: Path, state: dict[str, Any]) -> None:
    state["discover_holder"] = _patch_discover(fixture_root)
    state["args"] = ["discover"]


def _prepare_b524_help(_fixture_root: Path, state: dict[str, Any]) -> None:
    state["args"] = ["b524", "--help"]


def _prepare_apply(_fixture_root: Path, state: dict[str, Any]) -> None:
    _install_b524_transport(_unused_transport)
    state["args"] = ["b524", "apply-operation", "--plan", _PLAN_REL]


def _prepare_preview_timer(_fixture_root: Path, state: dict[str, Any]) -> None:
    _install_b524_transport(_unused_transport)
    state["args"] = ["b524", "preview-write-timer", "--channel", "dhw"]


def _prepare_preview_set_event(_fixture_root: Path, state: dict[str, Any]) -> None:
    _install_b524_transport(_unused_transport)
    state["args"] = _preview_event_args("preview-set-event")


def _prepare_preview_set_event_setpoint(_fixture_root: Path, state: dict[str, Any]) -> None:
    _install_b524_transport(_unused_transport)
    state["args"] = _preview_event_args("preview-set-event-setpoint")


def _prepare_read(fixture_root: Path, state: dict[str, Any]) -> None:
    spec = _load_transport_fixture(fixture_root, f"{state['case_id']}/transport.json")
    _install_b524_transport(
        _ReadTransport(device_id=spec["device_id"], reply=bytes.fromhex(spec["reply_hex"]))
    )
    state["args"] = list(spec["argv"])


def _capture_scan(result_root: Path, state: dict[str, Any]) -> None:
    json_files = sorted(Path(_SCAN_OUT).glob("*.json"))
    if len(json_files) != 1:
        return
    html_path = json_files[0].with_suffix(".html")
    _copy_file(json_files[0], result_root / "artifact.json")
    if html_path.exists():
        _copy_file(html_path, result_root / "artifact.html")
    state["produced"]["artifact_name"] = json_files[0].name


def _capture_replay_trace(result_root: Path, _state: dict[str, Any]) -> None:
    json_path = Path(_REPLAY_OUT)
    html_path = json_path.with_suffix(".html")
    if json_path.exists():
        _copy_file(json_path, result_root / "artifact.json")
    if html_path.exists():
        _copy_file(html_path, result_root / "artifact.html")


def _capture_browse(result_root: Path, state: dict[str, Any]) -> None:
    _write_text(
        result_root / "handoff.json",
        json.dumps(state["browse_captured"], indent=2, sort_keys=True) + "\n",
    )


def _capture_discover(result_root: Path, state: dict[str, Any]) -> None:
    holder = state["discover_holder"]
    transport = None if holder is None else holder.get("transport")
    log = [] if transport is None else transport.log
    _write_text(
        result_root / "request_log.json",
        json.dumps(log, indent=2, sort_keys=True) + "\n",
    )


def _captured_stream_text(invoked: Any, payload: bytes) -> str:
    """Decode one captured stream without translating CRLF to LF.

    Typer's stdout and stderr text properties replace a CRLF pair with LF
    before a caller can read them. The bytes keep the endings the command wrote.
    """

    return payload.decode(invoked.runner.charset, "replace")


def _store_invocation(result_root: Path, invoked: Any) -> int:
    stdout = _captured_stream_text(invoked, invoked.stdout_bytes)
    stderr = _captured_stream_text(invoked, invoked.stderr_bytes)
    if invoked.exception is not None and not stderr:
        stderr = "".join(traceback.format_exception(invoked.exception))
    _write_text(result_root / "stdout", stdout)
    _write_text(result_root / "stderr", stderr)
    _write_text(result_root / "exit_code", f"{invoked.exit_code}\n")
    return int(invoked.exit_code)


_PREPARE = {
    "scan": _prepare_scan,
    "replay-trace": _prepare_replay_trace,
    "browse": _prepare_browse,
    "discover": _prepare_discover,
    "b524": _prepare_b524_help,
    "b524-apply-operation": _prepare_apply,
    "b524-preview-write-timer": _prepare_preview_timer,
    "b524-preview-set-event": _prepare_preview_set_event,
    "b524-preview-set-event-setpoint": _prepare_preview_set_event_setpoint,
    "b524-read-timer": _prepare_read,
    "b524-read-event": _prepare_read,
    "b524-read-event-setpoint": _prepare_read,
    "b524-read-vr91": _prepare_read,
}

_CAPTURE = {
    "scan": _capture_scan,
    "replay-trace": _capture_replay_trace,
    "browse": _capture_browse,
    "discover": _capture_discover,
}


def _run_case(case_id: str, fixture_root: Path, result_root: Path) -> dict[str, Any]:
    import helianthus_vrc_explorer.cli as cli

    result_root.mkdir(parents=True, exist_ok=True)
    state: dict[str, Any] = {
        "case_id": case_id,
        "args": [],
        "replacements": [],
        "produced": {},
        "discover_holder": None,
        "browse_captured": {},
    }
    prepare = _PREPARE.get(case_id)
    if prepare is None:
        raise SystemExit(f"unknown case {case_id}")
    prepare(fixture_root, state)
    exit_code = _store_invocation(result_root, _invoke(cli.app, state["args"]))
    capture = _CAPTURE.get(case_id)
    if capture is not None:
        capture(result_root, state)
    state["replacements"].append([str(fixture_root.resolve()), "."])
    return {
        "argv": state["args"],
        "replacements": state["replacements"],
        "produced": state["produced"],
        "exit_code": exit_code,
    }


def _preview_event_args(command: str) -> list[str]:
    return [
        "b524",
        command,
        "--profile",
        "system",
        "--instance",
        "0",
        "--address",
        "1",
        "--weekday-code",
        "0",
        "--value",
        "0xff",
        "--value",
        "1",
        "--value",
        "2",
        "--value",
        "3",
        "--value",
        "4",
        "--value",
        "5",
        "--value",
        "6",
    ]


def _replay_outputs(root: Path) -> tuple[Path, Path]:
    replay_json = root / _REPLAY_OUT
    return replay_json, replay_json.with_suffix(".html")


def _output_files(root: Path) -> set[Path]:
    found = {path.resolve() for path in _replay_outputs(root) if path.is_file()}
    out_dir = root / _SCAN_OUT
    if out_dir.is_dir():
        found.update(path.resolve() for path in out_dir.iterdir() if path.is_file())
    return found


def _unlink_if_created(path: Path, before: set[Path]) -> None:
    if path.is_file() and path.resolve() not in before:
        path.unlink()


def _remove_empty_scan_out(root: Path) -> None:
    out_dir = root / _SCAN_OUT
    if not out_dir.is_dir() or any(out_dir.iterdir()):
        return
    out_dir.rmdir()
    parent = out_dir.parent
    if parent != root and not any(parent.iterdir()):
        parent.rmdir()


def _cleanup_run_files(root: Path, before: set[Path]) -> None:
    for path in _replay_outputs(root):
        _unlink_if_created(path, before)
    out_dir = root / _SCAN_OUT
    if out_dir.is_dir():
        for child in list(out_dir.iterdir()):
            _unlink_if_created(child, before)
    _remove_empty_scan_out(root)


def _execute_in_work_root(
    source_root: Path, work_root: Path, case_id: str, result_root: Path
) -> None:
    meta = _install_source(source_root)
    meta["case_id"] = case_id
    before = _output_files(work_root)
    try:
        details = _run_case(case_id, work_root, result_root)
    finally:
        _cleanup_run_files(work_root, before)
    meta.update(details)
    _write_text(result_root / "meta.json", json.dumps(meta, indent=2, sort_keys=True) + "\n")


def execute(source_root: Path, fixture_root: Path, case_id: str, result_root: Path) -> None:
    if case_id not in CASE_FILES:
        raise SystemExit(f"unknown case {case_id}")
    # Private copy: cleanup must not delete saved outputs, or another run's
    # files, in the supplied fixture root. The copy starts without those outputs
    # so this case captures only the files it writes.
    previous = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="cli-parity-") as temporary:
        work_root = Path(temporary) / "fixture"
        shutil.copytree(fixture_root, work_root)
        _cleanup_run_files(work_root, set())
        try:
            os.chdir(work_root)
            _execute_in_work_root(source_root, work_root, case_id, result_root)
        finally:
            os.chdir(previous)


def _preserve_cr_ending(suffix: str) -> str:
    """Keep a skipped CR on the artifact line.

    Wrapping CRLF is removed so the directory can be compared. Restoring LF
    for that CR makes stderr match the committed fixture.
    """

    if "\r" in suffix:
        return suffix
    if not suffix:
        return "\r"
    if suffix[0] == "\n":
        return "\r\n" + suffix[1:]
    return suffix + "\r"


def _line_break_length(text: str, index: int) -> int:
    """Return 2 for CRLF, 1 for a bare CR or LF, and 0 otherwise."""

    if text[index] == "\r":
        if index + 1 < len(text) and text[index + 1] == "\n":
            return 2
        return 1
    if text[index] == "\n":
        return 1
    return 0


def _line_start(text: str, index: int) -> int:
    """Return the start of the physical line that ends at ``index``."""

    newline = text.rfind("\n", 0, index)
    carriage = text.rfind("\r", 0, index)
    return max(newline, carriage) + 1


def _is_blank_break(text: str, index: int, length: int) -> bool:
    """True when the break at ``index`` is a blank line, not a path wrap."""

    if index > 0 and text[index - 1] in "\r\n":
        return True
    nxt = index + length
    return nxt < len(text) and _line_break_length(text, nxt) > 0


def _terminal_cells(text: str) -> int:
    """Return how many terminal columns ``text`` occupies.

    Rich wraps on cells, not Python characters. East Asian wide and fullwidth
    characters occupy two columns. Combining marks occupy none, which is why a
    prefix Rich measures as 47 cells is not a full line. Ambiguous characters
    stay one column, which is how the parity console measures them.
    """

    cells = 0
    for char in text:
        if unicodedata.category(char) in {"Mn", "Me"}:
            continue
        cells += 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1
    return cells


def _rich_word_cells(text: str, start: int) -> int:
    """Return the cells in the Rich word that begins at ``start``.

    Rich's word is the leading spaces plus the following non-space run.
    Trailing spaces do not count. The run stops at the next line break: a
    folded word that reaches that break already fills the terminal width.
    """

    end = start
    while end < len(text) and text[end] not in "\r\n" and unicodedata.category(text[end]) == "Zs":
        end += 1
    word_end = end
    while (
        word_end < len(text)
        and text[word_end] not in "\r\n"
        and unicodedata.category(text[word_end]) != "Zs"
    ):
        word_end += 1
    if word_end == start:
        return 0
    return _terminal_cells(text[start:word_end])


def _one_cell_short_is_rich_wrap(text: str, line: str, break_index: int, cells: int) -> bool:
    """True when a line one cell short of the width is a Rich hard wrap.

    The next one-cell character still fits, so Rich wraps at column 80. An
    ASCII ``.json`` name is that case. So is the slash before
    ``/cli-parity-``: Rich keeps it on this line. A wide character that does
    not fit is the wrap recorded at this column. Any other one-cell-short
    line is the absolute wrap the suite records.
    """

    nxt = break_index + _line_break_length(text, break_index)
    if (
        nxt >= len(text)
        or text[nxt] in "\r\n"
        or _terminal_cells(text[nxt]) > _TERMINAL_WIDTH - cells
    ):
        return True
    if line.endswith(".json"):
        return False
    return not text.startswith("/cli-parity-", nxt)


def _next_character_still_fits(text: str, break_index: int) -> bool:
    """True when Rich keeps the next character and wraps after column 80.

    A hard wrap one cell short of the width still has room for one cell. Rich
    places that character, including the slash after ``/out``, in column 80.
    An explicit line feed before it is not that wrap. A wide character that
    does not fit, and a word wrap that already ends on a space, are unchanged.
    """

    length = _line_break_length(text, break_index)
    if length == 0:
        return False
    start = _line_start(text, break_index)
    line = text[start:break_index]
    if _ends_with_wrap_space(line):
        return False
    measured = line if start else f"{_ARTIFACT_MARKER}{line}"
    cells = _terminal_cells(measured)
    if cells != _TERMINAL_WIDTH - 1:
        return False
    nxt = break_index + length
    if nxt >= len(text) or text[nxt] in "\r\n":
        return False
    return _terminal_cells(text[nxt]) <= _TERMINAL_WIDTH - cells


def _physical_line_is_rich_wrap(text: str, break_index: int) -> bool:
    """True when the physical line ending at ``break_index`` is a Rich wrap.

    A hard wrap fills the terminal width in cells and does not run past it.
    An explicit LF after 81 ASCII columns is a separate line. So is an LF
    after a shorter prefix whose combining marks make a byte count look wide
    while Rich still has room. ``artifact=`` shares only the first physical
    line. A word wrap ends on a Unicode space only when the next word does
    not fit in the remaining columns, which is the break Rich emits at 80
    columns. A line whose next word still fits is a separate line, including
    an LF after ``A `` when Rich wraps after ``B ``, and a line of 22 columns
    that does not end on that space. A line one cell short of the width is
    the absolute wrap the suite records, except an ASCII ``.json`` name and
    an explicit break before ``/cli-parity-``: the next one-cell character
    still fits, and Rich wraps that path at column 80.
    """

    start = _line_start(text, break_index)
    line = text[start:break_index]
    measured = line if start else f"{_ARTIFACT_MARKER}{line}"
    if _ends_with_wrap_space(line):
        remaining = _TERMINAL_WIDTH - _terminal_cells(measured)
        nxt = break_index + _line_break_length(text, break_index)
        return _rich_word_cells(text, nxt) > remaining
    cells = _terminal_cells(measured)
    if cells == _TERMINAL_WIDTH:
        return True
    if cells != _TERMINAL_WIDTH - 1:
        return False
    return _one_cell_short_is_rich_wrap(text, line, break_index, cells)


def _line_is_absolute_wrap(
    tail: str,
    index: int,
    artifact_name: str,
    *,
    reject_fitting_one_cell: bool = False,
) -> bool:
    """True when the break at ``index`` continues a Rich-wrapped absolute path.

    A hard wrap fills the terminal width in cells. A word wrap leaves a space,
    or another Unicode space, at the end of the line only when the next word
    does not fit. That space separates a second absolute path when the
    following text is another artifact path, including when Rich wraps that
    path across later lines and when a directory in that path contains a
    space. A directory name that ends with a space still continues when the
    following text is the rest of the same temporary path. A shorter line
    whose next word still fits is a separate line. ``artifact=`` shares only
    the first physical line. When a recorded scan directory is present, a
    line one cell short of the width is not a wrap if the next character still
    fits. Rich keeps that character in column 80, so the absolute-path
    fallback must not erase the break the recorded-path matcher rejected.
    """

    if reject_fitting_one_cell and _next_character_still_fits(tail, index):
        return False
    if not _physical_line_is_rich_wrap(tail, index):
        return False
    start = _line_start(tail, index)
    line = tail[start:index]
    if _ends_with_wrap_space(line):
        return not _following_text_is_second_artifact(tail, index, artifact_name)
    return True


def _physical_line(text: str, start: int) -> str:
    """Return the physical line that begins at ``start``, without its break."""

    end = start
    while end < len(text) and text[end] not in "\r\n":
        end += 1
    return text[start:end]


def _ends_with_wrap_space(line: str) -> bool:
    """True when Rich can word-wrap after the last character of ``line``.

    Rich breaks on Unicode space separators, not only on an ASCII space. A
    no-break space at the end of a short line is that boundary.
    """

    return bool(line) and unicodedata.category(line[-1]) == "Zs"


def _join_hard_wrapped(tail: str, start: int) -> str:
    """Join physical lines that continue one Rich-wrapped path.

    A hard wrap is measured on the whole physical line, including the text
    before ``start`` and ``artifact=`` on the first line. A word wrap ends on
    a Unicode space only when the next word does not fit, so a short line can
    still continue. Measuring only the slice that starts at ``start`` misses a
    second path that began mid-line.
    """

    parts: list[str] = []
    index = start
    while index < len(tail):
        line = _physical_line(tail, index)
        parts.append(line)
        end = index + len(line)
        if end >= len(tail):
            break
        length = _line_break_length(tail, end)
        if length == 0 or _is_blank_break(tail, end, length):
            break
        if not _physical_line_is_rich_wrap(tail, end):
            break
        index = end + length
    return "".join(parts)


def _is_other_absolute_cli_parity_root(body: str) -> bool:
    """True when ``body`` is a complete ``/tmp`` or ``/var`` artifact root.

    ``/tmp/cli-parity-.../fixture`` and ``/var/.../cli-parity-.../fixture`` are
    separate artifact paths. A hard wrap that resumes at
    ``/<padding>/cli-parity-.../fixture`` is still the same temporary root.
    """

    if "/cli-parity-" not in body:
        return False
    return body.startswith("/tmp/") or body.startswith("/var/")


# Roots whose spaced child is a separate artifact path. A space under any
# other leading directory continues the directory name that ended on the
# separating space, as in ``/nested/My Temp/fixture``. The volume-mount root
# is one of those roots: a spaced directory there is not that continuation.
# The root is two pieces so the source does not contain a private checkout path.
_VOLUME_MOUNT_ROOT = "/" + "Volumes"
_SPACED_SECOND_PATH_ROOTS = frozenset({"tmp", "var", "opt", "home", "srv", _VOLUME_MOUNT_ROOT[1:]})


def _spaced_directory_is_separate_root(body: str) -> bool:
    """True when a space makes ``body`` its own absolute artifact root.

    ``/tmp/My Temp/fixture`` and ``/opt/My Temp/room/fixture`` are separate
    roots: the spaced directory sits under ``tmp``, ``var``, ``opt``, ``home``,
    ``srv``, or the volume-mount root. ``/nested/My Temp/fixture`` continues a
    directory name that ended on a space, so that later space stays in the
    same path.
    """

    parts = [part for part in body.split("/") if part]
    if not parts or parts[0] not in _SPACED_SECOND_PATH_ROOTS:
        return False
    return any(unicodedata.category(char) == "Zs" for part in parts[1:] for char in part)


def _open_directory_before_space(before: str) -> bool:
    """True when ``before`` is ``/<root>/<name>`` and a space ends that name.

    ``/tmp/folder`` continues into the next component, including a nested
    ``/tmp/My Temp``. ``/tmp/wrong/out`` and ``/tmp/wrong.json`` are finished
    paths, so the same spaced tail can be a second artifact.
    """

    collapsed = "".join(char for char in before if char not in "\r\n")
    if collapsed and unicodedata.category(collapsed[-1]) == "Zs":
        collapsed = collapsed[:-1]
    parts = [part for part in collapsed.split("/") if part]
    if len(parts) != 2:
        return False
    name = parts[1]
    if not name or name.endswith(".json"):
        return False
    return all(unicodedata.category(char) != "Zs" for char in name)


def _spaced_tail_continues_open_directory(before: str, following: str, artifact_name: str) -> bool:
    """True when a spaced absolute tail continues the directory in ``before``.

    ``/tmp/folder /tmp/My Temp/fixture/scan/out/<file>`` is one path. The
    nested ``/tmp`` is not a new root. ``/tmp/wrong/out /tmp/My Temp/fixture``
    is still two paths, and so is a spaced directory under the volume-mount
    root after that finished directory.
    """

    if not _open_directory_before_space(before):
        return False
    suffix = f"/{_SCAN_OUT}/{artifact_name}"
    if not following.startswith("/") or not following.endswith(suffix):
        return False
    body = following[: -len(suffix)]
    return _spaced_directory_is_separate_root(body)


def _is_fixture_root_continuation(body: str, *, separated_by_space: bool) -> bool:
    """True when ``body`` is the tail of the temporary root, not a new path.

    The parity work directory is ``fixture``. A hard wrap may resume at
    ``/fixture`` itself, and ``/<parent>/fixture`` continues the same root,
    including ``/cli-parity-abcdefgh/fixture`` and
    ``/<padding>/cli-parity-.../fixture``. A hard-wrapped line that is itself
    ``/tmp/cli-parity-.../fixture`` or ``/var/.../cli-parity-.../fixture`` is a
    separate artifact, including after a full-width ``.json`` file. After a
    separating space, ``/fixture`` is a one-segment root like ``/tmp``. A
    directory directly under an absolute root whose name contains a space is
    its own artifact path, including ``/tmp/My Temp/fixture``,
    ``/opt/My Temp/fixture``, and a spaced directory under the volume-mount
    root. A tail
    continues a directory name that ends with a space when it has no space of
    its own, and when a later directory contains the space, including
    ``/short/.../fixture``, ``/tmp/<segment>/fixture``, and
    ``/nested/My Temp/fixture``. A nested ``/tmp/My Temp`` after an open
    directory such as ``/tmp/folder`` is decided before this check. A prefix
    before ``cli-parity-`` is a different absolute root.
    """

    marker = "/fixture"
    if body == marker:
        return not separated_by_space
    if not body.endswith(marker) or len(body) <= len(marker):
        return False
    if not separated_by_space:
        return not _is_other_absolute_cli_parity_root(body)
    # A spaced directory directly under an absolute root is a second path.
    # A space in a later directory continues the name that ended on this space.
    if _spaced_directory_is_separate_root(body):
        return False
    # ``/cli-parity-.../fixture`` is still one root. A prefix before that
    # directory means the following text is a complete artifact path.
    return body.find("/cli-parity-") <= 0


def _is_second_absolute_artifact(
    text: str, artifact_name: str, *, separated_by_space: bool
) -> bool:
    """True when ``text`` is another absolute path that ends at the artifact.

    One root segment (``/tmp/scan/out/<file>``, ``/var/scan/out/<file>``) is
    that path. So is a longer absolute path Rich wrapped across lines, such as
    ``/tmp/<padding>/scan/out/<file>``, ``/tmp/My Temp/scan/out/<file>``,
    ``/tmp/My Temp/fixture/scan/out/<file>``, or
    ``/opt/My Temp/fixture/scan/out/<file>``. A space inside a directory name
    stays part of that path. The rest of the same temporary root,
    ``/<parent>/fixture``, is not, and neither is a hard wrap that resumes at
    ``/fixture`` or a tail ``/tmp/<segment>/fixture`` with no space of its own.
    A space before ``/<root>/cli-parity-.../fixture/scan/out/<file>``
    is still that second path.
    """

    suffix = f"/{_SCAN_OUT}/{artifact_name}"
    if not text.startswith("/") or not text.endswith(suffix):
        return False
    body = text[: -len(suffix)]
    if not body.startswith("/") or body == "/":
        return False
    return not _is_fixture_root_continuation(body, separated_by_space=separated_by_space)


def _following_text_is_second_artifact(tail: str, index: int, artifact_name: str) -> bool:
    """True when the text after the break at ``index`` is a second artifact path."""

    nxt = index + _line_break_length(tail, index)
    if nxt <= index or nxt >= len(tail):
        return False
    following = _join_hard_wrapped(tail, nxt)
    if _spaced_tail_continues_open_directory(tail[:index], following, artifact_name):
        return False
    return _is_second_absolute_artifact(following, artifact_name, separated_by_space=True)


def _is_separate_artifact_line(tail: str, start: int, artifact_name: str) -> bool:
    """True when the next line is a separate absolute ``scan/out/<file>`` path.

    A completed file can fill the terminal width. The following line is then
    another absolute path, not the next slash of the same root. That path may
    itself be hard-wrapped across later lines. A wrap that splits a ``.json``
    directory keeps ``/cli-parity-abcdefgh/fixture/scan/out/<file>`` when that
    continuation fits on the next line.
    """

    if start >= len(tail):
        return False
    return _is_second_absolute_artifact(
        _join_hard_wrapped(tail, start), artifact_name, separated_by_space=False
    )


def _break_continues_absolute_path(
    tail: str,
    index: int,
    length: int,
    flat: str,
    artifact_name: str,
    *,
    reject_fitting_one_cell: bool = False,
) -> bool:
    """True when the break at ``index`` stays inside one absolute artifact path."""

    if _is_blank_break(tail, index, length) or not _line_is_absolute_wrap(
        tail,
        index,
        artifact_name,
        reject_fitting_one_cell=reject_fitting_one_cell,
    ):
        return False
    nxt = index + length
    if nxt < len(tail) and _is_separate_artifact_line(tail, nxt, artifact_name):
        return False
    if not flat.endswith(".json"):
        return True
    return nxt < len(tail) and tail[nxt] == "/"


def _space_splits_absolute_paths(tail: str, index: int, artifact_name: str) -> bool:
    """True when a space introduces a second absolute artifact path.

    ``/tmp/wrong/out /tmp/scan/out/<file>`` is two paths on one line. The same
    split holds when Rich wraps the second path across later lines. A directory
    name may end with a space, as in ``/tmp/folder /short``, and that slash
    stays in the same wrapped path when the rest is not another artifact path.
    A suffix that finishes ``/<parent>/fixture/scan/out/<file>`` on the next
    line is still that one path. A following absolute path under
    ``cli-parity-.../fixture`` is not that suffix.
    """

    if not _ends_with_wrap_space(tail[index : index + 1]):
        return False
    if index + 1 >= len(tail) or tail[index + 1] != "/":
        return False
    following = _join_hard_wrapped(tail, index + 1)
    if _spaced_tail_continues_open_directory(tail[:index], following, artifact_name):
        return False
    return _is_second_absolute_artifact(following, artifact_name, separated_by_space=True)


def _is_wrap_lf(text: str, index: int) -> bool:
    """True when ``text[index]`` is one LF continuing a path, not a blank line."""

    if text[index] != "\n":
        return False
    if index > 0 and text[index - 1] == "\n":
        return False
    return index + 1 >= len(text) or text[index + 1] != "\n"


def _is_artifact_path_char(char: str) -> bool:
    """True for one character of a scan artifact path.

    A temporary directory may contain a space or a non-ASCII character. A
    colon still starts a later diagnostic, so it cannot continue the path.
    """

    if char in _ARTIFACT_PATH_CHARS or char == " ":
        return True
    return ord(char) > 127


def _joined_other_json(flat: str, directory: str) -> bool:
    """True when ``flat`` holds another ``.json`` file before the scan artifact.

    A directory component such as ``build.json`` is followed by ``/`` and is
    part of the temporary root. A ``.json`` name that does not continue with
    ``/`` is a finished file, and joining past it hides that path.
    """

    prefix = flat[: -len(directory)] if flat.endswith(directory) else flat
    start = 0
    while True:
        found = prefix.find(".json", start)
        if found < 0:
            return False
        after = found + len(".json")
        if after >= len(prefix) or prefix[after] != "/":
            return True
        start = after


def _completed_artifact_suffix(
    tail: str, index: int, flat: str, directory: str, saw_cr: bool
) -> tuple[bool, str | None]:
    """Return whether ``flat`` ends on the scan artifact, and the bytes after it.

    The first value is false while the filename is still incomplete. It is
    true when the filename is present, including when another ``.json`` file
    makes the candidate invalid and the suffix is ``None``.
    """

    position = flat.find(directory)
    if position < 0 or len(flat) != position + len(directory):
        return False, None
    if _joined_other_json(flat, directory):
        return True, None
    suffix = tail[index + 1 :]
    if saw_cr and "\r" not in suffix:
        return True, _preserve_cr_ending(suffix)
    return True, suffix


def _absolute_scan_artifact_suffix(
    tail: str, artifact_name: str, *, reject_fitting_one_cell: bool = False
) -> str | None:
    """Return the bytes after an absolute ``scan/out`` filename.

    A break before that filename ends is a wrap only when the line is a Rich
    wrap: it fills the terminal width in cells, or it ends with the space Rich
    leaves before a word wrap. A 79-column ASCII line ending in ``.json`` is
    not that wrap, and neither is an explicit break before ``/cli-parity-``.
    When a recorded scan directory is present, neither is any other 79-column
    line whose next character still fits: Rich keeps that character in column
    80. A wrap still includes a temporary directory containing
    ``+``, ``@``, a space, a wide character, or a ``.json`` directory component.
    A shorter line is separate. A colon ends the candidate, so a later warning
    is not joined. A break after another ``.json`` file is a separate line,
    including a full-width ``.json`` file followed by ``/tmp/scan/out/<file>``
    or ``/var/scan/out/<file>``. A full-width line that does not end in
    ``.json``, such as ``/tmp/<padding>/out``, does not absorb that following
    path either. A ``.json`` directory wrap keeps going when the next line is
    ``/cli-parity-abcdefgh/fixture/scan/out/<file>``. A hard wrap immediately
    before ``/fixture/scan/out/<file>`` is the same root. A space starts a second
    absolute path when the rest of that line is the artifact path, and when
    Rich leaves that space at the end of the line and the following text,
    including a later hard wrap or a word wrap inside a directory name, is
    that path. That includes ``/tmp/My Temp/scan/out/<file>``,
    ``/tmp/My Temp/fixture/scan/out/<file>``, and a path under
    ``cli-parity-.../fixture``. A directory name may end with
    a space. CRLF is one
    break; a CR skipped as a wrap stays on the artifact line ending. The
    suffix keeps any later line, including a blank line. ``None`` means
    ``tail`` is not that absolute path.
    """

    directory = f"/{_SCAN_OUT}/{artifact_name}"
    flat_chars: list[str] = []
    saw_cr = False
    index = 0
    while index < len(tail):
        length = _line_break_length(tail, index)
        if length:
            if not _break_continues_absolute_path(
                tail,
                index,
                length,
                "".join(flat_chars),
                artifact_name,
                reject_fitting_one_cell=reject_fitting_one_cell,
            ):
                return None
            if "\r" in tail[index : index + length]:
                saw_cr = True
            index += length
            continue
        if _space_splits_absolute_paths(tail, index, artifact_name):
            return None
        char = tail[index]
        if not _is_artifact_path_char(char):
            return None
        flat_chars.append(char)
        if flat_chars[0] != "/":
            return None
        done, suffix = _completed_artifact_suffix(
            tail, index, "".join(flat_chars), directory, saw_cr
        )
        if done:
            return suffix
        index += 1
    return None


def _scan_out_boundary_rest(rest: str, *, allow_replaced_boundary: bool) -> str:
    """Drop a LF that a replaced absolute directory left before ``/<file>``.

    Rich wraps a root of 62 characters immediately before the slash that
    follows ``scan/out``. Replacing that absolute directory leaves
    ``scan/out\\n/<file>``. A literal relative path with that shape is not
    this wrap.
    """

    if allow_replaced_boundary and rest.startswith("\n/"):
        return rest[1:]
    return rest


def _lf_continues_filename(flat_chars: list[str], *, allow_replaced_boundary: bool) -> bool:
    """True when a LF is inside the filename or on a replaced directory slash.

    Rich wraps a root of 61 characters immediately after ``scan/out/``.
    Replacing that absolute directory leaves ``scan/out/\\n<file>``. A LF
    before the filename with no such replacement is a separate line.
    """

    if flat_chars:
        return True
    return allow_replaced_boundary


def _relative_scan_artifact_suffix(
    tail: str, artifact_name: str, *, allow_replaced_boundary: bool
) -> str | None:
    """Return the bytes after a short ``scan/out`` filename.

    ``scan/out`` itself stays contiguous, so a LF in ``scan/\\nout`` is kept.
    A LF between ``scan/out`` and the filename, or between the slash and the
    filename, is a separate line unless the absolute scan directory was
    replaced and Rich had wrapped on that slash. A LF inside the filename is
    the wrap left after that directory is replaced, and a blank line after the
    filename stays in the suffix. A relative prefix such as
    ``wrong-relative/scan/out/<file>`` does not start here and stays as written.
    """

    if not tail.startswith(_SCAN_OUT):
        return None
    rest = _scan_out_boundary_rest(
        tail[len(_SCAN_OUT) :], allow_replaced_boundary=allow_replaced_boundary
    )
    if not rest.startswith("/"):
        return None
    index = 1
    flat_chars: list[str] = []
    while index < len(rest):
        if _is_wrap_lf(rest, index):
            if not _lf_continues_filename(
                flat_chars, allow_replaced_boundary=allow_replaced_boundary
            ):
                return None
            index += 1
            continue
        flat_chars.append(rest[index])
        flat = "".join(flat_chars)
        if flat == artifact_name:
            return rest[index + 1 :]
        if not artifact_name.startswith(flat):
            return None
        index += 1
    return None


def _dotted_scan_artifact_suffix(
    tail: str, artifact_name: str, *, allow_split_directory: bool
) -> str | None:
    """Return the bytes after ``./scan/out/<file>`` written by root replacement.

    Fixture-root replacement leaves ``./`` when a Rich wrap splits ``scan/out``
    and the absolute directory is no longer one string. That split is a wrap
    only when the replacement wrote the ``./``. A literal ``./scan/out/<file>``
    with no such replacement stays as written, including a contiguous path.
    """

    if not allow_split_directory:
        return None
    target = f"./{_SCAN_OUT}/{artifact_name}"
    flat_chars: list[str] = []
    for index, char in enumerate(tail):
        if _is_wrap_lf(tail, index):
            continue
        flat_chars.append(char)
        flat = "".join(flat_chars)
        if flat == target:
            return tail[index + 1 :]
        if not target.startswith(flat):
            return None
    return None


def _recorded_scan_directories(replacements: list[list[str]]) -> tuple[str, ...]:
    """Return absolute ``scan/out`` directories from the replacement metadata."""

    scan_directory = f"/{_SCAN_OUT}"
    return tuple(
        old
        for old, new in replacements
        if new == _SCAN_OUT and old.startswith("/") and old.endswith(scan_directory)
    )


def _suffix_after_wrapped_literal(tail: str, literal: str) -> str | None:
    """Return the bytes after ``literal`` when only Rich LF wraps were inserted.

    Spaces stay in the path. A single LF is skipped only when that physical
    line is a Rich wrap: it fills the terminal width, or it ends with the
    space Rich leaves before a word that does not fit. A shorter line,
    including ``artifact=/tmp/old.json`` at 22 columns, a 79-column ASCII
    ``.json`` name, an 81-column ASCII line, a 47-cell line that contains
    combining accents, an explicit break before ``/cli-parity-``, and an LF
    after ``A `` when Rich wraps after ``B ``, is a separate line. So is an
    explicit LF before a one-cell character that still fits, including the
    slash Rich keeps in column 80 between ``/out`` and ``/build``. The absolute-path
    joiner still records other one-cell-short breaks unless a recorded scan
    directory is present. A blank line and a CR are not that wrap.
    """

    index = 0
    for char in literal:
        while (
            index < len(tail)
            and tail[index] != char
            and _is_wrap_lf(tail, index)
            and _physical_line_is_rich_wrap(tail, index)
            and not _next_character_still_fits(tail, index)
        ):
            index += 1
        if index >= len(tail) or tail[index] != char:
            return None
        index += 1
    return tail[index:]


def _suffix_after_recorded_scan_artifact(
    tail: str, artifact_name: str, scan_directories: tuple[str, ...]
) -> str | None:
    """Return the bytes after a recorded absolute artifact path.

    The scan directory comes from the replacement metadata. Rich may break
    that path after a trailing space in a directory name, as in
    ``/tmp/folder /other/cli-parity-.../fixture``, and again at column 80.
    A path that is not one of those recorded directories stays as written.
    """

    if not scan_directories or not artifact_name:
        return None
    for directory in scan_directories:
        suffix = _suffix_after_wrapped_literal(tail, f"{directory}/{artifact_name}")
        if suffix is not None:
            return suffix
    return None


def _rewrite_scan_artifact_tail(
    tail: str,
    artifact_name: str,
    *,
    allow_dotted_directory_wrap: bool,
    allow_replaced_boundary: bool,
    recorded_scan_directories: tuple[str, ...] = (),
) -> str | None:
    """Rewrite a scan artifact path to the recorded relative path.

    A break inside an absolute path is removed only when that line is a Rich
    wrap. CRLF is one break, and a CR skipped that way stays on the artifact
    line ending. A LF inside ``./scan/out/<file>`` after a fixture-root
    replacement, or inside the filename, is removed. A LF on the slash after
    ``scan/out`` is removed when the absolute scan directory was replaced.
    A LF before the filename, a shorter separate line, and a literal
    ``./scan/out/<file>`` with no fixture-root replacement stay as written.
    LF wraps inside a scan directory named by the replacement metadata are
    removed too, including a directory name that ends with a space. An
    explicit LF before a character that still fits in column 80 stays,
    including ``/out`` then ``/build`` and ``z`` before ``/fixture``.
    """

    relative = f"{_SCAN_OUT}/{artifact_name}"
    suffix = _suffix_after_recorded_scan_artifact(tail, artifact_name, recorded_scan_directories)
    if suffix is None:
        suffix = _absolute_scan_artifact_suffix(
            tail,
            artifact_name,
            reject_fitting_one_cell=bool(recorded_scan_directories),
        )
    if suffix is None:
        suffix = _relative_scan_artifact_suffix(
            tail, artifact_name, allow_replaced_boundary=allow_replaced_boundary
        )
    if suffix is None:
        suffix = _dotted_scan_artifact_suffix(
            tail,
            artifact_name,
            allow_split_directory=allow_dotted_directory_wrap,
        )
    if suffix is None:
        return None
    return f"{relative}{suffix}"


def _normalize_scan_stderr(
    text: str,
    artifact_name: str,
    *,
    allow_dotted_directory_wrap: bool,
    allow_replaced_boundary: bool,
    recorded_scan_directories: tuple[str, ...] = (),
) -> str:
    """Rewrite the wall clock and unwrap a scan/out artifact path on standard error.

    Rich wraps a long absolute artifact path at the terminal width in cells,
    including inside a temporary directory that contains ``+``, ``@``, a space,
    a wide character, or a ``.json`` directory component. A directory name may
    end with a space. Replacing the fixture root can leave ``./`` when that
    wrap splits ``scan/out``. Replacing the absolute scan directory can leave
    a LF on the slash after ``scan/out`` when the root is 61 or 62 characters.
    A recorded scan directory still unwraps when that break falls after the
    space in ``/tmp/folder /other/cli-parity-.../fixture``. It does not unwrap
    an explicit LF before a slash that still fits in column 80, including
    ``/tmp/<padding>/out`` then ``/build``. A LF that splits
    the short directory ``scan/out`` stays. A shorter separate line after
    ``artifact=`` is not a wrap. A literal ``./scan/out`` stays when no
    absolute fixture root was replaced. A blank line after the artifact line
    stays. A later warning is not part of the path. A separate line after
    another ``.json`` file is not a wrap, including ``/var/scan/out/<file>``
    after a full-width ``.json`` file, the same line after a full-width
    ``/out`` path, and ``/tmp/cli-parity-.../fixture/scan/out/<file>`` after a
    full-width ``.json`` file. A ``.json`` directory wrap whose next line is
    the rest of the fixture path still unwraps, including a hard wrap
    immediately before ``/fixture``. A 79-column ASCII ``.json`` name does not
    unwrap, and neither does an explicit break before ``/cli-parity-``: Rich
    keeps the next character and wraps that path at column 80.
    A space before another absolute path under that directory stays two paths,
    including ``/tmp/My Temp/scan/out/<file>``,
    ``/tmp/My Temp/fixture/scan/out/<file>``, and
    ``/opt/My Temp/fixture/scan/out/<file>`` when Rich wraps inside that
    directory. A directory name that ends with a space still unwraps when the
    next component is ``/tmp/<segment>/fixture``. A space inside a later
    directory of that same path, such as ``/nested/My Temp/fixture``, stays
    one path. A recorded directory split by a line that is not a Rich wrap,
    such as ``artifact=/tmp/old.json`` at 22 columns, an LF after ``A `` when
    Rich wraps after ``B ``, or an LF before the character Rich keeps in
    column 80, stays two lines. A CR after the final ``artifact=`` stays in
    the line ending.
    """

    text = _SCAN_STARTED_RE.sub(_SCAN_STARTED, text, count=1)
    marker = _ARTIFACT_MARKER
    start = text.rfind(marker)
    if start < 0 or not artifact_name:
        return text
    rewritten = _rewrite_scan_artifact_tail(
        text[start + len(marker) :],
        artifact_name,
        allow_dotted_directory_wrap=allow_dotted_directory_wrap,
        allow_replaced_boundary=allow_replaced_boundary,
        recorded_scan_directories=recorded_scan_directories,
    )
    if rewritten is None:
        return text
    return f"{text[:start]}artifact={rewritten}"


def _apply_replacements(text: str, replacements: list[list[str]]) -> tuple[str, bool, bool]:
    """Apply path replacements and report which absolute paths were rewritten.

    The root is still present when a wrap splits ``scan/out``, and replacing it
    leaves ``./``. A literal ``./`` with no such replacement is not that wrap.
    The absolute scan directory is still one string when the wrap falls on the
    slash after ``scan/out``. Replacing it leaves that slash beside ``scan/out``.
    A literal ``scan/out`` with no such replacement is not that wrap.
    """

    dotted = False
    scan_directory_replaced = False
    scan_directory = f"/{_SCAN_OUT}"
    for old, new in replacements:
        if new == "." and old.startswith("/") and old in text:
            dotted = True
        if (
            new == _SCAN_OUT
            and old.startswith("/")
            and old.endswith(scan_directory)
            and old in text
        ):
            scan_directory_replaced = True
        text = text.replace(old, new)
    return text, dotted, scan_directory_replaced


def normalize_result(result_root: Path) -> Path:
    """Rewrite recorded absolute paths to the relative strings in the README."""

    meta = _read_json(result_root / "meta.json")
    replacements = sorted(meta["replacements"], key=lambda item: len(item[0]), reverse=True)
    produced = meta.get("produced")
    artifact_name = ""
    if isinstance(produced, dict):
        name_obj = produced.get("artifact_name")
        if isinstance(name_obj, str):
            artifact_name = name_obj
    case_id = str(meta["case_id"])
    normalized = result_root / "normalized"
    if normalized.exists():
        for child in normalized.iterdir():
            child.unlink()
    normalized.mkdir(parents=True, exist_ok=True)
    for name in CASE_FILES[case_id]:
        source = result_root / name
        if not source.exists():
            continue
        text = _read_text_exact(source)
        # replay-trace stdout is the recorded --output string. Rewriting an
        # absolute artifact path there would hide a change to scriptable output.
        allow_dotted_directory_wrap = False
        scan_directory_replaced = False
        if name != "exit_code" and not (case_id == "replay-trace" and name == "stdout"):
            text, allow_dotted_directory_wrap, scan_directory_replaced = _apply_replacements(
                text, replacements
            )
        if case_id == "scan" and name == "stderr":
            text = _normalize_scan_stderr(
                text,
                artifact_name,
                allow_dotted_directory_wrap=allow_dotted_directory_wrap,
                allow_replaced_boundary=scan_directory_replaced,
                recorded_scan_directories=_recorded_scan_directories(replacements),
            )
        _write_text(normalized / name, text)
    return normalized


def run_helper(
    source_root: Path,
    fixture_root: Path,
    case_id: str,
    result_root: Path,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.update(_RUN_ENV)
    script = Path(__file__).resolve()
    return subprocess.run(
        [
            sys.executable,
            str(script),
            str(source_root),
            str(fixture_root),
            case_id,
            str(result_root),
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def assert_head_matches_golden(case_id: str, tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    fixture_root = repo / "fixtures" / "parity"
    result_root = tmp_path / "result"
    completed = run_helper(repo, fixture_root, case_id, result_root)
    if completed.returncode != 0:
        raise AssertionError(
            f"parity helper failed\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    meta = _read_json(result_root / "meta.json")
    module_file = Path(meta["module_file"]).resolve()
    if not module_file.is_relative_to(repo.resolve()):
        raise AssertionError(f"imported module is outside the source root: {module_file}")
    normalized = normalize_result(result_root)
    expected_dir = fixture_root / case_id / "expected"
    _assert_files_match(case_id, normalized, expected_dir)
    if case_id == "discover":
        log = _read_json(normalized / "request_log.json")
        unmatched = [item for item in log if item.get("unmatched")]
        if unmatched:
            raise AssertionError(f"discover request log has unmatched calls: {unmatched}")
        stdout = (normalized / "stdout").read_text(encoding="utf-8")
        if "GG=" not in stdout or "VRC@0x15 B524 discovery failed" in stdout:
            raise AssertionError("discover stdout is missing B524 group lines")


def _read_compare_text(path: Path) -> str:
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        return handle.read()


def unified_diff(name: str, expected: Path, actual: Path) -> str:
    """Return the released-versus-current diff for one compared file."""

    expected_lines = _read_compare_text(expected).splitlines(keepends=True)
    actual_lines = _read_compare_text(actual).splitlines(keepends=True)
    return "".join(
        difflib.unified_diff(
            expected_lines,
            actual_lines,
            fromfile=f"tag/{name}",
            tofile=f"head/{name}",
        )
    )


def _classify_outputs(
    case_id: str, actual_dir: Path, expected_dir: Path
) -> tuple[list[str], list[str]]:
    missing: list[str] = []
    unequal: list[str] = []
    for name in CASE_FILES[case_id]:
        actual = actual_dir / name
        expected = expected_dir / name
        if not actual.exists() or not expected.exists():
            missing.append(f"{name}: missing actual={actual.exists()} expected={expected.exists()}")
            continue
        status = _cmp_status(actual, expected)
        if status == 0:
            continue
        if status != 1:
            missing.append(f"{name}: cmp exit {status}")
            continue
        unequal.append(name)
    return missing, unequal


def _cmp_status(actual: Path, expected: Path) -> int:
    completed = subprocess.run(
        ["cmp", "-s", str(actual), str(expected)],
        check=False,
        capture_output=True,
        text=True,
    )
    return completed.returncode


def _unexpected_difference(
    unequal: list[str],
    recorded: tuple[str, ...],
    actual_dir: Path,
    expected_dir: Path,
) -> str:
    details = []
    for name in unequal:
        diff = unified_diff(name, expected_dir / name, actual_dir / name)
        details.append(f"{name} cmp exit 1\n{diff[:4000]}")
    observed = ", ".join(unequal) if unequal else "none"
    expected_names = ", ".join(recorded) if recorded else "none"
    body = "\n".join(details)
    return (
        "head output differs from the v0.6.2 golden\n"
        f"differing files: {observed}; recorded difference files: {expected_names}\n{body}"
    )


def _assert_recorded_difference(unequal: list[str], actual_dir: Path, expected_dir: Path) -> None:
    difference_dir = expected_dir.parent / "recorded-difference"
    for name in unequal:
        live = unified_diff(name, expected_dir / name, actual_dir / name)
        stored = _read_recorded_difference(difference_dir, name)
        if live != stored:
            raise AssertionError(
                f"{name} difference changed from the recorded difference\n{live[:4000]}"
            )


def _xfail_recorded_difference(unequal: list[str]) -> None:
    if not unequal:
        return
    import pytest

    pytest.xfail("current output differs from the v0.6.2 golden by the recorded difference")


def _assert_files_match(case_id: str, actual_dir: Path, expected_dir: Path) -> None:
    missing, unequal = _classify_outputs(case_id, actual_dir, expected_dir)
    if missing:
        raise AssertionError("head output differs from the v0.6.2 golden\n" + "\n".join(missing))
    recorded = RECORDED_DIFFERENCE_FILES.get(case_id, ())
    if tuple(unequal) != recorded:
        raise AssertionError(_unexpected_difference(unequal, recorded, actual_dir, expected_dir))
    _assert_recorded_difference(unequal, actual_dir, expected_dir)
    _xfail_recorded_difference(unequal)


def _read_recorded_difference(directory: Path, name: str) -> str:
    raw_path = directory / f"{name}.diff"
    if raw_path.is_file():
        return raw_path.read_text(encoding="utf-8")
    wrapped_path = directory / f"{name}.diff.json"
    if not wrapped_path.is_file():
        raise AssertionError(f"missing recorded difference for {name}")
    payload = json.loads(wrapped_path.read_text(encoding="utf-8"))
    lines = payload["diff_lines"]
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        raise AssertionError(f"recorded difference for {name} is not a list of lines")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 4:
        print(
            "usage: python tests/cli_parity_replay.py "
            "<source-root> <fixture-root> <case-id> <result-root>",
            file=sys.stderr,
        )
        return 2
    source_root = Path(args[0]).resolve()
    fixture_root = Path(args[1]).resolve()
    case_id = args[2]
    result_root = Path(args[3]).resolve()
    try:
        execute(source_root, fixture_root, case_id, result_root)
    except Exception:
        traceback.print_exc()
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
