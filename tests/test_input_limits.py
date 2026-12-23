from __future__ import annotations

import os
import random
import struct
from pathlib import Path

import pytest
from typer.testing import CliRunner

from helianthus_vrc_explorer.cli import app
from helianthus_vrc_explorer.input_limits import (
    MAX_EBUSD_CSV_BYTES,
    MAX_MYVAILLANT_MAP_BYTES,
    MAX_TRACE_REPLAY_BYTES,
    InputRejectedError,
    InputTooLargeError,
    iter_bounded_lines,
)
from helianthus_vrc_explorer.replay_trace import (
    TraceReplayError,
    UnsupportedTraceFormatError,
    replay_trace_to_artifact,
)
from helianthus_vrc_explorer.schema.ebusd_csv import EbusdCsvSchema
from helianthus_vrc_explorer.schema.myvaillant_map import MyvaillantRegisterMap
from tests.generated_input import (
    SEED,
    mutate,
    printing_input_on_failure,
    random_bytes,
)

_GOOD_TRACE = (
    "2026-04-06T10:00:00.000000Z INIT features=0x01\n"
    "2026-04-06T10:00:00.050000Z START initiator=0xF7\n"
    "2026-04-06T10:00:00.100000Z #1 SEND_PROTO src=0xF7 dst=0x15 "
    "primary=0xB5 secondary=0x24 payload=020002000100\n"
    "2026-04-06T10:00:00.150000Z #1 PARSED_PROTO len=6 hex=010201000100\n"
)


def _sparse(path: Path, size: int) -> Path:
    """Create a file of ``size`` bytes without writing that much data."""

    with path.open("wb") as handle:
        handle.seek(size - 1)
        handle.write(b"x")
    assert path.stat().st_size == size
    return path


def test_trace_over_limit_is_rejected_before_reading(tmp_path: Path) -> None:
    trace = _sparse(tmp_path / "big.trace", MAX_TRACE_REPLAY_BYTES + 1)
    with pytest.raises(InputTooLargeError, match="100 MB"):
        replay_trace_to_artifact(trace)


def test_ebusd_csv_over_limit_is_rejected(tmp_path: Path) -> None:
    csv_path = _sparse(tmp_path / "big.csv", MAX_EBUSD_CSV_BYTES + 1)
    with pytest.raises(InputTooLargeError, match="10 MB"):
        EbusdCsvSchema.from_path(csv_path)


def test_myvaillant_map_over_limit_is_rejected(tmp_path: Path) -> None:
    map_path = _sparse(tmp_path / "big.csv", MAX_MYVAILLANT_MAP_BYTES + 1)
    with pytest.raises(InputTooLargeError, match="50 MB"):
        MyvaillantRegisterMap.from_path(map_path)


def test_nul_byte_is_rejected_in_csv_loaders(tmp_path: Path) -> None:
    ebusd = tmp_path / "nul-ebusd.csv"
    ebusd.write_bytes(b"r,,x\x00y\n")
    with pytest.raises(InputRejectedError, match="NUL"):
        EbusdCsvSchema.from_path(ebusd)
    mapping = tmp_path / "nul-map.csv"
    mapping.write_bytes(b"group,instance,register,leaf\n0x03,0x01,0x0016,na\x00me\n")
    with pytest.raises(InputRejectedError, match="NUL"):
        MyvaillantRegisterMap.from_path(mapping)


def test_nul_byte_in_trace_is_unsupported_format(tmp_path: Path) -> None:
    trace = tmp_path / "nul.trace"
    trace.write_bytes(_GOOD_TRACE.encode() + b"2026-04-06T10:00:01Z #2 x\x00y\n")
    with pytest.raises(UnsupportedTraceFormatError, match="NUL"):
        replay_trace_to_artifact(trace)


@pytest.mark.parametrize(
    "content",
    [
        b"not-a-timestamp INIT features=0x01\n",
        b"2026-04-06T10:00:00Z INIT features=0x01\n\xff\xfe bad bytes\n",
        _GOOD_TRACE.encode() + b"2026-04-06T10:00:02Z #" + b"9" * 5000 + b" RETRY type=x\n",
        b"",
        b"0001-01-01T00:00:00+01:00 INIT features=0x01\n",
    ],
    ids=["bad-timestamp", "invalid-utf8", "oversized-number", "empty", "timestamp-overflow"],
)
def test_malformed_trace_raises_unsupported_format_error(tmp_path: Path, content: bytes) -> None:
    trace = tmp_path / "bad.trace"
    trace.write_bytes(content)
    with pytest.raises(UnsupportedTraceFormatError):
        replay_trace_to_artifact(trace)


def test_trace_at_exact_content_and_line_count_is_unchanged(tmp_path: Path) -> None:
    trace = tmp_path / "ok.trace"
    trace.write_text(_GOOD_TRACE, encoding="utf-8")
    artifact = replay_trace_to_artifact(trace)
    assert artifact["meta"]["replay_trace"]["lines"] == 4
    assert artifact["meta"]["replay_trace"]["exchanges"] == 1


def test_csv_loaders_still_parse_valid_files(tmp_path: Path) -> None:
    mapping = tmp_path / "map.csv"
    mapping.write_text("group,instance,register,leaf\n0x03,0x01,0x0016,name\n", encoding="utf-8")
    assert (
        MyvaillantRegisterMap.from_path(mapping).lookup(group=0x03, instance=0x01, register=0x0016)
        is not None
    )


def test_cli_replay_trace_oversize_exits_nonzero_with_one_line(tmp_path: Path) -> None:
    trace = _sparse(tmp_path / "big.trace", MAX_TRACE_REPLAY_BYTES + 1)
    result = CliRunner().invoke(app, ["replay-trace", str(trace), "--output-dir", str(tmp_path)])
    assert result.exit_code == 2
    assert result.exception is None or isinstance(result.exception, SystemExit)
    lines = [line for line in result.output.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "100 MB" in lines[0]


@pytest.mark.parametrize(
    "bad",
    [b"not-a-timestamp INIT x\n", b"2026-04-06T10:00:00Z INIT\n\xff\n"],
    ids=["bad-timestamp", "invalid-utf8"],
)
def test_cli_replay_trace_malformed_exits_without_traceback(tmp_path: Path, bad: bytes) -> None:
    trace = tmp_path / "bad.trace"
    trace.write_bytes(bad)
    result = CliRunner().invoke(app, ["replay-trace", str(trace), "--output-dir", str(tmp_path)])
    assert result.exit_code == 2
    assert isinstance(result.exception, SystemExit)
    assert "Unsupported trace format" in result.output


def test_line_stream_enforces_limit_on_bytes_actually_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "grown.trace"
    path.write_bytes(b"a" * 4096)  # one line, no newline

    class _Stat:
        st_size = 0

    monkeypatch.setattr("helianthus_vrc_explorer.input_limits.os.fstat", lambda fd: _Stat())
    with pytest.raises(InputTooLargeError):
        list(iter_bounded_lines(path, limit=1024, label="trace"))


@pytest.mark.skipif(not os.path.exists("/dev/zero"), reason="needs /dev/zero")
def test_line_stream_rejects_endless_device() -> None:
    with pytest.raises(InputTooLargeError):
        list(iter_bounded_lines(Path("/dev/zero"), limit=1024 * 1024, label="trace"))


_GENERATED_CASES = 2000


def _b524_exchange(rng: random.Random) -> list[tuple[bytes, bytes]]:
    """Return well-formed synthetic B524 request and response byte pairs."""

    group = rng.choice((0x00, 0x01, 0x02, 0x03, 0x09, 0x0C))
    instance = rng.randrange(3)
    register = rng.randrange(0x20).to_bytes(2, "little")
    selector = bytes((group, instance)) + register
    weekday = rng.randrange(7)
    match rng.randrange(8):
        case 0 | 1:
            read_opcode, description_opcode = rng.choice(((0x02, 0x01), (0x06, 0x07)))
            width = rng.choice((0, 1, 2, 3, 4, 6))
            value = rng.randbytes(width)
            reply = bytes((rng.randrange(4), group)) + register + value
            limits = bytes((group,)) + register + bytes(width) + rng.randbytes(width) * 2
            return [
                (bytes((read_opcode, 0x00)) + selector, reply),
                (bytes((description_opcode,)) + selector, limits),
            ]
        case 2:
            identifier = rng.randrange(0x14).to_bytes(2, "little")
            return [(b"\x00" + identifier, struct.pack("<f", float(rng.randrange(8))))]
        case 3:
            return [(bytes((0x03, rng.choice((0, 1, 3)), 0, 1, weekday)), rng.randbytes(7))]
        case 4:
            opcode = rng.choice((0x09, 0x0B))
            return [(bytes((opcode, rng.choice((0, 1, 3)), 0, 1, weekday)), rng.randbytes(8))]
        case 5:
            return [(b"\x08", rng.randbytes(8))]
        case 6:
            opcode = rng.choice((0x04, 0x0A, 0x0C))
            return [(bytes((opcode, 0, 0, 1, weekday)) + rng.randbytes(6), b"")]
        case _:
            return [(bytes((0x01, group, register[0])), rng.randbytes(4))]


def _generated_trace(rng: random.Random, *, mutate_protocol_bytes: bool) -> bytes:
    lines = ["INIT features=0x01"]
    pairs = [pair for _ in range(rng.randint(1, 4)) for pair in _b524_exchange(rng)]
    for seq, (request, reply) in enumerate(pairs, start=1):
        if mutate_protocol_bytes and rng.random() < 0.5:
            request = mutate(rng, request)
        if mutate_protocol_bytes and rng.random() < 0.5:
            reply = mutate(rng, reply)
        lines.append("OP Reading synthetic register")
        lines.append("START initiator=0xF7")
        lines.append(
            f"#{seq} SEND_PROTO src=0xF7 dst=0x15 primary=0xB5 secondary=0x24 "
            f"payload={request.hex()}"
        )
        outcome = rng.choice(
            (
                f"PARSED_PROTO len={len(reply)} hex={reply.hex()}",
                f"PARSED_PROTO len={len(reply)} hex={reply.hex()}",
                f"PARSED_PROTO len={len(reply)} hex={reply.hex()}...",
                "RECV_PROTO broadcast_or_no_response",
                "RETRY type=nack_or_crc attempt=1",
                "LOCAL_NACK_RETRY attempt=1",
                "RECOVERY cause=timeout phase=receive request_attempt=2 reconnects_used=1/3",
                "REQUEST_FAILED cause=timeout phase=response request_attempts=2 "
                "reconnect_attempts=1 unexpected_symbol=0xaa",
            )
        )
        lines.append(f"#{seq} {outcome}")
    return "".join(
        f"2026-04-06T10:00:{index % 60:02d}.000000Z {line}\n" for index, line in enumerate(lines)
    ).encode("ascii")


def test_trace_loader_generated_input_returns_artifact_or_trace_error(tmp_path: Path) -> None:
    rng = random.Random(SEED)
    trace = tmp_path / "generated.trace"
    outcomes: set[str] = set()
    for case in range(_GENERATED_CASES):
        match case % 4:
            case 0:
                content = random_bytes(rng, 200)
            case 1:
                content = _generated_trace(rng, mutate_protocol_bytes=False)
            case 2:
                content = _generated_trace(rng, mutate_protocol_bytes=True)
            case _:
                content = mutate(rng, _generated_trace(rng, mutate_protocol_bytes=False))
        trace.write_bytes(content)
        with printing_input_on_failure(case, content):
            try:
                artifact = replay_trace_to_artifact(trace)
            except TraceReplayError:
                outcomes.add("error")
            else:
                assert isinstance(artifact["operations"], dict)
                outcomes.add("value")
    assert outcomes == {"value", "error"}
