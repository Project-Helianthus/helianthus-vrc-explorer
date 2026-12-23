from __future__ import annotations

import contextlib
import random
import socket
import socketserver
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from queue import Queue

import pytest

from helianthus_vrc_explorer.scanner.register import read_register
from helianthus_vrc_explorer.transport.base import (
    TransportDisconnected,
    TransportError,
    TransportHostError,
    TransportNack,
    TransportProtocolFailure,
    TransportRecoveryExhausted,
    TransportTimeout,
)
from helianthus_vrc_explorer.transport.enhanced_tcp import (
    _ENH_REQ_INFO,
    _ENH_REQ_INIT,
    _ENH_REQ_SEND,
    _ENH_REQ_START,
    _ENH_RES_ERROR_EBUS,
    _ENH_RES_ERROR_HOST,
    _ENH_RES_FAILED,
    _ENH_RES_INFO,
    _ENH_RES_RECEIVED,
    _ENH_RES_RESETTED,
    _ENH_RES_STARTED,
    EnhancedTcpConfig,
    EnhancedTcpTransport,
    _crc,
    _crc_update,
    _encode_enh,
    _EnhancedCollision,
    _EnhancedCrcMismatch,
    _EnhancedNack,
    _EnhancedSessionError,
    _is_retry_safe_b524_read,
)
from helianthus_vrc_explorer.transport.instrumented import CountingTransport
from tests.generated_input import (
    SEED,
    mutate,
    printing_input_on_failure,
    random_bytes,
)


@pytest.mark.parametrize(
    "payload",
    [
        bytes.fromhex("08"),
        bytes.fromhex("0900000100"),
        bytes.fromhex("0b01000206"),
    ],
)
def test_event_family_exact_read_shapes_are_retry_safe(payload: bytes) -> None:
    assert _is_retry_safe_b524_read(payload) is True


@pytest.mark.parametrize(
    "payload",
    [
        bytes.fromhex("0800"),
        bytes.fromhex("09000001"),
        bytes.fromhex("0b0100020600"),
        bytes.fromhex("0a0000010000010203040506"),
        bytes.fromhex("0c01000100fdfefffdfefffd"),
    ],
)
def test_event_family_mutative_or_malformed_shapes_are_not_retry_safe(payload: bytes) -> None:
    assert _is_retry_safe_b524_read(payload) is False


def _read_exact(conn: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = conn.recv(size - len(chunks))
        if not chunk:
            raise AssertionError("unexpected EOF while waiting for ENH frame")
        chunks.extend(chunk)
    return bytes(chunks)


def _read_enh_frame(conn: socket.socket) -> tuple[int, int]:
    data = _read_exact(conn, 2)
    byte1, byte2 = data
    if byte1 & 0xC0 != 0xC0:
        raise AssertionError(f"invalid ENH frame start 0x{byte1:02X}")
    if byte2 & 0xC0 != 0x80:
        raise AssertionError(f"invalid ENH frame end 0x{byte2:02X}")
    command = (byte1 >> 2) & 0x0F
    payload = ((byte1 & 0x03) << 6) | (byte2 & 0x3F)
    return command, payload


def _write_enh_frame(conn: socket.socket, command: int, data: int) -> None:
    conn.sendall(_encode_enh(command, data))


def _write_bus_symbol(conn: socket.socket, symbol: int) -> None:
    _write_enh_frame(conn, _ENH_RES_RECEIVED, symbol)


def _wire_symbols(logical: bytes) -> bytes:
    wire = bytearray()
    for value in logical:
        if value == 0xA9:
            wire.extend((0xA9, 0x00))
        elif value == 0xAA:
            wire.extend((0xA9, 0x01))
        else:
            wire.append(value)
    return bytes(wire)


def _write_telegram_bytes(conn: socket.socket, logical: bytes) -> None:
    for symbol in _wire_symbols(logical):
        _write_bus_symbol(conn, symbol)


@contextmanager
def _run_ens_test_server(
    handler_fn: Callable[[socket.socket], None],
) -> Iterator[tuple[str, int]]:
    errors: Queue[BaseException] = Queue()

    class _Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:  # noqa: D401 - socketserver signature
            try:
                handler_fn(self.request)
            except BaseException as exc:  # pragma: no cover - surfaced after shutdown
                errors.put(exc)
                raise

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
    # VE9: Non-daemon threads so handler exceptions are visible.
    server.daemon_threads = False

    thread = threading.Thread(target=server.serve_forever, daemon=False)
    thread.start()
    try:
        host, port = server.server_address
        assert isinstance(host, str)
        assert isinstance(port, int)
        yield host, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        if not errors.empty():
            raise errors.get()


def test_ens_transport_send_proto_round_trips_identification_request() -> None:
    src = 0xF1
    dst = 0x15
    request = bytes((src, dst, 0x07, 0x04, 0x00, _crc(bytes((src, dst, 0x07, 0x04, 0x00)))))
    response = bytes.fromhex("b556524320373230662f3205071704")
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

        _write_bus_symbol(conn, 0x00)
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)

        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response


def test_ens_transport_send_wraps_b524_request() -> None:
    src = 0xF1
    dst = 0x15
    payload = bytes.fromhex("020002000F00")
    request_without_crc = bytes((src, dst, 0xB5, 0x24, len(payload))) + payload
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01, 0x02, 0x03))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

        _write_bus_symbol(conn, 0x00)
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)

        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send(dst, payload)

    assert result == response


@pytest.mark.parametrize(
    ("payload", "expected_crc"),
    [
        (bytes.fromhex("020006003300"), 0xA9),
        (bytes.fromhex("020006010e00"), 0xAA),
    ],
)
def test_ens_transport_escapes_b524_crc_as_raw_wire_symbols(
    payload: bytes,
    expected_crc: int,
) -> None:
    """ENH SEND carries raw eBUS symbols, including escaped telegram CRC."""
    src = 0xF7
    dst = 0x15
    request_without_crc = bytes((src, dst, 0xB5, 0x24, len(payload))) + payload
    request = request_without_crc + bytes((_crc(request_without_crc),))
    assert request[-1] == expected_crc
    response = b"\x01"
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        expected_wire = _wire_symbols(request[1:])
        for expected in expected_wire:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

        _write_bus_symbol(conn, 0x00)
        _write_telegram_bytes(conn, response_segment + bytes((response_crc,)))

        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        # End-of-message is one structural raw SYN, not escaped telegram data.
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send(dst, payload)

    assert result == response


def test_ens_transport_broadcast_does_not_expect_response() -> None:
    src = 0xF1
    dst = 0xFE
    request_without_crc = bytes((src, dst, 0x07, 0xFE, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0xFE, b"", expect_response=False)

    assert result == b""


def test_internal_enhanced_nack_maps_to_transport_nack() -> None:
    from helianthus_vrc_explorer.transport.enhanced_tcp import _EnhancedNack

    assert issubclass(_EnhancedNack, TransportNack)


def test_ve1_send_payload_containing_escape_byte() -> None:
    """VE1/VE20: ENH SEND expands 0xA9/0xAA payload bytes on the wire."""
    src = 0xF1
    dst = 0x15
    # Payload deliberately contains 0xA9 (eBUS escape) and 0xAA (eBUS SYN).
    payload = bytes((0xA9, 0x42, 0xAA))
    request_without_crc = bytes((src, dst, 0xB5, 0x24, len(payload))) + payload
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        for expected in _wire_symbols(request[1:]):
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

        _write_bus_symbol(conn, 0x00)  # ACK
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)

        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN (end)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send(dst, payload)

    assert result == response


def test_ve21_response_crc_with_escape_bytes() -> None:
    """VE21/VE25: Verify CRC verification works when response contains 0xA9.

    The _crc() function correctly applies escape expansion to logical bytes
    before CRC computation, matching what the bus target does.

    ENH RECEIVED carries raw wire symbols, so the client decodes A9 00/01 in
    response length, body, and CRC fields.
    """
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    # Response deliberately contains 0xA9 (eBUS escape) bytes.
    # 0xA9 triggers CRC escape expansion: logical 0xA9 -> wire [0xA9, 0x00].
    response = bytes((0x01, 0xA9, 0x42, 0xA9, 0x03))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

        _write_bus_symbol(conn, 0x00)  # ACK
        _write_telegram_bytes(conn, response_segment + bytes((response_crc,)))

        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN (end)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response


@pytest.mark.parametrize(
    ("wire", "logical"),
    [
        ((0xA9, 0x00), 0xA9),
        ((0xA9, 0x01), 0xAA),
    ],
)
def test_response_telegram_decoder_unescapes_raw_wire_pairs(
    monkeypatch: pytest.MonkeyPatch,
    wire: tuple[int, int],
    logical: int,
) -> None:
    transport = EnhancedTcpTransport(EnhancedTcpConfig())
    received = iter(wire)
    monkeypatch.setattr(transport, "_recv_bus_symbol", lambda **_kwargs: next(received))

    assert transport._recv_telegram_symbol(deadline=1.0) == logical


def test_response_telegram_decoder_rejects_malformed_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = EnhancedTcpTransport(EnhancedTcpConfig())
    received = iter((0xA9, 0x02))
    monkeypatch.setattr(transport, "_recv_bus_symbol", lambda **_kwargs: next(received))

    with pytest.raises(_EnhancedSessionError, match="invalid eBUS escape suffix 0x02"):
        transport._recv_telegram_symbol(deadline=1.0)


def test_response_telegram_decoder_rejects_truncated_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = EnhancedTcpTransport(EnhancedTcpConfig())
    received = iter((0xA9,))

    def _receive(**_kwargs: object) -> int:
        try:
            return next(received)
        except StopIteration as exc:
            raise TransportTimeout("truncated eBUS escape") from exc

    monkeypatch.setattr(transport, "_recv_bus_symbol", _receive)

    with pytest.raises(TransportTimeout, match="truncated eBUS escape"):
        transport._recv_telegram_symbol(deadline=1.0)


def test_response_telegram_decoder_treats_bare_syn_as_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = EnhancedTcpTransport(EnhancedTcpConfig())
    monkeypatch.setattr(transport, "_recv_bus_symbol", lambda **_kwargs: 0xAA)

    with pytest.raises(_EnhancedSessionError, match="unexpected SYN"):
        transport._recv_telegram_symbol(deadline=1.0)


_GENERATED_CASES = 3000


def _valid_enh_stream(rng: random.Random) -> bytes:
    stream = bytearray()
    for _ in range(rng.randint(1, 8)):
        if rng.random() < 0.25:
            stream.append(rng.randrange(0x80))
            continue
        command = rng.choice(
            (
                _ENH_RES_RESETTED,
                _ENH_RES_RECEIVED,
                _ENH_RES_STARTED,
                _ENH_RES_INFO,
                _ENH_RES_FAILED,
                _ENH_RES_ERROR_EBUS,
                _ENH_RES_ERROR_HOST,
            )
        )
        stream.extend(_encode_enh(command, rng.randrange(256)))
    return bytes(stream)


def test_enh_parser_generated_input_returns_messages_or_transport_error() -> None:
    rng = random.Random(SEED)
    outcomes: set[str] = set()
    for case in range(_GENERATED_CASES):
        match case % 3:
            case 0:
                stream = random_bytes(rng, 32)
            case 1:
                stream = _valid_enh_stream(rng)
            case _:
                stream = mutate(rng, _valid_enh_stream(rng))
        transport = EnhancedTcpTransport(EnhancedTcpConfig())
        with printing_input_on_failure(case, stream):
            for value in stream:
                try:
                    message = transport._parse_enh_byte(value)
                except TransportError:
                    outcomes.add("error")
                    break
                if message is None:
                    continue
                kind, command, data = message
                assert kind in {"data", "frame"}
                assert 0 <= command <= 0xFF
                assert 0 <= data <= 0xFF
                outcomes.add("value")
    assert outcomes == {"value", "error"}


def test_response_telegram_decoder_generated_input_returns_byte_or_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rng = random.Random(SEED)
    outcomes: set[str] = set()
    for case in range(_GENERATED_CASES):
        logical = random_bytes(rng, 24) + bytes(rng.choices((0xA9, 0xAA), k=2))
        match case % 3:
            case 0:
                wire = random_bytes(rng, 32)
            case 1:
                wire = _wire_symbols(logical)
            case _:
                wire = mutate(rng, _wire_symbols(logical))
        transport = EnhancedTcpTransport(EnhancedTcpConfig())
        symbols = iter(wire)

        def _receive(*, _symbols: Iterator[int] = symbols, **_kwargs: object) -> int:
            symbol = next(_symbols, None)
            if symbol is None:
                raise TransportTimeout("end of generated input")
            return symbol

        monkeypatch.setattr(transport, "_recv_bus_symbol", _receive)
        with printing_input_on_failure(case, wire):
            decoded = bytearray()
            # Every decoded byte consumes a symbol, so the last round must raise.
            for _ in range(len(wire) + 1):
                try:
                    decoded.append(transport._recv_telegram_symbol(deadline=1.0))
                except _EnhancedSessionError as exc:
                    assert exc.cause in {"malformed_escape", "response_ended_before_complete"}
                    outcomes.add("session_error")
                    break
                except TransportTimeout:
                    outcomes.add("timeout")
                    break
                outcomes.add("value")
            else:
                pytest.fail("decoder returned more bytes than it received symbols")
            if case % 3 == 1:
                assert bytes(decoded) == logical
    assert outcomes == {"value", "session_error", "timeout"}


def test_ve25_crc_escape_expansion_is_correct() -> None:
    """VE25: Verify _crc() correctly handles escape expansion for CRC computation.

    Per eBUS spec, CRC is computed on the wire-expanded form.  Logical 0xA9
    expands to [0xA9, 0x00] and logical 0xAA expands to [0xA9, 0x01].
    """
    # CRC of a single 0xA9 byte = CRC of wire sequence [0xA9, 0x00]
    expected = _crc_update(_crc_update(0, 0xA9), 0x00)
    assert _crc(bytes((0xA9,))) == expected

    # CRC of a single 0xAA byte = CRC of wire sequence [0xA9, 0x01]
    expected_aa = _crc_update(_crc_update(0, 0xA9), 0x01)
    assert _crc(bytes((0xAA,))) == expected_aa

    # Normal bytes pass through unchanged
    expected_42 = _crc_update(0, 0x42)
    assert _crc(bytes((0x42,))) == expected_42

    # Mixed: [0x42, 0xA9, 0x01] -> CRC([0x42, 0xA9, 0x00, 0x01])
    crc = 0
    crc = _crc_update(crc, 0x42)
    crc = _crc_update(crc, 0xA9)
    crc = _crc_update(crc, 0x00)  # escape expansion of 0xA9
    crc = _crc_update(crc, 0x01)
    assert _crc(bytes((0x42, 0xA9, 0x01))) == crc


def test_ve22_concurrent_session_entry() -> None:
    """VE22: _session_depth must be thread-safe under concurrent session() calls."""
    import time as _time

    results: list[bool] = []

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        # Keep connection alive for all threads
        _time.sleep(1.0)

    def _session_user(transport: EnhancedTcpTransport) -> None:
        try:
            with transport.session():
                _time.sleep(0.1)
            results.append(True)
        except Exception:
            results.append(False)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=2.0))
        threads = [threading.Thread(target=_session_user, args=(transport,)) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

    # At least some threads should succeed
    assert any(results), f"All threads failed: {results}"


def test_ve17_session_depth_never_negative() -> None:
    """VE17: session depth must never go negative even with spurious close calls."""
    transport = EnhancedTcpTransport(EnhancedTcpConfig(host="127.0.0.1", port=1, timeout_s=0.1))
    # Depth starts at 0, multiple closes must not drive it negative
    transport._session_depth = 0
    transport.close()
    assert transport._session_depth >= 0
    transport.close()
    assert transport._session_depth >= 0


def test_ve15_malformed_enh_byte_no_immediate_close() -> None:
    """VE15: A single malformed ENH byte should not close the transport."""

    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01, 0x02))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

        # Inject a single malformed byte (0x85 has bit pattern 10xxxxxx — invalid start)
        conn.sendall(bytes((0x85,)))

        # Then send valid response
        _write_bus_symbol(conn, 0x00)  # ACK
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)

        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response


def test_ve2_host_error_not_retried() -> None:
    """VE2: TransportHostError should propagate without retry."""
    import pytest

    from helianthus_vrc_explorer.transport.base import TransportHostError

    call_count = 0

    def _handler(conn: socket.socket) -> None:
        nonlocal call_count
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, 0xF7)
        # Respond with host error
        _write_enh_frame(conn, _ENH_RES_ERROR_HOST, 0x01)
        call_count += 1

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=1.0, collision_max_retries=3)
        )
        with pytest.raises(TransportHostError):
            transport.send_proto(0x15, 0x07, 0x04, b"")

    # Should have been called exactly once — no retry
    assert call_count == 1


def test_ve6_src_escape_rejected() -> None:
    """VE6: src=0xA9 (ESCAPE) must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="reserved address"):
        EnhancedTcpTransport(EnhancedTcpConfig(src=0xA9))


def test_ve6_src_syn_rejected() -> None:
    """VE6: src=0xAA (SYN) must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="reserved address"):
        EnhancedTcpTransport(EnhancedTcpConfig(src=0xAA))


def test_ve6_src_zero_rejected() -> None:
    """VE6: src=0x00 must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="reserved address"):
        EnhancedTcpTransport(EnhancedTcpConfig(src=0x00))


def test_ve6_src_0xff_rejected() -> None:
    """VE6: src=0xFF must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="reserved address"):
        EnhancedTcpTransport(EnhancedTcpConfig(src=0xFF))


def test_ve7_dst_escape_rejected() -> None:
    """VE7: dst=0xA9 (ESCAPE) must be rejected."""
    import pytest

    transport = EnhancedTcpTransport(EnhancedTcpConfig())
    with pytest.raises(ValueError, match="reserved address"):
        transport.send_proto(0xA9, 0x07, 0x04, b"")


def test_ve7_dst_syn_rejected() -> None:
    """VE7: dst=0xAA (SYN) must be rejected."""
    import pytest

    transport = EnhancedTcpTransport(EnhancedTcpConfig())
    with pytest.raises(ValueError, match="reserved address"):
        transport.send_proto(0xAA, 0x07, 0x04, b"")


def test_ve19r2_negative_timeout_rejected() -> None:
    """VE19-R2: timeout_s <= 0 must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="timeout_s"):
        EnhancedTcpTransport(EnhancedTcpConfig(timeout_s=-1.0))


def test_ve19r2_zero_timeout_rejected() -> None:
    """VE19-R2: timeout_s=0 must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="timeout_s"):
        EnhancedTcpTransport(EnhancedTcpConfig(timeout_s=0.0))


def test_ve19r2_nan_timeout_rejected() -> None:
    """VE19-R2: timeout_s=NaN must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="timeout_s"):
        EnhancedTcpTransport(EnhancedTcpConfig(timeout_s=float("nan")))


def test_ve19r2_port_zero_rejected() -> None:
    """VE19-R2: port=0 must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="port"):
        EnhancedTcpTransport(EnhancedTcpConfig(port=0))


def test_ve19r2_port_too_large_rejected() -> None:
    """VE19-R2: port=99999 must be rejected."""
    import pytest

    with pytest.raises(ValueError, match="port"):
        EnhancedTcpTransport(EnhancedTcpConfig(port=99999))


def test_ve4_nack_retry_without_rearbitration() -> None:
    """VE4: After NACK, retry telegram without re-arbitrating."""
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    start_count = 0

    def _handler(conn: socket.socket) -> None:
        nonlocal start_count
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        # First (and only) arbitration
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        start_count += 1

        # First telegram send — will be NACKed
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0xFF)  # NACK

        # Local retry — same telegram, NO re-arbitration
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)  # ACK this time

        # Response
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src, nack_max_retries=1)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response
    assert start_count == 1  # Only ONE arbitration


def test_ve23_timeout_retries_accumulate_across_reconnect() -> None:
    """VE23: timeout_retries must not reset after reconnect."""
    import time as _time

    import pytest

    connect_count = 0

    def _handler(conn: socket.socket) -> None:
        nonlocal connect_count
        connect_count += 1
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        # Never respond to START — causes timeout
        _time.sleep(5.0)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=0.3,
                src=0xF1,
                timeout_max_retries=1,
                reconnect_max_retries=1,
                reconnect_delay_s=0.1,
            )
        )
        with pytest.raises((TransportTimeout, TransportError)):
            transport.send_proto(0x15, 0x07, 0x04, b"")

    # With timeout_max_retries=1, reconnect_max_retries=1:
    # Without VE23 fix (timeout reset): would loop indefinitely
    # With VE23 fix: bounded number of connections
    assert connect_count <= 3  # Bounded, not infinite


def test_ve8_cli_default_src() -> None:
    """VE8: CLI default src must match EnhancedTcpConfig default (0xF7)."""
    config = EnhancedTcpConfig()
    assert config.src == 0xF7


# ---------------------------------------------------------------------------
# Adversarial tests added by angry-tester audit
# ---------------------------------------------------------------------------


def test_adv_all_escape_syn_payload() -> None:
    """ADV: Payload where every byte is 0xA9 (ESCAPE) or 0xAA (SYN)."""
    src = 0xF1
    dst = 0x15
    payload = bytes((0xA9, 0xAA, 0xA9, 0xAA))
    request_without_crc = bytes((src, dst, 0xB5, 0x24, len(payload))) + payload
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in _wire_symbols(request[1:]):
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send(dst, payload)
    assert result == response


def test_adv_crc_value_is_escape_byte() -> None:
    """ADV: Response CRC value itself is 0xA9 (ESCAPE)."""
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x32,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)
    assert response_crc == 0xA9

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)
        _write_telegram_bytes(conn, response_segment + bytes((response_crc,)))
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")
    assert result == response


def test_adv_crc_value_is_syn_byte_succeeds() -> None:
    """ADV: Wire-escaped logical response CRC 0xAA must succeed."""
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x31,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)
    assert response_crc == 0xAA  # This CRC is the SYN byte value

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)  # ACK
        _write_telegram_bytes(conn, response_segment + bytes((response_crc,)))

        # Transport should send ACK + SYN (success, not timeout)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response


def test_adv_response_data_containing_0xaa() -> None:
    """ADV: Wire-escaped logical response byte 0xAA is decoded as data."""
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    # Response contains 0xAA as a data byte
    response = bytes((0xAA, 0x42, 0xA9))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)  # ACK
        _write_telegram_bytes(conn, response_segment + bytes((response_crc,)))
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response


def test_adv_four_threads_hammering_send_proto() -> None:
    """ADV: 4 threads call send_proto() simultaneously."""
    import time as _time

    src = 0xF1
    completed: list[bool] = []
    errors: list[str] = []

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        for _ in range(4):
            try:
                cmd, data = _read_enh_frame(conn)
                if cmd != _ENH_REQ_START:
                    break
                _write_enh_frame(conn, _ENH_RES_STARTED, data)
                while True:
                    cmd2, data2 = _read_enh_frame(conn)
                    if cmd2 != _ENH_REQ_SEND:
                        break
                    _write_bus_symbol(conn, data2)
                    if data2 == 0xAA:
                        break
            except Exception:
                break
        _time.sleep(0.5)

    def _send_one(transport: EnhancedTcpTransport, idx: int) -> None:
        try:
            transport.send_proto(0xFE, 0x07, 0xFE, b"", expect_response=False)
            completed.append(True)
        except Exception as exc:
            errors.append(f"thread-{idx}: {type(exc).__name__}: {exc}")
            completed.append(False)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        threads = [threading.Thread(target=_send_one, args=(transport, i)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
    assert len(completed) == 4
    assert any(completed), f"No thread succeeded: {errors}"


def test_adv_reconnect_storm_disconnect_every_2nd() -> None:
    """ADV: Server disconnects after every 2nd message."""
    import pytest

    connect_count = 0

    def _handler(conn: socket.socket) -> None:
        nonlocal connect_count
        connect_count += 1
        try:
            _read_enh_frame(conn)
            _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
            _read_enh_frame(conn)
        except Exception:
            pass
        conn.close()

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=0.3,
                src=0xF1,
                timeout_max_retries=0,
                reconnect_max_retries=2,
                reconnect_delay_s=0.05,
            )
        )
        with pytest.raises((TransportError, TransportTimeout)):
            transport.send_proto(0x15, 0x07, 0x04, b"")
    assert connect_count <= 4


def test_adv_stream_of_0xff_to_enh_parser() -> None:
    """ADV: Stream of 0xFF bytes fed to the ENH parser."""
    import pytest

    def _handler(conn: socket.socket) -> None:
        with contextlib.suppress(Exception):
            conn.sendall(bytes([0xFF] * 200))
        import time as _time

        _time.sleep(1.0)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=0.5,
                src=0xF1,
                timeout_max_retries=0,
                reconnect_max_retries=0,
            )
        )
        with pytest.raises((TransportError, TransportTimeout)):
            transport.send_proto(0x15, 0x07, 0x04, b"")


def test_adv_send_symbol_escape_byte_explicit() -> None:
    """ADV: Telegram payload 0xA9 emits raw A9 00 with both echoes checked."""
    src = 0xF1
    dst = 0x15
    payload = bytes((0xA9,))
    request_without_crc = bytes((src, dst, 0xB5, 0x24, len(payload))) + payload
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x42,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)
    symbols_sent: list[int] = []

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in _wire_symbols(request[1:]):
            cmd, data = _read_enh_frame(conn)
            assert cmd == _ENH_REQ_SEND
            assert data == expected
            symbols_sent.append(data)
            _write_bus_symbol(conn, data)
        _write_bus_symbol(conn, 0x00)
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=0.5, src=src)
        )
        result = transport.send(dst, payload)
    assert result == response
    assert bytes((0xA9, 0x00)) in bytes(symbols_sent)


def test_ve_new_07_started_mismatch_aborts_early() -> None:
    """VE-NEW-07 / EG14/EG39: Abort after 3 STARTED with wrong address."""
    import pytest

    src = 0xF7
    wrong_addr = 0x10

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        # Reply with wrong address 3 times
        for _ in range(3):
            _write_enh_frame(conn, _ENH_RES_STARTED, wrong_addr)

        import time as _time

        _time.sleep(1.0)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=5.0,
                src=src,
                collision_max_retries=0,
            )
        )
        with pytest.raises(TransportError, match="mismatch"):
            transport.send_proto(0x15, 0x07, 0x04, b"")


def test_send_symbol_with_echo_suppresses_post_grant_syn() -> None:
    """XR-SYN-GUARD: Idle SYN bytes between STARTED and first echo are suppressed.

    Same bug family as adaptermux AM-NEW-42, ebusgo postGrantPreEcho,
    proxy requestBytesSeen==0 guard.

    Race: adapter emits RECEIVED(0xAA) idle SYN between STARTED and
    our first SEND. Without suppression, _recv_bus_symbol returns
    0xAA as the echo, which mismatches the real DST byte and raises
    _EnhancedCollision. With suppression, the SYN is silently
    consumed and the real echo is returned.
    """
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        # Emit 2 idle SYN RECEIVED frames before the client sends its first byte.
        _write_bus_symbol(conn, 0xAA)
        _write_bus_symbol(conn, 0xAA)

        # Client sends first telegram byte (dst). Should get real echo,
        # not the suppressed SYN.
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

        _write_bus_symbol(conn, 0x00)  # ACK
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=2.0,
                src=src,
                collision_max_retries=0,
            )
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response


def test_post_grant_syn_guard_clears_on_first_non_syn() -> None:
    """XR-SYN-GUARD: Escaped response 0xAA remains data after first echo."""
    src = 0xF1
    dst = 0x15
    response = bytes((0xAA, 0x42))
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)  # ACK
        _write_telegram_bytes(conn, response_segment + bytes((response_crc,)))
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response


def test_xr_enh_parser_reset_after_read_timeout() -> None:
    """XR_ENH_ParserReset_AfterReadTimeout: Partial frame timeout no contamination."""
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    call_count = 0

    def _handler(conn: socket.socket) -> None:
        nonlocal call_count
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        # First attempt: respond to START, send telegram echoes, ACK,
        # but only send partial response length byte with no data.
        # The client will timeout waiting for the remaining data bytes.
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)  # ACK
        _write_bus_symbol(conn, 0x05)  # length=5 but we send 0 data bytes -> timeout
        call_count += 1
        # Don't send more data.  The client times out (0.3s), resets the
        # parser, and retries with a new START on the same TCP session.
        # We just fall through to read the retry START immediately.

        # Second attempt (after timeout retry on the same session): full success.
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)  # ACK
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN
        _write_bus_symbol(conn, 0xAA)
        call_count += 1

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=0.3,
                src=src,
                timeout_max_retries=1,
            )
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response
    assert call_count == 2


def test_xr_disconnect_reconnect_resets_retry_budget() -> None:
    """Item 5: Retry budgets must reset after successful reconnect on disconnect."""
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    connect_count = 0

    def _handler(conn: socket.socket) -> None:
        nonlocal connect_count
        connect_count += 1
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        if connect_count == 1:
            # First connection: respond to START then disconnect (EOF).
            assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
            _write_enh_frame(conn, _ENH_RES_STARTED, src)
            conn.close()
            return

        if connect_count == 2:
            # Second connection (after reconnect): timeout once so
            # timeout_retries goes to 1. If budget was NOT reset, the
            # next timeout would exhaust it (timeout_max_retries=1).
            assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
            _write_enh_frame(conn, _ENH_RES_STARTED, src)
            for expected in request[1:]:
                assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
                _write_bus_symbol(conn, expected)
            _write_bus_symbol(conn, 0x00)  # ACK
            # Send partial response to trigger timeout (length=5, no data)
            _write_bus_symbol(conn, 0x05)
            # Don't send more data -- client times out, resets parser,
            # retries with START on the same connection.

            # After timeout retry (timeout_retries should be 1 now),
            # succeed on the retry.
            assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
            _write_enh_frame(conn, _ENH_RES_STARTED, src)
            for expected in request[1:]:
                assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
                _write_bus_symbol(conn, expected)
            _write_bus_symbol(conn, 0x00)  # ACK
            for value in response_segment:
                _write_bus_symbol(conn, value)
            _write_bus_symbol(conn, response_crc)
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
            _write_bus_symbol(conn, 0x00)
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN
            _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=0.3,
                src=src,
                timeout_max_retries=1,
                reconnect_max_retries=1,
                reconnect_delay_s=0.05,
            )
        )
        # Without the budget reset fix, the timeout on connection 2 would
        # be the 2nd timeout overall, exhausting timeout_max_retries=1
        # and then exhausting reconnect_max_retries=1 -> failure.
        # With the fix, disconnect-reconnect resets timeout_retries to 0,
        # so the single timeout on connection 2 is fine.
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response
    assert connect_count == 2


# ---------------------------------------------------------------------------
# XR1-XR4: ENS/ENH alignment tests
# ---------------------------------------------------------------------------


def test_xr1_info_serialized_with_send_proto() -> None:
    """XR1: request_info must be serialized under lock with send_proto.

    Both threads must complete with deterministic results — no parser
    corruption, no response theft, no silent partial success.
    """
    import time as _time

    src = 0xF1
    info_result: list[bytes | None] = [None]
    send_result: list[bytes | None] = [None]
    info_error: list[Exception | None] = [None]
    send_error: list[Exception | None] = [None]

    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        # Serve two requests sequentially (lock ensures ordering).
        for _ in range(2):
            try:
                cmd, data = _read_enh_frame(conn)
            except Exception:
                return

            if cmd == _ENH_REQ_INFO:
                # INFO: length=1, payload=0x42
                _write_enh_frame(conn, _ENH_RES_INFO, 0x01)  # len=1
                _write_enh_frame(conn, _ENH_RES_INFO, 0x42)  # data
            elif cmd == _ENH_REQ_START:
                _write_enh_frame(conn, _ENH_RES_STARTED, data)
                for expected in request[1:]:
                    assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
                    _write_bus_symbol(conn, expected)
                _write_bus_symbol(conn, 0x00)
                for value in response_segment:
                    _write_bus_symbol(conn, value)
                _write_bus_symbol(conn, response_crc)
                assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
                _write_bus_symbol(conn, 0x00)
                assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
                _write_bus_symbol(conn, 0xAA)

    def _do_info(transport: EnhancedTcpTransport) -> None:
        try:
            info_result[0] = transport.request_info(0x00)
        except Exception as exc:
            info_error[0] = exc

    def _do_send(transport: EnhancedTcpTransport) -> None:
        try:
            send_result[0] = transport.send_proto(dst, 0x07, 0x04, b"")
        except Exception as exc:
            send_error[0] = exc

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=3.0, src=src)
        )
        t1 = threading.Thread(target=_do_info, args=(transport,))
        t2 = threading.Thread(target=_do_send, args=(transport,))
        t1.start()
        _time.sleep(0.05)
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

    # Both must succeed — lock serializes access.
    assert info_error[0] is None, f"INFO failed: {info_error[0]}"
    assert send_error[0] is None, f"send failed: {send_error[0]}"
    assert info_result[0] == b"\x42", f"INFO result: {info_result[0]}"
    assert send_result[0] == response, f"send result: {send_result[0]}"


def test_xr2_info_stale_response_drained() -> None:
    """XR2: Stale INFO in kernel TCP buffer must be drained, not accepted.

    The server sends a stale INFO frame immediately after RESETTED (same
    TCP stream, before the client sends its INFO request).  request_info()
    calls _reset_parser() which drains the kernel TCP buffer non-blockingly,
    discarding the stale frame.  Only the fresh response is returned.
    """

    import time as _time

    stale_sent = threading.Event()

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        # Send RESETTED + stale INFO in one burst — both land in kernel
        # buffer before the client calls request_info().
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        _write_enh_frame(conn, _ENH_RES_INFO, 0xBB)  # stale
        stale_sent.set()

        # Wait for the actual INFO request
        cmd, data = _read_enh_frame(conn)
        assert cmd == _ENH_REQ_INFO
        assert data == 0x00
        # Send fresh response: length=1, payload=0x42
        _write_enh_frame(conn, _ENH_RES_INFO, 0x01)  # len
        _write_enh_frame(conn, _ENH_RES_INFO, 0x42)  # data

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=2.0))
        with transport.session():
            assert stale_sent.wait(2.0), "server did not send stale INFO"
            # Give loopback delivery a deterministic chance to put the stale
            # INFO in the client kernel buffer before request_info() drains it.
            _time.sleep(0.05)
            # _reset_parser() in request_info drains stale 0xBB from
            # kernel buffer before sending the new INFO request.
            result = transport.request_info(0x00)

    # Must get fresh payload b"\x42", not stale 0xBB.
    assert result == b"\x42"


def test_xr2_info_error_host() -> None:
    """XR2 negative: ERROR_HOST during INFO raises TransportHostError."""
    import pytest

    from helianthus_vrc_explorer.transport.base import TransportHostError

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_INFO, 0x00)
        _write_enh_frame(conn, _ENH_RES_ERROR_HOST, 0x01)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=2.0))
        with transport.session(), pytest.raises(TransportHostError, match="host error"):
            transport.request_info(0x00)


def test_xr2_info_error_ebus() -> None:
    """XR2 negative: ERROR_EBUS during INFO raises TransportError."""
    import pytest

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_INFO, 0x00)
        _write_enh_frame(conn, _ENH_RES_ERROR_EBUS, 0x02)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=2.0))
        with transport.session(), pytest.raises(TransportError, match="eBUS error"):
            transport.request_info(0x00)


def test_xr2_info_resetted_during_exchange() -> None:
    """XR2 negative: RESETTED during INFO exchange raises TransportTimeout."""
    import pytest

    def _handler(conn: socket.socket) -> None:
        try:
            cmd, data = _read_enh_frame(conn)
        except (AssertionError, OSError):
            return
        if cmd == _ENH_REQ_INIT:
            _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
            try:
                cmd2, _ = _read_enh_frame(conn)
            except (AssertionError, OSError):
                return
            if cmd2 == _ENH_REQ_INFO:
                # RESETTED instead of INFO response
                _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        # Client closes this connection and reconnects (new handler).

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=2.0))
        with transport.session(), pytest.raises(TransportTimeout, match="reset"):
            transport.request_info(0x00)


def test_xr2_info_unknown_command_explicit_error() -> None:
    """XR2 negative: Unknown ENH command during INFO raises TransportError."""
    import pytest

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_INFO, 0x00)
        _write_enh_frame(conn, 0x0D, 0x00)
        import time as _time

        _time.sleep(1.0)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=2.0))
        with transport.session(), pytest.raises(TransportError, match="unexpected ENH"):
            transport.request_info(0x00)


def test_xr2_info_ignores_unsolicited_received() -> None:
    """XR2: unsolicited RECEIVED during INFO wait is busy-bus background traffic.

    The adapter may surface _ENH_RES_RECEIVED while other masters are active.
    request_info() must ignore that frame and continue waiting for the INFO
    payload instead of failing the request.
    """

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_INFO, 0x00)
        _write_enh_frame(conn, _ENH_RES_RECEIVED, 0xAA)
        _write_enh_frame(conn, _ENH_RES_INFO, 0x01)
        _write_enh_frame(conn, _ENH_RES_INFO, 0x42)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=2.0))
        with transport.session():
            result = transport.request_info(0x00)

    assert result == b"\x42"


def test_xr2_info_truncated_payload_timeout() -> None:
    """XR2 negative: INFO with length=3 but only 1 data frame times out."""
    import pytest

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_INFO, 0x00)
        _write_enh_frame(conn, _ENH_RES_INFO, 0x03)  # length=3
        _write_enh_frame(conn, _ENH_RES_INFO, 0x42)  # only 1 of 3
        import time as _time

        _time.sleep(2.0)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=0.5))
        with transport.session(), pytest.raises(TransportTimeout):
            transport.request_info(0x00)


def test_xr3_enh_unknown_command_explicit_error() -> None:
    """XR3: Unknown ENH command in _recv_bus_symbol must produce TransportError.

    After arbitration succeeds, the server sends an unknown ENH command
    (0x0D) instead of a valid bus symbol.  This must raise TransportError,
    not silently continue.
    """
    import pytest

    src = 0xF1
    dst = 0x15

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        # Echo first telegram byte normally
        cmd, data = _read_enh_frame(conn)
        assert cmd == _ENH_REQ_SEND
        _write_bus_symbol(conn, data)

        # Now send an unknown ENH command 0x0D (not in valid set)
        _write_enh_frame(conn, 0x0D, 0x00)

        import time as _time

        _time.sleep(1.0)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=2.0,
                src=src,
                # Disable retries to observe the raw error
                timeout_max_retries=0,
                collision_max_retries=0,
                reconnect_max_retries=0,
            )
        )
        with pytest.raises(TransportError, match="Unknown ENH response command"):
            transport.send_proto(dst, 0x07, 0x04, b"")


def test_xr4_init_resetted_plus_malformed_tail() -> None:
    """XR4: RESETTED + malformed tail in same TCP chunk must not fail INIT.

    The server sends RESETTED followed by a single malformed byte (0x85)
    in the same sendall().  VE15 tolerates 1-2 malformed bytes (below the
    3-consecutive threshold), and _reset_parser() after RESETTED clears
    the malformed counter and drains the TCP buffer.
    """
    src = 0xF1

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        # Send RESETTED + 1 malformed byte in one chunk.
        resetted_frame = _encode_enh(_ENH_RES_RESETTED, 0x01)
        malformed_tail = bytes((0x85,))
        conn.sendall(resetted_frame + malformed_tail)

        # The transport should have survived INIT.  Verify it can
        # process a subsequent INFO request normally.
        cmd, data = _read_enh_frame(conn)
        assert cmd == _ENH_REQ_INFO
        # INFO: length=1, payload=0x42
        _write_enh_frame(conn, _ENH_RES_INFO, 0x01)
        _write_enh_frame(conn, _ENH_RES_INFO, 0x42)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        with transport.session():
            result = transport.request_info(0x00)

    assert result == b"\x42"


def test_xr4_init_resetted_plus_heavy_malformed_tail() -> None:
    """XR4 defense-in-depth: 3 malformed bytes after RESETTED in same chunk.

    When 3 consecutive malformed bytes appear in the same recv chunk as
    RESETTED, _parse_enh_byte raises TransportError (with close()) before
    _read_message returns the RESETTED frame.  This is expected behavior:
    the malformed threshold fires cleanly, and _open_session's except
    block handles the re-raise.
    """
    import pytest

    src = 0xF1

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        resetted_frame = _encode_enh(_ENH_RES_RESETTED, 0x01)
        malformed_tail = bytes((0x85, 0x85, 0x85))
        conn.sendall(resetted_frame + malformed_tail)

        import time as _time

        _time.sleep(1.0)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        # 3 consecutive malformed bytes after RESETTED in the same recv
        # chunk causes _parse_enh_byte to raise TransportError before
        # RESETTED is returned.  Clean error, not a hang or crash.
        with pytest.raises(TransportError, match="Malformed ENH start"), transport.session():
            pass


# ---------------------------------------------------------------------------
# XR_ Shared ENS/ENH Conformance Tests (alignment with proxy, adaptermux, ebusgo)
# ---------------------------------------------------------------------------
#
# XR Coverage Manifest — VRC Explorer
#
# VRC Explorer only implements the ENH transport (enhanced_tcp.py).
# It does NOT implement ENS or ebusd-tcp transports.  Therefore:
#
#   IMPLEMENTED (ENH-only, no ENS counterpart needed):
#     XR_INIT_TimeoutFailOpen_Bounded  → test_xr_init_timeout_fail_closed_bounded
#       (VRC DEVIATION: fail-closed, not fail-open — documented)
#     XR_ENH_UnknownCommand_ExplicitError → test_xr3_enh_unknown_command_explicit_error
#     XR_ENH_0xAA_DataNotSYN             → test_xr_enh_0xaa_data_not_syn
#     XR_START_WriteAll_NoDoubleSend
#       → test_xr_start_request_start_write_all_no_double_send
#     XR_ENH_ParserReset_AfterReadTimeout → test_xr_enh_parser_reset_after_read_timeout
#     XR_INFO_FrameLength_AndSerialAccess → test_xr1_info_serialized_with_send_proto
#       + test_xr2_info_stale_response_drained
#       + test_xr2_info_error_host/ebus/resetted/unknown/truncated
#     XR_INFO_RESETTED_CachePolicy_Explicit → covered by XR2 stale drain + RESETTED preservation
#
#   NOT APPLICABLE (VRC has no ENS transport):
#     XR_START_Cancel_ReleasesOwnership — VRC is synchronous, no cancel path
#     Any ENS-specific tests — no ENS codec in VRC Explorer
#


def test_xr_init_timeout_fail_closed_bounded() -> None:
    """XR_INIT_TimeoutFailOpen_Bounded — VRC DEVIATION: fail-closed.

    The canonical XR invariant is fail-open (degraded state with
    init_confirmed=false).  VRC Explorer deviates: it cannot operate
    without confirmed INIT because the scanner requires accurate
    adapter feature flags for escape/protocol selection.  INIT timeout
    raises TransportTimeout, which _open_session propagates to the
    caller.  The session is bounded (timeout_s) and deterministic.
    """
    import pytest

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        # Never respond — let client timeout
        import time as _time

        _time.sleep(2.0)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(EnhancedTcpConfig(host=host, port=port, timeout_s=0.3))
        with pytest.raises(TransportTimeout), transport.session():
            pass  # session() calls _open_session → _init_transport


def test_xr_enh_0xaa_data_not_syn() -> None:
    """XR_ENH_0xAA_DataNotSYN: Escaped logical 0xAA remains response data."""
    src = 0xF1
    dst = 0x15
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    # Response with 0xAA as a data byte
    response = bytes((0xAA, 0x42))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)  # ACK
        _write_telegram_bytes(conn, response_segment + bytes((response_crc,)))
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)  # ACK
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)  # SYN
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response


def test_xr_start_request_start_write_all_no_double_send() -> None:
    """XR_START_RequestStart_WriteAll_NoDoubleSend: Exactly one START, full write, no duplicate.

    Drive the transaction to a deterministic terminal state (complete
    send+response) and verify exactly one START frame was sent.
    """
    src = 0xF1
    dst = 0x15
    start_frames_seen = 0
    request_without_crc = bytes((src, dst, 0x07, 0x04, 0x00))
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes((0x01,))
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)

    def _handler(conn: socket.socket) -> None:
        nonlocal start_frames_seen
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        cmd, data = _read_enh_frame(conn)
        assert cmd == _ENH_REQ_START
        assert data == src
        start_frames_seen += 1
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        # Complete full exchange to terminal state
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)
        _write_bus_symbol(conn, 0x00)  # ACK
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(host=host, port=port, timeout_s=2.0, src=src)
        )
        result = transport.send_proto(dst, 0x07, 0x04, b"")

    assert result == response
    assert start_frames_seen == 1  # Exactly one START, no duplicate


def test_read_reconnects_and_retries_same_request_after_generic_session_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(reconnect_max_retries=1, reconnect_delay_s=0)
    )
    payload = bytes.fromhex("020002000f00")
    attempts: list[bytes] = []
    reconnects: list[tuple[int, int]] = []
    hook_calls = 0

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        nonlocal hook_calls
        attempt_hook = kwargs["attempt_hook"]
        if callable(attempt_hook):
            attempt_hook()
            hook_calls += 1
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        sent_payload = kwargs["payload"]
        assert isinstance(sent_payload, bytes)
        attempts.append(sent_payload)
        if len(attempts) == 1:
            raise _EnhancedSessionError(
                "Enhanced adapter private-endpoint: socket unavailable",
                cause="socket_error",
                phase="send",
            )
        return b"\x01"

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)
    monkeypatch.setattr(
        transport,
        "_reconnect",
        lambda seq, attempt: reconnects.append((seq, attempt)),
    )

    result = transport.send_with_attempt_hook(0x15, payload, lambda: None)

    assert result == b"\x01"
    assert attempts == [payload, payload]
    assert hook_calls == 2
    assert reconnects == [(1, 1)]


def test_recovery_trace_keeps_sanitized_initial_cause_and_phase(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    trace_path = tmp_path / "enhanced.trace"
    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(
            trace_path=trace_path,
            reconnect_max_retries=1,
            reconnect_delay_s=0,
        )
    )
    attempts = 0

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        nonlocal attempts
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        attempts += 1
        if attempts == 1:
            raise _EnhancedSessionError(
                "unexpected symbol from private-endpoint",
                cause="protocol_sync_error",
                phase="command_ack",
            )
        return b"\x01"

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)
    monkeypatch.setattr(transport, "_reconnect", lambda _seq, _attempt: None)

    assert transport.send(0x15, bytes.fromhex("020002000f00")) == b"\x01"
    transport.close()

    trace = trace_path.read_text(encoding="utf-8")
    assert "RECOVERY cause=protocol_sync_error phase=command_ack" in trace
    assert "private-endpoint" not in trace


@pytest.mark.parametrize("cause", ["malformed_escape", "response_ended_before_complete"])
def test_response_recovery_exhaustion_keeps_specific_cause_and_phase(
    monkeypatch: pytest.MonkeyPatch, cause: str
) -> None:
    from helianthus_vrc_explorer.transport.base import TransportRecoveryExhausted

    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(reconnect_max_retries=3, reconnect_delay_s=0)
    )
    attempts = 0
    reconnects: list[int] = []

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        nonlocal attempts
        hook = kwargs["attempt_admitted_hook"]
        assert callable(hook)
        hook()
        attempts += 1
        raise _EnhancedSessionError(
            "private endpoint must not enter public diagnostics",
            cause=cause,
            phase="response",
        )

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)
    monkeypatch.setattr(transport, "_reconnect", lambda _seq, attempt: reconnects.append(attempt))
    with pytest.raises(TransportRecoveryExhausted) as raised:
        transport.send(0x15, bytes.fromhex("020000000200"))

    assert raised.value.cause == cause
    assert raised.value.phase == "response"
    assert raised.value.request_attempts == attempts == 4
    assert raised.value.reconnect_attempts == 3
    assert reconnects == [1, 2, 3]
    assert "private endpoint" not in str(raised.value)


def test_unexpected_command_ack_reconnects_and_retries_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(reconnect_max_retries=1, reconnect_delay_s=0)
    )
    payload = bytes.fromhex("060009010700")
    attempts = 0
    reconnects = 0

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        nonlocal attempts
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        attempts += 1
        if attempts == 1:
            raise _EnhancedSessionError(
                "unexpected symbol 0x42 while waiting for command ack",
                cause="protocol_sync_error",
                phase="command_ack",
            )
        return b"\x03"

    def _reconnect(_seq: int, _attempt: int) -> None:
        nonlocal reconnects
        reconnects += 1

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)
    monkeypatch.setattr(transport, "_reconnect", _reconnect)

    assert transport.send(0x15, payload) == b"\x03"
    assert attempts == 2
    assert reconnects == 1


def test_unexpected_command_ack_reconnects_over_tcp_and_completes_same_read() -> None:
    src = 0xF1
    dst = 0x15
    payload = bytes.fromhex("020002000f00")
    request_without_crc = bytes((src, dst, 0xB5, 0x24, len(payload))) + payload
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = bytes.fromhex("01020f0001")
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)
    connection_count = 0
    observed_payloads: list[bytes] = []

    def _handler(conn: socket.socket) -> None:
        nonlocal connection_count
        connection_count += 1
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)

        observed = bytearray()
        for expected in request[1:]:
            command, value = _read_enh_frame(conn)
            assert command == _ENH_REQ_SEND
            assert value == expected
            observed.append(value)
            _write_bus_symbol(conn, value)
        observed_payloads.append(bytes(observed))

        if connection_count == 1:
            _write_bus_symbol(conn, 0x42)  # Invalid command ACK; session state is ambiguous.
            return

        _write_bus_symbol(conn, 0x00)
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=1,
                src=src,
                reconnect_max_retries=1,
                reconnect_delay_s=0,
            )
        )
        result = transport.send(dst, payload)

    assert result == response
    assert connection_count == 2
    assert observed_payloads == [request[1:], request[1:]]


def test_syn_before_command_ack_rearbitrates_once_on_same_session() -> None:
    src = 0xF1
    dst = 0x15
    payload = bytes.fromhex("020002000f00")
    request_without_crc = bytes((src, dst, 0xB5, 0x24, len(payload))) + payload
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = b"\x03"
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)
    connection_count = 0
    request_attempts = 0

    def _handler(conn: socket.socket) -> None:
        nonlocal connection_count, request_attempts
        connection_count += 1
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        for attempt in range(2):
            assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
            _write_enh_frame(conn, _ENH_RES_STARTED, src)
            for expected in request[1:]:
                assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
                _write_bus_symbol(conn, expected)
            request_attempts += 1
            if attempt == 0:
                _write_bus_symbol(conn, 0xAA)
                continue

            _write_bus_symbol(conn, 0x00)
            for value in response_segment:
                _write_bus_symbol(conn, value)
            _write_bus_symbol(conn, response_crc)
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
            _write_bus_symbol(conn, 0x00)
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
            _write_bus_symbol(conn, 0xAA)

    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=1,
                src=src,
                reconnect_max_retries=2,
                reconnect_delay_s=0,
            )
        )
        result = transport.send(dst, payload)

    assert result == response
    assert request_attempts == 2
    assert connection_count == 1


def test_syn_before_command_ack_exhaustion_preserves_session_and_diagnostics(
    tmp_path: Path,
) -> None:
    src = 0xF1
    dst = 0x15
    payload = bytes.fromhex("020002000f00")
    request_without_crc = bytes((src, dst, 0xB5, 0x24, len(payload))) + payload
    request = request_without_crc + bytes((_crc(request_without_crc),))
    response = b"\x04"
    response_segment = bytes((len(response),)) + response
    response_crc = _crc(response_segment)
    connection_count = 0

    def _read_request(conn: socket.socket) -> None:
        assert _read_enh_frame(conn) == (_ENH_REQ_START, src)
        _write_enh_frame(conn, _ENH_RES_STARTED, src)
        for expected in request[1:]:
            assert _read_enh_frame(conn) == (_ENH_REQ_SEND, expected)
            _write_bus_symbol(conn, expected)

    def _handler(conn: socket.socket) -> None:
        nonlocal connection_count
        connection_count += 1
        assert _read_enh_frame(conn) == (_ENH_REQ_INIT, 0x01)
        _write_enh_frame(conn, _ENH_RES_RESETTED, 0x01)

        for _ in range(2):
            _read_request(conn)
            _write_bus_symbol(conn, 0xAA)

        _read_request(conn)
        _write_bus_symbol(conn, 0x00)
        for value in response_segment:
            _write_bus_symbol(conn, value)
        _write_bus_symbol(conn, response_crc)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0x00)
        _write_bus_symbol(conn, 0x00)
        assert _read_enh_frame(conn) == (_ENH_REQ_SEND, 0xAA)
        _write_bus_symbol(conn, 0xAA)

    trace_path = tmp_path / "enhanced.trace"
    with _run_ens_test_server(_handler) as (host, port):
        transport = EnhancedTcpTransport(
            EnhancedTcpConfig(
                host=host,
                port=port,
                timeout_s=1,
                src=src,
                trace_path=trace_path,
                reconnect_max_retries=2,
                reconnect_delay_s=0,
            )
        )
        with pytest.raises(TransportProtocolFailure) as raised:
            transport.send(dst, payload)

        failure = raised.value
        assert failure.cause == "command_not_acknowledged_before_syn"
        assert failure.phase == "command_ack"
        assert failure.request_attempts == 2
        assert failure.retry_count == 1
        assert failure.reconnect_attempts == 0
        assert failure.unexpected_symbol == "0xaa"

        assert transport.send(dst, payload) == response

    trace = trace_path.read_text(encoding="utf-8")
    assert "RETRY type=command_not_acknowledged_before_syn n=1/1" in trace
    assert "REQUEST_FAILED cause=command_not_acknowledged_before_syn" in trace
    assert "RECONNECT" not in trace
    assert connection_count == 1


def test_exhausted_read_recovery_raises_terminal_outage_with_sanitized_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(reconnect_max_retries=2, reconnect_delay_s=0)
    )
    payload = bytes.fromhex("020002000f00")
    attempts = 0

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        nonlocal attempts
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        attempts += 1
        raise _EnhancedSessionError(
            "Enhanced adapter 192.0.2.44:9999: connection refused",
            cause="socket_error",
            phase="send",
        )

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)
    monkeypatch.setattr(transport, "_reconnect", lambda _seq, _attempt: None)

    with pytest.raises(TransportRecoveryExhausted) as raised:
        transport.send(0x15, payload)

    error = raised.value
    assert error.cause == "socket_error"
    assert error.phase == "send"
    assert error.request_attempts == 3
    assert error.retry_count == 2
    assert error.reconnect_attempts == 2
    assert "192.0.2.44" not in str(error)
    assert attempts == 3


@pytest.mark.parametrize(
    ("failure_factory", "expected_exception", "cause", "phase"),
    [
        (lambda: TransportTimeout("timeout"), TransportTimeout, "timeout", "transaction"),
        (
            lambda: TransportDisconnected("disconnected"),
            TransportDisconnected,
            "disconnected",
            "receive",
        ),
        (
            lambda: _EnhancedSessionError("malformed", cause="malformed_escape", phase="response"),
            _EnhancedSessionError,
            "malformed_escape",
            "response",
        ),
        (lambda: TransportHostError("host"), TransportHostError, "host_error", "transaction"),
        (lambda: _EnhancedCollision("collision"), TransportError, "collision", "arbitration"),
        (lambda: _EnhancedNack("nack"), TransportNack, "nack", "response"),
        (lambda: _EnhancedCrcMismatch("crc"), TransportError, "crc_mismatch", "response"),
        (
            lambda: TransportError("transport"),
            TransportError,
            "transport_error",
            "transaction",
        ),
    ],
)
def test_terminal_read_exit_matrix_emits_complete_request_failed_trace(
    tmp_path: Path,
    failure_factory: Callable[[], TransportError],
    expected_exception: type[TransportError],
    cause: str,
    phase: str,
) -> None:
    trace_path = tmp_path / f"terminal-{cause}.trace"
    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(
            trace_path=trace_path,
            timeout_max_retries=0,
            reconnect_max_retries=0,
            collision_max_retries=0,
            nack_max_retries=0,
        )
    )

    def fail_once(attempt_admitted_hook: Callable[[], None]) -> bytes:
        attempt_admitted_hook()
        raise failure_factory()

    with pytest.raises(expected_exception):
        transport._send_with_policy(1, fail_once, retry_safe=True)
    transport.close()

    trace = trace_path.read_text(encoding="utf-8")
    assert (
        f"#1 REQUEST_FAILED cause={cause} phase={phase} "
        "request_attempts=1 retry_count=0 reconnect_attempts=0"
    ) in trace


@pytest.mark.parametrize(
    ("failure_factory", "expected_exception", "cause", "phase"),
    [
        (lambda: TransportTimeout("timeout"), TransportTimeout, "timeout", "transaction"),
        (
            lambda: TransportDisconnected("disconnected"),
            TransportDisconnected,
            "disconnected",
            "receive",
        ),
        (
            lambda: _EnhancedSessionError("sync", cause="protocol_sync_error", phase="send"),
            _EnhancedSessionError,
            "protocol_sync_error",
            "send",
        ),
        (lambda: _EnhancedCollision("collision"), _EnhancedCollision, "collision", "arbitration"),
        (lambda: _EnhancedNack("nack"), _EnhancedNack, "nack", "response"),
        (lambda: _EnhancedCrcMismatch("crc"), _EnhancedCrcMismatch, "crc_mismatch", "response"),
    ],
)
def test_non_retry_safe_public_send_keeps_exception_and_emits_terminal_trace(
    tmp_path: Path,
    failure_factory: Callable[[], TransportError],
    expected_exception: type[TransportError],
    cause: str,
    phase: str,
) -> None:
    trace_path = tmp_path / f"non-retry-safe-{cause}.trace"
    transport = EnhancedTcpTransport(EnhancedTcpConfig(trace_path=trace_path))

    def fail_once(_seq: int, **kwargs: object) -> bytes:
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        raise failure_factory()

    transport._send_proto_once = fail_once
    with pytest.raises(expected_exception):
        transport.send(0x15, bytes.fromhex("0400000100"))
    transport.close()

    trace = trace_path.read_text(encoding="utf-8")
    assert (
        f"#1 REQUEST_FAILED cause={cause} phase={phase} "
        "request_attempts=1 retry_count=0 reconnect_attempts=0"
    ) in trace


@pytest.mark.parametrize(
    "payload",
    [
        bytes.fromhex("020102000f0001"),  # SetParameter: mutative.
        bytes.fromhex("0400000100"),  # WriteTimer: mutative.
        b"\x02\x00",  # Malformed local request: retry safety is unknown.
        b"\x00",  # Incomplete ReadSystemInformation selector.
        b"\x01\x02\x03",  # Legacy/incomplete parameter description selector.
        b"\x03\x00",  # Incomplete ReadTimer selector.
    ],
)
def test_mutative_or_malformed_b524_request_is_not_retried(
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> None:
    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(reconnect_max_retries=3, reconnect_delay_s=0)
    )
    attempts = 0
    reconnects = 0

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        nonlocal attempts
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        attempts += 1
        raise TransportError("unexpected symbol 0x42 while waiting for command ack")

    def _reconnect(_seq: int, _attempt: int) -> None:
        nonlocal reconnects
        reconnects += 1

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)
    monkeypatch.setattr(transport, "_reconnect", _reconnect)

    with pytest.raises(TransportError, match="unexpected symbol"):
        transport.send(0x15, payload)

    assert attempts == 1
    assert reconnects == 0


@pytest.mark.parametrize("selector", range(0x24, 0x28))
def test_b509_read_only_identity_selector_retries_after_collision(
    monkeypatch: pytest.MonkeyPatch,
    selector: int,
) -> None:
    """Only the recovered one-byte B5/09 read selectors may re-arbitrate."""
    from helianthus_vrc_explorer.transport import enhanced_tcp

    transport = EnhancedTcpTransport(EnhancedTcpConfig(collision_max_retries=1))
    attempts: list[bytes] = []

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        attempts.append(payload)
        if len(attempts) == 1:
            raise enhanced_tcp._EnhancedCollision("startup collision")
        return b"\x01"

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)

    assert transport.send_proto(0x15, 0xB5, 0x09, bytes((selector,))) == b"\x01"
    assert attempts == [bytes((selector,)), bytes((selector,))]


@pytest.mark.parametrize(
    ("payload", "expect_response"),
    [
        (b"", True),
        (b"\x24\x00", True),
        (b"\x23", True),
        (b"\x28", True),
        (b"\x24", False),
    ],
)
def test_b509_non_allowlisted_shape_is_not_retried_after_collision(
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
    expect_response: bool,
) -> None:
    """The B5/09 retry exception is an exact allowlist, never a family rule."""
    from helianthus_vrc_explorer.transport import enhanced_tcp

    transport = EnhancedTcpTransport(EnhancedTcpConfig(collision_max_retries=1))
    attempts = 0

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        nonlocal attempts
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        attempts += 1
        raise enhanced_tcp._EnhancedCollision("startup collision")

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)

    with pytest.raises(enhanced_tcp._EnhancedCollision, match="startup collision"):
        transport.send_proto(0x15, 0xB5, 0x09, payload, expect_response=expect_response)

    assert attempts == 1


def test_b509_read_only_identity_selector_recovers_session_after_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from helianthus_vrc_explorer.transport import enhanced_tcp

    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(timeout_max_retries=0, reconnect_max_retries=1, reconnect_delay_s=0)
    )
    attempts: list[bytes] = []
    reconnects: list[tuple[int, int]] = []

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        payload = kwargs["payload"]
        assert isinstance(payload, bytes)
        attempts.append(payload)
        if len(attempts) == 1:
            raise enhanced_tcp.TransportTimeout("adapter timeout")
        return b"\x01"

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)
    monkeypatch.setattr(
        transport,
        "_reconnect",
        lambda seq, attempt: reconnects.append((seq, attempt)),
    )

    assert transport.send_proto(0x15, 0xB5, 0x09, b"\x24") == b"\x01"
    assert attempts == [b"\x24", b"\x24"]
    assert reconnects == [(1, 1)]


def test_target_nack_is_not_treated_as_recoverable_session_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = EnhancedTcpTransport(
        EnhancedTcpConfig(reconnect_max_retries=3, reconnect_delay_s=0)
    )
    attempts = 0
    reconnects = 0

    def _send_once(_seq: int, **kwargs: object) -> bytes:
        nonlocal attempts
        attempt_admitted_hook = kwargs["attempt_admitted_hook"]
        assert callable(attempt_admitted_hook)
        attempt_admitted_hook()
        attempts += 1
        raise TransportNack("nack received (local retry exhausted)")

    def _reconnect(_seq: int, _attempt: int) -> None:
        nonlocal reconnects
        reconnects += 1

    monkeypatch.setattr(transport, "_send_proto_once", _send_once)
    monkeypatch.setattr(transport, "_reconnect", _reconnect)

    with pytest.raises(TransportNack, match="local retry exhausted"):
        transport.send(0x15, bytes.fromhex("020002000f00"))

    assert attempts == 1
    assert reconnects == 0


def test_exhausted_local_nack_releases_bus_without_session_reconnect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = EnhancedTcpTransport(EnhancedTcpConfig(nack_max_retries=1, reconnect_max_retries=3))
    sent_symbols: list[int] = []
    reconnects = 0

    monkeypatch.setattr(transport, "_start_arbitration", lambda _src: None)
    monkeypatch.setattr(transport, "_send_symbol_with_echo", sent_symbols.append)
    monkeypatch.setattr(transport, "_recv_bus_symbol", lambda **_kwargs: 0xFF)

    def _reconnect(_seq: int, _attempt: int) -> None:
        nonlocal reconnects
        reconnects += 1

    monkeypatch.setattr(transport, "_reconnect", _reconnect)

    with pytest.raises(TransportNack, match="local retry exhausted"):
        transport.send(0x15, bytes.fromhex("020002000f00"))

    assert sent_symbols[-1] == 0xAA
    assert sent_symbols.count(0xAA) == 1
    assert reconnects == 0


def test_local_nack_then_protocol_failure_uses_admitted_attempt_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inner = EnhancedTcpTransport(
        EnhancedTcpConfig(
            nack_max_retries=1,
            reconnect_max_retries=1,
            reconnect_delay_s=0,
        )
    )
    counted = CountingTransport(inner, request_budget=4)
    received = iter((0xFF, 0x42, 0x42))

    monkeypatch.setattr(inner, "_start_arbitration", lambda _src: None)
    monkeypatch.setattr(inner, "_send_symbol_with_echo", lambda _symbol: None)
    monkeypatch.setattr(inner, "_recv_bus_symbol", lambda **_kwargs: next(received))
    monkeypatch.setattr(inner, "_reconnect", lambda _seq, _attempt: None)

    entry = read_register(
        counted,
        0x15,
        0x02,
        group=0x02,
        instance=0x00,
        register=0x000F,
        type_hint="UCH",
    )
    assert counted.counters.send_calls == 3
    assert entry["transport_diagnostic"]["request_attempts"] == 3
    assert entry["transport_diagnostic"]["retry_count"] == 2
    assert entry["transport_diagnostic"]["unexpected_symbol"] == "0x42"
    assert entry["availability_qualification"] == "unknown"


def test_persistent_malformed_ack_failure_on_responsive_session_allows_next_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inner = EnhancedTcpTransport(EnhancedTcpConfig(reconnect_max_retries=2, reconnect_delay_s=0))
    unexpected_ack = 0x42
    received = iter((unexpected_ack,) * 3)
    monkeypatch.setattr(inner, "_start_arbitration", lambda _src: None)
    monkeypatch.setattr(inner, "_send_symbol_with_echo", lambda _symbol: None)
    monkeypatch.setattr(inner, "_recv_bus_symbol", lambda **_kwargs: next(received))
    monkeypatch.setattr(inner, "_reconnect", lambda _seq, _attempt: None)
    entry = read_register(inner, 0x15, 2, group=8, instance=7, register=0)
    assert entry["error"].startswith("transport_error:")
    assert entry["response_state"] is None
    assert entry["availability_qualification"] == "unknown"
    assert entry["transport_diagnostic"]["request_attempts"] == 3
    assert entry["transport_diagnostic"]["unexpected_symbol"] == f"0x{unexpected_ack:02x}"
    monkeypatch.setattr(inner, "_send_proto_once", lambda _seq, **_kwargs: b"\x01")
    assert inner.send(0x15, bytes.fromhex("020008080000")) == b"\x01"


def test_malformed_ack_followed_by_failed_reconnect_is_still_scan_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inner = EnhancedTcpTransport(EnhancedTcpConfig(reconnect_max_retries=2, reconnect_delay_s=0))
    monkeypatch.setattr(inner, "_start_arbitration", lambda _src: None)
    monkeypatch.setattr(inner, "_send_symbol_with_echo", lambda _symbol: None)
    monkeypatch.setattr(inner, "_recv_bus_symbol", lambda **_kwargs: 0x42)

    def failed_reconnect(_seq: int, _attempt: int) -> None:
        raise TransportError("synthetic INIT failure")

    monkeypatch.setattr(inner, "_reconnect", failed_reconnect)
    with pytest.raises(TransportRecoveryExhausted) as raised:
        inner.send(0x15, bytes.fromhex("020008070000"))
    assert raised.value.phase == "reconnect"
