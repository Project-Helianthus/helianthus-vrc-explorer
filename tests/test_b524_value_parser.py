# Plain-byte calendar/clock tests use the neutral codecs; BCD labels are distinct.
import random

import pytest

from helianthus_vrc_explorer.protocol.parser import ValueParseError, parse_typed_value
from tests.generated_input import (
    SEED,
    mutate,
    printing_input_on_failure,
    random_bytes,
)

_GENERATED_CASES = 5000
_VALID_VALUES = (
    ("EXP", "0000803f"),
    ("UIN", "3412"),
    ("UCH", "7f"),
    ("I8", "ff"),
    ("I16", "ffff"),
    ("U32", "01000000"),
    ("I32", "ffffffff"),
    ("BOOL", "01"),
    ("HEX:2", "3412"),
    ("HEX:4", "01020304"),
    ("STR:*", "7a6f6e6500"),
    ("DATE_DMY_U8X3", "06021a"),
    ("TIME_HMS_U8X3", "0f0525"),
    ("FW", "080500"),
    ("FWU", "080500"),
)


def test_parse_exp_float32le() -> None:
    assert parse_typed_value("EXP", bytes.fromhex("0000803f")) == 1.0


def test_parse_exp_nan_is_none() -> None:
    # Quiet NaN (0x7FC00000) encoded as float32 little-endian.
    assert parse_typed_value("EXP", bytes.fromhex("0000c07f")) is None


def test_parse_uin_u16le() -> None:
    assert parse_typed_value("UIN", bytes.fromhex("3412")) == 0x1234


def test_parse_uch_u8() -> None:
    assert parse_typed_value("UCH", bytes.fromhex("7f")) == 0x7F


def test_parse_i8_i16_i32_and_u32() -> None:
    assert parse_typed_value("I8", bytes.fromhex("ff")) == -1
    assert parse_typed_value("I16", bytes.fromhex("ffff")) == -1
    assert parse_typed_value("U32", bytes.fromhex("01000000")) == 1
    assert parse_typed_value("I32", bytes.fromhex("ffffffff")) == -1


def test_parse_bool_u8_to_bool() -> None:
    assert parse_typed_value("BOOL", bytes.fromhex("00")) is False
    assert parse_typed_value("BOOL", bytes.fromhex("01")) is True
    assert parse_typed_value("BOOL", bytes.fromhex("02")) is True


def test_parse_hex_n_preserves_byte_order() -> None:
    assert parse_typed_value("HEX:2", bytes.fromhex("3412")) == "0x3412"
    assert parse_typed_value("hex:4", bytes.fromhex("01020304")) == "0x01020304"


def test_parse_str_cstring_strips_trailing_nuls_and_decodes_latin1() -> None:
    assert parse_typed_value(" str:* ", b"hello\x00\x00") == "hello"


def test_parse_str_cstring_empty_string() -> None:
    assert parse_typed_value("STR:*", b"\x00\x00") == ""


def test_parse_str_cstring_stops_at_first_nul() -> None:
    assert parse_typed_value("STR:*", b"zone\x00junk\x00") == "zone"


def test_parse_hda3_date_u24le_raw_ddmmyy() -> None:
    assert parse_typed_value("DATE_DMY_U8X3", bytes.fromhex("06021a")) == "2026-02-06"
    assert parse_typed_value("DATE_DMY_U8X3", bytes.fromhex("01010f")) == "2015-01-01"


@pytest.mark.parametrize(
    ("data_hex", "expected"),
    [
        ("000000", "00:00:00"),
        ("0f0525", "15:05:37"),
        ("101020", "16:16:32"),
        ("173b3a", "23:59:58"),
    ],
)
def test_parse_hti_time_numeric_hhmmss(data_hex: str, expected: str) -> None:
    assert parse_typed_value("TIME_HMS_U8X3", bytes.fromhex(data_hex)) == expected


def test_parse_fw_valid() -> None:
    assert parse_typed_value("FW", bytes.fromhex("080500")) == "08.05.00"
    assert parse_typed_value("FW", bytes.fromhex("021703")) == "02.17.03"
    assert parse_typed_value("FW", bytes.fromhex("0c0100")) == "12.01.00"


@pytest.mark.parametrize(
    ("type_spec", "data_hex"),
    [
        ("EXP", ""),
        ("EXP", "000080"),
        ("UIN", ""),
        ("UIN", "00"),
        ("UIN", "000000"),
        ("UCH", ""),
        ("UCH", "0000"),
        ("DATE_DMY_U8X3", ""),
        ("DATE_DMY_U8X3", "01020304"),
        ("TIME_HMS_U8X3", ""),
        ("TIME_HMS_U8X3", "0102"),
        ("TIME_HMS_U8X3", "01020304"),
        ("FW", "0805"),
        ("FW", "08050000"),
        ("HEX:2", "00"),
        ("HEX:4", "00"),
        ("I16", "00"),
        ("I32", "0000"),
    ],
)
def test_parse_wrong_lengths_raise(type_spec: str, data_hex: str) -> None:
    with pytest.raises(ValueParseError):
        parse_typed_value(type_spec, bytes.fromhex(data_hex))


@pytest.mark.parametrize(
    ("type_spec", "data_hex"),
    [
        ("DATE_DMY_U8X3", "320226"),  # day=32
        ("DATE_DMY_U8X3", "310226"),  # day=31 in Feb
        ("DATE_DMY_U8X3", "063b1a"),  # month=59
        ("TIME_HMS_U8X3", "180000"),  # hour=24
        ("TIME_HMS_U8X3", "003c00"),  # minute=60
        ("TIME_HMS_U8X3", "00003c"),  # second=60
        ("TIME_HMS_U8X3", "235958"),  # BCD bytes are not valid numeric HH/MM/SS
        ("TIME_HMS_U8X3", "ffffff"),  # unavailable time must not become a valid time
        ("FW", "aa0000"),  # invalid BCD major (0xAA)
    ],
)
def test_parse_malformed_values_raise(type_spec: str, data_hex: str) -> None:
    with pytest.raises(ValueParseError):
        parse_typed_value(type_spec, bytes.fromhex(data_hex))


def test_parse_unknown_type_raises() -> None:
    with pytest.raises(ValueParseError, match=r"Unknown type spec"):
        parse_typed_value("FOO", b"")


def test_parse_generated_input_returns_a_value_or_value_parse_error() -> None:
    rng = random.Random(SEED)
    outcomes: set[str] = set()
    for case in range(_GENERATED_CASES):
        type_spec, data_hex = rng.choice(_VALID_VALUES)
        data = bytes.fromhex(data_hex)
        match case % 4:
            case 0:
                data = random_bytes(rng, 16)
            case 1:
                data = mutate(rng, data)
            case 2:
                type_spec = mutate(rng, type_spec.encode("ascii")).decode("latin1")
            case 3:
                type_spec = random_bytes(rng, 16).decode("latin1")
        with printing_input_on_failure(case, (type_spec, data)):
            try:
                parse_typed_value(type_spec, data)
            except ValueParseError:
                outcomes.add("error")
            else:
                outcomes.add("value")
    assert outcomes == {"value", "error"}
