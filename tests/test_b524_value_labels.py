from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from helianthus_vrc_explorer import cli
from helianthus_vrc_explorer.replay_trace import replay_trace_to_artifact
from helianthus_vrc_explorer.scanner.scan import _apply_contextual_enum_annotations
from helianthus_vrc_explorer.schema import b524_value_labels as labels_module
from helianthus_vrc_explorer.schema.b524_register_names import bundled_b524_register_names
from helianthus_vrc_explorer.schema.b524_value_labels import (
    apply_b524_value_labels,
    b524_entry_value_labels,
    b524_value_label,
    b524_value_labels_complete,
    bundled_b524_value_labels,
)
from helianthus_vrc_explorer.ui import browse_textual
from helianthus_vrc_explorer.ui.browse_detail import register_detail_sections
from helianthus_vrc_explorer.ui.browse_store import BrowseStore
from helianthus_vrc_explorer.ui.html_report import render_html_report
from helianthus_vrc_explorer.ui.parameter_editor import (
    parameter_enum_choices,
    parameter_value_display,
)
from helianthus_vrc_explorer.ui.scan_setup import ScanSetup
from tests.scan_ui_helpers import invoke_scan

_HEADER = "family,opcode,group,register,value,label,width,qualification\n"
_ROW = "VRC720,0x02,0x09,0x0002,1,TIME_CONTROLLED,2,candidate_unqualified\n"


def _entry(code: int, size: int = 2, **extra: Any) -> dict[str, Any]:
    return {
        "value": code,
        "type": "UIN" if size == 2 else "UCH",
        "raw_hex": code.to_bytes(size, "little", signed=code < 0).hex(),
        "response_state": "active",
        "flags_access": "state_stable",
        **extra,
    }


def _single(
    group: str, register: str, entry: dict[str, Any], *, family: str | None
) -> dict[str, Any]:
    identity = {} if family is None else {"protocol_family": family}
    return {
        "schema_version": "2.3",
        "meta": {"destination_address": "0x15", "identity": identity},
        "operations": {
            "0x02": {
                "groups": {
                    group: {
                        "instances": {
                            "0x00": {"present": True, "registers": {register: dict(entry)}}
                        }
                    }
                }
            }
        },
    }


@pytest.fixture
def packaged_table(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Any]:
    """Load the label table from replacement text instead of the packaged file."""

    def clear() -> None:
        bundled_b524_value_labels.cache_clear()
        labels_module._register_tables.cache_clear()

    def replace(text: str) -> None:
        (tmp_path / "b524_value_labels.csv").write_text(text, encoding="utf-8")
        monkeypatch.setattr(labels_module.resources, "files", lambda _package: tmp_path)
        clear()

    yield replace
    monkeypatch.undo()
    clear()


def _artifact() -> dict[str, Any]:
    return {
        "schema_version": "2.3",
        "meta": {"destination_address": "0x15", "identity": {"protocol_family": "VRC720"}},
        "operations": {
            "0x02": {
                "groups": {
                    "0x09": {
                        "name": "Ventilation",
                        "instances": {
                            "0x00": {
                                "present": True,
                                "registers": {
                                    "0x0002": _entry(2),
                                    "0x0004": _entry(10),
                                },
                            },
                            "0x01": {
                                "present": True,
                                "registers": {
                                    "0x0002": _entry(99),
                                    "0x0004": _entry(7),
                                },
                            },
                        },
                    },
                    "0x02": {
                        "name": "Heating Circuits",
                        "instances": {
                            "0x00": {
                                "present": True,
                                "registers": {"0x0002": _entry(2)},
                            }
                        },
                    },
                }
            },
            "0x06": {
                "groups": {
                    "0x09": {
                        "name": "Remote Slot",
                        "instances": {
                            "0x00": {
                                "present": True,
                                "registers": {
                                    "0x0002": _entry(2),
                                    "0x0004": _entry(1),
                                },
                            }
                        },
                    }
                }
            },
        },
    }


def _registers(
    artifact: dict[str, Any], *, opcode: str, group: str, instance: str
) -> dict[str, dict[str, Any]]:
    return artifact["operations"][opcode]["groups"][group]["instances"][instance]["registers"]


def _label(
    family: str | None, group: int, register: int, value: int, *, opcode: int = 0x02
) -> str | None:
    found = b524_value_label(
        family=family, opcode=opcode, group=group, register=register, value=value
    )
    if found is None:
        return None
    assert found.qualification == "candidate_unqualified"
    return found.label


# --- packaged table ---------------------------------------------------------


def _packaged_rows() -> list[list[str]]:
    path = Path(labels_module.__file__).parents[1] / "data" / "b524_value_labels.csv"
    return [line.split(",") for line in path.read_text(encoding="utf-8").splitlines()[1:]]


def test_a_value_has_one_label_for_each_family_and_register() -> None:
    keys = [
        (row[0], int(row[1], 0), int(row[2], 0), int(row[3], 0), int(row[4]))
        for row in _packaged_rows()
    ]
    assert len(keys) == len(set(keys)) == len(bundled_b524_value_labels()) == 248
    assert {key[0] for key in keys} == {"VRC700", "VRC720"}
    assert len({key[1:4] for key in keys}) == 37


def test_every_row_names_a_register_of_the_catalog() -> None:
    catalog = bundled_b524_register_names()
    assert [key for key in bundled_b524_value_labels() if key[1:4] not in catalog] == []


def test_each_register_has_one_documented_width() -> None:
    widths: dict[tuple[int, int, int], set[int]] = {}
    for key, item in bundled_b524_value_labels().items():
        widths.setdefault(key[1:4], set()).add(item.width)
    assert {width for found in widths.values() for width in found} == {1, 2}
    assert [key for key, found in widths.items() if len(found) != 1] == []


@pytest.mark.parametrize(
    ("group", "register"),
    [(0x00, 0x000A), (0x03, 0x0011), (0x03, 0x001B), (0x03, 0x0027), (0x03, 0x002C)],
)
def test_a_register_of_unconfirmed_width_has_no_row(group: int, register: int) -> None:
    assert [k for k in bundled_b524_value_labels() if k[1:4] == (0x02, group, register)] == []


@pytest.mark.parametrize("family", ["VRC700", "VRC720", None])
@pytest.mark.parametrize("width", [1, 2])
def test_zone_special_function_state_stays_a_number(family: str | None, width: int) -> None:
    artifact = _single("0x03", "0x001b", _entry(1, width), family=family)
    apply_b524_value_labels(artifact)
    entry = _registers(artifact, opcode="0x02", group="0x03", instance="0x00")["0x001b"]
    assert "value_display" not in entry and "enum_resolved_name" not in entry
    assert parameter_value_display(entry, opcode=2, group=3, register=0x1B, family=family) == "1"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (_HEADER + _ROW + _ROW, "Duplicate"),
        # The same key spelled differently is still the same key.
        (_HEADER + _ROW + _ROW.replace("0x02,0x09,0x0002,1,", "2,9,2,0x1,"), "Duplicate"),
        (_HEADER + _ROW.replace("VRC720", "VRC999"), "family is unknown"),
        (_HEADER + _ROW.replace("TIME_CONTROLLED", "Time"), "uppercase snake case"),
        (_HEADER + _ROW.replace("candidate_unqualified", "qualified"), "candidate_unqualified"),
        (_HEADER + _ROW.replace(",1,", ",-129,"), "out of range"),
        ("family,opcode\n", "unexpected header"),
    ],
)
def test_loader_refuses_an_invalid_table(packaged_table: Any, text: str, message: str) -> None:
    packaged_table(text)
    with pytest.raises(ValueError, match=message):
        bundled_b524_value_labels()


@pytest.mark.parametrize(
    "other",
    [
        _ROW.replace("VRC720", "VRC700"),  # family
        _ROW.replace("0x02,0x09", "0x06,0x09"),  # opcode
        _ROW.replace("0x09,0x0002", "0x00,0x0002"),  # group
        _ROW.replace("0x0002", "0x0004"),  # register
        _ROW.replace(",1,", ",2,"),  # value
    ],
)
def test_loader_keeps_rows_that_differ_in_one_key_field(packaged_table: Any, other: str) -> None:
    packaged_table(_HEADER + _ROW + other)
    assert len(bundled_b524_value_labels()) == 2


# --- lookup -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("family", "opcode", "group", "register", "value", "label"),
    [
        ("VRC720", 0x02, 0x01, 0x0003, 1, "TIME_CONTROLLED"),
        ("VRC700", 0x02, 0x01, 0x0003, 1, "AUTO"),  # family
        (None, 0x02, 0x01, 0x0003, 1, None),
        ("VRC720", 0x06, 0x01, 0x0003, 1, None),  # opcode
        ("VRC720", 0x02, 0x02, 0x0003, 1, "ACTIVE"),  # group
        ("VRC720", 0x02, 0x01, 0x0001, 1, "DHW_CIRCUIT"),  # register
        ("VRC720", 0x02, 0x01, 0x0003, 2, "MANUAL"),  # value
    ],
)
def test_lookup_uses_every_field_of_the_key(
    family: str | None, opcode: int, group: int, register: int, value: int, label: str | None
) -> None:
    assert _label(family, group, register, value, opcode=opcode) == label


# (group, register, value, VRC720 label, VRC700 label)
_FAMILY_CASES = [
    (0x01, 0x0003, 2, "MANUAL", "DAY"),
    (0x02, 0x001D, 2, None, "PARTY"),
    (0x02, 0x001D, 6, "ONE_TIME_CYLINDER_LOADING", "CYLINDER_BOOST"),
    (0x02, 0x0002, 5, None, "POOL"),
    (0x02, 0x0005, 1, "TRUE", None),
    (0x03, 0x0001, 1, "TIME_CONTROLLED", "AUTO"),
    (0x03, 0x0006, 3, None, "SET_BACK"),
    (0x03, 0x0013, 6, None, "REMOTE_CONTROL5"),
    (0x03, 0x001C, 3, "CONTROL_CC4", None),
    (0x00, 0x00DC, 1, "ANALOGE", None),
    (0x00, 0x00A4, 3, None, "PARTY"),
    (0x09, 0x0002, 2, "NORMAL", None),
]


@pytest.mark.parametrize(("group", "register", "value", "vrc720", "vrc700"), _FAMILY_CASES)
def test_a_meaning_of_one_family_is_not_given_to_the_other(
    group: int, register: int, value: int, vrc720: str | None, vrc700: str | None
) -> None:
    assert _label("VRC720", group, register, value) == vrc720
    assert _label("VRC700", group, register, value) == vrc700
    assert _label(None, group, register, value) is None


def test_without_a_family_a_label_needs_the_same_row_in_both_families(
    packaged_table: Any,
) -> None:
    other = _ROW.replace("VRC720", "VRC700")
    packaged_table(_HEADER + _ROW + other)
    assert _label(None, 0x09, 0x0002, 1) == "TIME_CONTROLLED"
    for changed in (
        other.replace("TIME_CONTROLLED", "AUTO"),
        other.replace(",2,candidate", ",1,candidate"),
    ):
        packaged_table(_HEADER + _ROW + changed)
        assert _label(None, 0x09, 0x0002, 1) is None


def test_the_list_is_complete_only_when_no_family_differs() -> None:
    selector = {"opcode": 0x02, "group": 0x02}
    assert b524_value_labels_complete(family=None, register=0x001E, **selector)
    assert not b524_value_labels_complete(family=None, register=0x0002, **selector)
    assert b524_value_labels_complete(family="VRC720", register=0x0002, **selector)


# The labels shown before the table had a family column, and the families each belongs to.
_EARLIER_LABELS = [
    (0x09, 0x0002, "VRC720", {1: "TIME_CONTROLLED", 2: "NORMAL", 3: "REDUCED"}),
    (0x09, 0x0004, "VRC720", {0: "REGULAR", 1: "BOOST", 7: "HOLIDAY", 10: "SYSTEM_OFF"}),
    (0x00, 0x0016, "VRC700", {1: "AUTO", 2: "DAY", 3: "SET_BACK"}),
    (0x02, 0x0001, "both", {1: "DIRECT_HEATING_CIRCUIT", 2: "MIXER_CIRCUIT_EXTERNAL"}),
    (
        0x02,
        0x0002,
        "both",
        {
            0: "INACTIVE",
            1: "HEATING_OR_COOLING",
            2: "FIXED_VALUE_OR_POOL",
            3: "DHW_OR_CYLINDER_CHARGING",
            4: "RETURN_INCREASE",
        },
    ),
    (0x02, 0x0002, "VRC700", {5: "POOL"}),
    (0x02, 0x0003, "both", {0: "INACTIVE", 1: "ACTIVE", 2: "EXTENDED"}),
    (0x02, 0x000E, "both", {0: "ECO", 1: "NIGHT"}),
    (0x02, 0x0015, "both", {0: "INACTIVE", 1: "ACTIVE", 2: "THERMOSTAT"}),
    (0x02, 0x001E, "both", {0: "STANDBY", 1: "HEATING", 2: "COOLING", 3: "DHW"}),
]


def test_every_earlier_label_is_still_shown_for_its_families() -> None:
    assert sum(len(labels) for *_key, labels in _EARLIER_LABELS) == 30
    for group, register, families, labels in _EARLIER_LABELS:
        for value, label in labels.items():
            if families == "both":
                for family in ("VRC700", "VRC720", None):
                    assert _label(family, group, register, value) == label
            else:
                assert _label(families, group, register, value) == label


def test_pump_status_carries_no_circuit_state_labels() -> None:
    for family in ("VRC700", "VRC720", None):
        for value in (0, 1, 2):
            assert _label(family, 0x02, 0x001B, value) is None


# --- stored width -----------------------------------------------------------


def _codes(entry: dict[str, Any], group: int, register: int, family: str = "VRC720") -> list[int]:
    return sorted(
        b524_entry_value_labels(entry, family=family, opcode=0x02, group=group, register=register)
    )


@pytest.mark.parametrize(
    ("raw_hex", "shown"),
    [("0200", True), ("02", False), ("020000", False), ("02000000", False), ("", False)],
)
def test_a_label_needs_the_documented_stored_width(raw_hex: str, shown: bool) -> None:
    artifact = _single("0x09", "0x0002", _entry(2, raw_hex=raw_hex), family="VRC720")
    apply_b524_value_labels(artifact)
    entry = _registers(artifact, opcode="0x02", group="0x09", instance="0x00")["0x0002"]
    assert entry.get("value_display") == ("2 (NORMAL)" if shown else None)
    display = parameter_value_display(entry, opcode=2, group=9, register=2, family="VRC720")
    assert display == ("NORMAL (2)" if shown else "2")


@pytest.mark.parametrize("entry", [{"value": 2}, {"value": 2, "raw_hex": "zz"}])
def test_an_entry_without_readable_bytes_has_no_labels(entry: dict[str, Any]) -> None:
    assert _codes(entry, 0x09, 0x0002) == []


def test_a_value_that_is_not_a_number_has_no_labels() -> None:
    assert _codes(_entry(2, value="0x0200", type="HEX:2"), 0x09, 0x0002) == []


def test_a_documented_negative_code_follows_the_stored_codec() -> None:
    unsigned = _entry(255, 1)
    signed = _entry(-1, 1, type="I8")
    for entry, code in ((unsigned, 255), (signed, -1)):
        labels = b524_entry_value_labels(
            entry, family="VRC700", opcode=0x02, group=0x03, register=0x001C
        )
        assert labels[code].label == "NOT_BOUND"
        artifact = _single("0x03", "0x001c", entry, family="VRC700")
        apply_b524_value_labels(artifact)
        stored = _registers(artifact, opcode="0x02", group="0x03", instance="0x00")["0x001c"]
        assert stored["value_display"] == f"{code} (NOT_BOUND)"


def test_a_boolean_value_shows_its_code_and_documented_meaning() -> None:
    entry = _entry(1, 1, value=True, type="BOOL")
    artifact = _single("0x00", "0x0009", entry, family="VRC720")
    apply_b524_value_labels(artifact)
    stored = _registers(artifact, opcode="0x02", group="0x00", instance="0x00")["0x0009"]
    assert stored["value"] is True
    assert stored["value_display"] == "1 (YES)"
    assert parameter_value_display(stored, opcode=2, group=0, register=9) == "YES (1)"


# --- labels stored by an earlier view ---------------------------------------


def _stored(value: int, label: str, width: int = 2) -> dict[str, Any]:
    return _entry(
        value,
        width,
        enum_resolved_name=label,
        value_label_qualification="candidate_unqualified",
        value_display=f"{value} ({label})",
    )


@pytest.mark.parametrize(
    ("family", "width", "shown"),
    [("VRC700", 2, True), ("VRC720", 2, False), (None, 2, False), ("VRC700", 1, False)],
)
def test_a_stored_table_label_is_kept_only_where_the_table_gives_it(
    family: str | None, width: int, shown: bool
) -> None:
    entry = _stored(2, "DAY", width)
    display = parameter_value_display(entry, opcode=2, group=0, register=0x16, family=family)
    assert display == ("DAY (2)" if shown else "2")

    artifact = _single("0x00", "0x0016", entry, family=family)
    apply_b524_value_labels(artifact)
    stored = _registers(artifact, opcode="0x02", group="0x00", instance="0x00")["0x0016"]
    assert stored.get("value_display") == ("2 (DAY)" if shown else None)
    assert stored.get("enum_resolved_name") == ("DAY" if shown else None)


def test_other_stored_display_text_is_left_alone() -> None:
    entry = _entry(
        2,
        enum_resolved_name="HEATING",
        value_label_qualification="candidate_unqualified",
        value_display="HEATING_OR_COOLING (HEATING)",
    )
    artifact = _single("0x02", "0x00ff", entry, family="VRC720")
    apply_b524_value_labels(artifact)
    assert _registers(artifact, opcode="0x02", group="0x02", instance="0x00")["0x00ff"] == entry


# --- views ------------------------------------------------------------------


def test_scan_annotations_are_scoped_and_preserve_raw_unknown_values() -> None:
    artifact = _artifact()

    _apply_contextual_enum_annotations(artifact)

    local = _registers(artifact, opcode="0x02", group="0x09", instance="0x00")
    assert local["0x0002"]["value"] == 2
    assert local["0x0002"]["raw_hex"] == "0200"
    assert local["0x0002"]["enum_resolved_name"] == "NORMAL"
    assert local["0x0002"]["value_display"] == "2 (NORMAL)"
    assert local["0x0002"]["value_label_qualification"] == "candidate_unqualified"
    assert local["0x0004"]["enum_resolved_name"] == "SYSTEM_OFF"
    assert local["0x0004"]["value_display"] == "10 (SYSTEM_OFF)"

    unknown = _registers(artifact, opcode="0x02", group="0x09", instance="0x01")
    assert unknown["0x0002"]["value"] == 99
    assert unknown["0x0002"]["raw_hex"] == "6300"
    assert "enum_resolved_name" not in unknown["0x0002"]
    assert "value_display" not in unknown["0x0002"]
    assert unknown["0x0004"]["value_display"] == "7 (HOLIDAY)"

    remote = _registers(artifact, opcode="0x06", group="0x09", instance="0x00")
    unrelated = _registers(artifact, opcode="0x02", group="0x02", instance="0x00")
    assert "value_display" not in remote["0x0002"]
    assert "value_display" not in remote["0x0004"]
    assert unrelated["0x0002"]["enum_resolved_name"] == "FIXED_VALUE"
    assert unrelated["0x0002"]["value_label_qualification"] == "candidate_unqualified"


@pytest.mark.parametrize(("register", "width"), [("0x0001", 2), ("0x0002", 2), ("0x0003", 1)])
def test_scan_circuit_names_need_the_documented_width(register: str, width: int) -> None:
    for stored, shown in ((width, True), (3 - width, False)):
        artifact = _single("0x02", register, _entry(1, stored), family="VRC720")
        _apply_contextual_enum_annotations(artifact)
        entry = _registers(artifact, opcode="0x02", group="0x02", instance="0x00")[register]
        assert ("enum_resolved_name" in entry) is shown
        assert ("value_display" in entry) is shown


class _SessionTransport:
    @contextmanager
    def session(self) -> Iterator[_SessionTransport]:
        yield self


@pytest.mark.parametrize(("family", "label"), [("VRC720", "MANUAL"), ("VRC700", "DAY")])
def test_scan_output_carries_the_labels_of_the_identified_family(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, family: str, label: str
) -> None:
    @contextmanager
    def observer(*_args: Any, **_kwargs: Any) -> Iterator[None]:
        yield None

    def scan(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        artifact = _single("0x01", "0x0003", _entry(2), family=None)
        artifact["meta"] = {"destination_address": "0x15", "scan_timestamp": "2026-01-01T00:00:00Z"}
        # A scan annotates before the identity is recorded in the artifact.
        _apply_contextual_enum_annotations(artifact)
        return artifact

    monkeypatch.setattr(cli, "_build_transport", lambda *_a, **_k: _SessionTransport())
    monkeypatch.setattr(cli, "_resolve_scan_destination", lambda _transport, dst: 0x15)
    monkeypatch.setattr(
        cli, "_probe_scan_identity", lambda _transport, *, dst: {"protocol_family": family}
    )
    monkeypatch.setattr(cli, "make_scan_observer", observer)
    monkeypatch.setattr(cli, "scan_vrc", scan)

    setup = ScanSetup(output_dir=tmp_path, planner_ui="disabled")
    result = invoke_scan(CliRunner(), monkeypatch, setup=setup)

    assert result.exit_code == 0, result.output
    (path,) = tmp_path.glob("*.json")
    written = json.loads(path.read_text(encoding="utf-8"))
    entry = _registers(written, opcode="0x02", group="0x01", instance="0x00")["0x0003"]
    assert entry["value_display"] == f"2 ({label})"


def test_replay_artifact_names_no_family_and_shows_only_shared_labels(tmp_path: Path) -> None:
    reads = [
        ("020009000200", "010902000200"),
        ("060009000200", "010902000200"),
        ("020002000100", "010201000100"),
    ]
    lines = [
        "2026-10-09T10:00:00.000000Z INIT features=0x01",
        "2026-10-09T10:00:00.050000Z START initiator=0xF7",
    ]
    for number, (payload, reply) in enumerate(reads, start=1):
        lines.append(
            f"2026-10-09T10:00:0{number}.000000Z #{number} SEND_PROTO src=0xF7 dst=0x15 "
            f"primary=0xB5 secondary=0x24 payload={payload}"
        )
        lines.append(
            f"2026-10-09T10:00:0{number}.100000Z #{number} PARSED_PROTO len={len(reply) // 2} "
            f"hex={reply}"
        )
    trace_path = tmp_path / "labels.trace"
    trace_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    artifact = replay_trace_to_artifact(trace_path)
    ventilation = _registers(artifact, opcode="0x02", group="0x09", instance="0x00")["0x0002"]
    circuit = _registers(artifact, opcode="0x02", group="0x02", instance="0x00")["0x0001"]
    assert ventilation["value"] == 2
    assert ventilation["raw_hex"] == "0200"
    assert "value_display" not in ventilation
    assert circuit["value_display"] == "1 (DIRECT_HEATING_CIRCUIT)"

    artifact["meta"]["identity"] = {"protocol_family": "VRC720"}
    apply_b524_value_labels(artifact)
    assert ventilation["value_display"] == "2 (NORMAL)"
    remote = _registers(artifact, opcode="0x06", group="0x09", instance="0x00")["0x0002"]
    assert "value_display" not in remote


@pytest.mark.parametrize(("family", "label"), [("VRC720", "MANUAL"), ("VRC700", "DAY")])
def test_detail_and_picker_follow_the_family(family: str, label: str) -> None:
    artifact = _single("0x01", "0x0003", _entry(2), family=family)
    row = next(
        row for row in BrowseStore.from_artifact(artifact).rows if row.register_key == "0x0003"
    )
    sections = register_detail_sections(
        row=row,
        entry=_entry(2),
        description=None,
        controller_family=family,
    )
    by_title = {section.title: section for section in sections}
    assert by_title["VALUE"].rows[0].value == f"{label} (2)"
    assert [item.value for item in by_title["ENUMERATION"].rows][-1] == f"{label} (2)"
    choices = parameter_enum_choices(
        _entry(2),
        read_opcode=2,
        group=1,
        register=3,
        description=None,
        family=family,
        complete_only=True,
    )
    assert [choice.value for choice in choices] == [0, 1, 2]


def test_a_picker_never_offers_only_what_the_families_share() -> None:
    selector: dict[str, Any] = {"read_opcode": 2, "group": 1, "register": 3, "description": None}
    assert [c.value for c in parameter_enum_choices(_entry(2), **selector)] == [0]
    assert parameter_enum_choices(_entry(2), complete_only=True, **selector) == []
    assert parameter_value_display(_entry(0), opcode=2, group=1, register=3) == "OFF (0)"
    assert parameter_value_display(_entry(2), opcode=2, group=1, register=3) == "2"
    # A register without a documented list keeps the Boolean picker.
    boolean = _entry(1, 1, value=True, type="BOOL")
    choices = parameter_enum_choices(
        boolean,
        read_opcode=2,
        group=2,
        register=5,
        description=None,
        complete_only=True,
    )
    assert [choice.label for choice in choices] == ["OFF", "ON"]


@pytest.mark.parametrize(("family", "expected"), [("VRC720", "MANUAL (2)"), ("VRC700", "DAY (2)")])
def test_browser_table_and_editor_follow_the_family(family: str, expected: str) -> None:
    artifact = _single(
        "0x01", "0x0003", _entry(2, flags=3, flags_access="writable_visible"), family=family
    )

    async def exercise() -> tuple[str, list[str]]:
        app = browse_textual._BrowseApp(artifact, allow_write=False)
        async with app.run_test(size=(140, 45)) as pilot:
            row = next(item for item in app._store.rows if item.register_key == "0x0003")
            app._active_tab = row.tab
            app._selected_node_id = None
            app._table_rows = []
            node = next(item for item in app._store.tree_nodes if item.level == "group")
            app._selected_node_id = node.node_id
            app._refresh_table()
            await pilot.pause()
            entry = app._entry_for_row(row)
            assert entry is not None
            shown = str(app.query_one("#browse-table").get_row_at(0)[1])
            app._open_parameter_editor(row, entry)
            await pilot.pause()
            return shown, [choice.display for choice in app.screen._choices]  # type: ignore[attr-defined]

    shown, choices = asyncio.run(exercise())
    assert expected in shown
    assert choices[-1].startswith(expected)


def test_browser_hydrates_ventilation_labels_without_namespace_bleed() -> None:
    store = BrowseStore.from_artifact(_artifact())
    rows = {
        (row.namespace_key, row.group_key, row.instance_key, row.register_key): row
        for row in store.rows
    }

    assert rows[("0x02", "0x09", "0x00", "0x0002")].value_text == "2 (NORMAL)"
    assert (
        rows[("0x02", "0x09", "0x00", "0x0002")].value_label_qualification
        == "candidate_unqualified"
    )
    assert "no write authority" in rows[("0x02", "0x09", "0x00", "0x0002")].description_text
    assert rows[("0x02", "0x09", "0x00", "0x0004")].value_text == "10 (SYSTEM_OFF)"
    assert rows[("0x02", "0x09", "0x01", "0x0002")].value_text == "99"
    assert rows[("0x06", "0x09", "0x00", "0x0002")].value_text == "2"
    assert rows[("0x02", "0x02", "0x00", "0x0002")].value_text == "2 (FIXED_VALUE_OR_POOL)"


def test_html_embeds_ventilation_labels_without_namespace_bleed() -> None:
    html = render_html_report(_artifact())
    match = re.search(
        r'<script id="artifact-data" type="application/json">(.*?)</script>', html, re.S
    )
    assert match is not None
    embedded = json.loads(match.group(1))

    local = _registers(embedded, opcode="0x02", group="0x09", instance="0x00")
    remote = _registers(embedded, opcode="0x06", group="0x09", instance="0x00")
    unrelated = _registers(embedded, opcode="0x02", group="0x02", instance="0x00")
    assert local["0x0002"]["value_display"] == "2 (NORMAL)"
    assert local["0x0004"]["value_display"] == "10 (SYSTEM_OFF)"
    assert "value_label_qualification=${entry.value_label_qualification}" in html
    assert "value_display" not in remote["0x0002"]
    assert unrelated["0x0002"]["value_display"] == "2 (FIXED_VALUE_OR_POOL)"


def test_html_dom_prefers_label_until_user_explicitly_overrides_codec() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the generated HTML table regression")

    html = render_html_report(_artifact())
    start = html.index("function renderActiveGroup(")
    end = html.index("function renderB524Tab()", start)
    render_function = html[start:end]
    docs_start = html.index("const B524_DOCS_CATALOG_NAMES")
    docs_end = html.index("function b524CorrespondenceSecondaryText", docs_start)
    docs_helper = html[docs_start:docs_end]
    script = f"""
class Node {{
  constructor(tag) {{
    this.tag = tag;
    this.children = [];
    this.className = "";
    this.classList = {{add: (...names) => {{
      this.className = [this.className, ...names].filter(Boolean).join(" ");
    }}}};
    this.textContent = "";
    this.innerHTML = "";
    this.title = "";
  }}
  appendChild(child) {{ this.children.push(child); return child; }}
  addEventListener() {{}}
}}
const document = {{
  createElement: (tag) => new Node(tag),
  createTextNode: (text) => {{
    const node = new Node("text");
    node.textContent = text;
    return node;
  }},
}};
const sheetArea = new Node("div");
const state = {{b524Filters: {{
  hideMissingInstances: false,
  hideAbsent: false,
  hideDormant: false,
}}}};
let groupData = null;
let overrideValue = null;
function getOperationGroup() {{ return groupData; }}
function getGroupObject(value) {{ return value; }}
function groupLabelForSection(_group, _section, fallback) {{ return fallback; }}
function entryStatusKind() {{ return "ok"; }}
function entryStatusLabel() {{ return "OK"; }}
function entryStatusRawByte() {{ return null; }}
function sortedHexKeys(keys) {{ return keys.sort((a, b) => parseInt(a, 16) - parseInt(b, 16)); }}
function visibleRegisterKeys(instances) {{
  const keys = new Set();
  for (const instance of Object.values(instances)) {{
    for (const key of Object.keys(instance.registers || {{}})) keys.add(key);
  }}
  return sortedHexKeys(Array.from(keys));
}}
function parseHexKey(value) {{ return parseInt(value, 16); }}
function rowIsAbsent() {{ return false; }}
function rowIsDormant() {{ return false; }}
function groupPresentationForSection() {{ return null; }}
function getInstanceObject(value) {{ return value; }}
function bytesFromHex(raw) {{ return raw.match(/../g).map((value) => parseInt(value, 16)); }}
function getRowOverride() {{ return overrideValue; }}
function setRowOverride() {{}}
function candidateTypeSpecsForLength() {{ return ["U8", "HEX:1"]; }}
function parseTypedValue(typeSpec, bytes) {{
  return typeSpec === "HEX:1"
    ? {{value: "0x" + bytes[0].toString(16).padStart(2, "0"), error: null}}
    : {{value: bytes[0], error: null}};
}}
function formatValue(value) {{ return String(value); }}
function statusChipClass() {{ return ""; }}
function appendAccessBadges() {{}}
function finalPlanForRoute() {{ return null; }}
function b524CorrespondenceSecondaryText() {{ return ""; }}
{docs_helper}
{render_function}
function valueCell(entry, opKey = "0x02", override = null) {{
  overrideValue = override;
  const instanceKey = opKey === "0x06" ? "0x01" : "0x00";
  groupData = {{name: "Ventilation", instances: {{
    [instanceKey]: {{present: true, registers: {{"0x0002": entry}}}},
  }}}};
  const mount = new Node("div");
  renderActiveGroup("0x09", opKey, mount);
  const walk = (item) => [item, ...item.children.flatMap(walk)];
  const cell = walk(mount).find((item) => item.className.split(" ").includes("cell-value"));
  return cell ? cell.textContent : null;
}}
const labelled = {{
  value: 2, raw_hex: "02", type: "U8", response_state: "active",
  value_display: "2 (NORMAL)", enum_resolved_name: "NORMAL",
  value_label_qualification: "candidate_unqualified",
}};
const unknown = {{value: 99, raw_hex: "63", type: "U8", response_state: "active"}};
const remote = {{value: 2, raw_hex: "02", type: "U8", response_state: "active"}};
console.log(JSON.stringify([
  valueCell(labelled),
  valueCell(labelled, "0x02", "HEX:1"),
  valueCell(unknown),
  valueCell(remote, "0x06"),
]));
"""
    result = subprocess.run(
        [node, "-e", script], check=True, text=True, capture_output=True, timeout=10
    )

    assert json.loads(result.stdout) == ["2 (NORMAL)", "0x02", "99", "2"]
