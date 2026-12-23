"""Candidate B524 register units: packaged table, browser detail and HTML report."""

from __future__ import annotations

import asyncio
import io
import json
import re
import shutil
import subprocess
from collections.abc import Iterator
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console
from textual.widgets import DataTable, Static, Tree

from helianthus_vrc_explorer.artifact_schema import CURRENT_ARTIFACT_SCHEMA_VERSION
from helianthus_vrc_explorer.schema import b524_register_units as units_module
from helianthus_vrc_explorer.schema.b524_register_names import bundled_b524_register_names
from helianthus_vrc_explorer.schema.b524_register_units import (
    KNOWN_UNITS,
    artifact_controller_family,
    b524_entry_unit,
    b524_register_unit,
    bundled_b524_register_units,
)
from helianthus_vrc_explorer.ui import browse_textual
from helianthus_vrc_explorer.ui.browse_detail import register_detail_sections
from helianthus_vrc_explorer.ui.browse_store import BrowseStore
from helianthus_vrc_explorer.ui.html_report import render_html_report

_HEADER = "family,opcode,group,register,unit,scale,offset,width,codec,qualification\n"
_ROW = "VRC720,0x02,0x00,0x0004,min,1,0,2,UIN,candidate_unqualified\n"
_NO_RAW = object()


def _exp(**extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "read_opcode": "0x02",
        "type": "EXP",
        "value": 21.5,
        "raw_hex": "0000ac41",
        "flags": 1,
        "flags_access": "read_only_visible",
        "response_state": "active",
    }
    entry.update(extra)
    return entry


def _uin(**extra: Any) -> dict[str, Any]:
    return _exp(**{"type": "UIN", "value": 15, "raw_hex": "0f00", **extra})


def _artifact(
    selected: dict[tuple[str, str, str, str], dict[str, Any]],
    *,
    family: str | None = "VRC720",
) -> dict[str, Any]:
    operations: dict[str, Any] = {}
    for (op, gg, ii, rr), entry in selected.items():
        group = operations.setdefault(op, {"groups": {}})["groups"].setdefault(
            gg, {"instances": {}}
        )
        instance = group["instances"].setdefault(ii, {"present": True, "registers": {}})
        instance["registers"][rr] = deepcopy(entry)
    identity: dict[str, Any] = {"device_id": "ZZZZZ", "manufacturer": "0xB5"}
    if family is not None:
        identity["protocol_family"] = family
    return {
        "schema_version": CURRENT_ARTIFACT_SCHEMA_VERSION,
        "meta": {"destination_address": "0x15", "identity": identity},
        "operations": operations,
    }


@pytest.fixture
def packaged_table(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Any]:
    """Load the unit table from replacement text instead of the packaged file."""

    def replace(text: str) -> None:
        (tmp_path / "b524_register_units.csv").write_text(text, encoding="utf-8")
        monkeypatch.setattr(units_module.resources, "files", lambda _package: tmp_path)
        bundled_b524_register_units.cache_clear()

    yield replace
    monkeypatch.undo()
    bundled_b524_register_units.cache_clear()


# --- packaged table ---------------------------------------------------------


def test_table_holds_one_row_per_key() -> None:
    path = Path(units_module.__file__).parents[1] / "data" / "b524_register_units.csv"
    lines = path.read_text(encoding="utf-8").splitlines()
    keys = [tuple(line.split(",")[:4]) for line in lines[1:]]
    assert len(keys) == len(set(keys)) == len(bundled_b524_register_units()) == 85


def test_every_row_uses_a_known_unit_and_states_its_stored_shape() -> None:
    assert {"°C", "K", "bar", "min", "%"} == KNOWN_UNITS
    rows = bundled_b524_register_units()
    assert {row.unit for row in rows.values()} == KNOWN_UNITS
    assert {(row.codec, row.width) for row in rows.values()} == {("EXP", 4), ("UIN", 2)}
    assert {(row.scale, row.offset) for row in rows.values()} == {(1.0, 0.0)}
    assert {row.qualification for row in rows.values()} == {"candidate_unqualified"}
    assert {family for family, *_key in rows} == {"VRC700", "VRC720"}


def test_every_row_names_a_register_of_the_catalog() -> None:
    catalog = bundled_b524_register_names()
    missing = [key for key in bundled_b524_register_units() if key[1:] not in catalog]
    assert missing == []


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (_HEADER + _ROW + _ROW, "Duplicate"),
        # The same key spelled differently is still the same key.
        (_HEADER + _ROW + _ROW.replace("0x02,0x00,0x0004", "2,0,4"), "Duplicate"),
        (_HEADER + _ROW.replace(",min,", ",h,"), "unit is unknown"),
        (_HEADER + _ROW.replace("VRC720", "VRC999"), "family is unknown"),
        (_HEADER + _ROW.replace("candidate_unqualified", "qualified"), "candidate_unqualified"),
        (_HEADER + _ROW.replace("0x0004", "0x10000"), "out of range"),
        ("family,opcode\n", "unexpected header"),
    ],
)
def test_loader_refuses_an_invalid_table(packaged_table: Any, text: str, message: str) -> None:
    packaged_table(text)
    with pytest.raises(ValueError, match=message):
        bundled_b524_register_units()


# --- lookup -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("family", "opcode", "group", "register", "unit"),
    [
        ("VRC720", 0x02, 0x00, 0x0004, "min"),
        ("VRC700", 0x02, 0x00, 0x0004, None),  # family
        ("VRC720", 0x06, 0x00, 0x0004, None),  # opcode
        ("VRC720", 0x02, 0x01, 0x0004, "°C"),  # group
        ("VRC720", 0x02, 0x00, 0x0039, "bar"),  # register
    ],
)
def test_lookup_uses_every_field_of_the_key(
    family: str, opcode: int, group: int, register: int, unit: str | None
) -> None:
    found = b524_register_unit(family=family, opcode=opcode, group=group, register=register)
    assert (found.unit if found else None) == unit


def test_each_family_has_only_its_own_single_family_registers() -> None:
    rows = bundled_b524_register_units()
    vrc720 = {key[1:] for key in rows if key[0] == "VRC720"}
    vrc700 = {key[1:] for key in rows if key[0] == "VRC700"}
    assert vrc720 - vrc700 == {
        (0x02, 0x00, 0x0004),
        (0x02, 0x00, 0x0018),
        (0x02, 0x00, 0x00EF),
        (0x02, 0x02, 0x001A),
        (0x02, 0x03, 0x0022),
        (0x02, 0x03, 0x0023),
    }
    assert vrc700 - vrc720 == {(0x02, 0x03, 0x0007)}
    for opcode, group, register in vrc720 ^ vrc700:
        owner, other = (
            ("VRC720", "VRC700") if (opcode, group, register) in vrc720 else ("VRC700", "VRC720")
        )
        selector = {"opcode": opcode, "group": group, "register": register}
        assert b524_register_unit(family=owner, **selector) is not None
        assert b524_register_unit(family=other, **selector) is None
        assert b524_register_unit(family=None, **selector) is None


def test_without_a_family_a_unit_needs_the_same_row_in_both_families(packaged_table: Any) -> None:
    shared = b524_register_unit(family=None, opcode=0x02, group=0x00, register=0x0073)
    assert shared is not None and shared.unit == "°C"

    other = _ROW.replace("VRC720", "VRC700").replace(",min,", ",bar,")
    packaged_table(_HEADER + _ROW + other)
    assert b524_register_unit(family=None, opcode=0x02, group=0x00, register=0x0004) is None


def test_a_family_the_table_does_not_cover_has_no_unit() -> None:
    assert b524_register_unit(family="VRC999", opcode=0x02, group=0x00, register=0x0073) is None


@pytest.mark.parametrize(
    ("meta", "family"),
    [
        ({"identity": {"protocol_family": "VRC700"}}, "VRC700"),
        ({"resolved_identity": {"protocol_family": "VRC720"}}, "VRC720"),
        ({"identity": {"device_id": "ZZZZZ"}}, None),
        ({"identity": {"protocol_family": ""}}, None),
        ({}, None),
    ],
)
def test_family_is_the_one_the_artifact_identity_names(
    meta: dict[str, Any], family: str | None
) -> None:
    assert artifact_controller_family({"meta": meta}) == family


@pytest.mark.parametrize(
    ("codec", "raw_hex", "unit"),
    [
        ("EXP", "0000ac41", "°C"),
        ("HEX:4", "0000ac41", None),
        ("U32", "0000ac41", None),
        ("EXP", "0000", None),
        ("EXP", "0000ac4100", None),
        ("EXP", "", None),
        ("EXP", "not hex!", None),
        ("EXP", _NO_RAW, None),
    ],
)
def test_stored_value_needs_the_codec_and_width_of_the_table(
    codec: str, raw_hex: Any, unit: str | None
) -> None:
    entry = _exp(type=codec, raw_hex=raw_hex)
    if raw_hex is _NO_RAW:
        del entry["raw_hex"]
    found = b524_entry_unit(entry, family="VRC720", opcode=0x02, group=0x00, register=0x0073)
    assert (found.unit if found else None) == unit


# --- browser detail ---------------------------------------------------------


def _detail_unit(
    artifact: dict[str, Any], *, register: str = "0x0073", type_override: str | None = None
) -> tuple[str, str]:
    row = next(
        row for row in BrowseStore.from_artifact(artifact).rows if row.register_key == register
    )
    assert row.group_key is not None and row.instance_key is not None
    entry = artifact["operations"][row.effective_opcode]["groups"][row.group_key]["instances"][
        row.instance_key
    ]["registers"][register]
    sections = register_detail_sections(
        row=row,
        entry=entry,
        description=None,
        type_override=type_override,
        controller_family=artifact_controller_family(artifact),
    )
    (unit,) = [section for section in sections if section.title == "UNIT"]
    return unit.rows[0].value, unit.rows[0].note


_SYSTEM = ("0x02", "0x00", "0x00")


def test_detail_shows_the_unit_with_its_qualification() -> None:
    artifact = _artifact({(*_SYSTEM, "0x0073"): _exp()})
    assert _detail_unit(artifact) == ("°C", "candidate_unqualified")


@pytest.mark.parametrize(
    ("family", "expected"),
    [("VRC720", "min"), ("VRC700", "not recorded"), (None, "not recorded")],
)
def test_detail_follows_the_family_of_the_artifact(family: str | None, expected: str) -> None:
    artifact = _artifact({(*_SYSTEM, "0x0004"): _uin()}, family=family)
    assert _detail_unit(artifact, register="0x0004")[0] == expected


@pytest.mark.parametrize("entry", [_exp(type="HEX:4"), _exp(raw_hex="0000")])
def test_detail_keeps_not_recorded_for_another_codec_or_width(entry: dict[str, Any]) -> None:
    artifact = _artifact({(*_SYSTEM, "0x0073"): entry})
    assert _detail_unit(artifact) == ("not recorded", "")


@pytest.mark.parametrize(
    ("override", "expected"),
    [("U32", "not recorded"), ("HEX:4", "not recorded"), ("EXP", "°C"), ("UIN", "°C")],
)
def test_detail_drops_the_unit_while_another_codec_is_shown(override: str, expected: str) -> None:
    # UIN cannot decode four bytes, so that override leaves the stored value on screen.
    artifact = _artifact({(*_SYSTEM, "0x0073"): _exp()})
    assert _detail_unit(artifact, type_override=override)[0] == expected


@pytest.mark.parametrize(("family", "expected"), [("VRC720", "min"), ("VRC700", "not recorded")])
def test_browser_detail_pane_shows_the_unit_for_the_family(family: str, expected: str) -> None:
    artifact = _artifact({(*_SYSTEM, "0x0004"): _uin()}, family=family)

    async def exercise() -> str:
        app = browse_textual._BrowseApp(artifact, allow_write=False)
        async with app.run_test(size=(140, 45)) as pilot:
            node = next(item for item in app._store.tree_nodes if item.level == "group")
            app.query_one("#browse-tree", Tree).select_node(app._tree_node_by_ref[node.node_id])
            await pilot.pause()
            app._selected_node_id = node.node_id
            app.action_tab_state()
            await pilot.pause()
            app._refresh_table()
            await pilot.pause()
            table = app.query_one("#browse-table", DataTable)
            table.focus()
            table.move_cursor(
                row=next(
                    index
                    for index, row in enumerate(app._table_rows)
                    if row.register_key == "0x0004"
                )
            )
            await pilot.pause()
            app._refresh_detail()
            console = Console(file=io.StringIO(), width=160, legacy_windows=False)
            console.print(app.query_one("#detail-content", Static).content)
            return console.file.getvalue()  # type: ignore[attr-defined,no-any-return]

    text = asyncio.run(exercise())
    unit_block = text[text.index("UNIT") :]
    assert re.search(rf"Unit:\s+{expected}", unit_block), unit_block


# --- HTML report ------------------------------------------------------------


def _embedded_units(html: str) -> list[list[str]]:
    match = re.search(r"const B524_ENTRY_UNITS = new Map\((\[.*?\])\.map\(", html, re.S)
    if match is None:
        return []
    return json.loads(match.group(1))  # type: ignore[no-any-return]


def _embedded_artifact(html: str) -> dict[str, Any]:
    match = re.search(
        r'<script id="artifact-data" type="application/json">(.*?)</script>', html, re.S
    )
    assert match is not None
    return json.loads(match.group(1))  # type: ignore[no-any-return]


def test_report_embeds_each_unit_under_its_full_selector() -> None:
    base = (*_SYSTEM, "0x0073")
    selected = {
        base: _exp(),
        ("0x06", "0x00", "0x00", "0x0073"): _exp(read_opcode="0x06"),  # operation
        ("0x02", "0x01", "0x00", "0x0073"): _exp(),  # group: no row
        ("0x02", "0x01", "0x00", "0x0004"): _exp(),  # group: another row
        ("0x02", "0x00", "0x01", "0x0073"): _exp(type="HEX:4"),  # instance: its own codec
        ("0x02", "0x00", "0x02", "0x0073"): _exp(),  # instance
        (*_SYSTEM, "0x0039"): _exp(),  # register
    }
    rows = _embedded_units(render_html_report(_artifact(selected)))

    tail = ["EXP", "candidate_unqualified"]
    assert sorted(rows) == sorted(
        [
            [*base, "°C", *tail],
            ["0x02", "0x01", "0x00", "0x0004", "°C", *tail],
            ["0x02", "0x00", "0x02", "0x0073", "°C", *tail],
            [*_SYSTEM, "0x0039", "bar", *tail],
        ]
    )


@pytest.mark.parametrize(
    ("family", "registers"),
    [("VRC720", ["0x0004", "0x0073"]), ("VRC700", ["0x0073"]), (None, ["0x0073"])],
)
def test_report_follows_the_family_of_the_artifact(
    family: str | None, registers: list[str]
) -> None:
    artifact = _artifact(
        {(*_SYSTEM, "0x0004"): _uin(), (*_SYSTEM, "0x0073"): _exp()}, family=family
    )
    rows = _embedded_units(render_html_report(artifact))
    assert sorted(row[3] for row in rows) == registers


def test_report_without_a_unit_carries_no_unit_script() -> None:
    html = render_html_report(_artifact({(*_SYSTEM, "0x0073"): _exp(type="HEX:4")}))
    assert "B524_ENTRY_UNITS" not in html
    assert "entryUnit" not in html


def test_units_are_not_written_into_the_artifact() -> None:
    artifact = _artifact({(*_SYSTEM, "0x0073"): _exp()})
    BrowseStore.from_artifact(artifact)
    html = render_html_report(artifact)
    _detail_unit(artifact)

    for document in (artifact, _embedded_artifact(html)):
        assert document["schema_version"] == CURRENT_ARTIFACT_SCHEMA_VERSION
        registers = document["operations"]["0x02"]["groups"]["0x00"]["instances"]["0x00"]
        assert not [key for key in registers["registers"]["0x0073"] if "unit" in key]
        assert "°C" not in json.dumps(document, ensure_ascii=False)


def _node() -> str:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for the generated HTML unit checks")
    return node


def test_report_script_with_units_parses(tmp_path: Path) -> None:
    html = render_html_report(_artifact({(*_SYSTEM, "0x0073"): _exp()}))
    script = tmp_path / "report_script.js"
    script.write_text(html.split("\n    <script>\n")[1].split("    </script>")[0], encoding="utf-8")
    subprocess.run([_node(), "--check", str(script)], check=True, timeout=10)


def test_report_cell_shows_the_unit_only_for_its_own_entry_and_codec() -> None:
    html = render_html_report(_artifact({(*_SYSTEM, "0x0073"): _exp()}))
    table_start = html.index("const B524_ENTRY_UNITS")
    table = html[table_start : html.index("\n      ));", table_start) + len("\n      ));")]
    cell_start = html.index("const entryUnit = ")
    cell = html[cell_start : html.index('if (statusKind === "status_only") {', cell_start)]
    selector = [*_SYSTEM, "0x0073"]
    cases = [[*selector, "EXP"], [*selector, "HEX:4"]]
    # One neighbour per selector field.
    for position, other in enumerate(("0x06", "0x01", "0x01", "0x0039")):
        neighbour = list(selector)
        neighbour[position] = other
        cases.append([*neighbour, "EXP"])
    script = (
        table
        + "const document = {createElement: () => ({})};"
        + "const render = ([opKey, groupKey, iiKey, rrKey, selectedType]) => {"
        + "const shown = [];const td = {appendChild: (el) => shown.push(el.textContent)};"
        + cell
        + "return shown;};"
        + f"console.log(JSON.stringify({json.dumps(cases)}.map(render)));"
    )
    result = subprocess.run(
        [_node(), "-e", script], check=True, text=True, capture_output=True, timeout=10
    )

    assert json.loads(result.stdout) == [
        ["Unit: °C (candidate_unqualified)"],
        [],
        [],
        [],
        [],
        [],
    ]
