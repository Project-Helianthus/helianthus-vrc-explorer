"""Bundled candidate labels for coded B524 values, per controller family.

A label belongs to one family, one register and one stored width. Without a
family, a label applies only when every family has the same row. A code is the
number of the documented value type; a documented negative code is matched as
the unsigned number of the same width unless the value is stored signed.
"""

from __future__ import annotations

import csv
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

from ..artifact_schema import iter_register_entries
from .b524_register_units import artifact_controller_family
from .regulator_identity import SUPPORTED_PROTOCOL_FAMILIES

_EXPECTED_FIELDS = (
    "family",
    "opcode",
    "group",
    "register",
    "value",
    "label",
    "width",
    "qualification",
)
_LABEL = re.compile(r"[A-Z][A-Z0-9_]*\Z")
_QUALIFICATION = "candidate_unqualified"
_SIGNED_CODECS = frozenset({"I8"})


@dataclass(frozen=True, slots=True)
class B524ValueLabel:
    """Presentation annotation that carries no write or native-qualification authority.

    ``width`` is the number of bytes of the stored value the label is documented for.
    """

    label: str
    width: int
    qualification: str


@cache
def bundled_b524_value_labels() -> dict[tuple[str, int, int, int, int], B524ValueLabel]:
    """Return candidate labels keyed by ``(family, opcode, group, register, value)``."""

    mapping: dict[tuple[str, int, int, int, int], B524ValueLabel] = {}
    resource = resources.files("helianthus_vrc_explorer.data").joinpath("b524_value_labels.csv")
    with resource.open("r", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != _EXPECTED_FIELDS:
            raise ValueError("B524 value-label catalog has an unexpected header")
        for row in reader:
            family = (row.get("family") or "").strip()
            opcode = int((row.get("opcode") or "").strip(), 0)
            group = int((row.get("group") or "").strip(), 0)
            register = int((row.get("register") or "").strip(), 0)
            value = int((row.get("value") or "").strip(), 0)
            label = (row.get("label") or "").strip()
            width = int((row.get("width") or "").strip())
            qualification = (row.get("qualification") or "").strip()
            if family not in SUPPORTED_PROTOCOL_FAMILIES:
                raise ValueError(f"B524 value-label family is unknown: {family!r}")
            if not (0 <= opcode <= 0xFF and 0 <= group <= 0xFF):
                raise ValueError(f"B524 value-label namespace out of range: {row!r}")
            if not (0 <= register <= 0xFFFF and -0x80 <= value <= 0xFFFFFFFF):
                raise ValueError(f"B524 value-label scalar out of range: {row!r}")
            if _LABEL.fullmatch(label) is None:
                raise ValueError(f"B524 value label must be uppercase snake case: {label!r}")
            if qualification != _QUALIFICATION:
                raise ValueError("B524 value labels must remain explicitly candidate_unqualified")
            key = (family, opcode, group, register, value)
            if key in mapping:
                raise ValueError(f"Duplicate B524 value-label identity: {key!r}")
            mapping[key] = B524ValueLabel(label=label, width=width, qualification=qualification)
    return mapping


@cache
def _register_tables() -> dict[tuple[str, int, int, int], dict[int, B524ValueLabel]]:
    tables: dict[tuple[str, int, int, int], dict[int, B524ValueLabel]] = {}
    for (family, opcode, group, register, value), item in bundled_b524_value_labels().items():
        tables.setdefault((family, opcode, group, register), {})[value] = item
    return tables


def _family_tables(
    family: str | None, opcode: int, group: int, register: int
) -> list[dict[int, B524ValueLabel]]:
    names = SUPPORTED_PROTOCOL_FAMILIES if family is None else (family,)
    return [_register_tables().get((name, opcode, group, register), {}) for name in names]


def b524_register_value_labels(
    *, family: str | None, opcode: int, group: int, register: int
) -> dict[int, B524ValueLabel]:
    """Return one register's labels by code for a family, or those all families share."""

    first, *others = _family_tables(family, opcode, group, register)
    return {
        code: item
        for code, item in first.items()
        if all(table.get(code) == item for table in others)
    }


def b524_value_labels_complete(
    *, family: str | None, opcode: int, group: int, register: int
) -> bool:
    """Say whether those labels are the whole documented list for this artifact."""

    first, *others = _family_tables(family, opcode, group, register)
    return all(table == first for table in others)


def b524_value_label(
    *, family: str | None, opcode: int, group: int, register: int, value: int
) -> B524ValueLabel | None:
    """Resolve one operation-scoped candidate label without inferring unknown codes."""

    return b524_register_value_labels(
        family=family, opcode=opcode, group=group, register=register
    ).get(value)


def _stored_width(entry: Mapping[str, Any]) -> int | None:
    raw_hex = entry.get("raw_hex")
    if not isinstance(raw_hex, str):
        return None
    try:
        return len(bytes.fromhex(raw_hex))
    except ValueError:
        return None


def b524_entry_value_labels(
    entry: Mapping[str, Any],
    *,
    family: str | None,
    opcode: int,
    group: int,
    register: int,
) -> dict[int, B524ValueLabel]:
    """Return the register's labels by the codes this entry's stored value uses.

    Empty unless the stored value is a number of the documented width.
    """

    if not isinstance(entry.get("value"), int):
        return {}
    width = _stored_width(entry)
    signed = entry.get("type") in _SIGNED_CODECS
    labels = b524_register_value_labels(
        family=family, opcode=opcode, group=group, register=register
    )
    return {
        (code if code >= 0 or signed else code + (1 << 8 * width)): item
        for code, item in labels.items()
        if width == item.width
    }


def b524_width_is_documented(
    entry: Mapping[str, Any], *, opcode: int, group: int, register: int
) -> bool:
    """Say whether the stored value has the width the table documents for the register."""

    width = _stored_width(entry)
    return any(
        item.width == width
        for table in _family_tables(None, opcode, group, register)
        for item in table.values()
    )


def is_b524_table_annotation(entry: Mapping[str, Any]) -> bool:
    """Recognise the annotation this table writes, as opposed to any other display text."""

    value, label = entry.get("value"), entry.get("enum_resolved_name")
    return (
        entry.get("value_label_qualification") == _QUALIFICATION
        and isinstance(value, int)
        and entry.get("value_display") == f"{int(value)} ({label})"
    )


def apply_b524_value_labels(artifact: dict[str, Any]) -> None:
    """Attach presentation-only labels while preserving numeric and raw evidence.

    A table label an earlier view or release stored, which the table does not give
    for this family and width, is removed.
    """

    family = artifact_controller_family(artifact)
    for opcode_key, group_key, _instance_key, register_key, entry in iter_register_entries(
        artifact
    ):
        if opcode_key is None:
            continue
        value = entry.get("value")
        if not isinstance(value, int):
            continue
        try:
            labels = b524_entry_value_labels(
                entry,
                family=family,
                opcode=int(opcode_key, 0),
                group=int(group_key, 0),
                register=int(register_key, 0),
            )
        except ValueError:
            continue
        annotation = labels.get(value)
        if annotation is None:
            if is_b524_table_annotation(entry):
                for key in ("enum_resolved_name", "value_label_qualification", "value_display"):
                    del entry[key]
            continue
        entry["enum_resolved_name"] = annotation.label
        entry["value_label_qualification"] = annotation.qualification
        entry["value_display"] = f"{int(value)} ({annotation.label})"
