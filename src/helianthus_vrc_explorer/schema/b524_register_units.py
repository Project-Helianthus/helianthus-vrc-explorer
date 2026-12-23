"""Bundled candidate units for B524 registers, per controller family.

A unit is the unit of the value the register holds, and is resolved when a view
is built. Nothing here converts a value or writes to the artifact.
"""

from __future__ import annotations

import csv
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

from .regulator_identity import SUPPORTED_PROTOCOL_FAMILIES

_EXPECTED_FIELDS = (
    "family",
    "opcode",
    "group",
    "register",
    "unit",
    "scale",
    "offset",
    "width",
    "codec",
    "qualification",
)
KNOWN_UNITS = frozenset({"°C", "K", "bar", "min", "%"})
_QUALIFICATION = "candidate_unqualified"


@dataclass(frozen=True, slots=True)
class B524RegisterUnit:
    """Presentation unit of one register; ``width`` and ``codec`` describe the stored value."""

    unit: str
    scale: float
    offset: float
    width: int
    codec: str
    qualification: str


@cache
def bundled_b524_register_units() -> dict[tuple[str, int, int, int], B524RegisterUnit]:
    """Return candidate units keyed by ``(family, opcode, group, register)``."""

    mapping: dict[tuple[str, int, int, int], B524RegisterUnit] = {}
    resource = resources.files("helianthus_vrc_explorer.data").joinpath("b524_register_units.csv")
    with resource.open("r", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != _EXPECTED_FIELDS:
            raise ValueError("B524 register-unit catalog has an unexpected header")
        for row in reader:
            family = (row.get("family") or "").strip()
            opcode = int((row.get("opcode") or "").strip(), 0)
            group = int((row.get("group") or "").strip(), 0)
            register = int((row.get("register") or "").strip(), 0)
            unit = (row.get("unit") or "").strip()
            qualification = (row.get("qualification") or "").strip()
            if family not in SUPPORTED_PROTOCOL_FAMILIES:
                raise ValueError(f"B524 register-unit family is unknown: {family!r}")
            if not (0 <= opcode <= 0xFF and 0 <= group <= 0xFF and 0 <= register <= 0xFFFF):
                raise ValueError(f"B524 register-unit identity out of range: {row!r}")
            if unit not in KNOWN_UNITS:
                raise ValueError(f"B524 register unit is unknown: {unit!r}")
            if qualification != _QUALIFICATION:
                raise ValueError("B524 register units must remain explicitly candidate_unqualified")
            key = (family, opcode, group, register)
            if key in mapping:
                raise ValueError(f"Duplicate B524 register-unit identity: {key!r}")
            mapping[key] = B524RegisterUnit(
                unit=unit,
                scale=float((row.get("scale") or "").strip()),
                offset=float((row.get("offset") or "").strip()),
                width=int((row.get("width") or "").strip()),
                codec=(row.get("codec") or "").strip(),
                qualification=qualification,
            )
    return mapping


def artifact_controller_family(artifact: Mapping[str, Any]) -> str | None:
    """Return the controller family the artifact's identity names, if it names one."""

    meta = artifact.get("meta")
    if not isinstance(meta, Mapping):
        return None
    identity = meta.get("identity")
    if not isinstance(identity, Mapping):
        identity = meta.get("resolved_identity")
    if not isinstance(identity, Mapping):
        return None
    family = identity.get("protocol_family")
    return family if isinstance(family, str) and family else None


def b524_register_unit(
    *, family: str | None, opcode: int, group: int, register: int
) -> B524RegisterUnit | None:
    """Resolve a register's unit for one family.

    Without a family, a unit applies only when every family has the same row.
    """

    units = bundled_b524_register_units()
    if family is not None:
        return units.get((family, opcode, group, register))
    rows = {units.get((name, opcode, group, register)) for name in SUPPORTED_PROTOCOL_FAMILIES}
    return rows.pop() if len(rows) == 1 else None


def b524_entry_unit(
    entry: Mapping[str, Any] | None,
    *,
    family: str | None,
    opcode: int,
    group: int,
    register: int,
) -> B524RegisterUnit | None:
    """Return the register's unit only for a stored value of the table's codec and width."""

    unit = b524_register_unit(family=family, opcode=opcode, group=group, register=register)
    if unit is None or entry is None or entry.get("type") != unit.codec:
        return None
    raw_hex = entry.get("raw_hex")
    if not isinstance(raw_hex, str):
        return None
    try:
        width = len(bytes.fromhex(raw_hex))
    except ValueError:
        return None
    return unit if width == unit.width else None
