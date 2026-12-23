from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest
from rich.console import Console

from helianthus_vrc_explorer.artifact_schema import CURRENT_ARTIFACT_SCHEMA_VERSION
from helianthus_vrc_explorer.scanner.collaborators import ScanPlanners
from helianthus_vrc_explorer.scanner.observer import ScanObserver
from helianthus_vrc_explorer.scanner.plan import GroupScanPlan, make_plan_key
from helianthus_vrc_explorer.scanner.scan import (
    _apply_contextual_enum_annotations,
    _planner_primary_opcode,
    _planner_source_opcodes,
    _probe_unknown_group_opcodes,
    scan_b524,
)
from helianthus_vrc_explorer.transport.base import TransportInterface
from helianthus_vrc_explorer.transport.dummy import DummyTransport
from helianthus_vrc_explorer.ui.planner import prompt_scan_plan
from helianthus_vrc_explorer.ui.planner_textual import run_textual_scan_plan
from tests.conftest import artifact_groups, artifact_op_group


def _planners(*, classic=prompt_scan_plan, textual=run_textual_scan_plan) -> ScanPlanners:
    """Offer the interactive planners as the command layer does, with optional fakes."""
    return ScanPlanners(prompt_scan_plan=classic, load_textual_scan_plan=lambda: textual)


class RecordingTransport(TransportInterface):
    def __init__(self, inner: TransportInterface) -> None:
        self._inner = inner
        self.register_reads: list[tuple[int, int, int, int]] = []

    def send(self, dst: int, payload: bytes) -> bytes:
        if len(payload) == 6 and payload[0] in {0x02, 0x06} and payload[1] == 0x00:
            opcode = payload[0]
            group = payload[2]
            instance = payload[3]
            register = int.from_bytes(payload[4:6], byteorder="little", signed=False)
            self.register_reads.append((opcode, group, instance, register))
        return self._inner.send(dst, payload)


class InterruptingTransport(TransportInterface):
    def __init__(self, inner: TransportInterface, interrupt_after: int) -> None:
        self._inner = inner
        self._interrupt_after = interrupt_after
        self._calls = 0

    def send(self, dst: int, payload: bytes) -> bytes:
        self._calls += 1
        if self._calls > self._interrupt_after:
            raise KeyboardInterrupt
        return self._inner.send(dst, payload)


class ConstraintAwareTransport(TransportInterface):
    def __init__(
        self,
        inner: TransportInterface,
        *,
        constraints: dict[tuple[int, int], bytes] | None = None,
    ) -> None:
        self._inner = inner
        self._constraints = constraints or {}
        self.constraint_requests: list[tuple[int, int]] = []
        self.register_reads: list[tuple[int, int, int, int]] | None = getattr(
            inner, "register_reads", None
        )

    def send(self, dst: int, payload: bytes) -> bytes:
        if payload and payload[0] in {0x01, 0x07} and len(payload) == 5:
            group = payload[1]
            register = int.from_bytes(payload[3:5], "little")
            self.constraint_requests.append((group, register))
            if (group, register) in self._constraints:
                return self._constraints[(group, register)]
            # Unsupported/absent constraint entries return status-only no-data.
            return b"\x00"
        return self._inner.send(dst, payload)


class _TransientFirstProbeTransport(TransportInterface):
    def __init__(self, inner: TransportInterface) -> None:
        self._inner = inner
        self.calls: list[bytes] = []

    def send(self, dst: int, payload: bytes) -> bytes:
        self.calls.append(payload)
        if payload == bytes((0x00, 0x00, 0x00)):
            # Shared-bus ebusd-tcp can transiently return status-only 0x00 on the first probe.
            return b"\x00"
        return self._inner.send(dst, payload)


def _write_profile_fixture(path: Path, fixture: dict) -> None:
    # Keep legacy II00 rows available for explicit replay, and provide the
    # profile's II01 device row for default connected-device discovery.
    for gg, group in fixture.get("groups", {}).items():
        if int(gg, 0) not in {1, 2, 9, 10, 12, 14, 15}:
            continue
        instances = group.get("namespaces", {}).get("0x06", {}).get("instances", {})
        if "0x00" in instances and "0x01" not in instances:
            row = deepcopy(instances["0x00"])
            registers = row.setdefault("registers", {})
            registers.setdefault("0x0001", {"raw_hex": "01", "type": "BOOL", "flags": 1})
            if registers["0x0001"].get("raw_hex") == "02":
                registers["0x0001"] = {"raw_hex": "01", "type": "BOOL", "flags": 1}
            instances["0x01"] = row
    path.write_text(json.dumps(fixture), encoding="utf-8")


def _write_fixture_group_02(
    tmp_path: Path,
    *,
    descriptor: float = 1.0,
    terminator_group: str = "0x05",
) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": terminator_group}},
        "groups": {
            "0x02": {
                "descriptor_type": descriptor,
                "instances": {
                    "0x01": {
                        "registers": {
                            # Presence probe (UIN)
                            "0x0002": {"raw_hex": "0100"},
                            # Room influence type (UCH enum)
                            "0x0003": {"raw_hex": "02"},
                            # Sample float32 (EXP) value
                            "0x000f": {"raw_hex": "9a99d93f"},
                        }
                    }
                },
            }
        },
    }
    path = tmp_path / "fixture.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_group_00(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x01"}},
        "groups": {
            "0x00": {
                "descriptor_type": 3.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0000": {"raw_hex": "00"},
                        }
                    }
                },
            }
        },
    }
    path = tmp_path / "fixture_group_00.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_groups_00_and_01(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x02"}},
        "groups": {
            "0x00": {
                "descriptor_type": 3.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0000": {"raw_hex": "00"},
                        }
                    }
                },
            },
            "0x01": {
                "descriptor_type": 3.0,
                "namespaces": {
                    "0x02": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0000": {"raw_hex": "00"},
                                    "0x0001": {"raw_hex": "0100"},
                                }
                            }
                        }
                    },
                    "0x06": {
                        "instances": {
                            "0x01": {
                                "registers": {
                                    "0x0000": {"raw_hex": "00"},
                                }
                            }
                        }
                    },
                },
            },
        },
    }
    path = tmp_path / "fixture_groups_00_and_01.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_groups_00_to_05(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x06"}},
        "groups": {
            "0x00": {
                "descriptor_type": 3.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0000": {"raw_hex": "00"},
                        }
                    }
                },
            },
            "0x01": {
                "descriptor_type": 3.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0000": {"raw_hex": "00"},
                        }
                    }
                },
            },
            "0x02": {
                "descriptor_type": 1.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0002": {"raw_hex": "0100"},
                        }
                    }
                },
            },
            "0x03": {
                "descriptor_type": 1.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x001c": {"raw_hex": "00"},
                        }
                    }
                },
            },
            "0x04": {
                "descriptor_type": 6.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0000": {"raw_hex": "00"},
                        }
                    }
                },
            },
            "0x05": {
                "descriptor_type": 1.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0004": {"raw_hex": "0000803f"},
                        }
                    }
                },
            },
        },
    }
    path = tmp_path / "fixture_groups_00_to_05.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_group_0c_remote(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x0d"}},
        "groups": {
            "0x0C": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x06": {
                        "instances": {
                            "0x01": {
                                "registers": {
                                    "0x0001": {"raw_hex": "01"},
                                }
                            }
                        }
                    }
                },
            }
        },
    }
    path = tmp_path / "fixture_group_0c_remote.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_group_01_namespaces(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x02"}},
        "groups": {
            "0x01": {
                "descriptor_type": 3.0,
                "namespaces": {
                    "0x02": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0000": {"raw_hex": "02"},
                                }
                            }
                        }
                    },
                    "0x06": {
                        "instances": {
                            "0x01": {
                                "registers": {
                                    "0x0000": {"raw_hex": "06"},
                                }
                            }
                        }
                    },
                },
            }
        },
    }
    path = tmp_path / "fixture_group_01_namespaces.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_unknown_group_69(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x6a"}},
        "groups": {
            "0x69": {
                "descriptor_type": 1.0,
                "dual_namespace": True,
                "namespaces": {
                    "0x02": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0000": {"raw_hex": "00"},
                                }
                            }
                        }
                    },
                    "0x06": {
                        "instances": {
                            "0x01": {
                                "registers": {
                                    "0x0000": {"raw_hex": "00"},
                                }
                            }
                        }
                    },
                },
            }
        },
    }
    path = tmp_path / "fixture_unknown.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_unknown_group_69_with_ff(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x6a"}},
        "groups": {
            "0x69": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x06": {
                        "instances": {
                            "0x01": {
                                "registers": {
                                    "0x0000": {"raw_hex": "00"},
                                }
                            },
                            "0x08": {
                                "registers": {
                                    "0x0000": {"raw_hex": "7f"},
                                }
                            },
                        }
                    }
                },
            }
        },
    }
    path = tmp_path / "fixture_unknown_ff.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_unknown_descriptor(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x01"}},
        "groups": {
            "0x00": {
                "descriptor_type": 2.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0000": {"raw_hex": "00"},
                        }
                    }
                },
            }
        },
    }
    path = tmp_path / "fixture_unknown_descriptor.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_group_09(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x0a"}},
        "groups": {
            "0x09": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x02": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0000": {"raw_hex": "00"},
                                    "0x0001": {"raw_hex": "34"},
                                }
                            }
                        }
                    },
                    "0x06": {
                        "instances": {
                            "0x01": {
                                "registers": {
                                    "0x0000": {"raw_hex": "00"},
                                    "0x0001": {"raw_hex": "01"},
                                }
                            }
                        }
                    },
                },
            }
        },
    }
    path = tmp_path / "fixture_group_09.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_group_09_presence_divergence(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x0a"}},
        "groups": {
            "0x09": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x02": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0000": {"raw_hex": "00"},
                                    "0x0001": {"raw_hex": "34"},
                                }
                            }
                        }
                    },
                    "0x06": {
                        "instances": {
                            "0x01": {
                                "registers": {
                                    "0x0001": {"raw_hex": "00"},
                                }
                            }
                        }
                    },
                },
            }
        },
    }
    path = tmp_path / "fixture_group_09_presence_divergence.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_group_02_dual_namespace(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x03"}},
        "groups": {
            "0x00": {
                "descriptor_type": 3.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0001": {"raw_hex": "08 00 00 00"},
                        }
                    }
                },
            },
            "0x02": {
                "descriptor_type": 1.0,
                "dual_namespace": True,
                "namespaces": {
                    "0x02": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0001": {"raw_hex": "0100", "value": 1},
                                    "0x0002": {"raw_hex": "0200", "value": 2},
                                    "0x0003": {"raw_hex": "01", "value": 1},
                                    "0x0006": {"raw_hex": "00", "value": 0},
                                }
                            }
                        }
                    },
                    "0x06": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0001": {"raw_hex": "02", "value": 2},
                                    "0x0002": {"raw_hex": "03", "value": 3},
                                    "0x0003": {"raw_hex": "02", "value": 2},
                                    "0x0006": {"raw_hex": "01", "value": 1},
                                }
                            }
                        }
                    },
                },
            },
        },
    }
    path = tmp_path / "fixture_group_02_dual_namespace.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_group_02_namespace_presence_divergence(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x03"}},
        "groups": {
            "0x02": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x02": {
                        "instances": {
                            "0x00": {"registers": {"0x0002": {"raw_hex": "0100"}}},
                            "0x01": {"registers": {"0x0002": {"raw_hex": "0100"}}},
                            "0x02": {"registers": {"0x0002": {"raw_hex": "0100"}}},
                        }
                    },
                    "0x06": {
                        "instances": {
                            "0x00": {"registers": {"0x0001": {"raw_hex": "01"}}},
                            "0x02": {"registers": {"0x0001": {"raw_hex": "01"}}},
                        }
                    },
                },
            }
        },
    }
    path = tmp_path / "fixture_group_02_namespace_presence_divergence.json"
    _write_profile_fixture(path, fixture)
    return path


def _write_fixture_group_08(tmp_path: Path) -> Path:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x09"}},
        "groups": {
            "0x08": {
                "descriptor_type": 1.0,
                "instances": {
                    "0x00": {
                        "registers": {
                            "0x0001": {"raw_hex": "01"},
                            "0x0000": {"raw_hex": "00"},
                        }
                    }
                },
            }
        },
    }
    path = tmp_path / "fixture_group_08.json"
    _write_profile_fixture(path, fixture)
    return path


class _NoopObserver(ScanObserver):
    def phase_start(self, phase: str, *, total: int) -> None:  # noqa: ARG002
        return

    def phase_advance(self, phase: str, *, advance: int = 1) -> None:  # noqa: ARG002
        return

    def phase_set_total(self, phase: str, *, total: int) -> None:  # noqa: ARG002
        return

    def phase_finish(self, phase: str) -> None:  # noqa: ARG002
        return

    def status(self, message: str) -> None:  # noqa: ARG002
        return

    def log(self, message: str, *, level: str = "info") -> None:  # noqa: ARG002
        return

    def suspend(self):  # type: ignore[override]
        from contextlib import contextmanager

        @contextmanager
        def _cm():
            yield None

        return _cm()


class _RecordingObserver(_NoopObserver):
    def __init__(self) -> None:
        self.phase_starts: list[tuple[str, int]] = []
        self.phase_advances: list[tuple[str, int]] = []
        self.phase_finishes: list[str] = []

    def phase_start(self, phase: str, *, total: int) -> None:
        self.phase_starts.append((phase, total))

    def phase_advance(self, phase: str, *, advance: int = 1) -> None:
        self.phase_advances.append((phase, advance))

    def phase_finish(self, phase: str) -> None:
        self.phase_finishes.append(phase)


def test_scan_b524_scans_all_instances_and_register_range(tmp_path: Path) -> None:
    transport = RecordingTransport(DummyTransport(_write_fixture_group_02(tmp_path)))

    artifact = scan_b524(transport, dst=0x15)

    assert artifact["meta"]["destination_address"] == "0x15"
    assert artifact["meta"]["incomplete"] is False

    group = artifact_op_group(artifact, op="0x02", group="0x02")
    # v2.3: dual_namespace removed from operations-first structure
    assert group["descriptor_observed"] is None
    assert group["ii_min"] == "0x01"
    assert group["ii_max"] == "0x09"

    instance_01 = group["instances"]["0x01"]
    assert instance_01["present"] is True

    registers = instance_01["registers"]
    assert registers["0x0002"]["type"] == "UIN"
    assert registers["0x0002"]["value"] == 1
    assert registers["0x0002"]["enum_raw_name"] == "HEATING_OR_COOLING"
    assert registers["0x0002"]["enum_resolved_name"] == "HEATING"
    assert registers["0x0002"]["value_display"] == "HEATING_OR_COOLING (HEATING)"
    assert registers["0x0002"]["raw_hex"] == "0100"
    assert registers["0x0002"]["error"] is None
    assert registers["0x0003"]["enum_raw_name"] == "EXTENDED"
    assert registers["0x0003"]["enum_resolved_name"] == "EXTENDED"
    assert registers["0x0003"]["value_display"] == "EXTENDED (EXTENDED)"

    assert registers["0x000f"]["type"] == "EXP"
    assert registers["0x000f"]["value"] == pytest.approx(1.7, abs=1e-6)

    # Phase B/C: circuit discovery scans II=0x01..0x09 without stopping at gaps.
    probed_instances = sorted(
        {ii for (_opcode, gg, ii, rr) in transport.register_reads if gg == 0x02 and rr == 0x0002}
    )
    assert probed_instances == list(range(0x01, 0x0A))

    # Phase D: register scan must cover RR=0x0000..rr_max for present instances.
    scanned_registers = {
        rr for (_opcode, gg, ii, rr) in transport.register_reads if gg == 0x02 and ii == 0x01
    }
    assert scanned_registers == set(range(0x25 + 1))


def test_scan_b524_continues_when_first_directory_probe_is_status_only(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = _TransientFirstProbeTransport(DummyTransport(_write_fixture_group_02(tmp_path)))

    def _unexpected_planner(*_args, **_kwargs):
        raise AssertionError("planner should not run for non-interactive scan")

    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=False),
        planner_ui="classic",
        planners=_planners(classic=_unexpected_planner),
    )

    assert artifact["meta"]["incomplete"] is False
    assert "b524_supported" not in artifact["meta"]
    assert "b524_skip_reason" not in artifact["meta"]
    assert "0x02" in artifact_groups(artifact)
    grp = artifact_op_group(artifact, op="0x02", group="0x02")
    assert grp["instances"]["0x01"]["present"] is True
    assert transport.calls[0] == bytes((0x00, 0x00, 0x00))
    assert bytes((0x00, 0x02, 0x00)) in transport.calls


def test_scan_b524_does_not_probe_legacy_short_constraints(tmp_path: Path) -> None:
    transport = ConstraintAwareTransport(DummyTransport(_write_fixture_group_02(tmp_path)))
    artifact = scan_b524(transport, dst=0x15)
    assert artifact["meta"]["parameter_description_policy"]["enabled"] is True
    assert (
        "constraint_dictionary" not in artifact["meta"]
        or not artifact["meta"]["constraint_dictionary"]
    )
    assert transport.constraint_requests == []  # Fixture exposes read-only parameters.


def test_scan_b524_descriptions_are_targeted_during_register_scan(tmp_path: Path) -> None:
    observer = _RecordingObserver()
    scan_b524(DummyTransport(_write_fixture_group_02(tmp_path)), dst=0x15, observer=observer)
    assert "constraint_probe" not in dict(observer.phase_starts)
    assert "register_scan" in dict(observer.phase_starts)


def test_scan_b524_skips_constraint_dictionary_by_default(tmp_path: Path) -> None:
    transport = ConstraintAwareTransport(
        RecordingTransport(DummyTransport(_write_fixture_group_02(tmp_path))),
        constraints={
            (0x02, 0x02): bytes.fromhex("09020200000004000100"),
        },
    )

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
    )

    assert transport.constraint_requests == []
    assert artifact["meta"]["constraint_probe_enabled"] is False
    assert artifact["meta"]["constraint_dictionary"] == {}
    assert artifact["meta"]["constraint_scope"]["decision"] == "opcode_0x02_only"
    assert artifact["meta"]["constraint_scope"]["protocol"] == "opcode_0x01"
    regs = artifact_op_group(artifact, op="0x02", group="0x02")["instances"]["0x01"]["registers"]
    entry = regs["0x0002"]
    assert entry["constraint_source"] == "static_catalog"
    assert entry["constraint_scope"] == "unscoped_catalog"
    assert entry["constraint_provenance"] == "catalog_seeded_from_opcode_0x01"
    assert entry["constraint_type"] == "u16_range"
    assert entry["constraint_min"] == 0
    assert entry["constraint_max"] == 4


def test_scan_b524_does_not_use_unqualified_seeded_hints_for_validation(tmp_path: Path) -> None:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x05"}},
        "groups": {
            "0x02": {
                "descriptor_type": 1.0,
                "instances": {
                    "0x01": {
                        "registers": {
                            "0x0002": {"raw_hex": "0500"},
                        }
                    }
                },
            }
        },
    }
    fixture_path = tmp_path / "constraint_mismatch.json"
    _write_profile_fixture(fixture_path, fixture)

    artifact = scan_b524(
        DummyTransport(fixture_path),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
    )

    regs = artifact_op_group(artifact, op="0x02", group="0x02")["instances"]["0x01"]["registers"]
    entry = regs["0x0002"]
    assert entry["value"] == 5
    assert entry["constraint_source"] == "static_catalog"
    assert entry["constraint_qualified"] is False
    assert entry["constraint_scope"] == "unscoped_catalog"
    assert "constraint_qualification" not in entry
    assert "constraint_mismatch_reason" not in entry
    assert "constraint_mismatches" not in artifact["meta"]


def test_scan_b524_does_not_flag_remote_seeded_static_constraint_mismatch(
    tmp_path: Path,
) -> None:
    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x0a"}},
        "groups": {
            "0x09": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x02": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0001": {"raw_hex": "34"},
                                }
                            }
                        }
                    },
                    "0x06": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0001": {"raw_hex": "01"},
                                    "0x0002": {"raw_hex": "15"},
                                }
                            }
                        }
                    },
                },
            },
        },
    }
    fixture_path = tmp_path / "remote_constraint_scope.json"
    _write_profile_fixture(fixture_path, fixture)

    artifact = scan_b524(
        DummyTransport(fixture_path),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
    )

    remote_entry = artifact_op_group(artifact, op="0x06", group="0x09")["instances"]["0x01"][
        "registers"
    ]["0x0002"]
    assert remote_entry["value"] == 21
    assert "constraint_source" not in remote_entry
    assert "constraint_mismatch_reason" not in remote_entry
    assert artifact["meta"].get("constraint_mismatches") is None


def test_scan_b524_group_bounds_come_from_profile_defaults(tmp_path: Path) -> None:
    transport = RecordingTransport(DummyTransport(_write_fixture_group_02(tmp_path)))

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
    )

    plan = artifact["meta"]["scan_plan"]["groups"]["0x02"]
    assert plan["operations"]["0x02"]["rr_max"] == "0x0025"
    bounds = artifact["meta"]["group_metadata_bounds"]["0x02"]
    assert bounds["source"] == "profile"


def test_scan_b524_scans_enabled_unknown_group_via_planner(monkeypatch, tmp_path: Path) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))

    def fake_prompt_scan_plan(*_args, **_kwargs):
        return {
            make_plan_key(0x69, 0x02): GroupScanPlan(
                group=0x69,
                opcode=0x02,
                rr_max=0x0000,
                instances=(0x00,),
            ),
            make_plan_key(0x69, 0x06): GroupScanPlan(
                group=0x69,
                opcode=0x06,
                rr_max=0x0000,
                instances=(0x01,),
            ),
        }

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    assert "0x69" in artifact_groups(artifact)
    # v2.3: each OP has its own group entry
    local_group = artifact_op_group(artifact, op="0x02", group="0x69")
    remote_group = artifact_op_group(artifact, op="0x06", group="0x69")
    local_registers = local_group["instances"]["0x00"]["registers"]
    remote_registers = remote_group["instances"]["0x01"]["registers"]
    assert local_registers["0x0000"]["raw_hex"] == "00"
    assert remote_registers["0x0000"]["raw_hex"] == "00"
    assert "0x69" in artifact["meta"]["scan_plan"]["groups"]


def test_scan_b524_system_information_does_not_define_descriptor_classes(tmp_path: Path) -> None:
    artifact = scan_b524(DummyTransport(_write_fixture_unknown_descriptor(tmp_path)), dst=0x15)
    assert "unknown_descriptor_types" not in artifact["meta"].get("issue_suggestion", {})
    assert len(artifact["meta"]["system_information"]) == 18


def test_scan_b524_scans_absent_instances_when_planner_overrides(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = RecordingTransport(DummyTransport(_write_fixture_group_02(tmp_path)))

    def fake_prompt_scan_plan(*_args, **_kwargs):
        return {
            make_plan_key(0x02, 0x02): GroupScanPlan(
                group=0x02,
                opcode=0x02,
                rr_max=0x0002,
                instances=(
                    0x01,  # present (fixture)
                    0x02,  # absent (forced by planner override)
                ),
            )
        }

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    group = artifact_op_group(artifact, op="0x02", group="0x02")
    assert group["instances"]["0x01"]["present"] is True

    absent = group["instances"]["0x02"]
    assert absent["present"] is False
    assert set(absent["registers"].keys()) == {"0x0000", "0x0001", "0x0002"}

    scanned_registers = {
        rr
        for (opcode, gg, ii, rr) in transport.register_reads
        if opcode == 0x02 and gg == 0x02 and ii == 0x02
    }
    assert scanned_registers == set(range(0x0002 + 1))


def test_scan_instanced_group_zero_descriptor(tmp_path: Path) -> None:
    transport = RecordingTransport(
        DummyTransport(_write_fixture_group_02(tmp_path, descriptor=0.0, terminator_group="0x03"))
    )

    artifact = scan_b524(transport, dst=0x15)

    group = artifact_op_group(artifact, op="0x02", group="0x02")
    # v2.3: dual_namespace removed from operations-first structure
    assert group["descriptor_observed"] is None
    assert group["discovery_advisory"]["kind"] == "profile_register_candidate"
    assert group["discovery_advisory"]["semantic_authority"] is False
    assert group["discovery_advisory"]["proven_register_opcodes"] == ["0x02", "0x06"]
    assert group["instances"]["0x01"]["present"] is True
    assert group["instances"].get("0x02", {}).get("present") is not True

    probed_instances = sorted(
        {ii for (_opcode, gg, ii, rr) in transport.register_reads if gg == 0x02 and rr == 0x0002}
    )
    assert probed_instances == list(range(0x01, 0x09 + 1))


def test_scan_singleton_group_nonzero_descriptor(tmp_path: Path) -> None:
    transport = RecordingTransport(DummyTransport(_write_fixture_group_00(tmp_path)))

    artifact = scan_b524(transport, dst=0x15)

    group = artifact_op_group(artifact, op="0x02", group="0x00")
    # v2.3: dual_namespace removed from operations-first structure
    assert group["descriptor_observed"] is None
    assert group["discovery_advisory"]["kind"] == "profile_register_candidate"
    assert group["discovery_advisory"]["semantic_authority"] is False
    assert "descriptor_mismatch" not in group["discovery_advisory"]
    assert group["discovery_advisory"]["proven_register_opcodes"] == ["0x02"]
    assert set(group["instances"]) == {"0x00"}
    # GG=0x00 is always_on in recommended, so it appears in the scan plan.
    assert "0x00" in artifact["meta"]["scan_plan"]["groups"]


def test_artifact_schema_version(tmp_path: Path) -> None:
    artifact = scan_b524(DummyTransport(_write_fixture_group_00(tmp_path)), dst=0x15)

    assert artifact["schema_version"] == CURRENT_ARTIFACT_SCHEMA_VERSION
    contract = artifact["meta"]["artifact_contract"]
    assert contract["operation_identity_keys"] == "opcode_hex"
    assert contract["operation_labels"] == "presentation_only"
    # v2.3: operations-first, dual_namespace removed
    assert (
        contract["b524_row_identity"]["dedupe_key_format"]
        == "<group>:<operation>:<instance>:<register>"
    )
    assert "round_trip_stability" in contract["b524_row_identity"]


def test_artifact_dual_namespace_structure(monkeypatch, tmp_path: Path) -> None:
    import sys

    transport = RecordingTransport(DummyTransport(_write_fixture_group_09(tmp_path)))

    def fake_prompt_scan_plan(*_args, **_kwargs):
        return {
            make_plan_key(0x09, 0x02): GroupScanPlan(
                group=0x09,
                opcode=0x02,
                rr_max=0x0000,
                instances=(0x00,),
            ),
            make_plan_key(0x09, 0x06): GroupScanPlan(
                group=0x09,
                opcode=0x06,
                rr_max=0x0000,
                instances=(0x01,),
            ),
        }

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    # v2.3: each OP has its own group entry
    local_group = artifact_op_group(artifact, op="0x02", group="0x09")
    remote_group = artifact_op_group(artifact, op="0x06", group="0x09")
    assert local_group["name"] == "Ventilation"
    assert remote_group["name"] == "Remote Control Regulators (VRC7xx, VRT38x)"
    assert local_group["ii_max"] == "0x0a"
    assert remote_group["ii_max"] == "0x08"
    assert (
        local_group["discovery_advisory"]["instance_discovery_decision"]["decision"]
        == "independent_per_operation"
    )
    assert local_group["availability_contract"]["namespace_relationship"] == "independent"
    assert local_group["availability_contract"]["probe_register"] == "0x0001"
    assert remote_group["availability_contract"]["probe_register"] == "0x0001"
    assert local_group["availability_probes"]["0x00"]["raw_hex"] == "34"
    assert remote_group["availability_probes"]["0x01"]["raw_hex"] == "01"
    assert local_group["instances"]["0x00"]["registers"]["0x0000"]["read_opcode"] == "0x02"
    assert (
        local_group["instances"]["0x00"]["registers"]["0x0000"]["read_opcode_label"]
        == "GetParameter"
    )
    assert remote_group["instances"]["0x01"]["registers"]["0x0000"]["read_opcode"] == "0x06"
    assert (
        remote_group["instances"]["0x01"]["registers"]["0x0000"]["read_opcode_label"]
        == "GetDeviceParameter"
    )

    scan_plan = artifact["meta"]["scan_plan"]["groups"]["0x09"]
    assert set(scan_plan["operations"]) == {"0x02", "0x06"}

    scanned_opcodes = {
        opcode
        for (opcode, gg, ii, rr) in transport.register_reads
        if gg == 0x09 and rr in {0x0000, 0x0001}
    }
    assert scanned_opcodes == {0x02, 0x06}


def test_dual_namespace_presence_is_independent_and_retains_raw_probe_evidence(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = RecordingTransport(
        DummyTransport(_write_fixture_group_09_presence_divergence(tmp_path))
    )

    def fake_prompt_scan_plan(*_args, **_kwargs):
        return {
            make_plan_key(0x09, 0x02): GroupScanPlan(
                group=0x09,
                opcode=0x02,
                rr_max=0x0000,
                instances=(0x00,),
            ),
            make_plan_key(0x09, 0x06): GroupScanPlan(
                group=0x09,
                opcode=0x06,
                rr_max=0x0000,
                instances=(),
            ),
        }

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    local_ns = artifact_op_group(artifact, op="0x02", group="0x09")
    remote_ns = artifact_op_group(artifact, op="0x06", group="0x09")

    assert local_ns["availability_contract"]["namespace_relationship"] == "independent"
    assert remote_ns["availability_contract"]["namespace_relationship"] == "independent"
    assert local_ns["availability_probes"]["0x00"]["present"] is True
    assert local_ns["availability_probes"]["0x00"]["raw_hex"] == "34"
    assert remote_ns["availability_probes"]["0x01"]["present"] is False
    assert remote_ns["availability_probes"]["0x01"]["reply_hex"] == "0109010000"
    assert remote_ns["availability_probes"]["0x01"]["type"] == "BOOL"
    assert set(local_ns["instances"]) == {"0x00"}
    assert remote_ns["instances"] == {}
    remote_reads = {
        rr for (opcode, gg, _ii, rr) in transport.register_reads if opcode == 0x06 and gg == 0x09
    }
    assert remote_reads == {0x0001}


def test_artifact_single_namespace_unchanged(tmp_path: Path) -> None:
    artifact = scan_b524(DummyTransport(_write_fixture_group_02(tmp_path)), dst=0x15)

    group = artifact_op_group(artifact, op="0x02", group="0x02")
    # v2.3: dual_namespace removed from operations-first structure
    assert "namespaces" not in group
    assert group["ii_max"] == "0x09"
    assert set(group["instances"]) >= {"0x01", "0x09"}


def test_artifact_register_flags_present(tmp_path: Path) -> None:
    artifact = scan_b524(DummyTransport(_write_fixture_group_02(tmp_path)), dst=0x15)

    regs = artifact_op_group(artifact, op="0x02", group="0x02")["instances"]["0x01"]["registers"]
    entry = regs["0x0002"]

    assert entry["flags"] == 0x01
    assert entry["flags_access"] == "read_only_visible"
    assert entry["read_opcode_label"] == "GetParameter"


def test_contextual_enum_annotations_do_not_relabel_remote_namespace(tmp_path: Path) -> None:
    fixture_path = _write_fixture_group_02_dual_namespace(tmp_path)
    # Load as v2.2 and migrate to v2.3 for _apply_contextual_enum_annotations
    from helianthus_vrc_explorer.artifact_schema import migrate_artifact_schema

    raw = json.loads(fixture_path.read_text(encoding="utf-8"))
    artifact, _ = migrate_artifact_schema(raw)
    _apply_contextual_enum_annotations(artifact)

    local_registers = artifact_op_group(artifact, op="0x02", group="0x02")["instances"]["0x00"][
        "registers"
    ]
    remote_registers = artifact_op_group(artifact, op="0x06", group="0x02")["instances"]["0x00"][
        "registers"
    ]
    assert local_registers["0x0001"]["enum_resolved_name"] == "DIRECT_HEATING_CIRCUIT"
    assert local_registers["0x0002"]["enum_resolved_name"] == "FIXED_VALUE"
    assert local_registers["0x0003"]["enum_resolved_name"] == "ACTIVE"

    assert "enum_resolved_name" not in remote_registers["0x0001"]
    assert "enum_resolved_name" not in remote_registers["0x0002"]
    assert "enum_resolved_name" not in remote_registers["0x0003"]
    assert "value_display" not in remote_registers["0x0001"]
    assert "value_display" not in remote_registers["0x0002"]
    assert "value_display" not in remote_registers["0x0003"]


def test_group_08_remote_namespace_only_marks_present_instances(
    monkeypatch, tmp_path: Path
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_group_08(tmp_path))

    def fake_prompt_scan_plan(*_args, **_kwargs):
        return {
            make_plan_key(0x08, 0x02): GroupScanPlan(
                group=0x08,
                opcode=0x02,
                rr_max=0x0000,
                instances=(0x00,),
            ),
            make_plan_key(0x08, 0x06): GroupScanPlan(
                group=0x08,
                opcode=0x06,
                rr_max=0x0000,
                instances=(0x01,),
            ),
        }

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    # v2.3: each OP has its own group entry
    local_group = artifact_op_group(artifact, op="0x02", group="0x08")
    remote_group = artifact_op_group(artifact, op="0x06", group="0x08")
    assert local_group["ii_max"] == "0x0a"
    assert remote_group["ii_max"] == "0x08"
    local_instances = set(local_group["instances"])
    remote_instances = set(remote_group["instances"])
    assert "0x00" in local_instances
    assert "0x01" in remote_instances
    # Regression guard: group 0x08 stays instanced via ii_max, without forcing
    # all local slots into the artifact when only one local slot is evidenced.
    assert local_instances == {"0x00"}


def test_type_hint_propagation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    from helianthus_vrc_explorer.schema.myvaillant_map import MyvaillantRegisterMap

    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x0a"}},
        "groups": {
            "0x09": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x06": {
                        "instances": {
                            "0x00": {
                                "registers": {
                                    "0x0001": {"raw_hex": "01"},
                                    "0x0004": {"raw_hex": "021703"},
                                }
                            }
                        }
                    }
                },
            }
        },
    }
    fixture_path = tmp_path / "fixture_fw.json"
    _write_profile_fixture(fixture_path, fixture)

    map_path = tmp_path / "myvaillant_map.csv"
    map_path.write_text(
        "\n".join(
            [
                "group,instance,register,leaf,ebusd_name,register_class,type_hint,opcode",
                "0x09,*,0x0004,radio_device_firmware,,state,FW,0x06",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    def fake_prompt_scan_plan(*_args, **_kwargs):
        return {
            make_plan_key(0x09, 0x06): GroupScanPlan(
                group=0x09,
                opcode=0x06,
                rr_max=0x0004,
                instances=(0x01,),
            ),
        }

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        DummyTransport(fixture_path),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        myvaillant_map=MyvaillantRegisterMap.from_path(map_path),
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    entry = artifact_op_group(artifact, op="0x06", group="0x09")["instances"]["0x01"]["registers"][
        "0x0004"
    ]
    assert entry["register_name"] == "device_firmware_version"
    assert entry["type"] == "FWU"
    assert entry["value"] == "02.23.03"
    assert entry["register_class"] == "state"


def test_scan_b524_replays_dual_namespace_fixture_end_to_end(
    dual_namespace_scan_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import sys

    import helianthus_vrc_explorer.scanner.scan as scan_mod
    from helianthus_vrc_explorer.scanner.director import DiscoveredGroup
    from helianthus_vrc_explorer.scanner.register import (
        InstanceAvailabilityProbe,
        namespace_availability_contract,
    )
    from helianthus_vrc_explorer.schema.myvaillant_map import MyvaillantRegisterMap

    transport = RecordingTransport(DummyTransport(dual_namespace_scan_path))

    def fake_prompt_scan_plan(*_args, **_kwargs):
        return {
            make_plan_key(0x00, 0x02): GroupScanPlan(
                group=0x00,
                opcode=0x02,
                rr_max=0x0004,
                instances=(0x00,),
            ),
            make_plan_key(0x09, 0x02): GroupScanPlan(
                group=0x09,
                opcode=0x02,
                rr_max=0x0007,
                instances=(0x00, 0x01),
            ),
            make_plan_key(0x09, 0x06): GroupScanPlan(
                group=0x09,
                opcode=0x06,
                rr_max=0x0007,
                instances=(0x01,),
            ),
            make_plan_key(0x0C, 0x06): GroupScanPlan(
                group=0x0C,
                opcode=0x06,
                rr_max=0x0007,
                instances=(0x01,),
            ),
        }

    monkeypatch.setattr(
        scan_mod,
        "discover_groups",
        lambda *_args, **_kwargs: [
            DiscoveredGroup(group=0x00, descriptor=3.0),
            DiscoveredGroup(group=0x09, descriptor=1.0),
            DiscoveredGroup(group=0x0C, descriptor=1.0),
        ],
    )
    monkeypatch.setattr(
        scan_mod,
        "probe_instance_availability",
        lambda *_args, **kwargs: InstanceAvailabilityProbe(
            present=(
                kwargs["instance"] in {0x00, 0x01}
                if kwargs["group"] == 0x09
                else (kwargs["group"] == 0x0C and kwargs["instance"] == 0x01)
            ),
            contract=namespace_availability_contract(
                group=kwargs["group"],
                opcode=kwargs["opcode"],
            ),
            evidence=None,
        ),
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    map_path = tmp_path / "myvaillant_map.csv"
    map_path.write_text(
        "\n".join(
            [
                "group,instance,register,leaf,ebusd_name,register_class,type_hint,opcode",
                "0x09,*,0x0004,radio_device_firmware_local,,state,FW,0x02",
                "0x09,*,0x0004,radio_device_firmware,,state,FW,0x06",
                "0x0C,*,0x0004,device_firmware_version,,state,FW,0x06",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        myvaillant_map=MyvaillantRegisterMap.from_path(map_path),
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    assert artifact["schema_version"] == CURRENT_ARTIFACT_SCHEMA_VERSION
    local_inst = artifact_op_group(artifact, op="0x02", group="0x09")["instances"]["0x00"]
    local_fw = local_inst["registers"]["0x0004"]
    remote_inst = artifact_op_group(artifact, op="0x06", group="0x09")["instances"]["0x01"]
    remote_temperature = remote_inst["registers"]["0x0007"]

    assert local_fw["type"] == "FW"
    assert local_fw["value"] == "03.17.02"
    assert local_fw["flags_access"] == "read_only_visible"
    assert local_fw["register_name"] == "ventilation_status_special_operating_mode"
    assert remote_temperature["type"] == "EXP"
    assert remote_temperature["value"] == 22.5
    assert remote_temperature["flags_access"] == "read_only_visible"
    assert (0x02, 0x09, 0x00, 0x0004) in transport.register_reads
    assert (0x06, 0x09, 0x01, 0x0007) in transport.register_reads
    assert (0x06, 0x09, 0x00, 0x0004) not in transport.register_reads


def test_scan_b524_normalizes_legacy_aggressive_preset_to_full_for_textual_default_plan(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))
    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(
        _groups,
        *,
        request_rate_rps,
        default_plan,
        default_preset,
        system_information,
        operation_requests,
        operation_selection,
    ):
        assert isinstance(operation_requests, list)
        assert isinstance(operation_selection, list)
        assert len(operation_requests) == len(operation_selection)
        captured["default_preset"] = default_preset
        captured["default_plan"] = default_plan
        captured["request_rate_rps"] = request_rate_rps
        captured["system_information"] = system_information
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="aggressive",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    assert captured["default_preset"] == "full"
    default_plan = captured["default_plan"]
    assert isinstance(default_plan, dict)
    # After preset simplification, "full" includes ALL groups (incl. unknown)
    assert make_plan_key(0x69, 0x02) not in default_plan
    assert make_plan_key(0x69, 0x06) not in default_plan


def test_scan_b524_normalizes_exhaustive_preset_to_research_for_textual_default_plan(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))
    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(
        _groups,
        *,
        request_rate_rps,
        default_plan,
        default_preset,
        system_information,
        operation_requests,
        operation_selection,
    ):
        assert isinstance(operation_requests, list)
        assert isinstance(operation_selection, list)
        assert len(operation_requests) == len(operation_selection)
        captured["default_preset"] = default_preset
        captured["default_plan"] = default_plan
        captured["request_rate_rps"] = request_rate_rps
        captured["system_information"] = system_information
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="exhaustive",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    assert captured["default_preset"] == "research"
    default_plan = captured["default_plan"]
    assert isinstance(default_plan, dict)
    assert make_plan_key(0x69, 0x02) in default_plan
    assert make_plan_key(0x69, 0x06) in default_plan


def test_scan_b524_normalizes_conservative_preset_to_recommended_for_textual_default_plan(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))
    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(
        _groups,
        *,
        request_rate_rps,
        default_plan,
        default_preset,
        system_information,
        operation_requests,
        operation_selection,
    ):
        assert isinstance(operation_requests, list)
        assert isinstance(operation_selection, list)
        assert len(operation_requests) == len(operation_selection)
        captured["default_preset"] = default_preset
        captured["default_plan"] = default_plan
        captured["request_rate_rps"] = request_rate_rps
        captured["system_information"] = system_information
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="conservative",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    assert captured["default_preset"] == "recommended"


def test_scan_b524_applies_research_preset_in_non_interactive_mode(tmp_path: Path) -> None:
    artifact = scan_b524(
        DummyTransport(_write_fixture_unknown_group_69(tmp_path)),
        dst=0x15,
        planner_ui="auto",
        planner_preset="research",
    )

    scan_plan = artifact["meta"]["scan_plan"]["groups"]
    assert "0x69" in scan_plan
    # v2.3: operations-first scan plan
    assert set(scan_plan["0x69"]["operations"]) == {"0x02", "0x06"}
    for op in ("0x02", "0x06"):
        assert scan_plan["0x69"]["operations"][op]["rr_max"] == "0x00ff"
        expected_instances = range(0x01, 0x09) if op == "0x06" else range(0x0B)
        assert scan_plan["0x69"]["operations"][op]["instances"] == [
            f"0x{ii:02x}" for ii in expected_instances
        ]

    # v2.3: each OP has its own group entry
    local_group = artifact_op_group(artifact, op="0x02", group="0x69")
    remote_group = artifact_op_group(artifact, op="0x06", group="0x69")
    assert local_group["instances"]["0x00"]["present"] is True
    assert remote_group["instances"]["0x01"]["present"] is True


def test_scan_b524_full_preset_uses_profile_groups_not_system_information_ids(
    tmp_path: Path,
) -> None:
    artifact = scan_b524(
        DummyTransport(_write_fixture_unknown_group_69(tmp_path)), dst=0x15, planner_preset="full"
    )
    assert "0x69" not in artifact["meta"]["scan_plan"]["groups"]
    assert "0x02" in artifact["meta"]["scan_plan"]["groups"]


def test_scan_b524_recommended_plan_keeps_namespace_rr_max(tmp_path: Path) -> None:
    artifact = scan_b524(
        DummyTransport(_write_fixture_group_09(tmp_path)),
        dst=0x15,
        planner_ui="auto",
        planner_preset="recommended",
    )

    plan = artifact["meta"]["scan_plan"]["groups"]["0x09"]
    assert plan["multi_op"] is True
    assert plan["operations"]["0x02"]["rr_max"] == "0x000f"
    assert plan["operations"]["0x06"]["rr_max"] == "0x0035"
    # Recommended keeps only the namespace rows with affirmative instance
    # evidence; the no-instance peer remains planner-visible but unselected.
    assert artifact["meta"]["scan_plan"]["estimated_register_requests"] == 326


def test_scan_b524_instance_discovery_runs_local_namespace_before_remote(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    import helianthus_vrc_explorer.scanner.scan as scan_mod
    from helianthus_vrc_explorer.scanner.director import DiscoveredGroup

    fixture = {
        "meta": {"dummy_transport": {"directory_terminator_group": "0x0b"}},
        "groups": {
            "0x09": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x02": {"instances": {"0x00": {"registers": {"0x0001": {"raw_hex": "34"}}}}},
                    "0x06": {"instances": {"0x00": {"registers": {"0x0001": {"raw_hex": "01"}}}}},
                },
            },
            "0x0A": {
                "descriptor_type": 1.0,
                "namespaces": {
                    "0x02": {"instances": {"0x00": {"registers": {"0x0001": {"raw_hex": "34"}}}}},
                    "0x06": {"instances": {"0x00": {"registers": {"0x0001": {"raw_hex": "01"}}}}},
                },
            },
        },
    }
    fixture_path = tmp_path / "fixture_group_09_0a_order.json"
    _write_profile_fixture(fixture_path, fixture)

    transport = RecordingTransport(DummyTransport(fixture_path))

    monkeypatch.setattr(
        scan_mod,
        "discover_groups",
        lambda *_args, **_kwargs: [
            DiscoveredGroup(group=0x09, descriptor=1.0),
            DiscoveredGroup(group=0x0A, descriptor=1.0),
        ],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=lambda *_args, **_kwargs: {}),
    )

    presence_reads = [
        opcode
        for (opcode, gg, _ii, rr) in transport.register_reads
        if gg in {0x09, 0x0A} and rr == 0x0001
    ]
    first_remote_index = next(
        index for index, opcode in enumerate(presence_reads) if opcode == 0x06
    )
    assert all(opcode == 0x02 for opcode in presence_reads[:first_remote_index])
    assert all(opcode == 0x06 for opcode in presence_reads[first_remote_index:])


def test_planner_source_opcodes_surface_both_local_and_remote_for_planner_visibility() -> None:
    # Planner visibility is intentionally broad:
    # "All groups must appear. Plain and simple."
    assert _planner_source_opcodes(0x00) == (0x02,)
    assert _planner_source_opcodes(0x01) == (0x02, 0x06)
    assert _planner_source_opcodes(0x02) == (0x02, 0x06)
    assert _planner_source_opcodes(0x06) == (0x02, 0x06)
    assert _planner_source_opcodes(0x07) == (0x02, 0x06)
    assert _planner_source_opcodes(0x0B) == (0x02, 0x06)
    assert _planner_source_opcodes(0x0C) == (0x02, 0x06)


def test_planner_primary_opcode_prefers_resolved_remote_only_namespace() -> None:
    planner_opcodes = _planner_source_opcodes(0x0C)

    assert (
        _planner_primary_opcode(
            group=0x0C,
            planner_opcodes=planner_opcodes,
            resolved_opcodes=(0x06,),
        )
        == 0x06
    )


def test_scan_b524_disabled_planner_skips_interactive_planner_even_on_tty(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))

    def _unexpected(*_args, **_kwargs):
        raise AssertionError("planner should stay disabled")

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="disabled",
        planner_preset="recommended",
        planners=_planners(classic=_unexpected, textual=_unexpected),
    )

    assert artifact["meta"]["incomplete"] is False


def test_scan_unknown_group_probes_both_opcodes_and_two_instances(tmp_path: Path) -> None:
    transport = RecordingTransport(DummyTransport(_write_fixture_unknown_group_69(tmp_path)))

    artifact = scan_b524(
        transport,
        dst=0x15,
        planner_ui="auto",
        planner_preset="research",
    )

    local_group = artifact_op_group(artifact, op="0x02", group="0x69")
    assert local_group["descriptor_observed"] is None
    # The profile convention starts OP06 at II=01 and confines it to II=01..08.
    assert "0x69" in artifact["operations"]["0x02"]["groups"]
    assert "0x69" in artifact["operations"]["0x06"]["groups"]
    probed_instances = {
        (opcode, ii)
        for (opcode, gg, ii, rr) in transport.register_reads
        if gg == 0x69 and rr == 0x0000 and ii in {0x00, 0x01, 0x08}
    }
    assert probed_instances >= {
        (0x02, 0x00),
        (0x02, 0x01),
        (0x06, 0x01),
    }


@pytest.mark.parametrize("status", [b"\x00", b"\xff"])
def test_probe_unknown_group_opcodes_keeps_status_only_access_unknown(status: bytes) -> None:
    class _StatusOnlyProbeTransport(TransportInterface):
        def send(self, dst: int, payload: bytes) -> bytes:  # noqa: ARG002
            if payload == bytes((0x02, 0x00, 0x69, 0x00, 0x00, 0x00)):
                return status
            if payload == bytes((0x06, 0x00, 0x69, 0x01, 0x00, 0x00)):
                return b"\x01\x69\x00\x00\x01"
            raise AssertionError(f"unexpected probe payload: {payload.hex()}")

    opcodes, probe_summary = _probe_unknown_group_opcodes(
        _StatusOnlyProbeTransport(),
        dst=0x15,
        group=0x69,
        observer=None,
    )

    assert opcodes == (0x06,)
    assert probe_summary["responsive_opcodes"] == ["0x06"]
    candidate = probe_summary["candidates"]["0x02"]
    assert candidate["flags_access"] is None
    assert candidate["response_state"] == "status_only"
    assert candidate["reply_hex"] == status.hex()
    assert candidate["raw_hex"] is None
    assert candidate["error"] is None
    assert candidate["responsive"] is False


def test_probe_unknown_group_opcodes_treats_empty_reply_as_responsive() -> None:
    class _NoResponseProbeTransport(TransportInterface):
        def send(self, dst: int, payload: bytes) -> bytes:  # noqa: ARG002
            if payload == bytes((0x02, 0x00, 0x69, 0x00, 0x00, 0x00)):
                return b""
            if payload == bytes((0x06, 0x00, 0x69, 0x01, 0x00, 0x00)):
                return b"\x01\x69\x00\x00\x01"
            raise AssertionError(f"unexpected probe payload: {payload.hex()}")

    opcodes, probe_summary = _probe_unknown_group_opcodes(
        _NoResponseProbeTransport(),
        dst=0x15,
        group=0x69,
        observer=None,
    )

    assert opcodes == (0x02, 0x06)
    assert probe_summary["responsive_opcodes"] == ["0x02", "0x06"]
    assert probe_summary["candidates"]["0x02"]["response_state"] == "empty_reply"
    assert probe_summary["candidates"]["0x02"]["error"] is None
    assert probe_summary["candidates"]["0x02"]["flags_access"] is None
    assert probe_summary["candidates"]["0x02"]["responsive"] is True


def test_scan_unknown_group_uses_bounded_op06_instances_after_readable_probe(
    tmp_path: Path,
) -> None:
    transport = RecordingTransport(
        DummyTransport(_write_fixture_unknown_group_69_with_ff(tmp_path))
    )

    artifact = scan_b524(
        transport,
        dst=0x15,
        planner_ui="auto",
        planner_preset="research",
    )

    # Group 0x69 is only responsive on OP=0x06 per the fixture
    group = artifact_op_group(artifact, op="0x06", group="0x69")
    assert group["ii_max"] == "0x08"
    remote_instances = group["instances"]
    assert remote_instances["0x01"]["present"] is True
    assert remote_instances["0x08"]["present"] is True

    assert "0x69" in artifact["meta"]["scan_plan"]["groups"]
    plan_group = artifact["meta"]["scan_plan"]["groups"]["0x69"]
    assert plan_group["rr_max"] == "0x00ff"
    assert plan_group["instances"][-1] == "0x08"

    advisory = group["discovery_advisory"]
    assert advisory["proven_register_opcodes"] == ["0x06"]
    assert advisory["opcode_probe"]["responsive_opcodes"] == ["0x06"]

    local_reads = {
        (opcode, ii, rr)
        for (opcode, gg, ii, rr) in transport.register_reads
        if gg == 0x69 and opcode == 0x02
    }
    assert local_reads == {(0x02, ii, rr) for ii in (0, 1) for rr in (0, 1)}
    assert (0x06, 0x69, 0x08, 0x0000) in transport.register_reads
    assert (0x06, 0x69, 0xFF, 0x0000) not in transport.register_reads


@pytest.mark.parametrize("group", [0x0D, 0x0E])
@pytest.mark.parametrize("planner_ui", ["textual", "classic"])
def test_interactive_planner_preserves_explicit_routes_outside_native_inventory(
    monkeypatch,
    tmp_path: Path,
    group: int,
    planner_ui: str,
) -> None:
    import sys

    from textual.app import App

    from helianthus_vrc_explorer.ui.planner import _build_default_plan

    transport = RecordingTransport(DummyTransport(_write_fixture_groups_00_and_01(tmp_path)))
    key = make_plan_key(group, 0x02)
    requested = GroupScanPlan(
        group=group, opcode=0x02, rr_max=0x0003, instances=(0x00,), registers=(0x0001, 0x0003)
    )

    def classic_accept_default(_console, groups, **kwargs):
        return _build_default_plan(
            {row.key: row for row in groups},
            kwargs["default_plan"],
            default_preset="custom",
        )

    original_run = App.run

    async def save_plan(pilot):
        await pilot.press("s")

    def headless_run(app, *_args, **_kwargs):
        return original_run(app, headless=True, auto_pilot=save_plan)

    monkeypatch.setattr(App, "run", headless_run)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui=planner_ui,
        planner_preset="custom",
        explicit_plan={key: requested},
        probe_constraints=False,
        planners=_planners(classic=classic_accept_default),
    )
    operation_plan = artifact["meta"]["scan_plan"]["groups"][f"0x{group:02x}"]["operations"]["0x02"]
    assert operation_plan["registers"] == ["0x0001", "0x0003"]
    assert operation_plan["instances"] == ["0x00"]
    assert (0x02, group, 0x00, 0x0001) in transport.register_reads
    assert (0x02, group, 0x00, 0x0003) in transport.register_reads
    assert (0x02, group, 0x00, 0x0002) not in transport.register_reads


def test_scan_b524_textual_failure_falls_back_to_classic_in_auto_mode(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))
    classic_called = {"count": 0}

    def fake_run_textual_scan_plan(*_args, **_kwargs):
        raise RuntimeError("textual init failed")

    def fake_prompt_scan_plan(*_args, **kwargs):
        classic_called["count"] += 1
        default_plan = kwargs.get("default_plan")
        assert isinstance(default_plan, dict)
        return default_plan

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="auto",
        planner_preset="recommended",
        planners=_planners(classic=fake_prompt_scan_plan, textual=fake_run_textual_scan_plan),
    )

    assert artifact["meta"]["incomplete"] is False
    assert classic_called["count"] >= 1


def _unloadable_textual_planner():
    raise ImportError("textual planner module unavailable")


def test_scan_b524_unloadable_textual_planner_falls_back_to_classic_in_auto_mode(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))
    classic_calls: list[object] = []
    logs: list[tuple[str, str]] = []

    class _LoggingObserver(_NoopObserver):
        def log(self, message: str, *, level: str = "info") -> None:
            logs.append((level, message))

    def fake_prompt_scan_plan(*_args, **kwargs):
        classic_calls.append(kwargs["default_plan"])
        return kwargs["default_plan"]

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_LoggingObserver(),
        console=Console(force_terminal=True),
        planner_ui="auto",
        planners=ScanPlanners(
            prompt_scan_plan=fake_prompt_scan_plan,
            load_textual_scan_plan=_unloadable_textual_planner,
        ),
    )

    assert artifact["meta"]["incomplete"] is False
    assert len(classic_calls) == 1
    assert ("warn", "Textual planner unavailable; falling back to classic planner.") in logs


def test_scan_b524_unloadable_textual_planner_raises_in_forced_textual_mode(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))

    def _unexpected(*_args, **_kwargs):
        raise AssertionError("forced textual mode must not fall back to the classic planner")

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    with pytest.raises(RuntimeError, match="Textual planner requested but unavailable"):
        scan_b524(
            transport,
            dst=0x15,
            observer=_NoopObserver(),
            console=Console(force_terminal=True),
            planner_ui="textual",
            planners=ScanPlanners(
                prompt_scan_plan=_unexpected,
                load_textual_scan_plan=_unloadable_textual_planner,
            ),
        )


@pytest.mark.parametrize("planner_ui", ["auto", "classic", "textual"])
def test_scan_b524_without_planners_scans_default_plan_on_tty(
    monkeypatch,
    tmp_path: Path,
    planner_ui: str,
) -> None:
    import sys

    import helianthus_vrc_explorer.scanner.scan as scan_mod

    fixture = _write_fixture_group_02(tmp_path)
    baseline = scan_b524(DummyTransport(fixture), dst=0x15, planner_ui="disabled")
    hotkey_states: list[bool] = []

    class _Hotkeys:
        def __init__(self, *, enabled: bool) -> None:
            hotkey_states.append(enabled)

        def __enter__(self):
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def poll(self) -> bool:
            raise AssertionError("replanning needs planners")

    monkeypatch.setattr(scan_mod, "_PlannerHotkeyReader", _Hotkeys)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        DummyTransport(fixture),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui=planner_ui,
    )

    assert hotkey_states == [False]
    assert artifact["meta"]["incomplete"] is False
    assert artifact["meta"]["scan_plan"]["groups"] == baseline["meta"]["scan_plan"]["groups"]
    assert artifact["operations"] == baseline["operations"]


def test_cli_planners_are_the_ui_planner_surfaces() -> None:
    from helianthus_vrc_explorer import cli
    from helianthus_vrc_explorer.ui import planner_textual

    assert cli.SCAN_PLANNERS.prompt_scan_plan is prompt_scan_plan
    assert cli.SCAN_PLANNERS.load_textual_scan_plan() is planner_textual.run_textual_scan_plan


def test_cli_scan_offers_its_planners_to_the_scanner(tmp_path: Path, monkeypatch) -> None:
    from contextlib import contextmanager

    from typer.testing import CliRunner

    import helianthus_vrc_explorer.cli as cli
    from helianthus_vrc_explorer.ui.scan_setup import ScanSetup
    from tests.scan_ui_helpers import invoke_scan

    class _Transport:
        @contextmanager
        def session(self):
            yield self

    @contextmanager
    def observer(*_args, **_kwargs):
        yield None

    captured: dict[str, object] = {}

    def scan_vrc(*_args, **kwargs):
        captured.update(kwargs)
        return {
            "meta": {
                "scan_timestamp": "2026-10-09T00:00:00Z",
                "destination_address": "0x15",
                "incomplete": False,
                "schema_sources": [],
            },
            "operations": {},
        }

    monkeypatch.setattr(cli, "_build_transport", lambda *_args, **_kwargs: _Transport())
    identity = {"manufacturer": "0xB5", "device_id": "BASV0", "eid": "BASV0"}
    monkeypatch.setattr(cli, "_probe_scan_identity", lambda *_args, **_kwargs: dict(identity))
    monkeypatch.setattr(cli, "make_scan_observer", observer)
    monkeypatch.setattr(cli, "scan_vrc", scan_vrc)

    result = invoke_scan(
        CliRunner(),
        monkeypatch,
        ["--preset", "recommended"],
        setup=ScanSetup(dst="0x15", output_dir=tmp_path),
    )

    assert result.exit_code == 0, result.output
    assert captured["planners"] is cli.SCAN_PLANNERS


def test_scan_b524_textual_planner_receives_remote_heating_source_rows(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        DummyTransport(_write_fixture_groups_00_and_01(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="recommended",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    planner_keys = {(group.group, group.opcode) for group in planner_groups}
    assert (0x00, 0x02) in planner_keys
    assert (0x01, 0x02) in planner_keys
    assert (0x01, 0x06) in planner_keys
    assert (0x00, 0x06) not in planner_keys
    assert (0x02, 0x06) in planner_keys

    name_by_key = {(group.group, group.opcode): group.name for group in planner_groups}
    assert name_by_key[(0x00, 0x02)] == "System"
    assert name_by_key[(0x01, 0x02)] == "Native Domestic Hot Water"
    assert name_by_key[(0x01, 0x06)] == "Boiler"
    by_key = {(group.group, group.opcode): group for group in planner_groups}
    assert by_key[(0x01, 0x06)].ii_max == 0x08
    assert by_key[(0x01, 0x02)].native_dhw_admitted is True

    default_plan = captured["default_plan"]
    assert isinstance(default_plan, dict)
    assert make_plan_key(0x00, 0x02) in default_plan
    assert make_plan_key(0x01, 0x02) in default_plan
    assert make_plan_key(0x01, 0x06) not in default_plan
    assert make_plan_key(0x02, 0x06) not in default_plan
    assert make_plan_key(0x00, 0x06) not in default_plan
    native_dhw = artifact_op_group(artifact, op="0x02", group="0x01")
    assert native_dhw["availability_probes"]["0x00"]["present"] is True
    assert artifact["meta"]["scan_plan"]["estimated_register_requests"] == 0


def test_scan_b524_textual_planner_shows_unqualified_named_remote_rows_unselected(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        DummyTransport(_write_fixture_groups_00_to_05(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="recommended",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)

    by_key = {(group.group, group.opcode): group for group in planner_groups}
    assert by_key[(0x02, 0x06)].name == "Heat Pump"
    assert by_key[(0x03, 0x06)].name == "Air Recovery (VAR) recoVair"
    assert by_key[(0x03, 0x06)].rr_max == 0x002F
    assert by_key[(0x03, 0x06)].instances_probed is True
    default_plan = captured["default_plan"]
    assert isinstance(default_plan, dict)
    assert make_plan_key(0x03, 0x06) not in default_plan
    assert by_key[(0x04, 0x06)].rr_max is None
    assert by_key[(0x05, 0x06)].rr_max == 0x002F
    assert by_key[(0x04, 0x02)].ii_max == 0x01
    assert by_key[(0x02, 0x06)].ii_max == 0x08

    default_plan = captured["default_plan"]
    assert isinstance(default_plan, dict)
    assert make_plan_key(0x02, 0x06) not in default_plan
    assert make_plan_key(0x03, 0x06) not in default_plan
    assert make_plan_key(0x04, 0x06) not in default_plan
    assert make_plan_key(0x05, 0x06) not in default_plan
    assert artifact["meta"]["scan_plan"]["estimated_register_requests"] == 0


@pytest.mark.parametrize("planner_ui", ["classic", "textual"])
def test_interactive_recommended_keeps_empty_known_rows_visible_but_unselected(
    monkeypatch,
    tmp_path: Path,
    planner_ui: str,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def accept_empty_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    if planner_ui == "textual":
        planners = _planners(textual=accept_empty_plan)
    else:
        planners = _planners(
            classic=lambda _console, groups, **kwargs: accept_empty_plan(groups, **kwargs)
        )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        DummyTransport(_write_fixture_groups_00_to_05(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui=planner_ui,
        planner_preset="recommended",
        planners=planners,
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    visible_keys = {group.key for group in planner_groups}
    assert make_plan_key(0x02, 0x06) in visible_keys
    assert make_plan_key(0x03, 0x06) in visible_keys

    default_plan = captured["default_plan"]
    assert isinstance(default_plan, dict)
    assert make_plan_key(0x02, 0x06) not in default_plan
    assert make_plan_key(0x03, 0x06) not in default_plan


def test_scan_b524_textual_planner_uses_remote_presence_for_remote_namespace_rows(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        DummyTransport(_write_fixture_group_02_namespace_presence_divergence(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="recommended",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    by_key = {(group.group, group.opcode): group for group in planner_groups}
    assert by_key[(0x02, 0x02)].present_instances == (0x01, 0x02)
    assert by_key[(0x02, 0x06)].present_instances == (0x01, 0x02)


def test_scan_b524_textual_full_preset_keeps_exploratory_rows_visible_but_unselected(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        DummyTransport(_write_fixture_groups_00_to_05(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="full",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    by_key = {(group.group, group.opcode): group for group in planner_groups}
    # The UI shows the full named inventory while the preset stays qualified.
    assert (0x02, 0x06) in by_key
    assert (0x03, 0x06) in by_key
    assert by_key[(0x03, 0x06)].rr_max == 0x002F
    assert by_key[(0x04, 0x06)].rr_max is None
    assert by_key[(0x05, 0x06)].rr_max == 0x002F

    default_plan = captured["default_plan"]
    assert isinstance(default_plan, dict)
    # Full audits the characterized profile families.
    assert make_plan_key(0x02, 0x02) in default_plan
    assert make_plan_key(0x03, 0x02) in default_plan
    assert make_plan_key(0x04, 0x02) in default_plan
    assert make_plan_key(0x05, 0x02) in default_plan
    assert make_plan_key(0x02, 0x06) in default_plan
    assert make_plan_key(0x03, 0x06) in default_plan
    assert make_plan_key(0x04, 0x06) not in default_plan
    assert make_plan_key(0x05, 0x06) in default_plan


def test_scan_b524_textual_full_preset_keeps_remote_only_group_selected_on_remote_opcode(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        DummyTransport(_write_fixture_group_0c_remote(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="full",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    keys = {(group.group, group.opcode) for group in planner_groups}
    # UI and CLI expose the same characterized profile pairs.
    assert (0x0C, 0x02) not in keys
    assert (0x0C, 0x06) in keys

    default_plan = captured["default_plan"]
    assert isinstance(default_plan, dict)
    # Full retains the characterized remote family only.
    assert make_plan_key(0x0C, 0x06) in default_plan
    assert make_plan_key(0x0C, 0x02) not in default_plan


def test_scan_b524_textual_planner_does_not_reuse_remote_presence_for_local_speculative_rows(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        DummyTransport(_write_fixture_group_0c_remote(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="recommended",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    by_key = {(group.group, group.opcode): group for group in planner_groups}
    assert by_key[(0x0C, 0x06)].present_instances == (0x01,)
    assert (0x0C, 0x02) not in by_key


def test_scan_b524_textual_planner_models_group_08_as_instanced_on_local_and_remote(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        DummyTransport(_write_fixture_group_08(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="recommended",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    by_key = {(group.group, group.opcode): group for group in planner_groups}
    assert by_key[(0x08, 0x02)].name == "DeltaT"
    assert by_key[(0x08, 0x06)].name == "Modul Solar (VMS) auroSTEP"
    assert by_key[(0x08, 0x02)].ii_max == 0x0A
    assert by_key[(0x08, 0x06)].ii_max == 0x08


def test_scan_b524_textual_planner_uses_namespace_owned_labels_for_groups_09_and_0a(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        DummyTransport(_write_fixture_group_09(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="recommended",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    planner_label_map = {
        (group.group, group.opcode): (group.name, group.namespace_label) for group in planner_groups
    }
    assert planner_label_map[(0x09, 0x02)] == ("Ventilation", "local")
    assert planner_label_map[(0x09, 0x06)] == (
        "Remote Control Regulators (VRC7xx, VRT38x)",
        "remote",
    )
    assert artifact_op_group(artifact, op="0x02", group="0x09")["name"] == "Ventilation"
    assert (
        artifact_op_group(artifact, op="0x06", group="0x09")["name"]
        == "Remote Control Regulators (VRC7xx, VRT38x)"
    )


def test_scan_b524_textual_planner_uses_remote_presence_for_op06_rows(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import sys

    import helianthus_vrc_explorer.scanner.scan as scan_mod
    from helianthus_vrc_explorer.scanner.director import DiscoveredGroup
    from helianthus_vrc_explorer.scanner.register import (
        InstanceAvailabilityProbe,
        namespace_availability_contract,
    )

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    remote_present = {
        (0x01, 0x06): {0x01},
        (0x02, 0x06): {0x00, 0x01},
        (0x03, 0x06): {0x02},
        (0x05, 0x06): {0x01},
        (0x0A, 0x06): {0x03},
        (0x0C, 0x06): {0x04},
        (0x0F, 0x06): {0x01},
    }
    local_present = {
        (0x02, 0x02): {0x00, 0x01, 0x02},
        (0x03, 0x02): {0x00, 0x01},
        (0x05, 0x02): {0x00},
        (0x0A, 0x02): set(range(0x0B)),
    }

    def fake_probe_instance_availability(*_args, **kwargs):
        group = kwargs["group"]
        opcode = kwargs["opcode"]
        instance = kwargs["instance"]
        present = instance in remote_present.get(
            (group, opcode), set()
        ) or instance in local_present.get((group, opcode), set())
        return InstanceAvailabilityProbe(
            present=present,
            contract=namespace_availability_contract(group=group, opcode=opcode),
            evidence=None,
        )

    monkeypatch.setattr(
        scan_mod,
        "discover_groups",
        lambda *_args, **_kwargs: [
            DiscoveredGroup(group=0x00, descriptor=3.0),
            DiscoveredGroup(group=0x01, descriptor=3.0),
            DiscoveredGroup(group=0x02, descriptor=1.0),
            DiscoveredGroup(group=0x03, descriptor=1.0),
            DiscoveredGroup(group=0x05, descriptor=1.0),
            DiscoveredGroup(group=0x0A, descriptor=1.0),
            DiscoveredGroup(group=0x0C, descriptor=1.0),
            DiscoveredGroup(group=0x0F, descriptor=1.0),
        ],
    )
    monkeypatch.setattr(scan_mod, "probe_instance_availability", fake_probe_instance_availability)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        DummyTransport(_write_fixture_groups_00_to_05(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="recommended",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    by_key = {(group.group, group.opcode): group for group in planner_groups}

    assert by_key[(0x01, 0x06)].present_instances == (0x01,)
    assert by_key[(0x02, 0x06)].present_instances == (0x01,)
    assert by_key[(0x03, 0x06)].present_instances == (0x02,)
    assert by_key[(0x03, 0x06)].instances_probed is True
    assert by_key[(0x05, 0x06)].present_instances == (0x01,)
    assert by_key[(0x05, 0x06)].instances_probed is True
    assert by_key[(0x0A, 0x06)].present_instances == (0x03,)
    assert by_key[(0x0C, 0x06)].present_instances == (0x04,)
    assert by_key[(0x0F, 0x06)].name == "Base Station"
    assert by_key[(0x0F, 0x06)].present_instances == (0x01,)
    assert by_key[(0x0F, 0x06)].ii_min == 0x01
    assert by_key[(0x0F, 0x06)].ii_max == 0x08
    base_station = artifact_op_group(artifact, op="0x06", group="0x0f")
    assert base_station["ii_min"] == "0x01"
    assert base_station["ii_max"] == "0x08"
    assert base_station["instances"]["0x01"]["present"] is True

    # Local rows keep their own namespace evidence.
    assert by_key[(0x02, 0x02)].present_instances == (0x01, 0x02)
    assert by_key[(0x03, 0x02)].present_instances == (0x00, 0x01)
    assert by_key[(0x05, 0x02)].present_instances == (0x00,)
    assert by_key[(0x0A, 0x02)].name == "Unknown"
    assert by_key[(0x0A, 0x02)].instances_probed is False


def test_scan_b524_textual_planner_does_not_leak_remote_presence_into_local_mirror_rows(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import sys

    captured: dict[str, object] = {}

    def fake_run_textual_scan_plan(groups, **kwargs):
        captured["groups"] = groups
        captured["default_plan"] = kwargs["default_plan"]
        return {}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    scan_b524(
        DummyTransport(_write_fixture_group_0c_remote(tmp_path)),
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="textual",
        planner_preset="recommended",
        planners=_planners(textual=fake_run_textual_scan_plan),
    )

    planner_groups = captured["groups"]
    assert isinstance(planner_groups, list)
    by_key = {(group.group, group.opcode): group for group in planner_groups}
    assert by_key[(0x0C, 0x06)].present_instances == (0x01,)
    assert (0x0C, 0x02) not in by_key


def test_scan_b524_textual_failure_raises_in_forced_textual_mode(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys

    transport = DummyTransport(_write_fixture_unknown_group_69(tmp_path))

    def fake_run_textual_scan_plan(*_args, **_kwargs):
        raise RuntimeError("textual init failed")

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    with pytest.raises(RuntimeError, match="Textual planner requested but failed to start"):
        scan_b524(
            transport,
            dst=0x15,
            observer=_NoopObserver(),
            console=Console(force_terminal=True),
            planner_ui="textual",
            planners=_planners(textual=fake_run_textual_scan_plan),
        )


def test_scan_b524_replan_before_first_completed_task_does_not_divide_by_zero(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys
    from contextlib import contextmanager

    import helianthus_vrc_explorer.scanner.scan as scan_mod

    class _FakeHotkeys:
        def __init__(self, *, enabled: bool) -> None:
            self._enabled = enabled
            self._seen = False

        def __enter__(self) -> _FakeHotkeys:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def poll(self) -> bool:
            if not self._enabled or self._seen:
                return False
            self._seen = True
            return True

        @contextmanager
        def suspend(self):
            yield None

    transport = DummyTransport(_write_fixture_group_02(tmp_path))

    def fake_prompt_scan_plan(*_args, **kwargs):
        default_plan = kwargs.get("default_plan")
        assert isinstance(default_plan, dict)
        return default_plan

    monkeypatch.setattr(scan_mod, "_PlannerHotkeyReader", _FakeHotkeys)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    assert artifact["meta"]["incomplete"] is False


def test_scan_b524_replan_promotes_group_01_to_dual_namespace_before_queue_rebuild(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys
    from contextlib import contextmanager

    import helianthus_vrc_explorer.scanner.scan as scan_mod

    class _FakeHotkeys:
        def __init__(self, *, enabled: bool) -> None:
            self._enabled = enabled
            self._poll_calls = 0

        def __enter__(self) -> _FakeHotkeys:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def poll(self) -> bool:
            if not self._enabled:
                return False
            self._poll_calls += 1
            return self._poll_calls == 2

        @contextmanager
        def suspend(self):
            yield None

    transport = RecordingTransport(DummyTransport(_write_fixture_group_01_namespaces(tmp_path)))
    planner_calls = {"count": 0}

    def fake_prompt_scan_plan(*_args, **_kwargs):
        planner_calls["count"] += 1
        if planner_calls["count"] == 1:
            return {
                make_plan_key(0x01, 0x02): GroupScanPlan(
                    group=0x01,
                    opcode=0x02,
                    rr_max=0x0001,
                    instances=(0x00,),
                )
            }
        return {
            make_plan_key(0x01, 0x02): GroupScanPlan(
                group=0x01,
                opcode=0x02,
                rr_max=0x0001,
                instances=(0x00,),
            ),
            make_plan_key(0x01, 0x06): GroupScanPlan(
                group=0x01,
                opcode=0x06,
                rr_max=0x0000,
                instances=(0x01,),
            ),
        }

    monkeypatch.setattr(scan_mod, "_PlannerHotkeyReader", _FakeHotkeys)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    # v2.3: each OP has its own group entry
    local_group = artifact_op_group(artifact, op="0x02", group="0x01")
    remote_group = artifact_op_group(artifact, op="0x06", group="0x01")
    assert local_group["instances"]["0x00"]["registers"]["0x0000"]["raw_hex"] == "02"
    assert remote_group["instances"]["0x01"]["registers"]["0x0000"]["raw_hex"] == "06"

    scan_plan = artifact["meta"]["scan_plan"]["groups"]["0x01"]
    assert set(scan_plan["operations"]) == {"0x02", "0x06"}
    assert (0x06, 0x01, 0x01, 0x0000) in transport.register_reads


def test_scan_b524_replan_back_to_single_preserves_promoted_dual_namespace_data(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys
    from contextlib import contextmanager

    import helianthus_vrc_explorer.scanner.scan as scan_mod

    class _FakeHotkeys:
        def __init__(self, *, enabled: bool) -> None:
            self._enabled = enabled
            self._poll_calls = 0

        def __enter__(self) -> _FakeHotkeys:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def poll(self) -> bool:
            if not self._enabled:
                return False
            self._poll_calls += 1
            return self._poll_calls == 2

        @contextmanager
        def suspend(self):
            yield None

    transport = RecordingTransport(DummyTransport(_write_fixture_group_01_namespaces(tmp_path)))
    planner_calls = {"count": 0}

    def fake_prompt_scan_plan(*_args, **_kwargs):
        planner_calls["count"] += 1
        if planner_calls["count"] == 1:
            return {
                make_plan_key(0x01, 0x02): GroupScanPlan(
                    group=0x01,
                    opcode=0x02,
                    rr_max=0x0001,
                    instances=(0x00,),
                ),
                make_plan_key(0x01, 0x06): GroupScanPlan(
                    group=0x01,
                    opcode=0x06,
                    rr_max=0x0000,
                    instances=(0x00,),
                ),
            }
        return {
            make_plan_key(0x01, 0x02): GroupScanPlan(
                group=0x01,
                opcode=0x02,
                rr_max=0x0001,
                instances=(0x00,),
            )
        }

    monkeypatch.setattr(scan_mod, "_PlannerHotkeyReader", _FakeHotkeys)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="classic",
        planners=_planners(classic=fake_prompt_scan_plan),
    )

    # v2.3: the data scanned under OP=0x02 is preserved even if replanned
    local_group = artifact_op_group(artifact, op="0x02", group="0x01")
    assert local_group["instances"]["0x00"]["registers"]["0x0000"]["raw_hex"] == "02"
    assert (0x02, 0x01, 0x00, 0x0000) in transport.register_reads


def test_scan_b524_replan_textual_failure_prompts_classic_immediately(
    monkeypatch,
    tmp_path: Path,
) -> None:
    import sys
    from contextlib import contextmanager

    import helianthus_vrc_explorer.scanner.scan as scan_mod

    class _FakeHotkeys:
        def __init__(self, *, enabled: bool) -> None:
            self._enabled = enabled
            self._seen = False

        def __enter__(self) -> _FakeHotkeys:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def poll(self) -> bool:
            if not self._enabled or self._seen:
                return False
            self._seen = True
            return True

        @contextmanager
        def suspend(self):
            yield None

    transport = DummyTransport(_write_fixture_group_02(tmp_path))
    textual_calls = {"count": 0}
    classic_calls = {"count": 0}

    def fake_run_textual_scan_plan(*_args, **kwargs):
        textual_calls["count"] += 1
        default_plan = kwargs.get("default_plan")
        assert isinstance(default_plan, dict)
        if textual_calls["count"] == 1:
            return default_plan
        raise RuntimeError("textual init failed")

    def fake_prompt_scan_plan(*_args, **_kwargs):
        classic_calls["count"] += 1
        return {
            make_plan_key(0x02, 0x02): GroupScanPlan(
                group=0x02,
                opcode=0x02,
                rr_max=0x0000,
                instances=(0x01,),
            )
        }

    monkeypatch.setattr(scan_mod, "_PlannerHotkeyReader", _FakeHotkeys)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    artifact = scan_b524(
        transport,
        dst=0x15,
        observer=_NoopObserver(),
        console=Console(force_terminal=True),
        planner_ui="auto",
        planners=_planners(classic=fake_prompt_scan_plan, textual=fake_run_textual_scan_plan),
    )

    grp = artifact_op_group(artifact, op="0x02", group="0x02")
    registers = grp["instances"]["0x01"]["registers"]
    assert set(registers) == {"0x0000"}
    assert textual_calls["count"] == 2
    assert classic_calls["count"] == 1


def test_scan_b524_marks_incomplete_on_keyboard_interrupt(tmp_path: Path) -> None:
    inner = DummyTransport(_write_fixture_group_02(tmp_path))
    transport = InterruptingTransport(inner, interrupt_after=10)

    artifact = scan_b524(transport, dst=0x15)

    assert artifact["meta"]["incomplete"] is True
    assert artifact["meta"]["incomplete_reason"] == "user_interrupt"


def test_discovery_reports_separate_sorted_operation_groups(tmp_path: Path) -> None:
    class Observer(_NoopObserver):
        def __init__(self):
            self.messages = []

        def log(self, message, *, level="info"):
            self.messages.append(message)

    transport = RecordingTransport(DummyTransport(_write_fixture_groups_00_and_01(tmp_path)))
    discovery_reads = []

    class DiscoveryObserver(Observer):
        def phase_finish(self, phase):
            if phase == "instance_discovery":
                discovery_reads.extend(transport.register_reads)

    observer = DiscoveryObserver()
    scan_b524(
        transport,
        dst=0x15,
        observer=observer,
    )
    rows = [m for m in observer.messages if "registers/instance)" in m]
    identities = [
        (int(row.split()[0].split("=")[1], 16), int(row.split()[1][3:-1], 16)) for row in rows
    ]
    assert identities == sorted(identities)
    probe_identities = [(op, gg) for op, gg, _, _ in discovery_reads]
    assert probe_identities == sorted(probe_identities)
    assert (2, 1) in identities and (6, 1) in identities
    local = next(row for row in rows if row.startswith("OP=0x02 GG=0x08:"))
    remote = next(row for row in rows if row.startswith("OP=0x06 GG=0x08:"))
    assert "DeltaT" in local and "RR_max=0x0007" in local
    assert "auroSTEP" in remote and "RR_max=0x002F" in remote
    assert all("[Local Devices" not in row and "[Remote Devices" not in row for row in rows)
