"""Scan stderr parity under temporary roots that Rich would wrap at 80 columns."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest
from rich.cells import cell_len
from rich.console import Console

from tests.cli_parity_replay import (
    _read_recorded_difference,
    normalize_result,
    run_helper,
    unified_diff,
)
from tests.test_cli_parity_replay_guards import _SCAN_ARTIFACT, _compare_captured_scan_stderr

_REPO = Path(__file__).resolve().parents[1]


def _assert_scan_under_root_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, temporary_root: Path
) -> None:
    """Run the real ``scan`` case below ``temporary_root`` and compare standard error."""

    temporary_root.mkdir(parents=True)
    monkeypatch.setenv("TMPDIR", str(temporary_root))
    result = tmp_path / "result"
    completed = run_helper(_REPO, _REPO / "fixtures" / "parity", "scan", result)
    assert completed.returncode == 0, completed.stderr
    meta = json.loads((result / "meta.json").read_text(encoding="utf-8"))
    assert all(old.startswith(str(temporary_root.resolve())) for old, _new in meta["replacements"])
    normalized = normalize_result(result)
    expected_dir = _REPO / "fixtures" / "parity" / "scan" / "expected"
    live = unified_diff("stderr", expected_dir / "stderr", normalized / "stderr")
    assert live == _read_recorded_difference(expected_dir.parent / "recorded-difference", "stderr")


def test_wide_character_root_matches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A wide character takes two terminal cells."""

    _assert_scan_under_root_matches(tmp_path, monkeypatch, tmp_path / ("界" * 45))


def _render_at_80_columns(text: str) -> list[str]:
    buffer = StringIO()
    Console(file=buffer, width=80, color_system=None, highlight=False, markup=False).print(text)
    return buffer.getvalue().splitlines()


def _root_with_space_at_column_80(base: Path) -> Path:
    """Return a root whose space before ``Temp`` is the one Rich drops at 80 columns."""

    for padding in range(1, 81):
        root = base / ("a" * padding + " ") / "nested" / "My Temp"
        line = f"artifact={root}/cli-parity-abcdefgh/fixture/scan/out/{_SCAN_ARTIFACT}"
        if any(
            row.endswith("/nested/My") and cell_len(row) == 80
            for row in _render_at_80_columns(line)
        ):
            return root
    raise AssertionError("no padding puts the space at column 80")


def test_root_with_space_at_column_80_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _assert_scan_under_root_matches(tmp_path, monkeypatch, _root_with_space_at_column_80(tmp_path))


@pytest.mark.parametrize(
    "directory",
    (
        "build+ci",
        "user@host",
        "build.json",
        "é",
        "My Temp",
        "folder ",
        "build👩‍🔬",
        "no\u00a0break",
    ),
)
def test_long_root_matches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directory: str) -> None:
    _assert_scan_under_root_matches(tmp_path, monkeypatch, tmp_path / directory / ("n" * 80))


@pytest.mark.parametrize("root", ("/var", "/mnt", "/mnt/fixture", "/mnt/My Temp/fixture"))
def test_second_artifact_path_outside_tmp_stays_separate(tmp_path: Path, root: str) -> None:
    """A second path on the line after a full-width ``.json`` path is kept."""

    expected = (_REPO / "fixtures" / "parity" / "scan" / "expected" / "stderr").read_text(
        encoding="utf-8"
    )
    recorded = f"artifact=scan/out/{_SCAN_ARTIFACT}\n"
    assert expected.endswith(recorded)
    completed = "/tmp/wrong/" + "n" * 55 + ".json"
    assert len(f"artifact={completed}") == 80
    wrong = f"artifact={completed}\n{root}/scan/out/{_SCAN_ARTIFACT}\n"
    raw = expected.replace(recorded, wrong, 1).encode("utf-8")

    unequal, body, _normalized = _compare_captured_scan_stderr(tmp_path / "second", raw)

    assert unequal == ["stderr"]
    assert body == raw
