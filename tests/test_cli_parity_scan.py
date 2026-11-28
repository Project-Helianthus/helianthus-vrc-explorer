from __future__ import annotations

from pathlib import Path

from tests.cli_parity_replay import assert_head_matches_golden


def test_scan_matches_released_cli(tmp_path: Path) -> None:
    assert_head_matches_golden("scan", tmp_path)
