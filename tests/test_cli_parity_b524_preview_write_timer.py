from __future__ import annotations

from pathlib import Path

from tests.cli_parity_replay import assert_head_matches_golden


def test_b524_preview_write_timer_matches_released_cli(tmp_path: Path) -> None:
    assert_head_matches_golden("b524-preview-write-timer", tmp_path)
