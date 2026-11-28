from __future__ import annotations

from pathlib import Path

from tests.cli_parity_replay import assert_head_matches_golden


def test_replay_trace_matches_released_cli(tmp_path: Path) -> None:
    assert_head_matches_golden("replay-trace", tmp_path)
