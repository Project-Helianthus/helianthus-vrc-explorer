from __future__ import annotations

import subprocess
from pathlib import Path

from tests.cli_parity_replay import run_helper

_SAVED_SCAN = "saved-scan\n"
_SAVED_REPLAY = "saved-replay\n"
_SAVED_HTML = "saved-html\n"


def _repo() -> Path:
    return Path(__file__).resolve().parents[1]


def _plant(fixture: Path) -> tuple[Path, Path, Path]:
    saved_scan = fixture / "scan" / "out" / "saved.json"
    saved_scan.parent.mkdir(parents=True)
    saved_scan.write_text(_SAVED_SCAN, encoding="utf-8")
    saved_replay = fixture / "replay-trace" / "replay.json"
    saved_replay.parent.mkdir(parents=True)
    saved_replay.write_text(_SAVED_REPLAY, encoding="utf-8")
    saved_html = fixture / "replay-trace" / "replay.html"
    saved_html.write_text(_SAVED_HTML, encoding="utf-8")
    return saved_scan, saved_replay, saved_html


def _assert_saved(saved_scan: Path, saved_replay: Path, saved_html: Path) -> None:
    assert saved_scan.read_text(encoding="utf-8") == _SAVED_SCAN
    assert saved_replay.read_text(encoding="utf-8") == _SAVED_REPLAY
    assert saved_html.read_text(encoding="utf-8") == _SAVED_HTML


def test_b524_help_preserves_saved_fixture_outputs(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture"
    saved = _plant(fixture)
    completed = run_helper(_repo(), fixture, "b524", tmp_path / "result")
    assert completed.returncode == 0, completed.stderr
    _assert_saved(*saved)
    assert sorted(path.name for path in (fixture / "scan" / "out").iterdir()) == ["saved.json"]
    assert sorted(path.name for path in (fixture / "replay-trace").iterdir()) == [
        "replay.html",
        "replay.json",
    ]


def test_failed_discover_preserves_saved_fixture_outputs(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture"
    saved = _plant(fixture)
    completed = run_helper(_repo(), fixture, "discover", tmp_path / "result")
    assert completed.returncode == 1
    _assert_saved(*saved)


def test_scan_preserves_saved_outputs_and_captures_its_artifact(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture"
    saved = _plant(fixture)
    result = tmp_path / "result"
    completed = run_helper(_repo(), fixture, "scan", result)
    assert completed.returncode == 0, completed.stderr
    _assert_saved(*saved)
    assert sorted(path.name for path in (fixture / "scan" / "out").iterdir()) == ["saved.json"]
    artifact = (result / "artifact.json").read_text(encoding="utf-8")
    assert artifact != _SAVED_SCAN
    assert (result / "artifact.html").is_file()


def test_released_b524_help_blank_line_passes_whitespace_check() -> None:
    repo = _repo()
    empty_tree = subprocess.run(
        ["git", "hash-object", "-t", "tree", "--stdin"],
        cwd=repo,
        input=b"",
        capture_output=True,
        check=False,
    )
    assert empty_tree.returncode == 0, empty_tree.stderr
    completed = subprocess.run(
        [
            "git",
            "diff",
            "--check",
            empty_tree.stdout.decode().strip(),
            "HEAD",
            "--",
            "fixtures/parity/b524/expected/stdout",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
