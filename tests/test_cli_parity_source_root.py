from __future__ import annotations

import json
from pathlib import Path

from tests.cli_parity_replay import run_helper


def _repo() -> Path:
    return Path(__file__).resolve().parents[1]


def _run(source: Path, fixture: Path, result: Path):
    return run_helper(source, fixture, "b524", result)


def test_mistyped_source_root_is_an_error(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    missing = tmp_path / "missing-release"
    empty = tmp_path / "empty-release"
    empty.mkdir()
    not_a_tree = tmp_path / "not-a-tree"
    not_a_tree.write_text("mistyped checkout", encoding="utf-8")
    linked = tmp_path / "linked-release"
    package_link = linked / "src" / "helianthus_vrc_explorer"
    package_link.parent.mkdir(parents=True)
    package_link.symlink_to(_repo() / "src" / "helianthus_vrc_explorer", target_is_directory=True)

    for source in (missing, empty, not_a_tree, linked):
        result = tmp_path / f"result-{source.name}"
        completed = _run(source, fixture, result)
        assert completed.returncode != 0, completed.stderr
        assert "source root" in completed.stderr
        assert not (result / "meta.json").exists()
        assert not (result / "stdout").exists()


def test_selected_source_root_imports_that_tree(tmp_path: Path) -> None:
    repo = _repo()
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    result = tmp_path / "result"
    completed = _run(repo, fixture, result)
    assert completed.returncode == 0, completed.stderr
    meta = json.loads((result / "meta.json").read_text(encoding="utf-8"))
    module_file = Path(meta["module_file"]).resolve()
    assert module_file == (repo / "src" / "helianthus_vrc_explorer" / "__init__.py").resolve()
    assert Path(meta["source_root"]).resolve() == repo
