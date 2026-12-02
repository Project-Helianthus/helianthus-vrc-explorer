"""Rich path wrapping preserves scan stderr parity checks."""

from rich.cells import cell_len

from tests.cli_parity_replay import _normalize_scan_stderr
from tests.test_cli_parity_replay_guards import _SCAN_ARTIFACT, _rich_artifact_line

_ARTIFACT = f"scan/out/{_SCAN_ARTIFACT}"
_EXPECTED = f"artifact={_ARTIFACT}\n"


def _normalize(text: str, *directories: str) -> str:
    return _normalize_scan_stderr(
        text,
        _SCAN_ARTIFACT,
        allow_dotted_directory_wrap=False,
        allow_replaced_boundary=False,
        recorded_scan_directories=directories,
    )


def test_explicit_break_at_over_width_trailing_space_is_preserved() -> None:
    prefix = "/tmp/" + "x" * 66 + " "
    directory = f"{prefix}/cli-parity-abcdefgh/fixture/scan/out"
    inserted = f"artifact={prefix}\n/cli-parity-abcdefgh/fixture/{_ARTIFACT}\n"
    rich = _rich_artifact_line(f"{directory}/{_SCAN_ARTIFACT}")

    assert cell_len(inserted.splitlines()[0]) == 81
    assert cell_len(rich.splitlines()[0]) == 80
    assert _normalize(rich, directory) == _EXPECTED
    assert _normalize(inserted, directory) == inserted
    assert _normalize(inserted) == inserted


def test_second_path_with_spaced_directory_under_unlisted_root_is_preserved() -> None:
    path = f"/mnt/My Temp/fixture/{_ARTIFACT}"
    rendered = _rich_artifact_line(f"/tmp/wrong/out {path}")

    assert _normalize(rendered) == rendered
    assert _normalize(_rich_artifact_line(path)) == _EXPECTED


def test_joined_emoji_in_wrapped_path_matches_rich_cell_width() -> None:
    directory = f"/tmp/build👩‍🔬{'x' * 75}/fixture/scan/out"
    rendered = _rich_artifact_line(f"{directory}/{_SCAN_ARTIFACT}")

    assert cell_len(rendered.splitlines()[0]) == 80
    assert _normalize(rendered, directory) == _EXPECTED
    assert _normalize(rendered) == _EXPECTED
