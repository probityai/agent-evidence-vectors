"""The replay's exit status is decided before the console is touched.

Issue 777: on Windows the replay judged every vector and wrote a correct report, then
exited 1, because printing the last line of the summary raised. The line shows the
report's path relative to the suite's parent, and `os.path.relpath` raises
`ValueError` when the two sit on different drives, which is where the working
directory and a `uvx` cache usually are. A console that cannot encode a character
raises the same way. Each test below drives one of those faults on any platform and
requires the verdict, the report and the exit status to stay as the replay decided.
"""

from __future__ import annotations

import io
import json
import ntpath
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging"))
import run_vectors as rv

CROSS_DRIVE = "path is on mount 'C:', start on mount 'D:'"


def test_ntpath_really_refuses_a_cross_drive_relpath() -> None:
    """The fault the tests below simulate is the one Windows raises, not an invention."""
    with pytest.raises(ValueError, match="mount"):
        ntpath.relpath("C:\\work\\report.json", "D:\\cache\\site-packages")


def test_shown_path_keeps_a_path_on_another_drive_as_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rv.os.path, "relpath", ntpath.relpath)
    assert (
        rv.shown_path("C:\\work\\report.json", "D:\\cache\\site-packages")
        == "C:\\work\\report.json"
    )


def test_shown_path_still_shortens_a_path_under_its_base() -> None:
    assert rv.shown_path("/suite/vectors/report.json", "/suite") == "vectors/report.json"


def test_shown_path_still_keeps_a_path_outside_its_base_as_given() -> None:
    assert rv.shown_path("/work/report.json", "/site-packages/pkg") == "/work/report.json"


def _replay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[int, dict]:
    report = tmp_path / "report.json"
    monkeypatch.setattr(sys, "argv", ["agent-evidence-vectors", "--report", str(report)])
    status = rv.main()
    return status, json.loads(report.read_text(encoding="utf-8"))


def test_replay_exit_status_survives_a_cross_drive_report_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The report sits where the run started, on a drive the suite's parent does not share."""
    real = rv.os.path.relpath

    def relpath(path: str, start: str = rv.os.curdir) -> str:
        if str(tmp_path) in str(path):
            raise ValueError(CROSS_DRIVE)
        return real(path, start)

    monkeypatch.setattr(rv.os.path, "relpath", relpath)
    status, report = _replay(tmp_path, monkeypatch)
    out = capsys.readouterr().out
    assert report["totals"]["fail"] == 0 and report["totals"]["suiteRefusals"] == 0
    assert status == 0
    assert "report written to " + str(tmp_path / "report.json") in out


@pytest.mark.parametrize(
    "fault", [OSError("stdout is closed"), UnicodeEncodeError("gbk", "x", 0, 1, "no")]
)
def test_replay_exit_status_survives_a_summary_that_cannot_print(
    fault: Exception,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise fault

    monkeypatch.setattr(rv, "_run_print_table", broken)
    status, report = _replay(tmp_path, monkeypatch)
    err = capsys.readouterr().err
    assert report["totals"]["fail"] == 0
    assert status == 0
    assert "the summary table could not be printed" in err
    assert type(fault).__name__ in err


def test_a_renderer_bug_is_not_swallowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a console or path fault is kept from the exit status.

    A defect in the table itself still fails loudly.
    """

    def broken(*args: object, **kwargs: object) -> None:
        raise KeyError("gates")

    monkeypatch.setattr(rv, "_run_print_table", broken)
    with pytest.raises(KeyError):
        _replay(tmp_path, monkeypatch)


@pytest.mark.parametrize("encoding", ["gbk", "cp1252", "ascii"])
def test_unencodable_output_is_escaped_not_fatal(
    encoding: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding=encoding, errors="strict", write_through=True)
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(
        sys, "stderr", io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors="strict")
    )
    rv.tolerate_unencodable_output()
    print("verdict \U0001f600 \u2713")
    assert b"\\U0001f600" in raw.getvalue()


def test_a_stream_that_cannot_be_reconfigured_is_left_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Fixed:
        def reconfigure(self, **kwargs: object) -> None:
            raise ValueError("cannot change the encoding after reading")

    monkeypatch.setattr(sys, "stdout", Fixed())
    monkeypatch.setattr(sys, "stderr", object())
    rv.tolerate_unencodable_output()
