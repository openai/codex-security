"""Exercise the native-test CI gate with missing, malformed, skipped, and passing reports."""

import sys
from contextlib import nullcontext
from pathlib import Path
from runpy import run_path
from xml.etree.ElementTree import ParseError

import pytest

CHECK = Path(__file__).with_name("require_native_python_report.py")
PASSING = "<testsuite><testcase/></testsuite>"


@pytest.mark.parametrize("filename", ["python.xml", "python-node.xml"])
@pytest.mark.parametrize(
    ("report", "outcome"),
    [
        (None, pytest.raises(FileNotFoundError, match="python")),
        ("", pytest.raises(ParseError)),
        ("<testsuite/>", pytest.raises(SystemExit, match="No native platform tests ran")),
        (
            "<testsuite><testcase/><testcase><skipped/></testcase></testsuite>",
            pytest.raises(SystemExit, match="Native platform tests must run without skips"),
        ),
        (PASSING, nullcontext()),
    ],
)
def test_native_python_report(tmp_path, monkeypatch, report, outcome, filename):
    monkeypatch.chdir(tmp_path)
    reports = Path("reports")
    reports.mkdir()
    (reports / "python-stale.xml").write_text(PASSING)
    args = [] if filename == "python.xml" else [str(reports / filename)]
    monkeypatch.setattr(sys, "argv", [str(CHECK), *args])
    if report is not None:
        (reports / filename).write_text(report)
    with outcome:
        run_path(str(CHECK), run_name="__main__")
