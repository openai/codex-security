"""Keep scan details readable when probing an optional export fails."""

from pathlib import Path

import pytest


@pytest.mark.cross_platform
@pytest.mark.parametrize("probe", ["resolve", "is_file", "regular_file"])
def test_get_scan_keeps_results_when_sarif_is_inaccessible(
    workbench_api, workbench_db, publication_scan, monkeypatch, probe
):
    scan = publication_scan(mode="standard")
    scan.complete()
    sarif = scan.scan_dir / "exports" / "results.sarif"
    sarif.parent.mkdir(exist_ok=True)
    sarif.write_text('{"version":"2.1.0","runs":[]}', encoding="utf-8")
    context = workbench_api["scan_context"]
    before = context(workbench_db, scan.scan_id)["scan"]
    assert before["artifacts"]["sarifReport"] == str(sarif)

    def check_unavailable():
        after = context(workbench_db, scan.scan_id)["scan"]
        expected = dict(before["artifacts"])
        expected.pop("sarifReport")
        assert after["artifacts"] == expected
        assert after["findings"] == before["findings"]
        assert after["progress"] == before["progress"]

    if probe == "regular_file":
        moved = sarif.parent.rename(scan.scan_dir / "moved")
        sarif.parent.touch()
        check_unavailable()
        sarif.parent.unlink()
        moved.rename(sarif.parent)
    else:
        original = getattr(Path, probe)

        def denied(path, *args, **kwargs):
            if path == sarif:
                raise PermissionError("Synthetic export access failure")
            return original(path, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(Path, probe, denied)
            check_unavailable()

    assert context(workbench_db, scan.scan_id)["scan"]["artifacts"] == before["artifacts"]


@pytest.mark.cross_platform
def test_requested_csv_export_preserves_post_write_diagnostic(publication_scan, monkeypatch):
    scan = publication_scan(mode="standard")
    scan.complete()
    output = scan.scan_dir / "exports" / "findings.csv"
    original = Path.is_file

    def denied(path, *args, **kwargs):
        if path == output:
            raise PermissionError("Synthetic CSV access denied")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "is_file", denied)
    with pytest.raises(PermissionError, match="Synthetic CSV access denied"):
        scan.api["publication"].write_csv_export(
            scan.api["_WORKBENCH_PUBLICATION_CONTEXT"], scan.connection, scan.scan_row(), {}
        )
    assert output.exists()
