"""Keep scan details readable when probing an optional export fails."""

from pathlib import Path

import pytest


@pytest.mark.cross_platform
@pytest.mark.parametrize("probe", ["resolve", "is_file"])
def test_get_scan_keeps_results_when_sarif_probe_is_denied(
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
    original = getattr(Path, probe)

    def denied(path, *args, **kwargs):
        if path == sarif:
            raise PermissionError("Synthetic access denied while probing an export")
        return original(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, probe, denied)
        after = context(workbench_db, scan.scan_id)["scan"]

    assert "sarifReport" not in after["artifacts"]
    assert after["artifacts"]["markdownReport"] == before["artifacts"]["markdownReport"]
    assert after["findings"] == before["findings"]
    assert after["progress"] == before["progress"]
    assert context(workbench_db, scan.scan_id)["scan"]["artifacts"] == before["artifacts"]


@pytest.mark.cross_platform
def test_get_scan_keeps_results_when_exports_is_a_file(
    workbench_api, workbench_db, publication_scan
):
    scan = publication_scan(mode="standard")
    before = scan.complete()
    exports = scan.scan_dir / "exports"
    if exports.exists():
        exports.rename(scan.scan_dir / "previous-exports")
    exports.write_text("This is now a regular file.", encoding="utf-8")

    after = workbench_api["scan_context"](workbench_db, scan.scan_id)["scan"]

    assert "sarifReport" not in after["artifacts"]
    assert after["artifacts"]["markdownReport"] == before["artifacts"]["markdownReport"]
    assert after["findings"] == before["findings"]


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
