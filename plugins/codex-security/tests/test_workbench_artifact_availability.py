"""Keep scan details readable when probing an optional export fails."""

from pathlib import Path

import pytest


@pytest.mark.cross_platform
@pytest.mark.parametrize("probe", ["resolve", "is_file", "regular_file"])
def test_scan_details_omit_only_the_unavailable_link(publication_scan, monkeypatch, probe):
    scan = publication_scan(mode="standard")
    scan.complete()
    sarif = scan.scan_dir / "exports" / "results.sarif"
    sarif.parent.mkdir(exist_ok=True)
    sarif.touch()

    def details():
        return scan.api["scan_context"](scan.connection, scan.scan_id)["scan"]

    before = details()
    available = before["artifacts"].copy()
    kind = "markdownReport" if probe == "is_file" else "sarifReport"
    blocked = Path(available.pop(kind))

    def check_unavailable():
        after = details()
        assert after["artifacts"] == available
        assert after["reportAvailable"] == ("markdownReport" in available)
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
            if path == blocked:
                raise PermissionError("Synthetic export access failure")
            return original(path, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(Path, probe, denied)
            check_unavailable()

    assert details()["artifacts"] == before["artifacts"]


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
