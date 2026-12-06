"""Keep saved scan details readable when probing an optional artifact fails."""

from pathlib import Path

import pytest


def deny_probe(monkeypatch, probe, blocked):
    original = getattr(Path, probe)

    def denied(path, *args, **kwargs):
        if path == blocked:
            raise PermissionError("artifact access denied")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, probe, denied)


@pytest.mark.cross_platform
@pytest.mark.parametrize("probe", ["resolve", "is_file", "regular_file"])
def test_scan_details_omit_only_the_unavailable_link(publication_scan, monkeypatch, probe):
    scan = publication_scan(mode="standard")
    scan.complete()
    exports = scan.scan_dir / "exports"
    exports.mkdir(exist_ok=True)
    (exports / "results.sarif").touch()

    def details():
        return scan.api["scan_context"](scan.connection, scan.scan_id)["scan"]

    before = details()
    available = before["artifacts"].copy()
    blocked = available.pop("markdownReport" if probe == "is_file" else "sarifReport")
    if probe == "regular_file":
        moved = exports.rename(scan.scan_dir / "moved")
        exports.touch()
        after = details()
        exports.unlink()
        moved.rename(exports)
    else:
        with monkeypatch.context() as patch:
            deny_probe(patch, probe, Path(blocked))
            after = details()

    assert after == {
        **before,
        "artifacts": available,
        "reportAvailable": "markdownReport" in available,
    }
    assert details() == before


@pytest.mark.cross_platform
def test_requested_csv_export_preserves_post_write_diagnostic(publication_scan, monkeypatch):
    scan = publication_scan(mode="standard")
    scan.complete()
    output = scan.scan_dir / "exports" / "findings.csv"
    deny_probe(monkeypatch, "is_file", output)
    with pytest.raises(PermissionError, match="artifact access denied"):
        scan.api["publication"].write_csv_export(
            scan.api["_WORKBENCH_PUBLICATION_CONTEXT"], scan.connection, scan.scan_row(), {}
        )
    assert output.exists()
