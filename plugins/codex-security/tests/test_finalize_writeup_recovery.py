"""Distinguish a missing optional writeup from other read failures during scan recovery."""

from __future__ import annotations

import copy
import os

import pytest
from workbench_test_support import load_script

FINALIZER = load_script("finalize_scan_contract")


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks and file permissions")
@pytest.mark.parametrize(
    "kind", ["unsafe", "symlink", "dangling-symlink", "parent-symlink", "directory", "unreadable"]
)
def test_missing_writeup_recovery_rejects_other_file_errors(tmp_path, kind):
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    report = scan_dir / "findings" / "report.md"
    report.parent.mkdir()
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside the scan\n")
    report_path = "findings/report.md"
    if kind == "unsafe":
        report_path = "../outside.md"
    elif kind == "symlink":
        report.symlink_to(outside)
    elif kind == "dangling-symlink":
        report.symlink_to(report.parent / "missing.md")
    elif kind == "parent-symlink":
        report.parent.rmdir()
        outside.rename(tmp_path / "report.md")
        report.parent.symlink_to(tmp_path, target_is_directory=True)
    elif kind == "directory":
        report.mkdir()
    else:
        if os.geteuid() == 0:
            pytest.skip("root can read files without permission bits")
        report.write_text("# Unreadable writeup\n")
        report.chmod(0)
    findings = {"findings": [{"writeup": {"reportPath": report_path}}]}
    original = copy.deepcopy(findings)
    with pytest.raises(FINALIZER.ContractError):
        FINALIZER._prepare_derived_writeups(scan_dir, findings, allow_missing=True)
    assert findings == original


@pytest.mark.cross_platform
@pytest.mark.parametrize("error_code", [2, 3, 5, 22, 32, 33])
def test_windows_writeup_recovery_only_omits_missing_files(tmp_path, monkeypatch, error_code):
    backend = load_script("windows_scan_local_files")

    def fail_read(*args):
        raise backend.WindowsScanLocalFileError(error_code, "Synthetic Windows file error")

    monkeypatch.setattr(backend, "open_read_fd", fail_read)
    monkeypatch.setattr(FINALIZER.os, "supports_dir_fd", set())
    monkeypatch.setattr(FINALIZER, "_is_windows", lambda: True)
    monkeypatch.setattr(FINALIZER, "_windows_scan_local_files", lambda: backend)
    findings = {"findings": [{"writeup": {"reportPath": "findings/report.md"}}]}
    if error_code in {2, 3}:
        warnings = FINALIZER._prepare_derived_writeups(tmp_path, findings, allow_missing=True)
        assert findings == {"findings": [{}]}
        assert len(warnings) == 1
    else:
        with pytest.raises(FINALIZER.ContractError):
            FINALIZER._prepare_derived_writeups(tmp_path, findings, allow_missing=True)
        assert "writeup" in findings["findings"][0]


@pytest.mark.cross_platform
def test_writeup_recovery_omits_a_missing_parent_directory(tmp_path):
    findings = {"findings": [{"writeup": {"reportPath": "findings/missing/report.md"}}]}
    (warning,) = FINALIZER._prepare_derived_writeups(tmp_path, findings, allow_missing=True)
    assert "Skipped missing writeup for finding 1" in warning
    assert findings == {"findings": [{}]}
