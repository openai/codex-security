"""Exercise isolated script imports, CLI help, and finalization of the checked-in example bundle."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR = PLUGIN_ROOT / "scripts"


def run_script(name: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT_DIR / name), *args],
        check=False,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize(
    "name",
    (
        "deep_scan_config.py",
        "finalize_scan_contract.py",
        "snapshot_sqlite.py",
        "threat_model_projection.py",
        "validate_scan_contract.py",
        "workbench_db.py",
        "workbench_publication.py",
    ),
)
def test_commands_support_help_with_safe_path(name: str) -> None:
    result = run_script(name, "--help")
    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout.lower()


def test_script_modules_import_in_a_fresh_interpreter() -> None:
    modules = sorted(path.stem for path in SCRIPT_DIR.glob("*.py"))
    program = (
        "import importlib, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "for name in sys.argv[2:]:\n"
        "    importlib.import_module(name)\n"
    )
    subprocess.run(
        [sys.executable, "-I", "-c", program, str(SCRIPT_DIR), *modules],
        check=True,
    )


def test_finalizer_cli_completes_checked_in_scan_bundle(tmp_path: Path) -> None:
    scan_dir = tmp_path / "legacy-completed-scan"
    shutil.copytree(PLUGIN_ROOT / "examples" / "legacy-completed-scan", scan_dir)

    (scan_dir / "report.md").unlink()
    result = run_script(
        "finalize_scan_contract.py",
        "--scan-dir",
        str(scan_dir),
        "--schema-dir",
        str(PLUGIN_ROOT / "schemas"),
    )

    assert result.returncode == 0, result.stderr
    assert (scan_dir / "exports" / "results.sarif").is_file()
    validated = run_script("validate_scan_contract.py", "--scan-dir", str(scan_dir))
    assert validated.returncode == 0, validated.stderr
    receipt = json.loads(validated.stdout)
    assert receipt["status"] == "valid"
    assert receipt["manifestPath"] == str(scan_dir.resolve() / "scan-manifest.json")
    assert validated.stderr == ""
