"""Check private output creation under permissive umasks and reuse of existing directories."""

from __future__ import annotations

import os
import stat
import uuid
from pathlib import Path

import pytest
from workbench_test_support import create_saved_workspace, empty_target_paths, run_workbench

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX directory permissions")


def test_completion_lock_creates_private_directory(
    tmp_path: Path, monkeypatch, workbench_api
) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o755)
    state_dir.chmod(0o755)
    monkeypatch.setenv("CODEX_SECURITY_STATE_DIR", str(state_dir))
    previous_umask = os.umask(0o002)
    try:
        with workbench_api["scan_completion_lock"](str(uuid.uuid4())):
            assert stat.S_IMODE((state_dir / "completion-locks").stat().st_mode) == 0o700
    finally:
        os.umask(previous_umask)
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o755


@pytest.fixture(
    params=[
        ("start-scan", "results"),
        ("start-prompt-only-scan", "scan"),
        ("start-headless-standard-scan", "scan"),
        ("begin-deep-scan", "deepScan"),
    ],
    ids=lambda entry: entry[0],
)
def scan_entrypoint(request) -> tuple[str, str]:
    return request.param


def start_scan_with_permissive_umask(
    tmp_path: Path, scan_root: Path | None, entrypoint: tuple[str, str]
) -> Path:
    command, result_key = entrypoint
    state_dir, target = empty_target_paths(tmp_path)
    if command == "start-scan":
        workspace = create_saved_workspace(state_dir, target)
        args = ["--workspace-id", str(workspace["id"])]
    else:
        args = ["--thread-id", "permissions-test", "--target-path", str(target), "--scope", "."]
        if command == "start-prompt-only-scan":
            args.extend(["--mode", "standard"])
    if scan_root is not None:
        args.extend(["--scan-root", str(scan_root)])
    started = run_workbench(
        state_dir,
        command,
        *args,
        environment={"CODEX_HOME": str(tmp_path / "codex-home")},
        umask=0o002,
    )
    return Path(str(started[result_key]["scanDir"]))


def test_scan_start_creates_private_output_parents_under_permissive_umask(
    tmp_path: Path, scan_entrypoint: tuple[str, str], workbench_api
) -> None:
    existing_root = tmp_path / "output"
    existing_root.mkdir()
    existing_root.chmod(0o755)
    scan_root = existing_root / "nested" / "scans"

    scan_dir = start_scan_with_permissive_umask(tmp_path, scan_root, scan_entrypoint)

    assert stat.S_IMODE(existing_root.stat().st_mode) == 0o755
    for directory in (scan_root.parent, scan_root, scan_dir.parent, scan_dir):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert workbench_api["require_canonical_scan_directory"](scan_dir) == scan_dir


def test_scan_start_creates_private_default_output_parents_under_permissive_umask(
    tmp_path: Path, scan_entrypoint: tuple[str, str], workbench_api
) -> None:
    scan_dir = start_scan_with_permissive_umask(tmp_path, None, scan_entrypoint)

    state_dir = tmp_path / "state"
    assert scan_dir.parent.parent == state_dir / "scans"
    for directory in (state_dir, state_dir / "scans", scan_dir.parent, scan_dir):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert workbench_api["require_canonical_scan_directory"](scan_dir) == scan_dir


@pytest.mark.parametrize("inside_target", [False, True])
def test_scan_output_stays_under_selected_root(tmp_path: Path, inside_target: bool) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    root = (target if inside_target else tmp_path) / "scans"
    root.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    (root / target.name).symlink_to(os.path.relpath(other, root), target_is_directory=True)

    result = run_workbench(
        state_dir,
        "start-headless-standard-scan",
        "--thread-id",
        "test",
        "--target-path",
        str(target),
        "--scope",
        ".",
        "--scan-root",
        str(root),
        check=False,
    )

    assert result["returncode"] != 0
    assert "scan root" in str(result["stderr"])
    assert not list(other.iterdir())


@pytest.mark.parametrize("existing_mode", [0o755, 0o775, 0o757, 0o1777])
def test_scan_start_preserves_existing_output_permissions_and_validation(
    tmp_path: Path, existing_mode: int, workbench_api
) -> None:
    scan_root = tmp_path / "scans"
    target_root = scan_root / "target"
    target_root.mkdir(parents=True)
    scan_root.chmod(0o755)
    target_root.chmod(existing_mode)

    scan_dir = start_scan_with_permissive_umask(
        tmp_path, scan_root, ("begin-deep-scan", "deepScan")
    )

    assert stat.S_IMODE(scan_root.stat().st_mode) == 0o755
    assert stat.S_IMODE(target_root.stat().st_mode) == existing_mode
    assert stat.S_IMODE(scan_dir.stat().st_mode) == 0o700
    validate_directory = workbench_api["require_canonical_scan_directory"]
    if existing_mode in (0o775, 0o757):
        with pytest.raises(SystemExit, match="group- or world-writable without the sticky bit"):
            validate_directory(scan_dir)
    else:
        assert validate_directory(scan_dir) == scan_dir
