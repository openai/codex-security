"""Check how workbench commands read context from stdin and handle conflicting inputs."""

from __future__ import annotations

import io
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from workbench_test_support import SCRIPT, run_workbench

WORKSPACE_ID = "00000000-0000-4000-8000-000000000001"
SCAN_ID = "00000000-0000-4000-8000-000000000002"
CREATE_WORKSPACE = ["create-workspace", "--workspace-id", WORKSPACE_ID]


@pytest.mark.parametrize(
    "payload,context",
    [(b"", None), ("  first\r\nsecond\rcafé  ".encode(), "first\r\nsecond\rcafé")],
)
def test_context_is_read_during_parsing_and_reusable(workbench_api, monkeypatch, payload, context):
    with io.TextIOWrapper(io.BytesIO(payload)) as stdin:
        monkeypatch.setattr(sys, "stdin", stdin)
        monkeypatch.setattr(
            sys,
            "argv",
            ["workbench", *CREATE_WORKSPACE, "--user-context-s", "--user-context-stdin"],
        )
        args = workbench_api["parse_args"]("workbench")
    assert args.user_context == payload.decode()
    assert workbench_api["user_context_argument"](args) == context
    assert workbench_api["user_context_argument"](args) == context


def run_bytes(state, *args, payload, environment=None):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        env={**os.environ, **(environment or {}), "CODEX_SECURITY_STATE_DIR": str(state)},
        input=payload,
        capture_output=True,
    )


@pytest.mark.parametrize(
    ("extra", "status", "diagnostic"),
    [
        ([], 1, b"UnicodeDecodeError"),
        (["--user-context="], 2, b"not allowed with argument"),
        (["--unknown"], 2, b"unrecognized arguments"),
        (["--help"], 0, b""),
    ],
)
def test_argument_errors_and_help_precede_context_decoding_and_database_setup(
    tmp_path, extra, status, diagnostic
):
    state = tmp_path / "state"
    result = run_bytes(state, *CREATE_WORKSPACE, "--user-context-s", *extra, payload=b"\xff")
    assert result.returncode == status
    assert diagnostic in result.stderr
    assert not state.exists()


def test_conflicting_context_flags_leave_stdin_unread(workbench_api, monkeypatch):
    with io.TextIOWrapper(io.BytesIO(b"untouched")) as stdin:
        monkeypatch.setattr(sys, "stdin", stdin)
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "workbench",
                "update-scan-context",
                "--scan-id",
                SCAN_ID,
                "--workspace-id",
                WORKSPACE_ID,
                "--user-context=inline",
                "--user-context-stdin",
            ],
        )
        with pytest.raises(SystemExit) as exc:
            workbench_api["parse_args"]("workbench")
        assert exc.value.code == 2
        assert stdin.buffer.tell() == 0


@pytest.mark.parametrize(
    "command",
    ["start-prompt-only-scan", "start-headless-standard-scan", "begin-deep-scan"],
)
def test_scan_context_stdin_preserves_newlines(tmp_path: Path, command: str) -> None:
    target = tmp_path / "target"
    target.mkdir()
    context = "first\r\nsecond\rcafé"

    result = run_workbench(
        tmp_path / "state",
        command,
        "--thread-id",
        "thread-context",
        "--target-path",
        str(target),
        "--scope",
        ".",
        "--scan-root",
        str(tmp_path / "scans"),
        "--user-context-s",
        "--user-context-stdin",
        *(["--mode", "standard"] if command == "start-prompt-only-scan" else []),
        input_text=context,
        environment={"CODEX_HOME": str(tmp_path / "codex-home")},
    )

    assert result["deepScan" if command == "begin-deep-scan" else "scan"]["userContext"] == context


def test_workspace_context_stdin_survives_save_and_update(tmp_path: Path) -> None:
    state = tmp_path / "state"
    target = tmp_path / "target"
    target.mkdir()
    for command, extra, context in [
        ("create-workspace", [], "created\r\ncontext"),
        (
            "save-workspace",
            ["--target-path", str(target), "--scope", ".", "--mode", "standard"],
            "saved\rcontext",
        ),
    ]:
        workspace = run_workbench(
            state,
            command,
            "--workspace-id",
            WORKSPACE_ID,
            *extra,
            "--user-context-s",
            input_text=context,
        )
        assert workspace["userContext"] == context
    started = run_workbench(
        state,
        "start-scan",
        "--workspace-id",
        WORKSPACE_ID,
        "--scan-root",
        str(tmp_path / "scans"),
    )
    context = "updated\r\ncontext"
    scan = run_workbench(
        state,
        "update-scan-context",
        "--scan-id",
        started["results"]["scanId"],
        "--workspace-id",
        WORKSPACE_ID,
        "--user-context-s",
        input_text=context,
    )
    assert scan["scan"]["userContext"] == context


def test_invalid_context_cannot_mutate_joined_deep_scan(tmp_path: Path) -> None:
    state = tmp_path / "state"
    target = tmp_path / "target"
    target.mkdir()
    environment = {"CODEX_HOME": str(tmp_path / "codex-home")}
    command = [
        "begin-deep-scan",
        "--thread-id",
        "thread-context",
        "--target-path",
        str(target),
        "--scan-root",
        str(tmp_path / "scans"),
    ]
    run_workbench(state, *command, "--model", "original-model", environment=environment)

    result = run_bytes(
        state,
        *command,
        "--user-context-s",
        "--model",
        "changed-model",
        payload=b"\xff",
        environment=environment,
    )

    assert result.returncode != 0
    assert b"UnicodeDecodeError" in result.stderr
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert connection.execute("SELECT model FROM scans").fetchall() == [("original-model",)]
