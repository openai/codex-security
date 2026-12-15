"""Check how workbench commands read context from stdin and handle conflicting inputs."""

from __future__ import annotations

import io
import sys

import pytest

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
