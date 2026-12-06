"""Build temporary workbench targets, scan artifacts, and database state for integration tests."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import io
import json
import os
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager, nullcontext, redirect_stdout
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import TestCase
from unittest.mock import patch


def scan_cost(
    model: str,
    *,
    input_tokens: int,
    output_tokens: int,
    usd: int | float,
    cached: int = 0,
    cache_write: int = 0,
) -> dict[str, object]:
    return {
        "model": model,
        "inputTokens": input_tokens,
        "cachedInputTokens": cached,
        "cacheWriteInputTokens": cache_write,
        "outputTokens": output_tokens,
        "estimatedUsd": usd,
    }


BUDGET_COST = scan_cost("gpt-5.6-sol", input_tokens=1250, cached=200, output_tokens=30, usd=0.00625)

FIXTURE_REPORT = "# Fixture report\n"
SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "workbench_db.py"
SNAPSHOT_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "snapshot_sqlite.py"
PLUGIN_MANIFEST = Path(__file__).resolve().parents[1] / ".codex-plugin" / "plugin.json"


# Workbench helpers are also imported by standalone Python fixtures.
sys.path.insert(0, str(SCRIPT.parent))


def load_script(name: str, *, module_name: str | None = None) -> ModuleType:
    """Load a fresh module from the plugin scripts directory, optionally overriding its import name."""
    script = SCRIPT.parent / f"{name}.py"
    spec = importlib.util.spec_from_file_location(module_name or name, script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextmanager
def sqlite_transaction(database: Path) -> Iterator[sqlite3.Connection]:
    """Commit or roll back changes before closing the fixture's connection."""
    with closing(sqlite3.connect(database)) as connection, connection:
        yield connection


def workbench_transaction(state_dir: Path):
    return sqlite_transaction(state_dir / "workbench.sqlite3")


def retained_source_json(connection: sqlite3.Connection, scan_id: str) -> str | None:
    return connection.execute(
        "SELECT retained_source_digests_json FROM scans WHERE id = ?", (scan_id,)
    ).fetchone()[0]


def read_review_state(state_dir: Path | sqlite3.Connection, scan_dir: Path) -> dict[str, Any]:
    """Reconstruct internal review state from the retained publication inputs."""
    import review_state as review

    manifest = json.loads((scan_dir / "scan-manifest.json").read_text())
    summary = manifest["scan"]
    if review.uses_legacy_review(summary):
        return json.loads((scan_dir / "coverage.json").read_text())
    if "reviewState" in summary:
        return review.review_state(summary)
    if "preservedSources" not in summary:
        head = json.loads((scan_dir / "checkpoint-head.json").read_text())
        checkpoint = json.loads((scan_dir / "checkpoints" / head["checkpoint"]).read_text())
        return review.review_state({**summary, "reviewState": checkpoint["reviewState"]})
    import workbench_db as db
    import workbench_saved_results as saved
    from finalize_scan_contract import _prepare_scan_finalization

    with (
        nullcontext(state_dir)
        if isinstance(state_dir, sqlite3.Connection)
        else workbench_transaction(state_dir)
    ) as connection:
        connection.row_factory = sqlite3.Row
        scan = connection.execute("SELECT * FROM scans WHERE id = ?", (summary["id"],)).fetchone()
        workers = connection.execute(
            "SELECT * FROM deep_scan_workers WHERE scan_id = ? ORDER BY created_at, id",
            (summary["id"],),
        ).fetchall()
        binding = db.workbench_completion_binding(
            connection, scan, summary["completedAt"], manifest
        )
    if summary["status"] == "completed" and scan["mode"] == "deep":
        # Deep completion saves the accepted parent aggregate before sealing,
        # including deadline recovery's validated records and pending tasks.
        head = json.loads((scan_dir / "checkpoint-head.json").read_text())
        checkpoint = json.loads((scan_dir / "checkpoints" / head["checkpoint"]).read_text())
        return review.review_state({**summary, "reviewState": checkpoint["reviewState"]})
    # This read-only helper reconstructs bookkeeping rather than reusing a sealed publication.
    binding["status"] = "inspect-retained-review"
    documents = saved.merge_saved_results(
        scan_dir,
        summary["id"],
        binding,
        workers,
        [],
        stopped=summary["status"] != "completed",
        reason=(
            f"Scan {summary['status']}; saved findings and pending review were preserved. {scan['failure_message'] or ''}"
        ).strip(),
        frozen_source_digests=summary["preservedSources"],
        checkpoint_heads=summary.get("preservedCheckpointHeads", {}).copy(),
        scan_mode=scan["mode"],
        finding_scope=db.requested_finding_scope(scan) if scan["mode"] == "deep" else None,
        project_worker_coverage=scan["mode"] == "deep",
    )
    assert documents is not None
    binding["status"] = summary["status"]
    return _prepare_scan_finalization(
        scan_dir,
        expected_coverage_mode=db.expected_coverage_mode(scan),
        completion_binding=binding,
        draft_documents=documents,
        recover_unsealed=True,
        allow_missing_writeups=summary["status"] == "completed",
        finding_scope=db.requested_finding_scope(scan) if scan["mode"] == "deep" else None,
    ).coverage


def source_plugin_version() -> str:
    manifest = json.loads(PLUGIN_MANIFEST.read_text(encoding="utf-8"))
    version = manifest.get("version")
    assert isinstance(version, str) and version
    return version


def write_checkpoint(checkpoint_dir: Path, payload: Any, *, mtime_ns: int | None = None) -> Path:
    """Write the serialized payload as a SHA-256-named checkpoint and optionally set its timestamp for ordering tests."""
    encoded = json.dumps(payload).encode()
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    checkpoint_path = checkpoint_dir / f"{hashlib.sha256(encoded).hexdigest()}.json"
    checkpoint_path.write_bytes(encoded)
    if mtime_ns is not None:
        os.utime(checkpoint_path, ns=(mtime_ns, mtime_ns))
    return checkpoint_path


def write_frozen_source(directory: Path, draft, *, mtime_ns=None):
    """Write a frozen source using the legacy writer's canonical JSON bytes."""
    payload = json.dumps(draft, sort_keys=True, separators=(",", ":")).encode()
    path = directory / (hashlib.sha256(payload).hexdigest() + ".json")
    directory.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    if mtime_ns is not None:
        os.utime(path, ns=(mtime_ns, mtime_ns))
    return path


def select_checkpoint(output: Path, checkpoint: Path, *, mtime_ns: int | None = None) -> Path:
    """Write a head pointing to the checkpoint filename and return the head path for further fixture changes."""
    head = output / "checkpoint-head.json"
    head.write_text(json.dumps({"checkpoint": checkpoint.name}))
    if mtime_ns is not None:
        os.utime(head, ns=(mtime_ns, mtime_ns))
    return head


def write_selected_checkpoint(
    output: Path, payload: Any, *, mtime_ns: int | None = None, head_mtime_ns: int | None = None
) -> Path:
    checkpoint = write_checkpoint(output / "checkpoints", payload, mtime_ns=mtime_ns)
    select_checkpoint(output, checkpoint, mtime_ns=head_mtime_ns)
    return checkpoint


def write_result_draft(path: Path, draft: dict, *, mtime_ns: int) -> None:
    path.write_text(json.dumps(draft))
    os.utime(path, ns=(mtime_ns, mtime_ns))


def sort_checkpoint_entries(monkeypatch, *, key=None, reverse=False):
    """Control checkpoint enumeration order so a test can distinguish filesystem order from source precedence."""
    from workbench import saved_sources

    children = saved_sources._children
    monkeypatch.setattr(
        saved_sources,
        "_children",
        lambda root, relative: sorted(children(root, relative), key=key, reverse=reverse),
    )


def interrupt_publication(*args, **kwargs):
    raise OSError("Synthetic publication interruption")


def review_surface(
    identity, label, disposition="needs_follow_up", *, receipts=(), candidate_id=None
):
    return {
        "id": identity,
        **({"candidateId": candidate_id} if candidate_id is not None else {}),
        "label": label,
        "disposition": disposition,
        "receiptRefs": list(receipts),
    }


def pending_review(identity, reason, surface_id="entry"):
    return {"id": identity, "reason": reason, "surfaceIds": [surface_id]}


def saved_coverage(*, deferred=(), surfaces=()):
    return {
        "surfaces": list(surfaces),
        "explicitExclusions": [],
        "deferred": list(deferred),
    }


def saved_draft(
    scan_id: str,
    *,
    deferred=(),
    surfaces=(),
    closures=(),
    complete=False,
    findings=(),
):
    return {
        "scanId": scan_id,
        "complete": complete,
        "findings": list(findings),
        "coverage": {
            **saved_coverage(deferred=deferred, surfaces=surfaces),
            **({"resolvedDeferred": list(closures)} if closures else {}),
        },
    }


def review_drafts(scan_id: str) -> tuple[dict, dict]:
    pending = saved_draft(
        scan_id, deferred=[{"id": "review", "reason": "Review remains."}], complete=True
    )
    closed = saved_draft(
        scan_id,
        closures=[{"id": "review", "reason": "Review completed."}],
        complete=True,
    )
    return pending, closed


def write_draft_checkpoint(output: Path, scan_id: str, *, mtime_ns=None, **draft) -> Path:
    return write_checkpoint(
        output / "checkpoints", saved_draft(scan_id, **draft), mtime_ns=mtime_ns
    )


def saved_binding(coverage_mode="repository", *, repository="test", status="interrupted"):
    return {
        "status": status,
        "allowedTargetKinds": ["git_revision"],
        "target": {"kind": "git_revision", "repository": repository, "revision": "head"},
        "scope": {"includePaths": ["."], "excludePaths": []},
        "coverageMode": coverage_mode,
    }


def saved_discovery_worker(output: Path, worker_id: str = "worker", attempt: int = 1) -> dict:
    return {
        "id": worker_id,
        "kind": "discovery",
        "status": "running",
        "merge_state": "buffered",
        "artifact_dir": str(output),
        "result_manifest_path": None,
        "attempt": attempt,
    }


def merge_interrupted(
    module, scan_dir, scan_id, binding, workers=None, warnings=None, *, stopped=True, **options
):
    return module.merge_saved_results(
        scan_dir,
        scan_id,
        binding,
        [] if workers is None else workers,
        [] if warnings is None else warnings,
        stopped=stopped,
        reason="interrupted",
        **options,
    )


def replay_saved_results(
    module, documents, scan_dir, scan_id, binding, workers=(), *, stopped=True
):
    """Rebuild the interrupted result using the source digests frozen in the supplied manifest."""
    return merge_interrupted(
        module,
        scan_dir,
        scan_id,
        binding,
        list(workers),
        stopped=stopped,
        frozen_source_digests=documents[0]["scan"]["preservedSources"],
    )


def stable_target_id(target: Path) -> str:
    digest = hashlib.sha256(f"local-workspace\0{target.resolve()}".encode()).hexdigest()
    return f"target_sha256_{digest}"


def update_digest_field(digest: Any, label: bytes, value: bytes) -> None:
    digest.update(len(label).to_bytes(4, "big"))
    digest.update(label)
    digest.update(len(value).to_bytes(8, "big"))
    digest.update(value)


def directory_snapshot_digest(target: Path, *, excluded: tuple[Path, ...] = ()) -> str:
    """Compute the expected snapshot digest from fixture paths, entry modes, link targets, and file contents."""
    excluded_relative = []
    for path in excluded:
        try:
            excluded_relative.append(path.relative_to(target))
        except ValueError:
            continue
    digest = hashlib.sha256()
    update_digest_field(digest, b"format", b"codex-security-directory/v1")
    for path in sorted(target.rglob("*")):
        relative = path.relative_to(target)
        if any(
            relative == excluded_path or excluded_path in relative.parents
            for excluded_path in excluded_relative
        ):
            continue
        metadata = path.lstat()
        update_digest_field(digest, b"path", os.fsencode(relative.as_posix()))
        update_digest_field(digest, b"mode", str(stat.S_IMODE(metadata.st_mode)).encode())
        if stat.S_ISLNK(metadata.st_mode):
            update_digest_field(digest, b"kind", b"symlink")
            update_digest_field(digest, b"content", os.fsencode(os.readlink(path)))
        elif stat.S_ISDIR(metadata.st_mode):
            update_digest_field(digest, b"kind", b"directory")
        elif stat.S_ISREG(metadata.st_mode):
            contents = path.read_bytes()
            update_digest_field(digest, b"kind", b"file")
            update_digest_field(digest, b"size", str(len(contents)).encode())
            update_digest_field(
                digest,
                b"content-sha256",
                hashlib.sha256(contents).digest(),
            )
    return f"codex-security-snapshot/v1:sha256:{digest.hexdigest()}"


def call_workbench(state_dir, *args, environment=None, input_text=""):
    """Invoke the CLI parser and handler against a fresh connection in this process."""
    env = {"CODEX_SECURITY_STATE_DIR": str(state_dir), **(environment or {})}
    with (
        io.TextIOWrapper(io.BytesIO(input_text.encode("utf-8")), encoding="utf-8") as stdin,
        patch.dict(os.environ, env),
        patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]),
        patch.object(sys, "stdin", stdin),
        patch.object(sys, "argv", [str(SCRIPT), *args]),
        redirect_stdout(io.StringIO()) as stdout,
    ):
        import workbench_db

        workbench_db.main()
    return json.loads(stdout.getvalue())


def run_workbench(
    state_dir: Path,
    *args: str,
    check: bool = True,
    environment: dict[str, str] | None = None,
    input_text: str | None = None,
    umask: int = -1,
) -> dict[str, object]:
    """Run the workbench CLI with a fixture state directory and capture its output.

    By default, decode JSON from stdout and raise CalledProcessError on failure.
    With check=False, return the exit code and stderr for diagnostic assertions.
    Entries in environment override the inherited environment and state setting.
    """
    completed = subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        check=check,
        capture_output=True,
        env={
            **os.environ,
            "CODEX_SECURITY_STATE_DIR": str(state_dir),
            **(environment or {}),
        },
        input=input_text,
        text=True,
        umask=umask,
    )
    if not check:
        return {"returncode": completed.returncode, "stderr": completed.stderr}
    return json.loads(completed.stdout)


def reject(error: str, command, *args, **options) -> None:
    result = command(*args, check=False, **options)
    assert result["returncode"] != 0
    assert error in result["stderr"]


def repository_recipe(
    repository: Path, mode: str = "standard", paths: list[str] | None = None
) -> dict[str, object]:
    return {
        "config": {},
        "mode": mode,
        "repository": str(repository),
        "target": {"kind": "repository" if paths is None else "paths", "paths": paths or []},
    }


def archive_registration_args(target: Path, output: Path) -> argparse.Namespace:
    return argparse.Namespace(
        repository=str(target),
        scan_dir=str(output),
        archive_existing=True,
        archived_scan_dir=None,
        recipe_json=json.dumps(repository_recipe(target)),
        recipe_json_stdin=False,
        registration_json_stdin=False,
        parent_scan_id=None,
    )


def register_scan(
    state_dir: Path,
    repository: Path,
    scan_dir: Path,
    *arguments: str,
    recipe: dict[str, object] | None = None,
    **options: Any,
) -> dict[str, object]:
    return run_workbench(
        state_dir,
        "register-cli-scan",
        "--repository",
        str(repository),
        "--scan-dir",
        str(scan_dir),
        "--recipe-json",
        json.dumps(repository_recipe(repository) if recipe is None else recipe),
        *arguments,
        **options,
    )


def begin_deep_scan(
    state_dir: Path, thread_id: str, *extra: str, **options: Any
) -> dict[str, object]:
    return run_workbench(state_dir, "begin-deep-scan", "--thread-id", thread_id, *extra, **options)


def resume_deep_scan(
    state_dir: Path, scan_id: str, thread_id: str, *extra: str, **options: Any
) -> dict[str, object]:
    return scan_command(
        state_dir, "begin-deep-scan", scan_id, "--thread-id", thread_id, *extra, **options
    )


def get_deep_scan(
    state_dir: Path, scan_id: str, thread_id: str, **options: Any
) -> dict[str, object]:
    return scan_command(state_dir, "get-deep-scan", scan_id, "--thread-id", thread_id, **options)


def upsert_deep_worker(
    state_dir: Path,
    scan_id: str,
    worker_id: str,
    kind: str,
    status: str,
    prompt_path: str,
    artifact_dir: str,
    *extra: str,
    **options: Any,
) -> dict[str, object]:
    return scan_command(
        state_dir,
        "upsert-deep-scan-worker",
        scan_id,
        "--worker-id",
        worker_id,
        "--kind",
        kind,
        "--status",
        status,
        "--prompt-path",
        prompt_path,
        "--artifact-dir",
        artifact_dir,
        *extra,
        **options,
    )


def seed_legacy_reducer(
    state_dir: Path,
    scan_id: str,
    worker_id: str,
    prompt_path: str,
    artifact_dir: str,
    *input_worker_ids: str,
) -> None:
    """Recreate a pre-loop database row for tests of archived scan recovery."""
    with workbench_transaction(state_dir) as db:
        db.execute(
            """INSERT INTO deep_scan_workers
               (id, scan_id, kind, status, prompt_path, artifact_dir, created_at, updated_at)
               VALUES (?, ?, 'dedup', 'queued', ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
            (worker_id, scan_id, prompt_path, artifact_dir),
        )
        for i, source in enumerate(input_worker_ids):
            db.execute(
                "INSERT INTO deep_scan_dedup_inputs VALUES (?, ?, ?, ?)",
                (scan_id, worker_id, source, i),
            )
            db.execute(
                "UPDATE deep_scan_workers SET merge_state = 'merging' WHERE id = ?", (source,)
            )


def seal_legacy_reducer(
    state_dir: Path, scan_id: str, worker_id: str, result: str, new_count: int
) -> None:
    with workbench_transaction(state_dir) as db:
        db.execute(
            """UPDATE deep_scan_workers SET status = 'succeeded', result_manifest_path = ?,
               completed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?""",
            (result, worker_id),
        )
        inputs = db.execute(
            """UPDATE deep_scan_workers SET merge_state = 'merged' WHERE id IN
               (SELECT discovery_worker_id FROM deep_scan_dedup_inputs WHERE dedup_worker_id = ?)""",
            (worker_id,),
        ).rowcount
        db.execute(
            """UPDATE deep_scan_runs SET consecutive_no_new =
               CASE WHEN ? > 0 THEN 0 ELSE consecutive_no_new + ? END, phase = 'discovery' WHERE scan_id = ?""",
            (new_count, inputs, scan_id),
        )


def finish_deep_scan(
    state_dir: Path,
    scan_id: str,
    terminal_reason: str,
    manifest_path: str,
    *extra: str,
    check: bool = True,
    environment: dict[str, str] | None = None,
) -> dict[str, object]:
    return scan_command(
        state_dir,
        "finish-deep-scan",
        scan_id,
        "--terminal-reason",
        terminal_reason,
        "--manifest-path",
        manifest_path,
        *extra,
        check=check,
        environment=environment,
    )


def set_triage(
    state_dir: Path, occurrence_id: str, status: str, *extra: str, **options: Any
) -> dict[str, object]:
    return run_workbench(
        state_dir,
        "set-finding-triage",
        "--occurrence-id",
        occurrence_id,
        "--status",
        status,
        *extra,
        **options,
    )


def mark_handoff_delivered(
    state_dir: Path, scan_id: str, claim_token: str, *extra: str, **options: Any
) -> dict[str, object]:
    return scan_claim_command(
        state_dir, "mark-handoff-delivered", scan_id, claim_token, *extra, **options
    )


def attach_continuation(
    state_dir: Path, scan_id: str, claim_token: str, thread_id: str, **options: Any
) -> dict[str, object]:
    return scan_claim_command(
        state_dir,
        "attach-scan-continuation-thread",
        scan_id,
        claim_token,
        "--thread-id",
        thread_id,
        **options,
    )


def cancel_scan(state_dir: Path, scan_id: str, thread_id: str, **options: Any) -> dict[str, object]:
    return scan_command(state_dir, "cancel-scan", scan_id, "--thread-id", thread_id, **options)


def preserve_scan_results(
    state_dir: Path, scan_id: str, thread_id: str, **options: Any
) -> dict[str, object]:
    return scan_command(
        state_dir, "preserve-scan-results", scan_id, "--thread-id", thread_id, **options
    )


def start_scan_command(
    state_dir: Path, workspace_id: str, *extra: str, **options: Any
) -> dict[str, object]:
    return workspace_command(state_dir, "start-scan", workspace_id, *extra, **options)


def get_scan(state_dir: Path, scan_id: str, *extra: str, **options: Any) -> dict[str, object]:
    return scan_command(state_dir, "get-scan", scan_id, *extra, **options)


def fail_scan(
    state_dir: Path, scan_id: str, message: str, *extra: str, **options: Any
) -> dict[str, object]:
    return scan_command(state_dir, "fail-scan", scan_id, "--message", message, *extra, **options)


def scan_command(
    state_dir: Path, command: str, scan_id: str, *extra: str, **options: Any
) -> dict[str, object]:
    return run_workbench(state_dir, command, "--scan-id", scan_id, *extra, **options)


def scan_claim_command(
    state_dir: Path, command: str, scan_id: str, claim_token: str, *extra: str, **options: Any
) -> dict[str, object]:
    return run_workbench(
        state_dir, command, "--scan-id", scan_id, "--claim-token", claim_token, *extra, **options
    )


def workspace_command(
    state_dir: Path, command: str, workspace_id: str, *extra: str, **options: Any
) -> dict[str, object]:
    return run_workbench(state_dir, command, "--workspace-id", workspace_id, *extra, **options)


def write_remediation_patch(patch_path: Path, **text_options: Any) -> None:
    patch_path.write_text(
        "diff --git a/source.txt b/source.txt\n"
        "--- a/source.txt\n"
        "+++ b/source.txt\n"
        "@@ -1 +1 @@\n"
        "-vulnerable\n"
        "+fixed\n",
        **text_options,
    )


@dataclass
class PendingGeneration:
    connection: sqlite3.Connection
    state: Path
    target: Path
    output: Path
    scan_id: str
    args: argparse.Namespace
    patch: bytes
    api: dict[str, Any]

    @property
    def database(self):
        return self.state / "workbench.sqlite3"

    @property
    def destination(self):
        args = self.args
        return (
            self.output
            / "artifacts"
            / "remediation"
            / args.occurrence_id
            / args.request_id
            / f"{args.action_token}.patch"
        )

    def generate(self):
        return self.api["set_finding_remediation"](self.connection, self.args)["scan"]

    def assert_pending(self):
        with sqlite_transaction(self.database) as reader:
            assert reader.execute(
                "SELECT state, version, patch_path FROM finding_remediation_attempts WHERE request_id = ?",
                (self.args.request_id,),
            ).fetchone() == ("requested", 1, None)


@dataclass(frozen=True)
class RemediationRequest:
    """Run remediation commands for one occurrence using the same request ID across retries and state changes."""

    state_dir: Path
    occurrence_id: str
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def _run(
        self, command: str, *args: str, check: bool = True, input_text: str | None = None
    ) -> dict[str, object]:
        return run_workbench(
            self.state_dir,
            command,
            "--occurrence-id",
            self.occurrence_id,
            "--request-id",
            self.id,
            *args,
            check=check,
            input_text=input_text,
        )

    def start(self, token: str, *, check: bool = True) -> dict[str, object]:
        return self._run("request-finding-remediation", "--action-token", token, check=check)

    def update(
        self,
        token: str,
        version: str,
        state: str,
        *args: str,
        check: bool = True,
        input_text: str | None = None,
    ) -> dict[str, object]:
        return self._run(
            "set-finding-remediation",
            "--action-token",
            token,
            "--expected-version",
            version,
            "--state",
            state,
            *args,
            check=check,
            input_text=input_text,
        )

    def generate(
        self, token: str, patch: Path, *args: str, check: bool = True
    ) -> dict[str, object]:
        digest = hashlib.sha256(patch.read_bytes()).hexdigest()
        return self.update(
            token,
            "1",
            "generated",
            "--patch-path",
            patch.name,
            "--patch-digest",
            f"sha256:{digest}",
            *args,
            check=check,
        )

    def request_action(
        self, version: str, action: str, token: str, *, check: bool = True
    ) -> dict[str, object]:
        return self._run(
            "request-finding-remediation-action",
            "--expected-version",
            version,
            "--action",
            action,
            "--action-token",
            token,
            check=check,
        )

    def claim_resend(self, token: str, *, check: bool = True) -> dict[str, object]:
        return self._run("claim-finding-remediation-resend", "--action-token", token, check=check)

    def cancel(self, token: str, *, check: bool = True) -> dict[str, object]:
        return self._run("cancel-finding-remediation-request", "--action-token", token, check=check)

    def mark_delivered(self, token: str) -> dict[str, object]:
        return self._run("mark-finding-remediation-delivered", "--action-token", token)

    def release_claim(self, token: str) -> dict[str, object]:
        return self._run("release-finding-remediation-claim", "--action-token", token)


def save_commit_diff(
    state_dir: Path,
    workspace_id: str,
    target: Path,
    revision: str,
    *,
    summary: str | None = None,
    check: bool = True,
) -> dict[str, object]:
    return save_workspace(
        state_dir,
        workspace_id,
        str(target),
        ".",
        "diff",
        *(["--target-summary", summary] if summary is not None else []),
        "--diff-target-kind",
        "commit",
        "--diff-head-revision",
        revision,
        check=check,
    )


def save_workspace(
    state_dir: Path,
    workspace_id: str,
    target_path: str,
    scope: str,
    mode: str,
    *extra: str,
    check: bool = True,
    environment: dict[str, str] | None = None,
) -> dict[str, object]:
    return workspace_command(
        state_dir,
        "save-workspace",
        workspace_id,
        "--target-path",
        target_path,
        "--scope",
        scope,
        "--mode",
        mode,
        *extra,
        check=check,
        environment=environment,
    )


def create_workspace(
    state_dir: Path,
    workspace_id: str,
    *extra: str,
    environment: dict[str, str] | None = None,
) -> dict[str, object]:
    return workspace_command(
        state_dir, "create-workspace", workspace_id, *extra, environment=environment
    )


def update_progress(
    state_dir: Path,
    scan_id: str,
    *extra: str,
    check: bool = True,
    environment: dict[str, str] | None = None,
) -> dict[str, object]:
    return scan_command(
        state_dir, "update-progress", scan_id, *extra, check=check, environment=environment
    )


def fail_deep_scan(state_dir, codex_home, scan_id, *, message="Worker stopped.", deep_status=None):
    return scan_command(
        state_dir,
        "fail-deep-scan",
        scan_id,
        "--message",
        message,
        *(["--deep-status", deep_status] if deep_status is not None else []),
        environment={"CODEX_HOME": str(codex_home)},
    )


def start_delivered_scan(
    state_dir: Path,
    workspace_id: str,
    *args: str,
    environment: dict[str, str] | None = None,
) -> dict[str, object]:
    """Prepare an unclaimed, delivered scan for tests outside handoff ownership."""
    scan = start_scan_command(state_dir, workspace_id, *args, environment=environment)["results"]
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            "UPDATE scans SET handoff_status = 'delivered' WHERE id = ?", (scan["scanId"],)
        )
    scan["handoffStatus"] = "delivered"
    return scan


def start_pending_scan(state_dir, target, **options):
    workspace = create_saved_workspace(state_dir, target, **options)
    scan = start_scan_command(state_dir, workspace["id"])["results"]
    return workspace["id"], scan["scanId"]


def start_workspace_scan(state_dir: Path, workspace_id: str, scan_root: Path) -> tuple[str, Path]:
    started = start_delivered_scan(
        state_dir,
        workspace_id,
        "--scan-root",
        str(scan_root),
    )
    return str(started["scanId"]), Path(str(started["scanDir"]))


def start_saved_scan(state_dir: Path, target: Path, scan_root: Path) -> tuple[str, Path]:
    saved = create_saved_workspace(state_dir, target)
    return start_workspace_scan(state_dir, str(saved["id"]), scan_root)


def empty_target_paths(tmp_path: Path) -> tuple[Path, Path]:
    target = tmp_path / "target"
    target.mkdir()
    return tmp_path / "state", target


def empty_target_scan(tmp_path: Path) -> tuple[Path, Path, str, Path]:
    state_dir, target = empty_target_paths(tmp_path)
    scan_id, scan_dir = start_saved_scan(state_dir, target, tmp_path / "scans")
    return state_dir, target, scan_id, scan_dir


def git_in(directory: Path, *arguments: str) -> None:
    subprocess.run(["git", *arguments], cwd=directory, check=True)


def add_detached_worktree(repository: Path, linked: Path) -> None:
    subprocess.run(
        ["git", "-C", str(repository), "worktree", "add", "-q", "--detach", str(linked)], check=True
    )


def git_head(target: Path) -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()


def initialize_git_repository(target: Path) -> str:
    target.mkdir(exist_ok=True)
    git_in(target, "init", "-q")
    git_in(target, "config", "user.email", "fixture@example.com")
    git_in(target, "config", "user.name", "Fixture")
    (target / "README.md").write_text("fixture\n")
    git_in(target, "add", "README.md")
    git_in(target, "commit", "-qm", "Initial commit")
    git_in(target, "branch", "-M", "main")
    return git_head(target)


def configure_git_command(target: Path, key: str, script: Path) -> None:
    git_in(target, "config", key, shlex.join([sys.executable, str(script)]))


def create_saved_workspace(
    state_dir: Path,
    target: Path,
    *,
    thread_id: str | None = None,
    mode: str = "standard",
    user_context: str = "",
) -> dict[str, object]:
    workspace = ("--workspace-id", str(uuid.uuid4()), "--target-path", str(target))
    owner = ["--thread-id", thread_id] if thread_id else []
    call_workbench(state_dir, "create-workspace", *workspace, *owner)
    return call_workbench(
        state_dir,
        "save-workspace",
        *workspace,
        "--scope",
        ".",
        "--mode",
        mode,
        "--user-context",
        user_context,
    )


def worker_paths(scan_dir: Path, name: str) -> tuple[Path, Path, Path]:
    artifact_dir = scan_dir / "artifacts" / "deep_discovery" / name
    artifact_dir.mkdir(parents=True)
    prompt_path = artifact_dir / "prompt.md"
    prompt_path.write_text(f"Prompt for {name}\n")
    result_path = artifact_dir / "result.json"
    return prompt_path, artifact_dir, result_path


def mark_deep_coordinator_succeeded(state_dir: Path, scan_id: str, scan_dir: Path) -> Path:
    manifest = scan_dir / "artifacts" / "deep_discovery" / "coordinator-manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"status":"succeeded"}\n')
    with workbench_transaction(state_dir) as connection:
        connection.execute(
            """
            UPDATE deep_scan_runs
            SET status = 'succeeded', phase = 'terminal', terminal_reason = 'saturated',
                manifest_path = ?, completed_at = updated_at
            WHERE scan_id = ?
            """,
            (str(manifest), scan_id),
        )
    return manifest


def write_deep_contract(scan_dir: Path, scan_id: str, target: Path, *, relative_path: str) -> dict:
    return write_completed_contract(
        scan_dir, scan_id, target, relative_path=relative_path, coverage_mode="deep_repository"
    )


ARCHIVE_ANCHOR = "archive-entry-write-without-containment"


def archive_finding(relative_path: str, identity_anchor: str = ARCHIVE_ANCHOR) -> dict:
    return {
        "ruleId": "path-traversal.archive-extraction",
        "identity": {"anchor": identity_anchor},
        "title": "Unsafe archive extraction can escape the output directory",
        "summary": "An attacker-controlled path reaches a filesystem write.",
        "severity": {
            "level": "high",
            "rationale": "The reachable write can escape the extraction root.",
        },
        "confidence": {"level": "high", "rationale": "Direct source trace."},
        "taxonomy": {"category": "path-traversal", "cwe": ["CWE-22"]},
        "locations": [{"path": relative_path, "startLine": 41, "endLine": 44, "role": "sink"}],
        "codeEvidence": [
            {
                "id": "archive-write",
                "label": "Unchecked archive write",
                "path": relative_path,
                "startLine": 41,
                "endLine": 44,
                "language": "python",
                "code": "destination.write_bytes(entry.read())",
                "explanation": "The destination is written before containment is checked.",
            }
        ],
        "validation": {
            "method": "archive extraction test",
            "summary": "A crafted entry wrote outside the extraction root.",
            "evidenceRefs": ["archive-write"],
            "assertions": ["The archive entry controls the destination path."],
            "limitations": ["The test used a temporary extraction directory."],
        },
        "rootCause": {
            "summary": "The archive destination is written before containment is enforced.",
            "evidenceRefs": ["archive-write"],
        },
        "evidenceExcerpt": "destination.write_bytes(entry.read())",
        "attackPath": {
            "dataflow": "archive entry -> destination path -> filesystem write",
            "reachability": "An archive uploader can supply the crafted entry.",
            "evidenceRefs": ["archive-write"],
            "impact": {
                "level": "high",
                "why": "The write can replace files outside the extraction root.",
            },
            "likelihood": {
                "level": "high",
                "why": "No containment check blocks the crafted path.",
            },
            "limitations": ["Writable targets depend on process permissions."],
        },
        "preventiveControls": ["Use a containment-checking extraction helper."],
        "remediation": "Reject archive entries that escape the extraction root.",
        "remediationTests": ["Reject traversal entries during extraction."],
        "provenance": {"source": "local_plugin"},
    }


def write_completed_contract(
    scan_dir: Path, scan_id: str, target: Path, *, write_report: bool = True, **options
) -> dict:
    documents = make_draft_contract(scan_dir, target, **options)
    for name in ("findings", "coverage"):
        documents[name] = {
            "documentType": f"codex-security.{name}",
            "schemaVersion": "1.0",
            "scanId": scan_id,
            **documents[name],
        }
    documents["manifest"] = {
        "documentType": "codex-security.scan-manifest",
        "schemaVersion": "1.0",
        "scan": {
            "id": scan_id,
            "producer": {
                "name": "codex-security-plugin",
                "version": source_plugin_version(),
            },
            "status": "completed",
            "startedAt": "2026-06-02T18:00:00Z",
            "completedAt": "2026-06-02T18:09:00Z",
            **documents["manifest"]["scan"],
            "coverageRef": "coverage.json",
            "findingsRef": "findings.json",
        },
    }
    (scan_dir / "findings.json").write_text(json.dumps(documents["findings"]))
    (scan_dir / "coverage.json").write_text(json.dumps(documents["coverage"]))
    (scan_dir / "scan-manifest.json").write_text(json.dumps(documents["manifest"]))
    if write_report:
        (scan_dir / "report.md").write_text(FIXTURE_REPORT)
    return documents


def make_draft_contract(
    scan_dir: Path,
    target: Path,
    *,
    identity_anchor: str = ARCHIVE_ANCHOR,
    include_paths: list[str] | None = None,
    relative_path: str = "src/extract.py",
    target_kind: str = "directory_snapshot",
    target_revision: str | None = None,
    diff_base_revision: str | None = None,
    diff_head_revision: str | None = None,
    snapshot_digest: str | None = None,
    coverage_mode: str = "repository",
    inventory_strategy: str = "repository",
) -> dict:
    include_paths = list(include_paths or ["."])
    target_contract = {
        "kind": target_kind,
        "targetId": stable_target_id(target),
        "displayName": target.name,
        "snapshotDigest": snapshot_digest
        or (
            directory_snapshot_digest(target, excluded=(scan_dir,))
            if target_kind == "directory_snapshot"
            else f"codex-security-snapshot/v1:sha256:{'a' * 64}"
        ),
    }
    if target_revision is not None:
        target_contract["revision"] = target_revision
    if diff_base_revision is not None:
        target_contract["baseRevision"] = diff_base_revision
    if diff_head_revision is not None:
        target_contract["headRevision"] = diff_head_revision
    surface = review_surface("surface_archive_extraction", "Archive extraction", "reported")
    return {
        "manifest": {
            "scan": {
                "target": target_contract,
                "scope": {"includePaths": include_paths.copy(), "excludePaths": []},
            },
        },
        "findings": {"findings": [archive_finding(relative_path, identity_anchor)]},
        "coverage": {
            "mode": coverage_mode,
            "inventoryStrategy": inventory_strategy,
            "includePaths": include_paths,
            "excludePaths": [],
            **saved_coverage(surfaces=[surface]),
        },
    }


class ScanFixtureTestCase(TestCase):
    """Copy the example scan into a fresh temporary directory and rebuild its report for each test."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.scan_dir = Path(self.temp_dir.name) / "scan"
        shutil.copytree(self.example_scan, self.scan_dir)
        manifest = json.loads((self.scan_dir / "scan-manifest.json").read_text())
        findings = json.loads((self.scan_dir / "findings.json").read_text())
        coverage = json.loads((self.scan_dir / "coverage.json").read_text())
        report = self.validator.FINALIZER._generate_report_projection(manifest, findings, coverage)
        (self.scan_dir / "report.md").write_bytes(report)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def read_json(self, name: str) -> dict[str, object]:
        return json.loads((self.scan_dir / name).read_text(encoding="utf-8"))

    def write_json(self, relative_path: str, payload: object) -> None:
        path = self.scan_dir / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def rewrite_sealed_artifact(self, relative_path: str, payload: object) -> None:
        """Rewrite the JSON artifact and update its hash in the fixture manifest so the seal matches the new bytes."""
        self.write_json(relative_path, payload)
        manifest = self.read_json("scan-manifest.json")
        for artifact in manifest["scan"]["artifacts"]:
            if artifact["path"] == relative_path:
                artifact["sha256"] = self.sha256_file(relative_path)
                break
        else:
            raise AssertionError(f"missing sealed artifact: {relative_path}")
        self.write_json("scan-manifest.json", manifest)

    def sha256_file(self, name: str) -> str:
        return hashlib.sha256((self.scan_dir / name).read_bytes()).hexdigest()


def usage_counts(
    input_tokens: int,
    cached_input_tokens: int,
    output_tokens: int,
    *,
    cache_write_input_tokens: int = 0,
) -> dict[str, int]:
    return {
        "inputTokens": input_tokens,
        "cachedInputTokens": cached_input_tokens,
        "cacheWriteInputTokens": cache_write_input_tokens,
        "outputTokens": output_tokens,
        "reasoningOutputTokens": 0,
        "totalTokens": input_tokens + output_tokens,
    }


def scan_finding(state: Path, scan: dict) -> dict:
    return get_scan(state, scan["scanId"])["scan"]["findings"][0]


def finding_detail(state: Path, occurrence: str) -> dict:
    return run_workbench(state, "get-finding", "--occurrence-id", occurrence)["scan"]["findings"][0]


def close_finding(state: Path, occurrence: str, reason: str, note: str | None = None, **options):
    extra = ["--note", note] if note is not None else []
    return set_triage(state, occurrence, "closed", "--close-reason", reason, *extra, **options)


def complete_pending(state: Path, repository: Path, scan: dict, *, failed: bool = False):
    scan_dir = Path(scan["scanDir"])
    write_completed_contract(scan_dir, scan["scanId"], repository)
    finalize_cli_scan(scan_dir)
    if failed:
        return fail_scan(state, scan["scanId"], "Synthetic interruption")
    return scan_command(state, "complete-scan", scan["scanId"])


def finalize_cli_scan(scan_dir: Path) -> None:
    finalizer = SCRIPT.with_name("finalize_scan_contract.py")
    subprocess.run([sys.executable, str(finalizer), "--scan-dir", str(scan_dir)], check=True)


def mark_incomplete_coverage(
    scan_dir: Path, path: str = "src/extract.py", *, completeness: str = "complete"
) -> None:
    coverage_path = scan_dir / "coverage.json"
    coverage = json.loads(coverage_path.read_text())
    if completeness != "complete":
        coverage["completeness"] = completeness
    coverage["surfaces"][0]["disposition"] = "needs_follow_up"
    coverage["deferred"] = [
        {"id": "unreviewed-path", "reason": "Review incomplete", "paths": [path]}
    ]
    coverage_path.write_text(json.dumps(coverage))


def create_cli_scan(
    state_dir: Path,
    root: Path,
    repository: Path,
    *,
    complete: bool = True,
    follow_up: bool = False,
    inline_review: bool = False,
    prepare_first: bool = False,
    deferred_path: str = "src/extract.py",
    inventory_count: int | None = None,
    extra_anchors: tuple[str, ...] = (),
    finding: bool = True,
    identity_anchor: str = "archive-entry-write-without-containment",
    identity_instance: str | None = None,
    locations: list[dict[str, Any]] | None = None,
    mode: str = "standard",
    parent_scan_id: str | None = None,
    paths: list[str] | None = None,
    cost: dict[str, Any] | None = None,
    target: dict[str, Any] | None = None,
    target_revision: str | None = None,
    relative_path: str = "src/extract.py",
    completeness: str = "complete",
    target_kind: str | None = None,
    current_timestamps: bool = False,
    surface: str = "cli",
    run=call_workbench,
) -> dict[str, Any]:
    scan_dir = root / str(uuid.uuid4())
    scan_dir.mkdir(mode=0o700, parents=True)
    recipe = {
        "config": {"model": "gpt-5.6-sol", "model_reasoning_effort": "high"},
        "mode": mode,
        "repository": str(repository.resolve()),
        "target": target or {"kind": "paths" if paths else "repository", "paths": paths or []},
    }
    arguments = [
        "register-cli-scan",
        "--scan-dir",
        str(scan_dir),
        "--repository",
        str(repository),
        "--registration-json-stdin",
    ]
    if parent_scan_id is not None:
        arguments.extend(("--parent-scan-id", parent_scan_id))
    launched = run(
        state_dir,
        *arguments,
        input_text=json.dumps({"recipe": recipe, "surface": surface, "packageVersion": "1.2.3"}),
    )
    if not complete:
        return launched
    if mode == "deep":
        resume_deep_scan(state_dir, launched["scanId"], "thread-scan-history")
        mark_deep_coordinator_succeeded(state_dir, launched["scanId"], scan_dir)

    coverage_mode = (
        "scoped_path" if paths else "deep_repository" if mode == "deep" else "repository"
    )
    snapshot_digest = None
    if target_revision is not None:
        with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
            snapshot_digest = connection.execute(
                "SELECT target_snapshot_digest FROM scans WHERE id = ?", (launched["scanId"],)
            ).fetchone()[0]
    docs = write_completed_contract(
        scan_dir,
        launched["scanId"],
        repository,
        identity_anchor=identity_anchor,
        include_paths=paths,
        coverage_mode=coverage_mode,
        inventory_strategy="scoped_path" if paths else "repository",
        relative_path=relative_path,
        target_kind=target_kind
        or ("git_revision" if target_revision is not None else "directory_snapshot"),
        target_revision=target_revision,
        snapshot_digest=snapshot_digest,
    )
    if current_timestamps:
        path = scan_dir / "scan-manifest.json"
        manifest = docs["manifest"]
        manifest["scan"].update(
            startedAt=launched["lifecycle"]["startedAt"],
            completedAt=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        path.write_text(json.dumps(manifest))
    if not finding or extra_anchors or identity_instance is not None or locations is not None:
        findings_path = scan_dir / "findings.json"
        findings = docs["findings"]
        if locations is not None:
            findings["findings"][0]["locations"] = locations
        if identity_instance is not None:
            findings["findings"][0]["identity"]["instance"] = identity_instance
        if not finding:
            findings["findings"] = []
        else:
            for index, anchor in enumerate(extra_anchors, start=1):
                additional = copy.deepcopy(findings["findings"][0])
                additional["identity"]["anchor"] = anchor
                additional["title"] += f" ({index})"
                findings["findings"].append(additional)
        findings_path.write_text(json.dumps(findings))
    if follow_up or completeness != "complete":
        mark_incomplete_coverage(scan_dir, deferred_path, completeness=completeness)
    if inline_review:
        manifest_path = scan_dir / "scan-manifest.json"
        manifest = json.loads(manifest_path.read_text())
        coverage_path = scan_dir / manifest["scan"].pop("coverageRef")
        manifest["scan"]["reviewState"] = json.loads(coverage_path.read_text())
        manifest["scan"]["mode"] = coverage_mode
        manifest_path.write_text(json.dumps(manifest))
        coverage_path.unlink()
    else:
        finalize_cli_scan(scan_dir)
    completion = ["complete-scan", "--scan-id", launched["scanId"]]
    if inventory_count is not None:
        (scan_dir / "scoped-source-input.receipt.json").write_text(
            json.dumps(
                {
                    "scanId": launched["scanId"],
                    "repository": str(repository),
                    "count": inventory_count,
                }
            )
        )
    if prepare_first:
        run(state_dir, "prepare-scan-completion", "--scan-id", launched["scanId"])
    if cost is not None:
        completion.extend(("--cost-json", json.dumps(cost)))
    run(state_dir, *completion)
    return launched
