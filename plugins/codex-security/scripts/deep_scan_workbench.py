"""Persist deterministic Codex Security Deep Scan orchestration state."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workbench_saved_results as saved_results
from deep_scan_config import MAX_TIME_HOURS, resolve_deep_scan_setup
from finalize_scan_contract import _read_scan_local_json, open_scan_local_file_descriptor
from review_state import review_state, uses_legacy_review
from workbench.handoff import require_current_continuation, require_tokenless_scan_owner
from workbench.storage import (
    archived_deep_path,
    create_private_directory,
    saved_deep_workers,
    worker_usage_directory,
)
from workbench_constants import PHASES
from workbench_coverage_receipts import matches_worker_checkpoint
from workbench_saved_results import _worker_checkpoint_head
from workbench_source_scopes import capture_source_scopes
from workbench_target_state import require_scan_checkout_owner
from workbench_validation import (
    optional_text,
    reject_non_finite_json,
    require_uuid,
    user_context_argument,
)

SUPPORTED_DEEP_SCAN_WORKFLOWS = {
    "deep-security-scan/v2",
    "deep-scan-mcp/v1",
    "deep-security-scan/v1",
}
DEEP_SCAN_COORDINATOR_LEASE_SECONDS = 30
DEEP_SCAN_LEGACY_COORDINATOR_GRACE_SECONDS = 120
DEEP_SCAN_PUBLICATION_ERROR_SEPARATOR = "\nOriginal Deep Scan failure:\n"


_dependencies: Any = None


def configure(dependencies: Any) -> None:
    global _dependencies
    _dependencies = dependencies


def dependencies() -> Any:
    if _dependencies is None:
        raise RuntimeError("Deep Scan workbench dependencies are not configured.")
    return _dependencies


def deep_scan_error(run: sqlite3.Row) -> str | None:
    """Return recorded error messages, publication error first, or None if both are absent."""
    original = run["error_message"]
    publication = run["publication_error_message"]
    if not isinstance(publication, str):
        return original if isinstance(original, str) else None
    if not isinstance(original, str):
        return publication
    return publication + DEEP_SCAN_PUBLICATION_ERROR_SEPARATOR + original


def _parse_timestamp(value: str) -> datetime:
    if isinstance(value, str) and value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


def require_deep_scan_run(connection: sqlite3.Connection, scan_id: str) -> sqlite3.Row:
    scan_id = require_uuid(scan_id, "scan-id")
    row = connection.execute(
        "SELECT * FROM deep_scan_runs WHERE scan_id = ?", (scan_id,)
    ).fetchone()
    if row is None:
        raise SystemExit("Codex Security Deep Scan orchestration state not found.")
    return row


def require_supported_deep_scan(run: sqlite3.Row) -> None:
    if run["schema_version"] != 1 or run["workflow_version"] not in SUPPORTED_DEEP_SCAN_WORKFLOWS:
        raise SystemExit(
            "This Deep Scan uses an unsupported workflow or schema version. "
            "Resume it with a compatible Codex Security release."
        )

    finalization = deep_scan_finalization_input(run)
    if finalization is not None and (
        run["workflow_version"] != "deep-security-scan/v2"
        or not isinstance(finalization, dict)
        or finalization.get("version") != 1
    ):
        raise SystemExit("This Deep Scan uses an unsupported finalization input version.")


def deep_scan_finalization_input(run: sqlite3.Row) -> dict[str, Any] | None:
    if "finalization_input_json" not in run.keys() or run["finalization_input_json"] is None:
        return None
    return json.loads(run["finalization_input_json"])


def deep_scan_deadline_reached(run: sqlite3.Row) -> bool:
    """Return whether the time since run creation has reached its configured limit in hours."""
    elapsed = _parse_timestamp(dependencies().now()) - _parse_timestamp(str(run["created_at"]))
    return elapsed.total_seconds() / 3600 >= run["max_time_hours"]


def find_supported_deep_scan_run(
    connection: sqlite3.Connection, scan_id: str
) -> sqlite3.Row | None:
    run = connection.execute(
        "SELECT * FROM deep_scan_runs WHERE scan_id = ?", (scan_id,)
    ).fetchone()
    if run is not None:
        require_supported_deep_scan(run)
    return run


def require_deep_scan_ready_for_parent_completion(
    connection: sqlite3.Connection, scan: sqlite3.Row
) -> None:
    """Require a succeeded discovery run with a saved manifest before a Deep Scan completes.

    For a capped run, also verify its workers have finished. Raise SystemExit
    when a completion requirement fails. Other scan modes can complete directly.
    """
    if scan["mode"] != "deep":
        return
    run = find_supported_deep_scan_run(connection, scan["id"])
    if run is None or run["status"] != "succeeded" or run["manifest_path"] is None:
        raise SystemExit(
            "Deep Scan discovery orchestration must finish and persist its manifest before "
            "the parent scan can be completed."
        )
    if run["terminal_reason"] == "capped":
        selection = deep_scan_finalization_input(run)
        # Older writers selected budget publications before reducing every
        # accepted review. Replay only the omissions recorded in that selection.
        require_deep_scan_workers_finished(
            connection,
            scan["id"],
            "capped",
            allowed_buffered_worker_ids=(
                selection["omittedWorkerIds"]
                if selection is not None and "publicationSha256" not in selection
                else ()
            ),
        )


def require_deep_scan_workers_finished(
    connection: sqlite3.Connection,
    scan_id: str,
    terminal_reason: str,
    *,
    has_omitted_workers: bool = False,
    allowed_buffered_worker_ids: tuple[str, ...] | list[str] = (),
) -> None:
    """Check execution state for coordinator completion and resumed parent publication."""
    failed_worker = connection.execute(
        """
        SELECT 1 FROM deep_scan_workers AS failed
        WHERE failed.scan_id = ? AND failed.status = 'failed'
            AND (? != 'saturated' OR failed.kind != 'discovery')
            AND (
                failed.kind != 'dedup'
                OR NOT EXISTS (
                    SELECT 1 FROM deep_scan_dedup_inputs AS failed_inputs
                    WHERE failed_inputs.dedup_worker_id = failed.id
                )
                OR EXISTS (
                    SELECT 1 FROM deep_scan_dedup_inputs AS failed_inputs
                    WHERE failed_inputs.dedup_worker_id = failed.id
                        AND NOT EXISTS (
                            SELECT 1
                            FROM deep_scan_dedup_inputs AS replacement_inputs
                            JOIN deep_scan_workers AS replacement
                                ON replacement.scan_id = replacement_inputs.scan_id
                                AND replacement.id = replacement_inputs.dedup_worker_id
                            WHERE replacement_inputs.scan_id = failed.scan_id
                                AND replacement_inputs.discovery_worker_id =
                                    failed_inputs.discovery_worker_id
                                AND replacement.kind = 'dedup'
                                AND replacement.status = 'succeeded'
                        )
                )
            )
        LIMIT 1
        """,
        (scan_id, terminal_reason),
    ).fetchone()
    if failed_worker is not None:
        raise SystemExit("Deep Scan cannot finish after a worker has failed.")
    active_worker = connection.execute(
        """
        SELECT 1 FROM deep_scan_workers
        WHERE scan_id = ? AND status IN ('queued', 'running')
        LIMIT 1
        """,
        (scan_id,),
    ).fetchone()
    if active_worker is not None:
        raise SystemExit("Deep Scan cannot finish while workers are active.")
    merging_worker = connection.execute(
        """
        SELECT 1 FROM deep_scan_workers
        WHERE scan_id = ? AND merge_state = 'merging'
        LIMIT 1
        """,
        (scan_id,),
    ).fetchone()
    if merging_worker is not None:
        raise SystemExit("Deep Scan cannot finish while discovery output is merging.")
    if terminal_reason == "capped" and has_omitted_workers:
        raise SystemExit("Deep Scan capped completion cannot declare omitted buffered workers.")
    if terminal_reason == "capped" and any(
        worker["id"] not in allowed_buffered_worker_ids
        for worker in connection.execute(
            "SELECT id FROM deep_scan_workers WHERE scan_id = ? "
            "AND kind = 'discovery' AND merge_state = 'buffered'",
            (scan_id,),
        )
    ):
        raise SystemExit("Deep Scan cannot finish capped while discovery output remains buffered.")


def require_owned_scan(
    connection: sqlite3.Connection, scan_id: str, thread_id: str
) -> tuple[sqlite3.Row, sqlite3.Row]:
    """Return the scan and workspace rows or raise SystemExit unless thread_id matches the recorded owner."""
    scan = dependencies().require_scan(connection, scan_id)
    workspace = dependencies().require_workspace(connection, scan["workspace_id"])
    owner = optional_text(thread_id, maximum=512)
    if owner is None:
        raise SystemExit("thread-id is required.")
    persisted_owner = scan["deep_scan_owner_thread_id"] or workspace["thread_id"]
    if persisted_owner != owner:
        raise SystemExit("A scan can only be orchestrated from its owning Codex thread.")
    return scan, workspace


def deep_scan_path(
    scan: sqlite3.Row,
    value: str,
    label: str,
    *,
    kind: str,
) -> str:
    """Return the canonical absolute path to an existing scan-local file or directory of the requested kind."""
    supplied = Path(value).expanduser()
    if not supplied.is_absolute():
        raise SystemExit(f"{label} must be an absolute path inside the scan directory.")
    try:
        resolved = supplied.resolve(strict=True)
        scan_dir = dependencies().require_canonical_scan_directory(Path(scan["scan_dir"]))
        resolved.relative_to(scan_dir)
    except (OSError, RuntimeError, ValueError) as exc:
        raise SystemExit(f"{label} must be an existing path inside the scan directory.") from exc
    if os.path.normcase(resolved) != os.path.normcase(supplied.absolute()):
        raise SystemExit(f"{label} must be a canonical non-symlink path.")
    if kind == "file" and not resolved.is_file():
        raise SystemExit(f"{label} must be a regular file.")
    if kind == "directory" and not resolved.is_dir():
        raise SystemExit(f"{label} must be a directory.")
    return str(resolved)


def deep_scan_output_path(scan: sqlite3.Row, value: str, label: str) -> str:
    """Validate an absolute output path under the scan directory, allowing a new file under an existing parent."""
    supplied = Path(value).expanduser()
    if not supplied.is_absolute():
        raise SystemExit(f"{label} must be an absolute path inside the scan directory.")
    if os.path.lexists(supplied):
        return deep_scan_path(scan, str(supplied), label, kind="file")
    parent = Path(deep_scan_path(scan, str(supplied.parent), label, kind="directory"))
    output = parent / supplied.name
    if os.path.normcase(output) != os.path.normcase(supplied.absolute()):
        raise SystemExit(f"{label} must be a canonical non-symlink path.")
    return str(output)


def promote_staged_file(staged_path: str, output_path: str) -> tuple[Path, Path, Path | None]:
    """Publish the staged file and return the paths needed to finalize or undo the move."""
    staged = Path(staged_path)
    output = Path(output_path)
    if staged == output:
        raise SystemExit("A staged Deep Scan artifact must not be its published output path.")
    backup = output.with_name(f".{output.name}.{uuid.uuid4()}.backup") if output.exists() else None
    if backup is not None:
        os.replace(output, backup)
    try:
        os.replace(staged, output)
    except BaseException:
        if backup is not None:
            os.replace(backup, output)
        raise
    return staged, output, backup


def rollback_staged_file(promotion: tuple[Path, Path, Path | None]) -> None:
    """Move the published file back to staging and restore the previous output if present."""
    staged, output, backup = promotion
    if output.exists():
        os.replace(output, staged)
    if backup is not None:
        os.replace(backup, output)


def finish_staged_file(promotion: tuple[Path, Path, Path | None]) -> None:
    """Remove the previous output saved during promotion."""
    backup = promotion[2]
    if backup is not None:
        backup.unlink(missing_ok=True)


def publication_matches_snapshot(publication: Path, snapshot: Path) -> bool:
    """Return whether the publication and snapshot identify the same file or contain identical bytes."""
    try:
        if publication.samefile(snapshot):
            return True
        if publication.stat().st_size != snapshot.stat().st_size:
            return False
        with publication.open("rb") as published, snapshot.open("rb") as source:
            while chunk := published.read(1024 * 1024):
                if chunk != source.read(len(chunk)):
                    return False
            return not source.read(1)
    except FileNotFoundError:
        return False


def canonical_discovery_artifacts(scan: sqlite3.Row) -> dict[str, str]:
    discovery_dir = Path(scan["scan_dir"]) / "artifacts" / "02_discovery"
    return {
        name: deep_scan_path(scan, str(discovery_dir / filename), label, kind="file")
        for name, filename, label in (
            ("inScopeFilesPath", "in_scope_files.txt", "Canonical in-scope inventory path"),
            ("candidateLedgerPath", "candidate_ledger.jsonl", "Canonical candidate ledger path"),
        )
    }


def budget_exhausted_candidates(scan: sqlite3.Row, scan_dir: Path) -> list[dict[str, Any]]:
    artifacts = canonical_discovery_artifacts(scan)
    ledger = Path(artifacts["candidateLedgerPath"])
    try:
        inventory = Path(artifacts["inScopeFilesPath"])
        inventory_descriptor = open_scan_local_file_descriptor(
            scan_dir,
            inventory.relative_to(scan_dir).as_posix(),
            "Canonical Deep Scan in-scope inventory",
        )
        with os.fdopen(inventory_descriptor, "rb") as source:
            lines = re.split(r"\r?\n", source.read().decode("utf-8"))
            in_scope = {re.sub(r"^(?:\./)+", "", line) for line in lines if line}
        descriptor = open_scan_local_file_descriptor(
            scan_dir,
            ledger.relative_to(scan_dir).as_posix(),
            "Canonical Deep Scan candidate ledger",
        )
        with os.fdopen(descriptor, "r", encoding="utf-8") as source:
            candidates = [
                json.loads(line, parse_constant=reject_non_finite_json)
                for line in source
                if line.strip()
            ]
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Canonical Deep Scan candidate ledger is invalid: {exc}") from exc

    candidate_ids: set[str] = set()
    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise SystemExit("Canonical Deep Scan candidate ledger rows must be objects.")
        candidate_id = candidate.get("candidate_id")
        locations = candidate.get("locations")
        if (
            not isinstance(candidate_id, str)
            or not candidate_id.strip()
            or candidate_id in {".", ".."}
            or "/" in candidate_id
            or "\\" in candidate_id
            or candidate_id in candidate_ids
            or not isinstance(candidate.get("summary"), str)
            or not candidate["summary"].strip()
            or not isinstance(candidate.get("evidence"), str)
            or not candidate["evidence"].strip()
            or not isinstance(locations, list)
            or not locations
        ):
            raise SystemExit("Canonical Deep Scan candidate ledger contains an invalid candidate.")
        candidate_ids.add(candidate_id)
        for location in locations:
            if not isinstance(location, dict):
                raise SystemExit("Canonical Deep Scan candidate location must be an object.")
            path = location.get("path")
            if (
                not isinstance(path, str)
                or not path
                or "\\" in path
                or "\x00" in path
                or re.match(r"^[A-Za-z]:", path)
                or PurePosixPath(path).is_absolute()
                or any(part in {".", "..", ""} for part in path.split("/"))
            ):
                raise SystemExit(
                    "Canonical Deep Scan candidate location must be repository-relative."
                )
        if not any(location["path"] in in_scope for location in locations):
            raise SystemExit(
                "Canonical Deep Scan candidate must include a location in its in-scope inventory."
            )
    return candidates


def deep_scan_state(connection: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    """Return persisted orchestration state including settings, workers, artifacts, and deduplication inputs.

    Order workers by creation time and ID. Retain the recorded order of each
    deduplication worker’s discovery inputs.
    """
    if connection.in_transaction:
        return _deep_scan_state(connection, scan_id)
    connection.execute("BEGIN")
    try:
        state = _deep_scan_state(connection, scan_id)
        connection.commit()
        return state
    except BaseException:
        connection.rollback()
        raise


def _deep_scan_state(connection: sqlite3.Connection, scan_id: str) -> dict[str, Any]:
    run = require_deep_scan_run(connection, scan_id)
    scan = dependencies().require_scan(connection, run["scan_id"])
    scan_dir = Path(scan["scan_dir"])
    worker_rows = saved_deep_workers(connection, scan)
    attempts = connection.execute(
        "SELECT * FROM deep_scan_attempts WHERE scan_id = ? ORDER BY worker_id, attempt",
        (scan_id,),
    ).fetchall()
    attempts_by_worker = {(row["worker_id"], row["attempt"]): row for row in attempts}
    input_rows = connection.execute(
        """
        SELECT *
        FROM deep_scan_dedup_inputs
        WHERE scan_id = ?
        ORDER BY dedup_worker_id, input_order
        """,
        (run["scan_id"],),
    )
    manifest_path = archived_deep_path(Path(scan["scan_dir"]), run["manifest_path"])
    canonical_artifacts = None
    if (
        run["canonical_inventory_path"] is None
        and run["status"] == "succeeded"
        and manifest_path is not None
        and manifest_path != str(Path(scan["scan_dir"]) / "scan-manifest.json")
        and (Path(scan["scan_dir"]) / "artifacts" / "02_discovery" / "in_scope_files.txt").exists()
    ):
        canonical_artifacts = canonical_discovery_artifacts(scan)
        if (
            run["terminal_reason"] == "capped"
            and run["completion_sequence"] == 0
            and deep_scan_deadline_reached(run)
            and Path(canonical_artifacts["candidateLedgerPath"]).stat().st_size != 0
        ):
            raise SystemExit(
                "A capped Deep Scan without completed discoveries requires an empty "
                "candidate ledger."
            )
    recipe = json.loads(scan["recipe_json"]) if scan["recipe_json"] is not None else {}
    return {
        "scanId": run["scan_id"],
        "sdkOwnsCompletion": scan["recipe_json"] is not None,
        "serviceTier": run["service_tier"],
        **({"severityRubric": recipe["severityRubric"]} if "severityRubric" in recipe else {}),
        "targetPath": scan["target_path"],
        "scope": scan["scope"],
        "model": scan["model"],
        "reasoningEffort": scan["reasoning_effort"],
        "includePaths": dependencies().requested_scan_paths(scan),
        "excludePaths": dependencies().requested_exclude_paths(scan),
        "filePaths": dependencies().requested_scan_file_paths(scan),
        "userContext": (
            run["discovery_user_context"]
            if "discovery_user_context" in run.keys()
            else json.loads(run["discovery_user_context_json"])
            if run["discovery_user_context_json"] is not None
            else scan["user_context"]
        ),
        "scanDir": scan["scan_dir"],
        "workerUsageDirectory": str(worker_usage_directory(run["scan_id"])),
        "schemaVersion": run["schema_version"],
        "workflowVersion": run["workflow_version"],
        "finalizationInput": deep_scan_finalization_input(run),
        "usageOwner": (
            json.loads(run["usage_owner_json"])
            if "usage_owner_json" in run.keys() and run["usage_owner_json"]
            else None
        ),
        "coordinatorGeneration": run["coordinator_generation"],
        "status": run["status"],
        "phase": run["phase"],
        # Older coordinators could persist discovery on the parent before dispatching.
        "discoveryStarted": (
            PHASES.index(scan["phase"]) >= PHASES.index("discovery")
            or run["phase"] in {"discovery", "reducing"}
        ),
        "config": {
            "workers": run["workers"],
            "subagents": run["subagents"],
            "stopAfterNoNew": run["stop_after_no_new"],
            "stopAfterConsecutiveErrors": run["stop_after_consecutive_errors"],
            "maxDiscoveryRuns": run["max_discovery_runs"],
            "maxTimeHours": run["max_time_hours"],
        },
        "dispatchedCount": run["discovery_runs_dispatched"],
        "completionSequence": run["completion_sequence"],
        "noNewStreak": run["consecutive_no_new"],
        "consecutiveErrors": run["consecutive_errors"],
        "cancelRequested": bool(run["cancel_requested"]),
        "canonicalArtifacts": canonical_artifacts,
        "manifestPath": manifest_path,
        "terminalReason": run["terminal_reason"],
        "error": deep_scan_error(run),
        "createdAt": run["created_at"],
        "updatedAt": run["updated_at"],
        "completedAt": run["completed_at"],
        "workers": [
            deep_scan_worker_state(
                row, attempts_by_worker.get((row["id"], row["attempt"])), scan_dir
            )
            for row in worker_rows
        ],
        "attempts": [
            {
                "workerId": row["worker_id"],
                "attempt": row["attempt"],
                "status": row["status"],
                "startedAt": row["started_at"],
                "completedAt": row["completed_at"],
                "endReason": row["end_reason"],
                "error": row["error_message"],
                "acceptedResultPath": archived_deep_path(scan_dir, row["accepted_result_path"]),
                "acceptedResultSha256": row["accepted_result_sha256"],
            }
            for row in attempts
        ],
        "attemptSessions": [
            {
                "workerId": row["worker_id"],
                "attempt": row["attempt"],
                "sdkThreadId": row["sdk_thread_id"],
                "observedAt": row["observed_at"],
            }
            for row in connection.execute(
                "SELECT * FROM deep_scan_attempt_sessions WHERE scan_id = ? "
                "ORDER BY observed_at, worker_id, attempt, sdk_thread_id",
                (scan_id,),
            )
        ],
        "mergeClaims": [
            {
                "workerId": row["worker_id"],
                "previousWorkerId": row["previous_worker_id"],
                "previousResultPath": archived_deep_path(scan_dir, row["previous_result_path"]),
                "previousResultSha256": row["previous_result_sha256"],
            }
            for row in connection.execute(
                "SELECT * FROM deep_scan_merge_claims WHERE scan_id = ? ORDER BY rowid", (scan_id,)
            )
        ],
        "dedupInputs": [
            {
                "dedupWorkerId": row["dedup_worker_id"],
                "discoveryWorkerId": row["discovery_worker_id"],
                "inputOrder": row["input_order"],
                "resultManifestPath": archived_deep_path(scan_dir, row["result_manifest_path"]),
                "resultManifestSha256": row["result_manifest_sha256"],
                "attempt": row["attempt"],
            }
            for row in input_rows
        ],
    }


def independent_review_progress(
    connection: sqlite3.Connection, scan_id: str, *, parent_running: bool
) -> dict[str, int | str] | None:
    """Return completed and allowed review counts and the consolidation state, or None for a missing run."""
    run = connection.execute(
        """
        SELECT completion_sequence, phase, updated_at, max_discovery_runs
        FROM deep_scan_runs
        WHERE scan_id = ?
        """,
        (scan_id,),
    ).fetchone()
    if run is None:
        return None
    active, buffered = connection.execute(
        """
        SELECT COUNT(*) FILTER (WHERE status IN ('queued', 'running')),
               COUNT(*) FILTER (WHERE status = 'succeeded' AND merge_state = 'buffered')
        FROM deep_scan_workers
        WHERE scan_id = ? AND kind = 'discovery'
        """,
        (scan_id,),
    ).fetchone()
    consolidating = run["phase"] in {"reducing", "terminal"} or (active == 0 and buffered > 0)
    return {
        "active": int(active),
        "completed": int(run["completion_sequence"]),
        "maximum": int(run["max_discovery_runs"]),
        "consolidating": parent_running and consolidating,
        "updatedAt": str(run["updated_at"]),
    }


def deep_scan_worker_state(
    row: sqlite3.Row, attempt: sqlite3.Row | None, scan_dir: Path
) -> dict[str, Any]:
    return {
        "id": row["id"],
        "kind": row["kind"],
        "status": row["status"],
        "mergeState": row["merge_state"],
        "promptPath": row["prompt_path"],
        "artifactDir": row["artifact_dir"],
        "resultManifestPath": row["result_manifest_path"],
        "acceptedResultPath": (
            archived_deep_path(scan_dir, attempt["accepted_result_path"]) if attempt else None
        ),
        "acceptedResultSha256": attempt["accepted_result_sha256"] if attempt else None,
        "attempt": row["attempt"],
        "sdkThreadId": row["sdk_thread_id"],
        "completionSequence": row["completion_sequence"],
        "error": row["error_message"],
        "createdAt": row["created_at"],
        "startedAt": row["started_at"],
        "completedAt": row["completed_at"],
        "updatedAt": row["updated_at"],
    }


def deep_scan_result(
    connection: sqlite3.Connection,
    scan_id: str,
    *,
    start_disposition: str | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {"deepScan": deep_scan_state(connection, scan_id)}
    if start_disposition is not None:
        result["startDisposition"] = start_disposition
        scan = dependencies().require_scan(connection, scan_id)
        workspace = dependencies().require_workspace(connection, scan["workspace_id"])
        # Setup is immutable while this scan owns the workspace.
        if (
            workspace["active_scan_id"] == scan_id
            and workspace["deep_scan_config_json"] is not None
        ):
            configuration = json.loads(workspace["deep_scan_config_json"])
            if "validation" in configuration:
                result["validationProviderConfiguration"] = configuration["validation"]
    return result


def effective_deep_scan_config(
    args: argparse.Namespace, workspace: sqlite3.Row | None = None
) -> dict[str, Any]:
    """Use persisted workspace settings when available, otherwise resolve the current launch configuration."""
    if workspace is not None and workspace["deep_scan_config_json"] is not None:
        return json.loads(workspace["deep_scan_config_json"])
    return resolve_deep_scan_setup(project_json=args.deep_scan_project_json)


def require_legacy_deep_scan_creation(connection: sqlite3.Connection) -> None:
    if any(
        row["name"] == "discovery_user_context"
        for row in connection.execute("PRAGMA table_info(deep_scan_runs)")
    ):
        raise SystemExit("This Deep Scan database requires a newer version to start a scan.")


def recorded_deep_scan_execution_settings(run: sqlite3.Row) -> dict[str, Any] | None:
    saved = run["execution_settings_json"] if "execution_settings_json" in run.keys() else None
    return json.loads(saved) if saved else None


def recorded_deep_scan_codex_home(run: sqlite3.Row) -> str | None:
    saved = recorded_deep_scan_execution_settings(run)
    if saved is None:
        return None
    try:
        return validate_deep_scan_execution_settings(saved)["codexHome"]
    except SystemExit:
        # Unsupported historical settings do not establish a worker log home.
        return None


def include_execution_settings(connection: sqlite3.Connection, result: dict[str, Any]) -> None:
    if "deepScan" in result:
        run = require_deep_scan_run(connection, result["deepScan"]["scanId"])
        result["deepScan"]["executionSettings"] = recorded_deep_scan_execution_settings(run)
    scan = result.get("scan")
    if isinstance(scan, dict) and isinstance(scan.get("executionAttribution"), dict):
        run = connection.execute(
            "SELECT * FROM deep_scan_runs WHERE scan_id = ?", (scan["scanId"],)
        ).fetchone()
        home = recorded_deep_scan_codex_home(run) if run is not None else None
        if home is not None:
            scan["executionAttribution"]["codexHome"] = home


def validate_deep_scan_execution_settings(saved: dict[str, Any]) -> dict[str, Any]:
    if saved.get("version") != 1:
        raise SystemExit("This Deep Scan uses an unsupported execution settings version.")
    settings = saved.get("settings")
    if not isinstance(settings, dict) or not all(
        isinstance(settings.get(key), str) for key in ("codexPath", "codexHome")
    ):
        raise SystemExit(
            "Deep Scan execution settings are missing the recorded executable or Codex home."
        )
    return settings


def ensure_deep_scan_run(
    connection: sqlite3.Connection,
    scan: sqlite3.Row,
    config: dict[str, int | float],
    workflow_version: str,
    timestamp: str,
    *,
    service_tier: str | None,
    pending_target_project_path: str | None = None,
) -> sqlite3.Row:
    """Return the existing orchestration row or initialize one for a running Deep Scan with the supplied settings."""
    existing = connection.execute(
        "SELECT * FROM deep_scan_runs WHERE scan_id = ?", (scan["id"],)
    ).fetchone()
    if existing is not None:
        require_supported_deep_scan(existing)
        return existing
    if workflow_version == "deep-security-scan/v2":
        raise SystemExit("This Deep Scan requires a newer version to start this workflow.")
    require_legacy_deep_scan_creation(connection)
    if scan["mode"] != "deep":
        raise SystemExit("Deep Scan orchestration requires a scan in deep mode.")
    if scan["status"] != "running":
        raise SystemExit("Only a running Deep Scan can start orchestration.")
    connection.execute(
        """
        INSERT INTO deep_scan_runs (
            scan_id, schema_version, workflow_version, status, phase,
            workers, subagents, stop_after_no_new, stop_after_consecutive_errors,
            max_discovery_runs, max_time_hours, discovery_user_context_json,
            created_at, updated_at, service_tier, pending_target_project_path
        ) VALUES (?, 1, ?, 'running', 'setup', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan["id"],
            workflow_version,
            config["workers"],
            config["subagents"],
            config["stopAfterNoNew"],
            config["stopAfterConsecutiveErrors"],
            config["maxDiscoveryRuns"],
            config["maxTimeHours"],
            json.dumps(scan["user_context"]),
            timestamp,
            timestamp,
            service_tier,
            pending_target_project_path,
        ),
    )
    return require_deep_scan_run(connection, scan["id"])


def existing_deep_scan_for_target(
    connection: sqlite3.Connection, thread_id: str, target_path: str, scope: str
) -> sqlite3.Row | None:
    return connection.execute(
        """
        SELECT scans.*
        FROM scans
        JOIN workspaces ON workspaces.id = scans.workspace_id
        WHERE (workspaces.thread_id = ? OR workspaces.thread_id IS NULL)
            AND COALESCE(scans.deep_scan_owner_thread_id, workspaces.thread_id) = ?
            AND scans.target_path = ?
            AND scans.scope = ?
            AND scans.mode = 'deep'
            AND scans.status = 'running'
        ORDER BY scans.updated_at DESC, scans.started_at DESC, scans.id
        LIMIT 1
        """,
        (thread_id, thread_id, target_path, scope),
    ).fetchone()


def terminal_deep_scan_for_target_snapshot(
    connection: sqlite3.Connection,
    thread_id: str,
    target_path: str,
    scope: str,
    user_context: str | None,
    project_path: str,
    revision: str,
    snapshot_digest: str,
    target_device: int | str,
    target_inode: int | str,
) -> sqlite3.Row | None:
    """Recover a matching terminal headless result, including after the parent was sealed."""
    return connection.execute(
        """
        SELECT scans.*
        FROM scans
        JOIN deep_scan_runs ON deep_scan_runs.scan_id = scans.id
        JOIN workspaces ON workspaces.id = scans.workspace_id
        WHERE scans.target_path = ?
            AND scans.scope = ?
            AND deep_scan_runs.discovery_user_context_json = ?
            AND scans.mode = 'deep'
            AND (
                (scans.status = 'running'
                    AND COALESCE(scans.deep_scan_owner_thread_id, workspaces.thread_id) <> ?)
                OR (scans.status = 'complete'
                    AND deep_scan_runs.pending_target_project_path IS NOT NULL)
            )
            AND (deep_scan_runs.pending_target_project_path IS NULL
                OR deep_scan_runs.pending_target_project_path = ?)
            AND scans.canceled_at IS NULL
            AND scans.recipe_json IS NULL
            AND scans.target_revision = ?
            AND scans.target_snapshot_digest = ?
            AND scans.target_device = ?
            AND scans.target_inode = ?
            AND scans.handoff_status = 'delivered'
            AND scans.handoff_claim_token IS NULL
            AND scans.continuation_thread_id IS NULL
            AND workspaces.active_scan_id = scans.id
            AND deep_scan_runs.status = 'succeeded'
            AND deep_scan_runs.phase = 'terminal'
            AND deep_scan_runs.cancel_requested = 0
            AND deep_scan_runs.terminal_reason IN ('saturated', 'capped')
            AND deep_scan_runs.manifest_path IS NOT NULL
            AND deep_scan_runs.completed_at IS NOT NULL
        ORDER BY (COALESCE(scans.deep_scan_owner_thread_id, workspaces.thread_id) = ?) DESC,
            deep_scan_runs.completed_at DESC, scans.updated_at DESC, scans.id
        LIMIT 1
        """,
        (
            target_path,
            scope,
            json.dumps(user_context),
            thread_id,
            project_path,
            revision,
            snapshot_digest,
            target_device,
            target_inode,
            thread_id,
        ),
    ).fetchone()


def begin_deep_scan_for_scan(
    connection: sqlite3.Connection,
    scan_id: str,
    thread_id: str,
    args: argparse.Namespace,
) -> dict[str, Any]:
    scan_id = require_uuid(scan_id, "scan-id")
    candidate = dependencies().require_scan(connection, scan_id)
    require_scan_checkout_owner(connection, candidate)
    model_thread_id = getattr(args, "model_thread_id", None)
    require_tokenless_scan_owner(connection, candidate, model_thread_id)
    existing = connection.execute(
        "SELECT * FROM deep_scan_runs WHERE scan_id = ?", (scan_id,)
    ).fetchone()
    if existing is not None:
        require_legacy_deep_scan_execution(connection, existing)
    if existing is None and args.workflow_version == "deep-security-scan/v2":
        raise SystemExit("This Deep Scan requires a newer version to start this workflow.")
    if existing is None:
        require_legacy_deep_scan_creation(connection)
    workspace = dependencies().require_workspace(connection, candidate["workspace_id"])
    if (
        candidate["mode"] == "deep"
        and candidate["status"] == "running"
        and (
            candidate["recipe_json"] is not None or candidate["continuation_thread_id"] == thread_id
        )
        and candidate["handoff_status"] == "delivered"
        and candidate["deep_scan_owner_thread_id"] is None
        and workspace["thread_id"] is None
    ):
        require_current_continuation(
            candidate,
            args.claim_token,
            error_message="Deep Scan orchestration is owned by another continuation.",
        )
        timestamp = dependencies().now()
        with connection:
            # Legacy scans can share a workspace. Only registered scans claim the workspace.
            if candidate["recipe_json"] is not None:
                claimed_workspace = connection.execute(
                    "UPDATE workspaces SET thread_id = ?, updated_at = ? "
                    "WHERE id = ? AND thread_id IS NULL",
                    (thread_id, timestamp, workspace["id"]),
                )
                if claimed_workspace.rowcount != 1:
                    raise SystemExit(
                        "A scan can only be orchestrated from its owning Codex thread."
                    )
            claimed_scan = connection.execute(
                "UPDATE scans SET deep_scan_owner_thread_id = ?, updated_at = ? "
                "WHERE id = ? AND deep_scan_owner_thread_id IS NULL "
                "AND handoff_status = 'delivered' AND handoff_claim_token IS ? "
                "AND (continuation_thread_id = ? OR (recipe_json IS NOT NULL AND "
                "(handoff_claim_token IS NOT NULL OR (? IS NULL AND continuation_thread_id IS NULL))))",
                (
                    thread_id,
                    timestamp,
                    scan_id,
                    candidate["handoff_claim_token"],
                    thread_id,
                    model_thread_id,
                ),
            )
            if claimed_scan.rowcount != 1:
                raise SystemExit("A scan can only be orchestrated from its owning Codex thread.")
    scan, _ = require_owned_scan(connection, scan_id, thread_id)
    require_current_continuation(
        scan,
        args.claim_token,
        error_message="Deep Scan orchestration is owned by another continuation.",
    )
    if scan["mode"] != "deep":
        raise SystemExit("Deep Scan orchestration requires a scan in deep mode.")
    if args.join_only and existing is None and workspace["deep_scan_config_json"] is None:
        return {"newScanTarget": scan["target_path"]}
    if existing is not None:
        return deep_scan_result(connection, scan_id, start_disposition="joined")
    model = optional_text(args.model, maximum=200)
    reasoning_effort = optional_text(args.reasoning_effort, maximum=32)
    workspace = dependencies().require_workspace(connection, scan["workspace_id"])
    configuration = effective_deep_scan_config(args, workspace)
    config = configuration["settings"]
    workflow_version = optional_text(args.workflow_version, maximum=256)
    if workflow_version is None:
        raise SystemExit("workflow-version is required.")
    connection.execute("BEGIN IMMEDIATE")
    with connection:
        scan, _ = require_owned_scan(connection, scan_id, thread_id)
        require_scan_checkout_owner(connection, scan)
        require_current_continuation(
            scan,
            args.claim_token,
            error_message="Deep Scan orchestration is owned by another continuation.",
        )
        existing = connection.execute(
            "SELECT * FROM deep_scan_runs WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if existing is not None:
            require_legacy_deep_scan_execution(connection, existing)
            return deep_scan_result(connection, scan_id, start_disposition="joined")
        if model is not None or reasoning_effort is not None:
            connection.execute(
                """
                UPDATE scans
                SET model = COALESCE(?, model), reasoning_effort = COALESCE(?, reasoning_effort)
                WHERE id = ?
                """,
                (model, reasoning_effort, scan_id),
            )
        connection.execute(
            "UPDATE workspaces SET deep_scan_config_json = ? WHERE id = ? AND deep_scan_config_json IS NULL",
            (json.dumps(configuration), workspace["id"]),
        )
        ensure_deep_scan_run(
            connection,
            scan,
            config,
            workflow_version,
            dependencies().now(),
            service_tier=args.service_tier,
        )
    return deep_scan_result(connection, scan_id, start_disposition="created")


def begin_deep_scan_for_target(
    connection: sqlite3.Connection, args: argparse.Namespace, thread_id: str
) -> dict[str, Any]:
    target = dependencies().require_target(args.target_path)
    dependencies().require_scannable_target(target)
    scope = dependencies().require_scope(args.scope, "deep", target)
    target_path = str(target)
    pending = (
        None
        if args.join_only
        else concurrent_launch_confirmation(connection, args.confirmed_concurrent_scan_id)
    )
    existing = existing_deep_scan_for_target(connection, thread_id, target_path, scope)
    if existing is not None:
        return begin_deep_scan_for_scan(connection, existing["id"], thread_id, args)
    user_context = user_context_argument(args)
    # Keep the requested spelling so a continuation can match a removed file or symlink.
    # NULL means no result is pending. The empty string denotes a launch with no project file.
    project_path = args.project_config_path or ""
    # Only a possible terminal rejoin needs a digest before configuration or consent.
    if args.join_only or pending:
        candidate = connection.execute(
            """
            SELECT 1 FROM scans JOIN deep_scan_runs ON deep_scan_runs.scan_id = scans.id
            WHERE scans.target_path = ? AND scans.scope = ?
                AND (scans.status = 'running'
                    OR (scans.status = 'complete'
                        AND deep_scan_runs.pending_target_project_path IS NOT NULL))
                AND (deep_scan_runs.pending_target_project_path IS NULL
                    OR deep_scan_runs.pending_target_project_path = ?)
                AND scans.recipe_json IS NULL
                AND scans.handoff_claim_token IS NULL AND scans.continuation_thread_id IS NULL
                AND deep_scan_runs.status = 'succeeded'
                AND deep_scan_runs.discovery_user_context_json = ?
            LIMIT 1
            """,
            (target_path, scope, project_path, json.dumps(user_context)),
        ).fetchone()
        if candidate is None:
            return pending or {"newScanTarget": target_path}
    target_metadata = target.stat()
    target_identity = dependencies().scan_target_identity(target, None, metadata=target_metadata)
    revision, target_snapshot_digest, target_device, target_inode = target_identity
    connection.execute("BEGIN IMMEDIATE")
    with connection:
        existing = existing_deep_scan_for_target(connection, thread_id, target_path, scope)
        if existing is not None:
            require_scan_checkout_owner(connection, existing)
            connection.commit()
            return begin_deep_scan_for_scan(connection, existing["id"], thread_id, args)
        current_target = dependencies().require_remediation_target(target_path)
        current_metadata = current_target.stat()
        if (current_metadata.st_dev, current_metadata.st_ino) != (
            target_metadata.st_dev,
            target_metadata.st_ino,
        ):
            raise SystemExit(
                "The selected scan target changed while the scan was starting. Try again."
            )
        terminal = terminal_deep_scan_for_target_snapshot(
            connection,
            thread_id,
            target_path,
            scope,
            user_context,
            project_path,
            revision,
            target_snapshot_digest,
            target_device,
            target_inode,
        )
        if terminal is not None:
            require_scan_checkout_owner(connection, terminal)
            connection.commit()
            return deep_scan_result(
                connection,
                terminal["id"],
                start_disposition="joined",
            )
        if args.join_only:
            return {"newScanTarget": target_path}
        require_legacy_deep_scan_creation(connection)
        # Serialize admission with registration, after checking for an existing run to rejoin.
        pending = concurrent_launch_confirmation(connection, args.confirmed_concurrent_scan_id)
        if pending:
            return pending
        source_scopes = capture_source_scopes(
            target,
            (revision, target_snapshot_digest, target_device, target_inode),
            [scope],
        )
        configuration = effective_deep_scan_config(args)
        config = configuration["settings"]
        workflow_version = optional_text(args.workflow_version, maximum=256)
        if workflow_version is None:
            raise SystemExit("workflow-version is required.")
        target_root = dependencies().scan_target_root(args.scan_root, target)
        create_private_directory(target_root, scan_output=True)
        model = optional_text(args.model, maximum=200)
        reasoning_effort = optional_text(args.reasoning_effort, maximum=32)
        workspace_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        timestamp = dependencies().now()
        registration = dependencies().register_security_target(connection, target_path)
        target_id = registration.target_id
        connection.execute(
            """
            INSERT INTO workspaces (
                id, thread_id, target_id, target_path, target_title, default_scope, default_mode,
                user_context, submitted, created_at, updated_at, deep_scan_config_json
            ) VALUES (?, ?, ?, ?, ?, ?, 'deep', ?, 1, ?, ?, ?)
            """,
            (
                workspace_id,
                thread_id,
                target_id,
                target_path,
                target.name,
                scope,
                user_context,
                timestamp,
                timestamp,
                json.dumps(configuration),
            ),
        )
        workspace = connection.execute(
            "SELECT * FROM workspaces WHERE id = ?", (workspace_id,)
        ).fetchone()
        dependencies().insert_running_scan(
            connection,
            scan_id=scan_id,
            workspace=workspace,
            target=target,
            scope=scope,
            diff_target=None,
            target_identity=target_identity,
            repository_generation=registration.repository_generation,
            source_scopes=source_scopes,
            target_root=target_root,
            target_summary=None,
            timestamp=timestamp,
            handoff_status="delivered",
            model=model,
            reasoning_effort=reasoning_effort,
        )
        scan = dependencies().require_scan(connection, scan_id)
        ensure_deep_scan_run(
            connection,
            scan,
            config,
            workflow_version,
            timestamp,
            service_tier=args.service_tier,
            pending_target_project_path=project_path,
        )
    return deep_scan_result(connection, scan_id, start_disposition="created")


def begin_deep_scan(connection: sqlite3.Connection, args: argparse.Namespace) -> dict[str, Any]:
    """Begin orchestration for a registered scan or a target, returning the scan state and its start disposition."""
    workflow_version = optional_text(args.workflow_version, maximum=256)
    if workflow_version not in SUPPORTED_DEEP_SCAN_WORKFLOWS:
        raise SystemExit("This Deep Scan uses an unsupported workflow version.")
    thread_id = optional_text(args.thread_id, maximum=512)
    if thread_id is None:
        raise SystemExit("thread-id is required.")
    if workflow_version == "deep-security-scan/v2" and not args.scan_id:
        raise SystemExit("This Deep Scan requires a newer version to start this workflow.")
    if args.scan_id:
        if (
            args.user_context is not None
            or args.user_context_stdin
            or args.scope != "."
            or args.confirmed_concurrent_scan_id
        ):
            raise SystemExit("scan-id cannot be combined with target setup fields.")
        return begin_deep_scan_for_scan(connection, args.scan_id, thread_id, args)
    if args.claim_token is not None:
        raise SystemExit("claim-token is only valid with scan-id.")
    return begin_deep_scan_for_target(connection, args, thread_id)


def get_deep_scan(connection: sqlite3.Connection, args: argparse.Namespace) -> dict[str, Any]:
    """Return the persisted orchestration result to the thread that owns the scan."""
    scan, _ = require_owned_scan(connection, args.scan_id, args.thread_id)
    return deep_scan_result(connection, scan["id"])


def acknowledge_deep_scan_result(
    connection: sqlite3.Connection, args: argparse.Namespace
) -> dict[str, Any]:
    with connection:
        connection.execute(
            """
            UPDATE deep_scan_runs SET pending_target_project_path = NULL
            WHERE scan_id = ? AND pending_target_project_path IS NOT NULL
                AND status = 'succeeded'
                AND EXISTS (
                    SELECT 1 FROM scans WHERE id = deep_scan_runs.scan_id AND status = 'complete'
                )
            """,
            (require_uuid(args.scan_id, "scan-id"),),
        )
    return {}


def coordinator_lease_is_live(
    connection: sqlite3.Connection,
    run: sqlite3.Row,
    scan: sqlite3.Row,
    timestamp: str,
) -> bool:
    """Check coordinator freshness using the lease generation and its applicable activity timestamps."""
    generation = run["coordinator_generation"]
    if generation == 1:
        active_worker = connection.execute(
            """
            SELECT 1 FROM deep_scan_workers
            WHERE scan_id = ? AND status IN ('queued', 'running')
            LIMIT 1
            """,
            (run["scan_id"],),
        ).fetchone()
        return active_worker is not None and _parse_timestamp(
            str(run["updated_at"])
        ) > _parse_timestamp(timestamp) - timedelta(
            seconds=DEEP_SCAN_LEGACY_COORDINATOR_GRACE_SECONDS
        )
    heartbeat_time = _parse_timestamp(str(run["updated_at"]))
    heartbeat_path = f"artifacts/deep_discovery/coordinator-heartbeat-{generation}.json"
    try:
        heartbeat = _read_scan_local_json(
            Path(scan["scan_dir"]), heartbeat_path, "Coordinator heartbeat"
        )
        if heartbeat["coordinatorGeneration"] == generation:
            heartbeat_time = max(heartbeat_time, _parse_timestamp(heartbeat["updatedAt"]))
    except (OSError, KeyError, TypeError, ValueError):
        # Missing or invalid heartbeat files leave the persisted lease timestamp in effect.
        pass
    current_time = _parse_timestamp(timestamp)
    return heartbeat_time > current_time - timedelta(seconds=DEEP_SCAN_COORDINATOR_LEASE_SECONDS)


def require_current_coordinator(run: sqlite3.Row, args: argparse.Namespace) -> None:
    require_supported_deep_scan(run)
    generation = getattr(args, "coordinator_generation", None)
    if run["coordinator_generation"] == 1:
        if generation is not None:
            raise SystemExit("Deep Scan coordinator lease has not been claimed.")
        return
    if generation is None:
        raise SystemExit("Deep Scan mutation requires the current coordinator lease.")
    if generation != run["coordinator_generation"]:
        raise SystemExit("Deep Scan coordinator lease belongs to a newer generation.")


def claim_deep_scan_coordinator(
    connection: sqlite3.Connection, args: argparse.Namespace
) -> dict[str, Any]:
    scan_id = require_uuid(args.scan_id, "scan-id")
    with dependencies().scan_completion_lock(scan_id):
        return claim_deep_scan_coordinator_locked(connection, args, scan_id)


def claim_deep_scan_coordinator_locked(
    connection: sqlite3.Connection, args: argparse.Namespace, scan_id: str
) -> dict[str, Any]:
    connection.execute("BEGIN IMMEDIATE")
    with connection:
        scan, _ = require_owned_scan(connection, scan_id, args.thread_id)
        require_current_continuation(
            scan,
            args.claim_token,
            error_message="Deep Scan orchestration is owned by another continuation.",
        )
        run = require_deep_scan_run(connection, scan_id)
        require_running_deep_scan(connection, run, scan)
        timestamp = dependencies().now()
        if args.coordinator_generation is not None:
            require_current_coordinator(run, args)
            disposition = "claimed"
        elif coordinator_lease_is_live(connection, run, scan, timestamp):
            connection.commit()
            return {
                **deep_scan_result(connection, scan_id),
                "coordinatorDisposition": "observing",
            }
        else:
            adopted = run["coordinator_generation"] > 1 or run["phase"] != "setup"
            disposition = "adopted" if adopted else "claimed"

        if deep_scan_finalization_input(run) is None:
            saved = recorded_deep_scan_execution_settings(run)
            if saved is not None:
                validate_deep_scan_execution_settings(saved)
            elif run["workflow_version"] == "deep-security-scan/v2":
                raise SystemExit(
                    "This Deep Scan has no recorded original execution settings; "
                    "its executable and Codex home cannot be recovered."
                )
        if disposition == "adopted":
            recover_expired_coordinator(connection, run, timestamp)
        connection.execute(
            """
            UPDATE deep_scan_runs
            SET coordinator_generation = coordinator_generation + ?, updated_at = ?
            WHERE scan_id = ? AND status = 'running'
            """,
            (int(args.coordinator_generation != run["coordinator_generation"]), timestamp, scan_id),
        )
    return {
        **deep_scan_result(connection, scan_id),
        "coordinatorDisposition": disposition,
    }


def recover_expired_coordinator(
    connection: sqlite3.Connection, run: sqlite3.Row, timestamp: str
) -> None:
    """Recover interrupted publications and reset active work so a replacement coordinator can resume."""
    require_supported_deep_scan(run)
    if deep_scan_finalization_input(run) is not None:
        return
    scan_id = run["scan_id"]
    recover_candidate_ledger_publication(connection, scan_id)
    legacy_generation = int(run["coordinator_generation"] == 1)
    interrupted_discoveries = int(
        connection.execute(
            """
            SELECT COUNT(*)
            FROM deep_scan_workers
            WHERE scan_id = ? AND kind = 'discovery'
              AND (
                status IN ('queued', 'running')
                OR (
                    status = 'canceled'
                    AND (
                        error_message LIKE 'coordinator_shutdown:%'
                        OR (? = 1 AND error_message IS NULL)
                    )
                )
              )
            """,
            (scan_id, legacy_generation),
        ).fetchone()[0]
    )
    connection.execute(
        """
        UPDATE deep_scan_workers
        SET merge_state = 'buffered', updated_at = ?
        WHERE scan_id = ? AND merge_state = 'merging'
            AND id IN (
                SELECT inputs.discovery_worker_id
                FROM deep_scan_dedup_inputs AS inputs
                JOIN deep_scan_workers AS reducers ON reducers.id = inputs.dedup_worker_id
                WHERE reducers.scan_id = ?
                    AND reducers.kind = 'dedup'
                    AND (
                        reducers.status IN ('queued', 'running', 'failed')
                        OR (
                            reducers.status = 'canceled'
                            AND (
                                reducers.error_message LIKE 'coordinator_shutdown:%'
                                OR (? = 1 AND reducers.error_message IS NULL)
                            )
                        )
                    )
            )
        """,
        (timestamp, scan_id, scan_id, legacy_generation),
    )
    cancel_active_workers(connection, scan_id, timestamp)
    connection.execute(
        """
        UPDATE deep_scan_workers
        SET error_message = 'coordinator_shutdown_recovered: replacement attempt required',
            updated_at = ?
        WHERE scan_id = ? AND status = 'canceled'
            AND (
                error_message LIKE 'coordinator_shutdown:%'
                OR (? = 1 AND error_message IS NULL)
            )
        """,
        (timestamp, scan_id, legacy_generation),
    )
    connection.execute(
        """
        UPDATE deep_scan_runs
        SET discovery_runs_dispatched = discovery_runs_dispatched - ?,
            phase = CASE WHEN phase = 'setup' THEN 'setup' ELSE 'discovery' END,
            updated_at = ?
        WHERE scan_id = ?
        """,
        (interrupted_discoveries, timestamp, scan_id),
    )


def publication_file_exists(scan: sqlite3.Row, path: Path, label: str) -> bool:
    """Allow a missing publication file only under a canonical scan-local directory."""
    for entry in (path, *path.parents):
        try:
            entry.lstat()
        except FileNotFoundError:
            continue
        kind = "file" if entry == path else "directory"
        deep_scan_path(scan, str(entry), label, kind=kind)
        return entry == path
    return False


def recover_candidate_ledger_publication(connection: sqlite3.Connection, scan_id: str) -> None:
    """Reconcile ledger backups with reducer snapshots after an interrupted publication."""
    scan = dependencies().require_scan(connection, scan_id)
    ledger = Path(scan["scan_dir"]) / "artifacts" / "02_discovery" / "candidate_ledger.jsonl"
    installed = publication_file_exists(scan, ledger, "Candidate ledger")
    if not ledger.parent.exists():
        return
    backups = [path for path in ledger.parent.iterdir() if path.match(f".{ledger.name}.*.backup")]
    if not installed and not backups:
        return
    for backup in backups:
        deep_scan_path(scan, str(backup), "Candidate ledger backup", kind="file")
    backups.sort(key=lambda backup: backup.stat().st_mtime_ns, reverse=True)
    reducers = connection.execute(
        """
        SELECT status, artifact_dir
        FROM deep_scan_workers
        WHERE scan_id = ? AND kind = 'dedup'
          AND status IN ('queued', 'running', 'succeeded')
        ORDER BY updated_at DESC
        """,
        (scan_id,),
    )
    for reducer in reducers:
        snapshot = Path(reducer["artifact_dir"]) / "canonical" / ledger.name
        if not publication_file_exists(scan, snapshot, "Candidate ledger snapshot"):
            continue
        interrupted = reducer["status"] != "succeeded"
        if installed and not publication_matches_snapshot(ledger, snapshot):
            continue
        if not installed and not interrupted:
            continue
        if interrupted:
            if backups:
                os.replace(backups.pop(0), ledger)
            else:
                ledger.unlink(missing_ok=True)
        for backup in backups:
            backup.unlink(missing_ok=True)
        return


def require_deep_scan_worker(connection: sqlite3.Connection, worker_id: str) -> sqlite3.Row:
    worker_id = require_uuid(worker_id, "worker-id")
    row = connection.execute(
        "SELECT * FROM deep_scan_workers WHERE id = ?", (worker_id,)
    ).fetchone()
    if row is None:
        raise SystemExit("Codex Security Deep Scan worker not found.")
    return row


def require_legacy_deep_scan_execution(connection: sqlite3.Connection, run: sqlite3.Row) -> None:
    require_supported_deep_scan(run)
    if deep_scan_finalization_input(run) is not None:
        return
    if (
        run["workflow_version"] == "deep-security-scan/v2"
        or connection.execute(
            "SELECT 1 FROM deep_scan_attempts WHERE scan_id = ? LIMIT 1", (run["scan_id"],)
        ).fetchone()
        is not None
    ):
        raise SystemExit("This Deep Scan requires a newer version to resume execution.")


def require_running_deep_scan(
    connection: sqlite3.Connection, run: sqlite3.Row, scan: sqlite3.Row
) -> None:
    require_legacy_deep_scan_execution(connection, run)
    if run["status"] != "running" or run["cancel_requested"]:
        raise SystemExit("Only a running Deep Scan can update orchestration state.")
    if scan["status"] != "running" or scan["canceled_at"] is not None:
        raise SystemExit("Only a running scan can update Deep Scan orchestration state.")


def require_worker_transition(current: str, requested: str) -> None:
    allowed = {
        "queued": {"queued", "running", "failed", "canceled"},
        "running": {"running", "succeeded", "failed", "canceled"},
        "succeeded": {"succeeded"},
        "failed": {"failed"},
        "canceled": {"canceled"},
    }
    if requested not in allowed[current]:
        raise SystemExit(f"Deep Scan worker cannot transition from {current} to {requested}.")


def validate_accepted_checkpoint(scan: sqlite3.Row, worker: sqlite3.Row) -> None:
    source = deep_scan_path(
        scan, worker["result_manifest_path"], "Accepted worker result", kind="file"
    )
    semantic = json.loads(Path(source).read_bytes())
    scan_dir = Path(scan["scan_dir"])
    head = (
        _worker_checkpoint_head(
            scan_dir, Path(worker["artifact_dir"]).relative_to(scan_dir).as_posix(), scan["id"]
        )
        if worker["kind"] == "discovery"
        else None
    )
    if head:
        checkpoint = _read_scan_local_json(scan_dir, head, "Accepted worker checkpoint")
        if not matches_worker_checkpoint(
            checkpoint,
            semantic,
            dependencies().requested_finding_scope(scan),
            dependencies().requested_exclude_paths(scan),
        ):
            raise SystemExit(
                "The accepted worker result does not match its current checkpoint head."
            )


def upsert_deep_scan_worker(
    connection: sqlite3.Connection, args: argparse.Namespace
) -> dict[str, Any]:
    scan_id = require_uuid(args.scan_id, "scan-id")
    worker_id = require_uuid(args.worker_id, "worker-id")
    connection.execute("BEGIN IMMEDIATE")
    with connection:
        run = require_deep_scan_run(connection, scan_id)
        require_current_coordinator(run, args)
        scan = dependencies().require_scan(connection, scan_id)
        existing = connection.execute(
            "SELECT * FROM deep_scan_workers WHERE id = ?", (worker_id,)
        ).fetchone()
        if args.terminal_failure and (
            args.status != "failed" or not optional_text(args.error_message)
        ):
            raise SystemExit(
                "A terminal worker failure requires failed status and an error message."
            )
        replaceable_failure_kind = args.replaceable_failure_kind
        if replaceable_failure_kind is not None and (
            args.kind != "discovery"
            or args.status != "canceled"
            or existing is None
            or existing["status"] not in {"running", "canceled"}
            or optional_text(args.error_message) is None
        ):
            raise SystemExit(
                "A replaceable Deep Scan failure requires a running discovery worker, "
                "canceled status, and an error message."
            )
        cleanup_update = (
            existing is not None
            and args.status == "canceled"
            and existing["status"] in {"queued", "running", "canceled"}
            and run["status"] in {"succeeded", "failed", "canceled", "interrupted"}
        )
        terminal_repeat = (
            existing is not None
            and existing["status"] == args.status
            and args.status in {"succeeded", "failed", "canceled"}
        )
        if not cleanup_update and not terminal_repeat:
            require_running_deep_scan(connection, run, scan)
        prompt_path = deep_scan_path(scan, args.prompt_path, "Worker prompt path", kind="file")
        artifact_dir = deep_scan_path(
            scan, args.artifact_dir, "Worker artifact directory", kind="directory"
        )
        result_manifest_path = (
            (
                deep_scan_output_path(
                    scan, args.result_manifest_path, "Worker result manifest path"
                )
                if terminal_repeat
                else deep_scan_path(
                    scan, args.result_manifest_path, "Worker result manifest path", kind="file"
                )
            )
            if args.result_manifest_path
            else None
        )
        timestamp = dependencies().now()
        if existing is None:
            if args.kind == "dedup":
                raise SystemExit(
                    "Deep Scan checkpoints are recorded with record-deep-scan-iteration."
                )
            if args.status not in {"queued", "running"}:
                raise SystemExit("A new Deep Scan worker must be queued or running.")
            if (
                args.kind == "setup"
                and connection.execute(
                    "SELECT 1 FROM deep_scan_workers WHERE scan_id = ? AND kind = 'setup'",
                    (scan_id,),
                ).fetchone()
                is not None
            ):
                raise SystemExit("A Deep Scan can have only one setup worker.")
            attempt = (
                args.attempt if args.attempt is not None else (1 if args.status == "running" else 0)
            )
            if args.status == "running" and attempt < 1:
                raise SystemExit("A running Deep Scan worker attempt must be at least one.")
            if args.kind == "discovery":
                if run["discovery_runs_dispatched"] >= run["max_discovery_runs"]:
                    raise SystemExit("Deep Scan maximum discovery runs has been reached.")
                connection.execute(
                    """
                    UPDATE deep_scan_runs
                    SET discovery_runs_dispatched = discovery_runs_dispatched + 1,
                        phase = 'discovery', updated_at = ?
                    WHERE scan_id = ?
                    """,
                    (timestamp, scan_id),
                )
            connection.execute(
                """
                INSERT INTO deep_scan_workers (
                    id, scan_id, kind, status, prompt_path, artifact_dir, attempt,
                    sdk_thread_id, error_message, created_at, started_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    worker_id,
                    scan_id,
                    args.kind,
                    args.status,
                    prompt_path,
                    artifact_dir,
                    attempt,
                    optional_text(args.sdk_thread_id, maximum=512),
                    optional_text(args.error_message),
                    timestamp,
                    timestamp if args.status == "running" else None,
                    timestamp,
                ),
            )
            result = deep_scan_result(connection, scan_id)
            connection.commit()
            return result

        if existing["scan_id"] != scan_id or existing["kind"] != args.kind:
            raise SystemExit("Deep Scan worker identity does not match its persisted run and kind.")
        if existing["prompt_path"] != prompt_path or existing["artifact_dir"] != artifact_dir:
            raise SystemExit("Deep Scan worker prompt and artifact paths are immutable.")
        require_worker_transition(existing["status"], args.status)
        if terminal_repeat:
            repeated_attempt = args.attempt if args.attempt is not None else existing["attempt"]
            repeated_thread_id = optional_text(args.sdk_thread_id, maximum=512)
            repeated_error = optional_text(args.error_message)
            repeated_result_path = result_manifest_path or existing["result_manifest_path"]
            if (
                repeated_attempt != existing["attempt"]
                or repeated_result_path != existing["result_manifest_path"]
                or (
                    repeated_thread_id is not None
                    and repeated_thread_id != existing["sdk_thread_id"]
                )
                or repeated_error is not None
                and repeated_error != existing["error_message"]
            ):
                raise SystemExit("Deep Scan worker terminal state is immutable.")
            receipt = connection.execute(
                "SELECT receipt_json FROM deep_scan_attempts WHERE worker_id = ? AND attempt = ?",
                (worker_id, existing["attempt"]),
            ).fetchone()
            result = deep_scan_result(connection, scan_id)
            if receipt is not None and receipt["receipt_json"]:
                result["deepScan"]["workerReceipt"] = json.loads(receipt["receipt_json"])
            else:
                result["deepScan"]["workerReceipt"] = next(
                    worker for worker in result["deepScan"]["workers"] if worker["id"] == worker_id
                )
            connection.commit()
            return result
        attempt = args.attempt if args.attempt is not None else existing["attempt"]
        if attempt < existing["attempt"]:
            raise SystemExit("Deep Scan worker attempt cannot decrease.")
        if args.status == "running" and attempt < 1:
            raise SystemExit("A running Deep Scan worker attempt must be at least one.")
        if args.kind == "dedup" and args.status == "succeeded":
            raise SystemExit("Deep Scan checkpoints are recorded with record-deep-scan-iteration.")
        if args.kind == "discovery" and args.status == "succeeded" and result_manifest_path is None:
            result_manifest_path = existing["result_manifest_path"]
            if result_manifest_path is None:
                raise SystemExit("A successful Deep Scan worker requires a result manifest.")

        completion_sequence = existing["completion_sequence"]
        merge_state = existing["merge_state"]
        if args.kind == "discovery" and args.status == "succeeded" and completion_sequence is None:
            completion_sequence = run["completion_sequence"] + 1
            merge_state = "buffered"
            connection.execute(
                """
                UPDATE deep_scan_runs
                SET completion_sequence = ?, phase = 'discovery',
                    consecutive_errors = 0, updated_at = ?
                WHERE scan_id = ?
                """,
                (completion_sequence, timestamp, scan_id),
            )
        elif (
            args.kind == "discovery"
            and args.status == "canceled"
            and replaceable_failure_kind is not None
            and existing["status"] == "running"
        ):
            connection.execute(
                """
                UPDATE deep_scan_runs
                SET consecutive_errors = consecutive_errors + 1, updated_at = ?
                WHERE scan_id = ?
                """,
                (timestamp, scan_id),
            )
        elif args.kind == "dedup" and args.status == "failed" and existing["status"] == "running":
            connection.execute(
                """
                UPDATE deep_scan_workers
                SET merge_state = 'buffered', updated_at = ?
                WHERE scan_id = ? AND kind = 'discovery' AND status = 'succeeded'
                    AND merge_state = 'merging'
                    AND id IN (
                        SELECT discovery_worker_id FROM deep_scan_dedup_inputs
                        WHERE scan_id = ? AND dedup_worker_id = ?
                    )
                """,
                (timestamp, scan_id, scan_id, worker_id),
            )
            connection.execute(
                """
                UPDATE deep_scan_runs
                SET phase = 'discovery', updated_at = ?
                WHERE scan_id = ?
                """,
                (timestamp, scan_id),
            )
        completed_at = (
            timestamp
            if args.status in {"succeeded", "failed", "canceled"}
            else existing["completed_at"]
        )
        error_message = optional_text(args.error_message)
        if error_message is None and args.status != "succeeded":
            error_message = existing["error_message"]
        started_at = existing["started_at"] or (timestamp if args.status == "running" else None)
        thread_id = optional_text(args.sdk_thread_id, maximum=512)
        if thread_id is None and attempt == existing["attempt"]:
            thread_id = existing["sdk_thread_id"]
        connection.execute(
            """
            UPDATE deep_scan_workers
            SET status = ?, result_manifest_path = ?, attempt = ?,
                sdk_thread_id = ?,
                completion_sequence = ?, merge_state = ?,
                error_message = ?,
                started_at = ?, completed_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                args.status,
                result_manifest_path or existing["result_manifest_path"],
                attempt,
                thread_id,
                completion_sequence,
                merge_state,
                error_message,
                started_at,
                completed_at,
                timestamp,
                worker_id,
            ),
        )
        if args.terminal_failure:
            # Persist the first terminal cause with its worker. An adopting coordinator
            # completes the normal failure path after active workers have settled.
            connection.execute(
                "UPDATE deep_scan_runs SET error_message = ? WHERE scan_id = ? AND error_message IS NULL",
                (error_message, scan_id),
            )
        if args.status == "succeeded" and result_manifest_path is not None:
            validate_accepted_checkpoint(scan, require_deep_scan_worker(connection, worker_id))
        result = deep_scan_result(connection, scan_id)
        if args.status in {"succeeded", "failed", "canceled"}:
            receipt = next(
                worker for worker in result["deepScan"]["workers"] if worker["id"] == worker_id
            )
            result["deepScan"]["workerReceipt"] = receipt
    return result


def record_deep_scan_iteration(
    connection: sqlite3.Connection, args: argparse.Namespace
) -> dict[str, Any]:
    """Commit the checkpoint and its input workers in one transaction, then return deep scan state.

    Repeating the same iteration and inputs replays the saved result. Conflicting
    checkpoint or input-worker IDs raise SystemExit.
    """
    scan_id = require_uuid(args.scan_id, "scan-id")
    checkpoint_id = require_uuid(args.worker_id, "worker-id")
    input_ids = [require_uuid(value, "input-worker-id") for value in args.input_worker_id]
    connection.execute("BEGIN IMMEDIATE")
    with connection:
        run = require_deep_scan_run(connection, scan_id)
        scan = dependencies().require_scan(connection, scan_id)
        require_running_deep_scan(connection, run, scan)
        require_current_coordinator(run, args)
        result = deep_scan_path(scan, args.result_manifest_path, "Iteration result", kind="file")
        existing = connection.execute(
            "SELECT scan_id, result_manifest_path FROM deep_scan_workers WHERE id = ?",
            (checkpoint_id,),
        ).fetchone()
        if existing is not None:
            if existing["scan_id"] != scan_id or existing["result_manifest_path"] != result:
                raise SystemExit("Iteration already belongs to another result.")
            recorded_ids = [
                row[0]
                for row in connection.execute(
                    "SELECT discovery_worker_id FROM deep_scan_dedup_inputs WHERE dedup_worker_id = ? ORDER BY input_order",
                    (checkpoint_id,),
                )
            ]
            if recorded_ids != input_ids:
                raise SystemExit("Iteration already belongs to other completed scans.")
            return deep_scan_result(connection, scan_id)
        now = dependencies().now()
        # Historical scans use the same rows to bind the selected aggregate at publication.
        connection.execute(
            """INSERT INTO deep_scan_workers
               (id, scan_id, kind, status, prompt_path, artifact_dir, result_manifest_path,
                created_at, completed_at, updated_at)
               VALUES (?, ?, 'dedup', 'succeeded', ?, ?, ?, ?, ?, ?)""",
            (checkpoint_id, scan_id, result, str(Path(result).parent), result, now, now, now),
        )
        for index, worker_id in enumerate(input_ids):
            updated = connection.execute(
                """UPDATE deep_scan_workers SET merge_state = 'merged', updated_at = ?
                   WHERE scan_id = ? AND id = ? AND kind = 'discovery'
                   AND status = 'succeeded' AND merge_state = 'buffered'""",
                (now, scan_id, worker_id),
            )
            if updated.rowcount != 1:
                raise SystemExit("Iteration input is not an unmerged completed scan.")
            connection.execute(
                "INSERT INTO deep_scan_dedup_inputs (scan_id, dedup_worker_id, discovery_worker_id, input_order) VALUES (?, ?, ?, ?)",
                (scan_id, checkpoint_id, worker_id, index),
            )
        connection.execute(
            "UPDATE deep_scan_runs SET phase = 'discovery', consecutive_no_new = ?, consecutive_errors = ?, updated_at = ? WHERE scan_id = ?",
            (args.no_new_streak, args.consecutive_errors, now, scan_id),
        )
        connection.execute(
            "UPDATE scan_progress SET deep_review_pass = COALESCE(deep_review_pass, 0) + 1, updated_at = ? WHERE scan_id = ?",
            (now, scan_id),
        )
    return deep_scan_result(connection, scan_id)


def finish_deep_scan(
    connection: sqlite3.Connection, args: argparse.Namespace, select_finalization: bool = False
) -> dict[str, Any]:
    if select_finalization:
        import sys

        args = argparse.Namespace(
            **vars(args),
            select_finalization=True,
            finalization_result_path=json.load(sys.stdin)["resultPath"],
        )
    scan_id = require_uuid(args.scan_id, "scan-id")
    with dependencies().scan_completion_lock(scan_id):
        return finish_deep_scan_locked(connection, args, scan_id)


def finish_deep_scan_locked(
    connection: sqlite3.Connection, args: argparse.Namespace, scan_id: str
) -> dict[str, Any]:
    omitted_worker_ids = [
        require_uuid(value, "omitted-worker-id") for value in args.omitted_worker_id
    ]
    if len(set(omitted_worker_ids)) != len(omitted_worker_ids):
        raise SystemExit("Omitted Deep Scan worker IDs must be unique.")
    selecting = getattr(args, "select_finalization", False)
    promotion: tuple[Path, Path, Path | None] | None = None
    deadline_publication: (
        tuple[Path, dict[str, tuple[bytes, os.stat_result] | None], set[str]] | None
    ) = None
    connection.execute("BEGIN IMMEDIATE")
    try:
        run = require_deep_scan_run(connection, scan_id)
        require_current_coordinator(run, args)
        scan = dependencies().require_scan(connection, scan_id)
        if selecting and run["workflow_version"] != "deep-security-scan/v2":
            raise SystemExit("Selected finalization requires the supported v2 workflow.")
        finalization = deep_scan_finalization_input(run)
        if finalization is not None and (
            args.terminal_reason != finalization["terminalReason"]
            or omitted_worker_ids != finalization["omittedWorkerIds"]
        ):
            raise SystemExit(
                "Deep Scan finalization must retain its selected reason and omissions."
            )
        if selecting and finalization is None:
            raise SystemExit("This Deep Scan requires a newer version to select finalization.")
        manifest_path = (
            deep_scan_output_path(scan, args.manifest_path, "Deep Scan coordinator manifest path")
            if args.staged_manifest_path or selecting
            else deep_scan_path(
                scan, args.manifest_path, "Deep Scan coordinator manifest path", kind="file"
            )
        )
        standard_scan_manifest = manifest_path == str(Path(scan["scan_dir"]) / "scan-manifest.json")

        failure_capped = False
        if (
            standard_scan_manifest
            and not selecting
            and args.terminal_reason == "capped"
            and (run["status"] == "running" or omitted_worker_ids)
        ):
            scan_dir = Path(scan["scan_dir"])
            for artifact_name in ("scan-manifest.json", "findings.json"):
                deep_scan_path(
                    scan,
                    str(scan_dir / artifact_name),
                    f"Canonical parent {artifact_name}",
                    kind="file",
                )
            manifest = _read_scan_local_json(
                scan_dir, "scan-manifest.json", "Canonical parent manifest"
            )
            coverage = (
                _read_scan_local_json(scan_dir, "coverage.json", "Canonical parent coverage.json")
                if uses_legacy_review(manifest["scan"])
                else review_state(manifest["scan"])
            )
            deferred = coverage.get("deferred")
            failure_capped = (
                coverage.get("completeness") == "partial"
                and isinstance(deferred, list)
                and any(
                    isinstance(item, dict)
                    and isinstance(item.get("reason"), str)
                    and item["reason"].startswith("Deep Scan stopped before completion: ")
                    for item in deferred
                )
                and connection.execute(
                    """
                    SELECT 1 FROM deep_scan_workers
                    WHERE scan_id = ? AND kind = 'dedup' AND status = 'succeeded'
                    LIMIT 1
                    """,
                    (scan_id,),
                ).fetchone()
                is not None
            )
            if failure_capped and run["status"] == "running":
                require_running_deep_scan(connection, run, scan)
                connection.execute(
                    """
                    UPDATE deep_scan_workers
                    SET merge_state = 'buffered', updated_at = ?
                    WHERE scan_id = ? AND kind = 'discovery' AND status = 'succeeded'
                        AND merge_state = 'merging'
                        AND id IN (
                            SELECT inputs.discovery_worker_id
                            FROM deep_scan_dedup_inputs AS inputs
                            JOIN deep_scan_workers AS reducers
                                ON reducers.id = inputs.dedup_worker_id
                                AND reducers.scan_id = inputs.scan_id
                            WHERE inputs.scan_id = ?
                                AND reducers.kind = 'dedup'
                                AND reducers.status IN ('failed', 'canceled')
                        )
                    """,
                    (dependencies().now(), scan_id, scan_id),
                )
        buffered_worker_ids = {
            row["id"]
            for row in connection.execute(
                """
                SELECT id
                FROM deep_scan_workers
                WHERE scan_id = ? AND kind = 'discovery' AND merge_state = 'buffered'
                """,
                (scan_id,),
            )
        }
        if run["status"] == "succeeded":
            if (
                run["terminal_reason"] != args.terminal_reason
                or archived_deep_path(Path(scan["scan_dir"]), run["manifest_path"])
                not in {None, manifest_path}
                or set(omitted_worker_ids) != buffered_worker_ids
            ):
                raise SystemExit(
                    "Deep Scan terminal state is immutable; finish must exactly replay its "
                    "terminal reason, manifest path, and omitted worker IDs."
                )
            if run["manifest_path"] is None:
                connection.execute(
                    "UPDATE deep_scan_runs SET manifest_path = ?, updated_at = ? WHERE scan_id = ?",
                    (manifest_path, dependencies().now(), scan_id),
                )
            connection.commit()
            return deep_scan_result(connection, scan_id)
        require_running_deep_scan(connection, run, scan)
        if run["error_message"] is not None:
            raise SystemExit(run["error_message"])
        if (
            args.terminal_reason == "saturated"
            and run["consecutive_no_new"] < run["stop_after_no_new"]
        ):
            raise SystemExit(
                "Deep Scan cannot finish saturated before reaching its no-new-findings threshold."
            )
        if (
            args.terminal_reason == "capped"
            and run["discovery_runs_dispatched"] < run["max_discovery_runs"]
            and not deep_scan_deadline_reached(run)
        ):
            raise SystemExit(
                "Deep Scan cannot finish capped before reaching its configured maximum."
            )
        canonical_artifacts = None
        if selecting:
            if not standard_scan_manifest:
                raise SystemExit("Selected Deep Scan finalization requires the parent manifest.")
        elif standard_scan_manifest:
            for artifact_name in ("scan-manifest.json", "findings.json"):
                deep_scan_path(
                    scan,
                    str(Path(scan["scan_dir"]) / artifact_name),
                    f"Canonical parent {artifact_name}",
                    kind="file",
                )
        else:
            try:
                canonical_artifacts = canonical_discovery_artifacts(scan)
            except SystemExit as exc:
                raise SystemExit(
                    f"Deep Scan cannot finish without canonical discovery artifacts: {exc}"
                ) from exc
        saved_iteration = connection.execute(
            """
            SELECT 1 FROM deep_scan_workers
            WHERE scan_id = ? AND kind = 'dedup' AND status = 'succeeded'
            LIMIT 1
            """,
            (scan_id,),
        ).fetchone()
        discovery_deadline = args.terminal_reason == "capped" and deep_scan_deadline_reached(run)
        zero_discovery_deadline = (
            discovery_deadline
            and run["completion_sequence"] == 0
            and (
                standard_scan_manifest
                or canonical_artifacts is not None
                and Path(canonical_artifacts["candidateLedgerPath"]).stat().st_size == 0
            )
        )
        if saved_iteration is None and not zero_discovery_deadline:
            raise SystemExit("Deep Scan cannot finish without a saved iteration.")
        if args.terminal_reason == "saturated":
            # Saturation cancels surplus workers, including failed cancellation writes.
            cancel_active_workers(connection, scan_id, dependencies().now())
        require_deep_scan_workers_finished(
            connection,
            scan_id,
            args.terminal_reason,
            has_omitted_workers=bool(omitted_worker_ids),
        )
        if args.terminal_reason == "saturated" and set(omitted_worker_ids) != buffered_worker_ids:
            raise SystemExit(
                f"Deep Scan {args.terminal_reason} completion must exactly identify all buffered discovery "
                "workers with --omitted-worker-id."
            )
        if selecting:
            connection.commit()
            return deep_scan_result(connection, scan_id)
        if args.staged_manifest_path:
            staged_manifest_path = deep_scan_path(
                scan,
                args.staged_manifest_path,
                "Staged Deep Scan coordinator manifest path",
                kind="file",
            )
            promotion = promote_staged_file(staged_manifest_path, manifest_path)
        if (zero_discovery_deadline or (discovery_deadline and standard_scan_manifest)) and (
            finalization is None or "publicationSha256" not in finalization
        ):
            deadline_publication = saved_results.preserve_deep_deadline_draft(
                dependencies(),
                connection,
                scan,
                preserve_reduction=not zero_discovery_deadline,
                allow_empty=not standard_scan_manifest,
            )
        timestamp = dependencies().now()
        connection.execute(
            """
            UPDATE deep_scan_runs
            SET status = 'succeeded', phase = 'terminal', terminal_reason = ?,
                manifest_path = ?, completed_at = ?, updated_at = ?
            WHERE scan_id = ?
            """,
            (args.terminal_reason, manifest_path, timestamp, timestamp, scan_id),
        )
        connection.commit()
    except BaseException:
        connection.rollback()
        if deadline_publication is not None or promotion is not None:
            # A signal can arrive after SQLite commits but before commit returns.
            # The completion lock makes persisted success authoritative here.
            if require_deep_scan_run(connection, scan_id)["status"] == "succeeded":
                if promotion is not None:
                    finish_staged_file(promotion)
                raise
        if deadline_publication is not None:
            saved_results._restore_published_outputs(*deadline_publication)
        if promotion is not None:
            rollback_staged_file(promotion)
        raise
    if promotion is not None:
        finish_staged_file(promotion)
    return deep_scan_result(connection, scan_id)


def fail_deep_scan(connection: sqlite3.Connection, args: argparse.Namespace) -> dict[str, Any]:
    scan_id = require_uuid(args.scan_id, "scan-id")
    with dependencies().scan_completion_lock(scan_id):
        return fail_deep_scan_locked(connection, args, scan_id)


def fail_deep_scan_locked(
    connection: sqlite3.Connection, args: argparse.Namespace, scan_id: str
) -> dict[str, Any]:
    message = optional_text(args.message)
    if message is None:
        raise SystemExit("message is required.")
    promotion: tuple[Path, Path, Path | None] | None = None
    connection.execute("BEGIN IMMEDIATE")
    try:
        run = require_deep_scan_run(connection, scan_id)
        require_current_coordinator(run, args)
        scan = dependencies().require_scan(connection, scan_id)
        recorded_manifest = archived_deep_path(Path(scan["scan_dir"]), run["manifest_path"])
        manifest_path = None
        if args.manifest_path:
            manifest_path = (
                deep_scan_output_path(scan, args.manifest_path, "Deep Scan failure manifest path")
                if args.staged_manifest_path
                else deep_scan_path(
                    scan,
                    args.manifest_path,
                    "Deep Scan failure manifest path",
                    kind="file",
                )
            )
        elif recorded_manifest == str(Path(scan["scan_dir"]) / "scan-manifest.json"):
            manifest_path = recorded_manifest
        if run["status"] in {"failed", "interrupted"} or scan["status"] == "failed":
            if (
                run["status"] == args.deep_status
                and scan["status"] == "failed"
                and run["error_message"] == message
                and recorded_manifest == manifest_path
                and scan["failure_message"] == message
            ):
                connection.commit()
                return deep_scan_result(connection, scan_id)
            raise SystemExit(
                "Deep Scan terminal failure state is immutable; failure status, message, "
                "manifest path, and parent failure must exactly match."
            )
        terminal_before_manifest = (
            args.deep_status in {"failed", "interrupted"}
            and run["status"] == "succeeded"
            and run["terminal_reason"] in {"saturated", "capped"}
            and run["manifest_path"] is None
        )
        if (run["status"] != "running" and not terminal_before_manifest) or scan[
            "status"
        ] != "running":
            raise SystemExit("Only a running Deep Scan can be failed or interrupted.")
        # Cleanup can report a later error after a worker committed the terminal cause.
        if run["status"] == "running" and run["error_message"] is not None:
            message = run["error_message"]
        if run["manifest_path"] not in {None, manifest_path}:
            raise SystemExit("Deep Scan coordinator manifest path is immutable.")
        if args.staged_manifest_path and manifest_path:
            staged_manifest_path = deep_scan_path(
                scan,
                args.staged_manifest_path,
                "Staged Deep Scan failure manifest path",
                kind="file",
            )
            promotion = promote_staged_file(staged_manifest_path, manifest_path)
        timestamp = dependencies().now()
        connection.execute(
            """
            UPDATE deep_scan_runs
            SET status = ?, phase = 'terminal', cancel_requested = 1,
                error_message = ?, manifest_path = ?, completed_at = ?, updated_at = ?
            WHERE scan_id = ?
            """,
            (args.deep_status, message, manifest_path, timestamp, timestamp, scan_id),
        )
        cancel_active_workers(connection, scan_id, timestamp)
        if not saved_results.mark_running_scan_failed(connection, scan_id, message, timestamp):
            raise SystemExit("Deep Scan failure could not be persisted to its parent scan.")
        saved_results.touch_scan_progress(connection, scan_id, timestamp)
        connection.commit()
    except BaseException:
        connection.rollback()
        if promotion is not None:
            rollback_staged_file(promotion)
        raise
    if promotion is not None:
        finish_staged_file(promotion)
    dependencies().preserve_stopped_results(connection, scan_id)
    return deep_scan_result(connection, scan_id)


def record_deep_scan_publication_failure(
    connection: sqlite3.Connection, args: argparse.Namespace
) -> dict[str, Any]:
    scan_id = require_uuid(args.scan_id, "scan-id")
    message = optional_text(args.message)
    if message is None:
        raise SystemExit("message is required.")
    with dependencies().scan_completion_lock(scan_id):
        connection.execute("BEGIN IMMEDIATE")
        with connection:
            run = require_deep_scan_run(connection, scan_id)
            require_current_coordinator(run, args)
            scan = dependencies().require_scan(connection, scan_id)
            if (
                run["status"] not in {"failed", "canceled", "interrupted"}
                or scan["status"] != "failed"
            ):
                raise SystemExit(
                    "Saved result publication failures can only update a stopped Deep Scan."
                )
            if scan["seal_manifest_digest"] is not None:
                connection.commit()
                return deep_scan_result(connection, scan_id)
            if run["publication_error_message"] != message:
                timestamp = dependencies().now()
                connection.execute(
                    """
                    UPDATE deep_scan_runs
                    SET publication_error_message = ?, updated_at = ?
                    WHERE scan_id = ?
                    """,
                    (message, timestamp, scan_id),
                )
    return deep_scan_result(connection, scan_id)


def clear_deep_scan_publication_failure(connection: sqlite3.Connection, scan_id: str) -> None:
    with connection:
        connection.execute(
            "UPDATE deep_scan_runs SET publication_error_message = NULL, updated_at = ? "
            "WHERE scan_id = ? AND publication_error_message IS NOT NULL",
            (dependencies().now(), scan_id),
        )


def fail_from_parent_scan(
    connection: sqlite3.Connection,
    scan_id: str,
    message: str | None,
    timestamp: str,
) -> None:
    # Parent failure may supersede a prepared seal even after the coordinator succeeded.
    connection.execute(
        "UPDATE deep_scan_runs SET terminal_reviewed_surface_count = NULL WHERE scan_id = ?",
        (scan_id,),
    )
    connection.execute(
        """
        UPDATE deep_scan_runs
        SET status = 'failed', phase = 'terminal', cancel_requested = 1,
            error_message = ?, completed_at = ?, updated_at = ?
        WHERE scan_id = ? AND status = 'running'
        """,
        (message, timestamp, timestamp, scan_id),
    )
    cancel_active_workers(connection, scan_id, timestamp)


def cancel_from_parent_scan(connection: sqlite3.Connection, scan_id: str, timestamp: str) -> None:
    connection.execute(
        """
        UPDATE deep_scan_runs
        SET status = 'canceled', phase = 'terminal', cancel_requested = 1, error_message = NULL,
            terminal_reviewed_surface_count = NULL, completed_at = ?, updated_at = ?
        WHERE scan_id = ? AND status IN ('running', 'succeeded')
        """,
        (timestamp, timestamp, scan_id),
    )
    cancel_active_workers(connection, scan_id, timestamp)


def cancel_active_workers(connection: sqlite3.Connection, scan_id: str, timestamp: str) -> None:
    connection.execute(
        """
        UPDATE deep_scan_workers
        SET status = 'canceled', completed_at = ?, updated_at = ?
        WHERE scan_id = ? AND status IN ('queued', 'running')
        """,
        (timestamp, timestamp, scan_id),
    )


def concurrent_launch_confirmation(
    connection: sqlite3.Connection, confirmed_scan_ids: list[str]
) -> dict[str, Any] | None:
    active = other_running_deep_scans(connection)
    if any(scan["scanId"] not in confirmed_scan_ids for scan in active):
        return {"confirmationRequired": True, "otherRunningDeepScans": active}
    return None


def other_running_deep_scans(
    connection: sqlite3.Connection, current_scan_id: str | None = None
) -> list[dict[str, str]]:
    """List competing Deep Scans, excluding idle preflights, ordered by most recent update."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=MAX_TIME_HOURS)

    def idle_preflight(scan: sqlite3.Row) -> bool:
        # Registration can outlive the process that started it. Allow the full scan
        # duration for a pending launch, then check for activity from its coordinator.
        if scan["phase"] != "preflight":
            return False
        try:
            if _parse_timestamp(scan["updated_at"]) >= cutoff:
                return False
            run = connection.execute(
                "SELECT scan_id, updated_at, coordinator_generation "
                "FROM deep_scan_runs WHERE scan_id = ?",
                (scan["id"],),
            ).fetchone()
            return run is None or (
                _parse_timestamp(run["updated_at"]) < cutoff
                and not coordinator_lease_is_live(connection, run, scan, now.isoformat())
            )
        except (ValueError, TypeError):
            # Keep the warning if a legacy timestamp cannot establish inactivity.
            return False

    rows = connection.execute(
        """
        SELECT id, target_path, phase, started_at, updated_at, scan_dir
        FROM scans
        WHERE mode = 'deep' AND status = 'running' AND id IS NOT ?
        ORDER BY updated_at DESC, started_at DESC, id
        """,
        (current_scan_id,),
    )
    return [
        {
            "phase": row["phase"],
            "scanId": row["id"],
            "startedAt": row["started_at"],
            "targetPath": row["target_path"],
            "updatedAt": row["updated_at"],
        }
        for row in rows
        if not idle_preflight(row)
    ]


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
