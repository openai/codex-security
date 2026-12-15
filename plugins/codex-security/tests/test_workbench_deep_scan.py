"""Exercise deep scan registration, coordinator claims, iteration ordering, and terminal state transitions."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from typing import NamedTuple

import pytest
from test_workbench_setup_and_migrations import historical_database
from workbench_test_support import (
    begin_deep_scan,
    cancel_scan,
    create_saved_workspace,
    create_workspace,
    empty_target_paths,
    finish_deep_scan,
    get_deep_scan,
    get_scan,
    git_in,
    initialize_git_repository,
    load_script,
    make_draft_contract,
    mark_deep_coordinator_succeeded,
    read_review_state,
    register_scan,
    reject,
    repository_recipe,
    resume_deep_scan,
    run_workbench,
    save_workspace,
    saved_draft,
    scan_command,
    seal_legacy_reducer,
    seed_legacy_reducer,
    sqlite_transaction,
    stable_target_id,
    start_delivered_scan,
    start_scan_command,
    upsert_deep_worker,
    workbench_transaction,
    worker_paths,
    write_checkpoint,
    write_completed_contract,
    write_deep_contract,
    write_draft_checkpoint,
)


def deep_environment(codex_home: Path) -> dict[str, str]:
    return {"CODEX_HOME": str(codex_home)}


def write_deep_config(codex_home: Path, content: str) -> Path:
    config_path = codex_home / "codex-security" / "config.toml"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(content)
    return config_path


def begin_target_scan(
    state_dir: Path,
    codex_home: Path,
    target: Path,
    scan_root: Path,
    *extra: str,
    thread_id: str = "thread-deep-scan",
    user_context: str | None = None,
    service_tier: str | None = None,
    confirmed_concurrent_scans: tuple[str, ...] = (),
    check: bool = True,
) -> dict[str, object]:
    return begin_deep_scan(
        state_dir,
        thread_id,
        "--target-path",
        str(target),
        "--scope",
        ".",
        "--scan-root",
        str(scan_root),
        *extra,
        *(("--user-context-stdin",) if user_context is not None else ()),
        *(("--service-tier", service_tier) if service_tier is not None else ()),
        *(
            arg
            for scan_id in confirmed_concurrent_scans
            for arg in ("--confirmed-concurrent-scan-id", scan_id)
        ),
        environment=deep_environment(codex_home),
        input_text=user_context,
        check=check,
    )


def target_request(tmp_path: Path):
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    return partial(
        begin_target_scan, tmp_path / "state", tmp_path / "codex-home", target, tmp_path / "scans"
    )


def start_target_scan(tmp_path: Path, *, config: str | None = None) -> DeepScan:
    home = tmp_path / "codex-home"
    if config is not None:
        write_deep_config(home, config)
    begin = target_request(tmp_path)
    run = begin()["deepScan"]
    return DeepScan(tmp_path / "state", home, run["scanId"], Path(run["scanDir"]))


def complete_target_scan(state, run):
    scan_id, directory = run["scanId"], Path(run["scanDir"])
    mark_deep_coordinator_succeeded(state, scan_id, directory)
    write_deep_contract(directory, scan_id, Path(run["targetPath"]), relative_path="source.py")
    return scan_command(state, "complete-scan", scan_id)["scan"]


@pytest.mark.cross_platform
def test_target_admission_stops_at_the_first_non_directory_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    admission = load_script("check_deep_scan_target")
    events = []

    class FileEntry:
        def is_dir(self, *, follow_symlinks):
            assert not follow_symlinks
            return False

    def entries():
        events.append("read")
        yield FileEntry()
        pytest.fail("admission read a second directory entry")

    @contextmanager
    def scandir(path):
        assert Path(path) == tmp_path
        try:
            yield entries()
        finally:
            events.append("closed")

    monkeypatch.setattr(os, "scandir", scandir)
    admission.check_selected_targets(tmp_path, ["."], [])
    assert events == ["read", "closed"]


def restore_v53_schema(state_dir: Path) -> None:
    database = state_dir / "workbench.sqlite3"
    with historical_database(54) as snapshot:
        snapshot.execute("ATTACH DATABASE ? AS current", (str(database),))
        snapshot.execute("BEGIN")
        snapshot.execute("PRAGMA defer_foreign_keys = ON")
        # Copy thread history before worker inserts trigger an INSERT OR IGNORE into it.
        tables = snapshot.execute(
            "SELECT name FROM main.sqlite_master WHERE type='table'"
            " AND name NOT IN ('schema_migrations', 'sqlite_sequence')"
            " ORDER BY name = 'deep_scan_workers'"
        )
        for (table,) in tables:
            columns = ", ".join(
                row["name"] for row in snapshot.execute(f"PRAGMA main.table_info({table})")
            )
            snapshot.execute(
                f"INSERT INTO main.{table} ({columns}) SELECT {columns} FROM current.{table}"
            )
        snapshot.commit()
        snapshot.execute("DETACH DATABASE current")
        with closing(sqlite3.connect(database)) as destination:
            snapshot.backup(destination)


def save_app_workspace(state, target, thread):
    return create_saved_workspace(state, target, mode="deep", thread_id=thread)["id"]


def start_app_scan(tmp_path):
    state, target = empty_target_paths(tmp_path)
    workspace = save_app_workspace(state, target, "workspace-thread")
    result = start_scan_command(state, workspace, "--scan-root", str(tmp_path / "scans"))["results"]
    return DeepScan(state, tmp_path / "codex-home", result["scanId"], Path(result["scanDir"]))


def write_canonical_artifacts(scan_dir: Path) -> dict[str, Path]:
    discovery_dir = scan_dir / "artifacts" / "02_discovery"
    discovery_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "inScopeFilesPath": discovery_dir / "in_scope_files.txt",
        "candidateLedgerPath": discovery_dir / "candidate_ledger.jsonl",
    }
    for path in paths.values():
        path.write_text("")
    return paths


class Worker(NamedTuple):
    id: str
    prompt: Path
    artifacts: Path
    result: Path


def new_worker(directory: Path, name: str) -> Worker:
    return Worker(str(uuid.uuid4()), *worker_paths(directory, name))


@dataclass(frozen=True)
class DeepScan:
    """Keep a test scan ID, state directory, and Codex home together when issuing worker and coordinator commands."""

    state_dir: Path
    codex_home: Path
    id: str
    directory: Path

    def command(self, command: str, *args: str, check: bool = True) -> dict[str, object]:
        return scan_command(
            self.state_dir,
            command,
            self.id,
            *args,
            environment=deep_environment(self.codex_home),
            check=check,
        )

    def seed_success(self, reason, manifest=None):
        with self.db() as db:
            db.execute(
                "UPDATE deep_scan_runs SET status = 'succeeded', phase = 'terminal', "
                "terminal_reason = ?, manifest_path = ?, completed_at = updated_at WHERE scan_id = ?",
                (reason, str(manifest) if manifest else None, self.id),
            )

    def contract(self):
        return {
            name: (self.directory / name).read_bytes()
            for name in ("scan-manifest.json", "findings.json", "coverage.json")
        }

    def manifest(self):
        manifest = self.directory / "coordinator-manifest.json"
        manifest.write_text("{}")
        return manifest

    def age(self, elapsed):
        with self.db() as db:
            db.execute(
                "UPDATE deep_scan_runs SET created_at = ? WHERE scan_id = ?",
                ((datetime.now(timezone.utc) - elapsed).isoformat(), self.id),
            )

    def db(self):
        return sqlite3.connect(self.state_dir / "workbench.sqlite3")

    def pause_for_quota(self, message="You’ve hit your usage limit.", generation=None):
        args = () if generation is None else ("--coordinator-generation", str(generation))
        return self.command(
            "fail-deep-scan", "--deep-status", "usage_limit", "--message", message, *args
        )["deepScan"]

    def resume(self, *extra: str, check=True, generation=None):
        generation = generation or self.read()["coordinatorGeneration"]
        args = ("--thread-id", "thread-deep-scan", "--coordinator-generation", str(generation))
        return self.command("begin-deep-scan", *args, *extra, check=check)

    def claim(self, *args, thread="thread-deep-scan", check=True):
        return self.command(
            "claim-deep-scan-coordinator", "--thread-id", thread, *args, check=check
        )

    def expire(self, seconds=180):
        updated_at = datetime.now(timezone.utc) - timedelta(seconds=seconds)
        with self.db() as db:
            db.execute(
                "UPDATE deep_scan_runs SET updated_at=? WHERE scan_id=?",
                (updated_at.isoformat(), self.id),
            )

    def read(self, thread_id: str = "thread-deep-scan") -> dict[str, object]:
        return get_deep_scan(
            self.state_dir, self.id, thread_id, environment=deep_environment(self.codex_home)
        )["deepScan"]

    def upsert_worker(
        self,
        worker: Worker,
        *,
        kind: str = "discovery",
        status: str = "running",
        result_path: Path | None = None,
        attempt: int | None = 1,
        thread_id: str | None = None,
        error: str | None = None,
        replaceable_failure_kind: str | None = None,
        terminal_failure: bool = False,
        coordinator_generation: int | None = None,
        check: bool = True,
    ) -> dict[str, object]:
        args = ["--terminal-failure"] if terminal_failure else []
        for flag, value in [
            ("--result-manifest-path", result_path),
            ("--attempt", attempt),
            ("--sdk-thread-id", thread_id),
            ("--error-message", error),
            ("--replaceable-failure-kind", replaceable_failure_kind),
            ("--coordinator-generation", coordinator_generation),
        ]:
            if value is not None:
                args.extend([flag, str(value)])
        return upsert_deep_worker(
            self.state_dir,
            self.id,
            worker.id,
            kind,
            status,
            str(worker.prompt),
            str(worker.artifacts),
            *args,
            environment=deep_environment(self.codex_home),
            check=check,
        )

    def dispatch_discovery_worker(
        self,
        name: str,
        *,
        succeed: bool = True,
        coordinator_generation: int | None = None,
    ) -> Worker:
        worker = new_worker(self.directory, name)
        self.upsert_worker(worker, coordinator_generation=coordinator_generation)
        if succeed:
            worker.result.write_text("{}\n")
            self.upsert_worker(
                worker,
                status="succeeded",
                result_path=worker.result,
                coordinator_generation=coordinator_generation,
            )
        return worker

    def seed_legacy_reducer(
        self,
        worker: Worker,
        input_worker_ids: list[str],
    ) -> None:
        seed_legacy_reducer(
            self.state_dir,
            self.id,
            worker.id,
            str(worker.prompt),
            str(worker.artifacts),
            *input_worker_ids,
        )

    def finish(
        self, reason: str, manifest: Path | str, *extra: str, check: bool = True
    ) -> dict[str, object]:
        return finish_deep_scan(
            self.state_dir,
            self.id,
            reason,
            str(manifest),
            *extra,
            environment=deep_environment(self.codex_home),
            check=check,
        )

    def prepare_reducer(self) -> Worker:
        reducer = new_worker(self.directory, "reducer")
        reducer.result.write_text(json.dumps({"scanId": self.id, "findings": []}))
        write_canonical_artifacts(self.directory)
        return reducer

    def record_iteration(
        self,
        input_worker_ids: list[str],
        no_new_streak: int = 0,
        *,
        errors: int = 0,
        reducer: Worker | None = None,
        coordinator_generation: int | None = None,
        check: bool = True,
    ) -> dict[str, object]:
        reducer = reducer or self.prepare_reducer()
        return self.command(
            "record-deep-scan-iteration",
            "--worker-id",
            reducer.id,
            "--result-manifest-path",
            str(reducer.result),
            "--no-new-streak",
            str(no_new_streak),
            "--consecutive-errors",
            str(errors),
            *(arg for source in input_worker_ids for arg in ("--input-worker-id", source)),
            *(
                ("--coordinator-generation", str(coordinator_generation))
                if coordinator_generation is not None
                else ()
            ),
            check=check,
        )


def test_iteration_rolls_back_partial_merge_then_replays_only_its_original_inputs(tmp_path):
    deep = start_target_scan(tmp_path)
    # Save in the opposite order to launch and worker ID order.
    workers = sorted(new_worker(deep.directory, name) for name in ("first", "second"))
    for worker in workers:
        deep.upsert_worker(worker)
        worker.result.write_text("{}")
        deep.upsert_worker(worker, status="succeeded", result_path=worker.result)
    first, second = [worker.id for worker in workers]
    reducer = deep.prepare_reducer()
    save = partial(deep.record_iteration, reducer=reducer, no_new_streak=1, errors=2)
    reject("unmerged completed scan", save, [second, str(uuid.uuid4())])
    before = deep.read()
    assert before["dedupInputs"] == []
    assert {w["id"]: w["mergeState"] for w in before["workers"]} == {
        first: "buffered",
        second: "buffered",
    }
    committed = save([second, first])["deepScan"]
    assert (committed["noNewStreak"], committed["consecutiveErrors"]) == (1, 2)
    assert [i["discoveryWorkerId"] for i in committed["dedupInputs"]] == [second, first]
    assert [w["id"] for w in committed["workers"] if w["kind"] == "dedup"] == [reducer.id]
    # A replay returns the original counters, even when sent after recomputing them.
    replay = save([second, first], no_new_streak=5, errors=3)["deepScan"]
    assert replay == committed
    reject("other completed scans", save, [first, second])


@pytest.mark.parametrize("legacy_archive", [False, True])
def test_archived_deep_scan_keeps_its_discovery_and_checkpoint_paths(
    tmp_path: Path, legacy_archive: bool
) -> None:
    deep = start_target_scan(tmp_path)
    worker = deep.dispatch_discovery_worker("discovery-0001").id
    deep.record_iteration([worker], no_new_streak=0)
    manifest = deep.directory / "coordinator.json"
    manifest.write_text("{}")
    before = deep.command(
        "fail-deep-scan", "--message", "Stopped", "--manifest-path", str(manifest)
    )["deepScan"]

    target = tmp_path / "target"
    registration = register_scan(
        deep.state_dir,
        target,
        deep.directory,
        "--archive-existing",
        recipe=repository_recipe(target, "deep"),
        environment=deep_environment(deep.codex_home),
    )
    archived = Path(registration["archivedScanDir"])
    if legacy_archive:
        with deep.db() as connection:
            connection.execute(
                "UPDATE deep_scan_runs SET manifest_path = ? WHERE scan_id = ?",
                (str(manifest), deep.id),
            )
            connection.executemany(
                "UPDATE deep_scan_workers SET prompt_path = ?, artifact_dir = ?, "
                "result_manifest_path = ? WHERE id = ?",
                [
                    (row["promptPath"], row["artifactDir"], row["resultManifestPath"], row["id"])
                    for row in before["workers"]
                ],
            )
    after = deep.read()
    assert Path(after["manifestPath"]) == archived / manifest.name
    for old, current in zip(before["workers"], after["workers"], strict=True):
        assert old["id"] == current["id"]
        for field in ("promptPath", "artifactDir", "resultManifestPath"):
            path = Path(current[field])
            assert path == archived / Path(old[field]).relative_to(deep.directory)
            assert path.exists()
    replay = deep.command(
        "fail-deep-scan", "--message", "Stopped", "--manifest-path", after["manifestPath"]
    )
    assert replay["deepScan"]["manifestPath"] == after["manifestPath"]
    worker_output = Path(
        next(row["artifactDir"] for row in after["workers"] if row["id"] == worker)
    )
    checkpoint = write_draft_checkpoint(worker_output, deep.id)
    assert deep.command("get-scan")["scan"]["resultsRecoveryNeeded"]
    deep.command("recover-scan-results")
    saved = json.loads((archived / "scan-manifest.json").read_text())
    assert checkpoint.relative_to(archived).as_posix() in saved["scan"]["preservedSources"]


@pytest.mark.parametrize("invalid", ["linked", "wrong-generation"])
def test_heartbeat_protects_only_its_generation_from_competing_coordinators(tmp_path, invalid):
    deep = start_target_scan(tmp_path)
    claimed = deep.claim()["deepScan"]
    assert (claimed["phase"], claimed["coordinatorGeneration"]) == ("setup", 2)
    assert deep.claim()["coordinatorDisposition"] == "observing"
    deep.expire()
    assert deep.claim("--coordinator-generation", "2")["deepScan"]["coordinatorGeneration"] == 2
    assert deep.claim()["coordinatorDisposition"] == "observing"
    deep.expire()
    heartbeat = deep.directory / "artifacts" / "deep_discovery" / "coordinator-heartbeat-2.json"
    heartbeat.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat()
    heartbeat.write_text(json.dumps({"coordinatorGeneration": 2, "updatedAt": now}))
    assert deep.claim()["coordinatorDisposition"] == "observing"
    if invalid == "linked":
        saved = heartbeat.rename(tmp_path / "saved-heartbeat.json")
        heartbeat.symlink_to(saved)
    else:
        heartbeat.write_text(json.dumps({"coordinatorGeneration": 3, "updatedAt": now}))
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: deep.claim(), range(2)))
    assert sorted(r["coordinatorDisposition"] for r in results) == ["adopted", "observing"]
    for result in results:
        assert result["deepScan"]["coordinatorGeneration"] == 3
        assert result["deepScan"]["phase"] == "setup"
    assert not (deep.directory / "artifacts/02_discovery/in_scope_files.txt").exists()


def test_legacy_generation_with_active_worker_observes_grace_then_adopts(tmp_path: Path) -> None:
    deep = start_target_scan(tmp_path)
    deep.dispatch_discovery_worker("legacy-active", succeed=False)
    deep.expire(60)
    observed = deep.claim()
    assert observed["coordinatorDisposition"] == "observing"
    assert observed["deepScan"]["coordinatorGeneration"] == 1
    assert observed["deepScan"]["workers"][0]["status"] == "running"

    deep.expire(121)
    adopted = deep.claim()
    assert adopted["coordinatorDisposition"] == "adopted"
    assert adopted["deepScan"]["coordinatorGeneration"] == 2
    assert adopted["deepScan"]["workers"][0]["status"] == "canceled"
    assert adopted["deepScan"]["dispatchedCount"] == 0
    assert adopted["deepScan"]["discoveryStarted"] is True


def test_observer_and_successor_see_discovery_progress_before_first_dispatch(
    tmp_path: Path,
) -> None:
    deep = start_target_scan(tmp_path)
    owner = deep.claim()["deepScan"]
    assert owner["discoveryStarted"] is False

    deep.command(
        "update-progress",
        "--phase",
        "discovery",
        "--coordinator-generation",
        str(owner["coordinatorGeneration"]),
    )
    before = deep.read()
    observed = deep.claim()
    assert observed["coordinatorDisposition"] == "observing"
    assert observed["deepScan"]["updatedAt"] == before["updatedAt"]

    deep.expire()
    adopted = deep.claim()
    assert adopted["coordinatorDisposition"] == "adopted"
    for run in (before, observed["deepScan"], adopted["deepScan"]):
        assert run["phase"] == "setup"
        assert run["discoveryStarted"] is True
        assert run["dispatchedCount"] == 0
        assert run["workers"] == []


@pytest.mark.cross_platform
def test_paused_discovery_resumes_after_restart_with_original_handoff_claim(tmp_path, monkeypatch):
    home = tmp_path / "codex-home"
    monkeypatch.setenv("CODEX_HOME", str(home))
    write_deep_config(
        home,
        "[deep_scan]\nworkers = 1\nsubagents = 0\nstop_after_no_new = 2\nmax_discovery_runs = 2\n",
    )
    deep = start_app_scan(tmp_path)
    thread = "continuation"
    token = ("--claim-token", str(uuid.uuid4()))
    deep.command("claim-handoff-delivery", *token)
    deep.command("attach-scan-continuation-thread", *token, "--thread-id", thread)
    deep.command("mark-handoff-delivered", *token, "--thread-id", thread)
    begin = partial(
        resume_deep_scan, deep.state_dir, deep.id, thread, environment=deep_environment(home)
    )
    progress = partial(deep.command, "update-progress", *token, "--phase")
    claim = partial(deep.claim, thread=thread)

    assert begin(*token)["deepScan"]["coordinatorGeneration"] == 1
    progress("discovery")
    first = deep.dispatch_discovery_worker("initial").id
    paused = deep.command("get-scan")["scan"]
    assert paused["progress"]["phase"] == "discovery"
    assert paused["progress"]["independentReviews"] == {
        "completed": 1,
        "active": 0,
        "maximum": 2,
        "consolidating": True,
    }
    assert not paused["reportAvailable"] and not paused["artifacts"]
    deep.expire()

    reject("owned by another continuation", begin)
    assert begin(*token)["startDisposition"] == "joined"
    reject("another continuation", claim)
    adopted = claim(*token)
    assert adopted["coordinatorDisposition"] == "adopted"
    assert claim(*token)["coordinatorDisposition"] == "observing"
    reject("newer generation", progress, "discovery", "--coordinator-generation", "1")
    recovered = adopted["deepScan"]
    assert (recovered["phase"], recovered["coordinatorGeneration"]) == ("discovery", 2)
    assert [worker["id"] for worker in recovered["workers"]] == [first]

    second = deep.dispatch_discovery_worker("resumed", coordinator_generation=2).id
    deep.record_iteration(
        [first, second],
        no_new_streak=2,
        coordinator_generation=2,
    )
    manifest = deep.directory / "artifacts/deep_discovery/coordinator-manifest.json"
    assert not manifest.exists()
    manifest.write_text('{"status":"succeeded"}\n')
    finished = deep.finish("saturated", manifest, "--coordinator-generation", "2")["deepScan"]
    assert finished["status"] == "succeeded"
    assert finished["manifestPath"] == str(manifest)
    parent = progress("validation")["scan"]
    assert parent["lifecycle"] == paused["lifecycle"]
    assert (parent["progress"]["status"], parent["progress"]["phase"]) == ("running", "validation")
    assert parent["failureMessage"] is None


def seed_interrupted_publication(tmp_path):
    deep = start_target_scan(tmp_path)
    deep.claim()
    source = deep.dispatch_discovery_worker("accepted", coordinator_generation=2)
    reducer = new_worker(deep.directory, "crashed-reducer")
    deep.seed_legacy_reducer(reducer, [source.id])
    deep.upsert_worker(reducer, kind="dedup", coordinator_generation=2)
    ledger = deep.directory / "artifacts/02_discovery/candidate_ledger.jsonl"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    snapshot = reducer.artifacts / "canonical" / ledger.name
    snapshot.parent.mkdir()
    snapshot.write_bytes(b"draft")
    backup_path = ledger.with_name(f".{ledger.name}.old.backup")
    return deep, source, reducer, ledger, snapshot, backup_path


@pytest.mark.parametrize(
    "installed, backup, committed, expected",
    [
        ("hardlink", b"previous", False, b"previous"),
        pytest.param(b"draft", b"previous", False, b"previous", marks=pytest.mark.cross_platform),
        pytest.param(b"draft", None, False, None, marks=pytest.mark.cross_platform),
        pytest.param(b"draft", b"previous", True, b"draft", marks=pytest.mark.cross_platform),
        pytest.param(
            None,
            b"previous",
            False,
            b"previous",
            marks=pytest.mark.cross_platform,
            id="missing-ledger",
        ),
        pytest.param(
            b"other", None, False, b"other", marks=pytest.mark.cross_platform, id="different-bytes"
        ),
    ],
)
def test_adoption_recovers_the_ledger_selected_before_a_reducer_crash(
    tmp_path, installed, backup, committed, expected
):
    deep, source, reducer, ledger, snapshot, backup_path = seed_interrupted_publication(tmp_path)
    if backup is not None:
        backup_path.write_bytes(backup)
    if installed == "hardlink":
        os.link(snapshot, ledger)
    elif installed is not None:
        ledger.write_bytes(installed)
    if committed:
        reducer.result.write_text("{}")
        seal_legacy_reducer(deep.state_dir, deep.id, reducer.id, str(reducer.result), 1)
    deep.expire()
    recovered = deep.claim()["deepScan"]
    workers = {w["id"]: w for w in recovered["workers"]}
    assert workers[reducer.id]["status"] == ("succeeded" if committed else "canceled")
    assert workers[source.id]["mergeState"] == ("merged" if committed else "buffered")
    if expected is None:
        assert not ledger.exists()
    else:
        assert ledger.read_bytes() == expected
    assert not backup_path.exists()


def test_adoption_preserves_the_interrupted_publication_until_its_files_are_restored(tmp_path):
    deep, _, _, ledger, snapshot, backup = seed_interrupted_publication(tmp_path)
    ledger.write_bytes(b"draft")
    backup.write_bytes(b"previous")
    deep.expire()

    for entry in (ledger.parent, ledger, backup, snapshot.parent, snapshot):
        saved = entry.rename(tmp_path / "saved")
        entry.symlink_to(saved, target_is_directory=saved.is_dir())
        assert "inside the scan directory" in deep.claim(check=False)["stderr"], entry
        saved = saved.rename(tmp_path / "moved")
        assert "inside the scan directory" in deep.claim(check=False)["stderr"], entry
        entry.unlink()
        saved.rename(entry)
        assert ledger.read_bytes() == snapshot.read_bytes() == b"draft"
        assert backup.read_bytes() == b"previous"

    assert deep.claim()["coordinatorDisposition"] == "adopted"
    assert ledger.read_bytes() == b"previous"


@pytest.mark.parametrize(
    ("reducer_status", "replace_all_inputs", "should_finish"),
    (("running", True, True), ("failed", True, True), ("failed", False, False)),
)
@pytest.mark.cross_platform
def test_expired_generation_preserves_receipts_and_recovers_abandoned_workers(
    tmp_path: Path, reducer_status: str, replace_all_inputs: bool, should_finish: bool
) -> None:
    deep = start_target_scan(
        tmp_path,
        config="[deep_scan]\nworkers = 3\nsubagents = 0\nstop_after_no_new = 1\nmax_discovery_runs = 4\n",
    )
    deep.claim()
    accepted = [
        deep.dispatch_discovery_worker(
            f"accepted-{index}",
            coordinator_generation=2,
        ).id
        for index in range(3)
    ]
    active = deep.dispatch_discovery_worker(
        "abandoned-discovery",
        succeed=False,
        coordinator_generation=2,
    ).id
    dedup = new_worker(deep.directory, "abandoned-reducer")
    deep.seed_legacy_reducer(dedup, accepted)
    if reducer_status == "failed":
        deep.upsert_worker(
            dedup,
            kind="dedup",
            status="failed",
            error="fixture reducer failure",
            coordinator_generation=2,
        )
    deep.expire()
    recovered = deep.claim()["deepScan"]
    by_id = {worker["id"]: worker for worker in recovered["workers"]}

    assert (recovered["status"], recovered["dispatchedCount"]) == ("running", 3)
    assert all(by_id[worker]["status"] == "succeeded" for worker in accepted)
    assert all(by_id[worker]["mergeState"] == "buffered" for worker in accepted)
    assert by_id[active]["status"] == "canceled"
    assert by_id[active]["error"].startswith("coordinator_shutdown_recovered:")
    assert by_id[dedup.id]["status"] == ("canceled" if reducer_status == "running" else "failed")
    replacement_inputs = accepted if replace_all_inputs else accepted[:-1]
    resumed = deep.record_iteration(
        replacement_inputs,
        no_new_streak=len(replacement_inputs),
        coordinator_generation=3,
    )["deepScan"]
    assert resumed["status"] == "running"
    manifest = deep.manifest()
    result = deep.finish(
        "saturated",
        manifest,
        "--coordinator-generation",
        "3",
        *(
            item
            for worker in accepted[len(replacement_inputs) :]
            for item in ("--omitted-worker-id", worker)
        ),
        check=should_finish,
    )
    if not should_finish:
        assert "after a worker has failed" in str(result["stderr"])
        return
    finished = result["deepScan"]
    assert finished["status"] == "succeeded"


@pytest.mark.parametrize("legacy", (False, True))
def test_expired_generation_refunds_shutdown_canceled_discovery(
    tmp_path: Path, legacy: bool
) -> None:
    deep = start_target_scan(tmp_path)
    coordinator_generation = None if legacy else 2
    if not legacy:
        deep.claim()
    deep.dispatch_discovery_worker(
        "accepted-before-shutdown",
        coordinator_generation=coordinator_generation,
    )
    discovery = deep.dispatch_discovery_worker(
        "canceled-by-shutdown", succeed=False, coordinator_generation=coordinator_generation
    )
    deep.upsert_worker(
        discovery,
        status="canceled",
        error=None if legacy else "coordinator_shutdown: mcp_transport_closed",
        coordinator_generation=coordinator_generation,
    )
    deep.expire()

    recovered = deep.claim()["deepScan"]
    assert recovered["dispatchedCount"] == 1
    assert next(worker for worker in recovered["workers"] if worker["id"] == discovery.id)[
        "error"
    ].startswith("coordinator_shutdown_recovered:")
    deep.expire()
    assert deep.claim()["deepScan"]["dispatchedCount"] == 1


@pytest.mark.parametrize("terminal,cancel", [(False, False), (True, False), (True, True)])
def test_worker_failure_diagnostic_survives_coordinator_adoption(
    tmp_path: Path, terminal: bool, cancel: bool
) -> None:
    deep = start_target_scan(tmp_path)
    claim = deep.claim()
    generation = claim["deepScan"]["coordinatorGeneration"]
    discovery = deep.dispatch_discovery_worker(
        "discovery-1", succeed=False, coordinator_generation=generation
    )
    message = "Worker stopped by policy."
    failed = deep.upsert_worker(
        discovery,
        status="failed",
        error=message,
        terminal_failure=terminal,
        coordinator_generation=generation,
    )["deepScan"]
    expected = message if terminal else None
    assert (failed["status"], failed["error"]) == ("running", expected)
    assert failed["workers"][0]["error"] == message

    deep.expire()
    adopted = deep.claim()
    assert adopted["coordinatorDisposition"] == "adopted"
    assert adopted["deepScan"]["error"] == expected
    generation = ("--coordinator-generation", str(adopted["deepScan"]["coordinatorGeneration"]))
    manifest = deep.directory / "finish.json"
    manifest.write_text("{}")
    if terminal:
        assert message in deep.finish("capped", manifest, *generation, check=False)["stderr"]
    if cancel:
        deep.command("cancel-scan", "--thread-id", "thread-deep-scan")
        final = deep.read()
        assert (final["status"], final["error"]) == ("canceled", None)
    else:
        final = deep.command("fail-deep-scan", "--message", "Cleanup failed.", *generation)[
            "deepScan"
        ]
        assert final["error"] == (expected or "Cleanup failed.")
    assert final["workers"][0]["error"] == message


@pytest.mark.cross_platform
@pytest.mark.parametrize("mode", ["quota_first", "policy_first", "both_quota"])
def test_adoption_preserves_policy_failure_and_refunds_quota_workers(tmp_path, mode):
    deep = start_target_scan(tmp_path)
    generation = deep.claim()["deepScan"]["coordinatorGeneration"]
    workers = [
        deep.dispatch_discovery_worker(name, succeed=False, coordinator_generation=generation)
        for name in ("first", "second")
    ]
    usage_limit = "You’ve hit your usage limit. Try again later."
    permanent = "The input was rejected by the content policy."
    failures = {
        "quota_first": [usage_limit, permanent],
        "policy_first": [permanent, usage_limit],
        "both_quota": [usage_limit, "You’ve hit your usage limit for this model."],
    }[mode]
    for worker, message in zip(workers, failures):
        deep.upsert_worker(
            worker,
            status="failed",
            error=message,
            terminal_failure=True,
            coordinator_generation=generation,
        )

    deep.expire()
    adopted = deep.claim()["deepScan"]
    final = deep.pause_for_quota(usage_limit, adopted["coordinatorGeneration"])
    if mode == "both_quota":
        assert final["resumeAvailable"]
        assert deep.resume()["deepScan"]["dispatchedCount"] == 0
    else:
        assert adopted["error"] == permanent
        assert (final["status"], final["error"]) == ("failed", permanent)
        assert not final.get("resumeAvailable")


@pytest.mark.cross_platform
def test_expired_generation_cannot_mutate_recovered_scan(tmp_path: Path) -> None:
    deep = start_target_scan(tmp_path, config="[deep_scan]\nstop_after_no_new = 1\n")
    deep.claim()
    source = deep.dispatch_discovery_worker("accepted", coordinator_generation=2)
    deep.expire()
    recovered = deep.claim()["deepScan"]
    assert (recovered["status"], recovered["coordinatorGeneration"]) == ("running", 3)
    worker = new_worker(deep.directory, "setup")
    record = partial(
        deep.record_iteration, [source.id], no_new_streak=1, reducer=deep.prepare_reducer()
    )
    phase = deep.command("get-scan")["scan"]["progress"]["phase"]
    error = "lease belongs to a newer generation"
    stale = ("--coordinator-generation", "2")
    reject(error, deep.claim, *stale)
    reject(error, deep.upsert_worker, worker, kind="setup", coordinator_generation=2)
    reject(error, deep.command, "update-progress", "--phase", "validation", *stale)
    reject(error, deep.command, "fail-deep-scan", "--message", "late failure", *stale)
    reject(error, record, coordinator_generation=2)
    assert deep.read() == recovered
    assert deep.command("get-scan")["scan"]["progress"]["phase"] == phase
    committed = record(coordinator_generation=3)["deepScan"]
    finish = partial(deep.finish, "saturated", deep.manifest(), "--coordinator-generation")
    reject(error, finish, "2")
    assert deep.read() == committed
    assert finish("3")["deepScan"]["status"] == "succeeded"


def test_review_counts_follow_worker_status_until_reducer_commits(tmp_path):
    deep = start_target_scan(tmp_path)

    def check(active, completed, consolidating):
        progress = deep.command("get-scan")["scan"]["progress"]
        assert deep.command("get-scan", "--progress-only") == {"scan": {"progress": progress}}
        assert progress["independentReviews"] == {
            "active": active,
            "completed": completed,
            "maximum": 40,
            "consolidating": consolidating,
        }

    check(0, 0, False)
    first = deep.dispatch_discovery_worker("first", succeed=False)
    second = deep.dispatch_discovery_worker("second", succeed=False)
    check(2, 0, False)
    first.result.write_text("{}")
    deep.upsert_worker(first, status="succeeded", result_path=first.result)
    check(1, 1, False)
    deep.upsert_worker(second, status="canceled")
    check(0, 1, True)
    deep.record_iteration([first.id], no_new_streak=1)
    check(0, 1, False)


def test_default_deep_config_with_limited_parallelism(tmp_path):
    begin = target_request(tmp_path)
    assert begin("--available-parallelism", "1")["deepScan"]["config"] == {
        "workers": 4,
        "subagents": 3,
        "stopAfterNoNew": 4,
        "stopAfterConsecutiveErrors": 3,
        "maxDiscoveryRuns": 40,
        "maxTimeHours": 96,
    }


@pytest.mark.cross_platform
@pytest.mark.parametrize("delivered", [False, True])
def test_unsafe_saved_count_fails_before_registration(tmp_path: Path, delivered: bool) -> None:
    state, target = empty_target_paths(tmp_path)
    workspace = save_app_workspace(state, target, "owner")
    args = (state, workspace, "--scan-root", str(tmp_path / "scans"))
    if delivered:
        scan = start_delivered_scan(*args)
        start = partial(resume_deep_scan, state, scan["scanId"], "owner")
    else:
        start = partial(start_scan_command, *args)
    with workbench_transaction(state) as db:
        db.execute(
            "UPDATE workspaces SET deep_scan_config_json = "
            "json_set(deep_scan_config_json, '$.settings.maxDiscoveryRuns', ?)",
            (2**53,),
        )
    reject(f"deep_scan.max_discovery_runs must be no greater than {2**53 - 1}", start)
    with workbench_transaction(state) as db:
        assert db.execute("SELECT count(*) FROM scans").fetchone()[0] == int(delivered)
        assert not db.execute("SELECT 1 FROM deep_scan_runs").fetchone()


@pytest.mark.cross_platform
def test_v53_workspace_remains_editable_after_unsafe_count(tmp_path: Path) -> None:
    state, target = empty_target_paths(tmp_path)
    workspace = save_app_workspace(state, target, "owner")
    restore_v53_schema(state)
    write_deep_config(tmp_path, f"[deep_scan]\nmax_discovery_runs = {2**53}\n")
    env = deep_environment(tmp_path)
    launch = (state, workspace, "--scan-root", str(tmp_path / "scans"))
    reject("deep_scan.max_discovery_runs", start_scan_command, *launch, environment=env)
    with workbench_transaction(state) as db:
        assert not db.execute("SELECT 1 FROM scans").fetchone()
    project = {"path": str(target / "security.yaml"), "settings": {"maxDiscoveryRuns": 5}}
    selection = ("--deep-scan-project-json", json.dumps(project))
    save_workspace(state, workspace, str(target), ".", "deep", *selection, environment=env)
    scan = start_delivered_scan(*launch, environment=env)
    retry = resume_deep_scan(state, scan["scanId"], "owner", environment=env)
    assert retry["deepScan"]["config"]["maxDiscoveryRuns"] == 5


@pytest.mark.cross_platform
def test_explicit_config_allows_retry_after_invalid_home_config(tmp_path, monkeypatch):
    begin = target_request(tmp_path)
    home = write_deep_config(tmp_path / "codex-home", "[deep_scan]\nsubagents = -1\n")
    reject("deep_scan.subagents must be a non-negative integer", begin)
    home.write_text("[deep_scan]\nmax_discovery_runs = 1e30\n")
    reject(f"deep_scan.max_discovery_runs must be no greater than {2**53 - 1}", begin)
    with workbench_transaction(tmp_path / "state") as db:
        assert not db.execute("SELECT 1 FROM scans").fetchone()

    config = tmp_path / "explicit.toml"
    config.write_text(
        f"[deep_scan]\nworkers = 7\nstop_after_consecutive_errors = 2\nmax_discovery_runs = {2**53 - 1}.0\n"
    )
    monkeypatch.setenv("CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH", str(config))
    retry = begin("--available-parallelism", "1")
    assert retry["startDisposition"] == "created"
    assert retry["deepScan"]["config"]["workers"] == 7
    assert retry["deepScan"]["config"]["maxDiscoveryRuns"] == 2**53 - 1
    assert retry["deepScan"]["config"]["stopAfterConsecutiveErrors"] == 2
    assert retry["deepScan"]["consecutiveErrors"] == 0


def test_concurrent_target_requests_share_one_scan_and_its_original_config(tmp_path):
    state, target = empty_target_paths(tmp_path)
    (target / "source.py").touch()
    config = write_deep_config(
        tmp_path / "codex-home",
        '[deep_scan]\nworkers = "auto"\nsubagents = 2\nstop_after_no_new = 9\nmax_discovery_runs = 12\nmax_time_hours = 2.5\n',
    )
    context = "Repository: https://github.com/example/security-review"
    begin = partial(target_request(tmp_path), "--available-parallelism", "16", user_context=context)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: begin(service_tier="default"), range(2)))
    assert {r["startDisposition"] for r in results} == {"created", "joined"}
    run = results[0]["deepScan"]
    scan_id = run["scanId"]
    config.write_text("[deep_scan]\nworkers = 1\nmax_time_hours = 8\n")
    later = begin(service_tier="priority")
    assert later["startDisposition"] == "joined"
    for response in [*results, later]:
        saved = response["deepScan"]
        assert (saved["scanId"], saved["status"], saved["phase"]) == (scan_id, "running", "setup")
        assert (saved["userContext"], saved["serviceTier"]) == (context, "default")
        assert saved["config"] == {
            "workers": 4,
            "subagents": 2,
            "stopAfterNoNew": 9,
            "stopAfterConsecutiveErrors": 3,
            "maxDiscoveryRuns": 12,
            "maxTimeHours": 2.5,
        }
        assert saved["workers"] == []
        assert saved["canonicalArtifacts"] is None

    reject(
        "orchestration must finish and persist its manifest",
        scan_command,
        state,
        "complete-scan",
        scan_id,
    )
    scan = get_scan(state, scan_id)["scan"]
    assert scan["contract"]["target"]["targetId"] == stable_target_id(target)
    assert scan["progress"]["coverage"]["filesTotal"] is None
    with workbench_transaction(state) as db:
        for table in ("scans", "workspaces"):
            assert db.execute(f"SELECT target_id, user_context FROM {table}").fetchall() == [
                (stable_target_id(target), context)
            ]
        assert db.execute("SELECT handoff_status FROM scans").fetchone() == ("delivered",)
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE deep_scan_runs SET canonical_inventory_path = 'partial'")
    assert get_deep_scan(state, scan_id, "thread-deep-scan")["deepScan"]["status"] == "running"
    assert complete_target_scan(state, run)["progress"]["status"] == "complete"


def test_sdk_scan_begin_claims_its_existing_scan(tmp_path: Path) -> None:
    codex_home = tmp_path / "codex-home"
    state_dir, target = empty_target_paths(tmp_path)
    (target / "source.py").write_text("print('fixture')\n")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir(mode=0o700)
    user_context = "Treat intentionally planted vulnerabilities as reportable."
    registered = run_workbench(
        state_dir,
        "register-cli-scan",
        "--scan-dir",
        str(scan_dir),
        "--repository",
        str(target),
        "--registration-json-stdin",
        input_text=json.dumps(
            {
                "recipe": repository_recipe(target, "deep"),
                "userContext": user_context,
            }
        ),
    )
    scan_id = registered["scanId"]
    reject(
        "orchestration must finish and persist its manifest",
        scan_command,
        state_dir,
        "complete-scan",
        scan_id,
    )
    resume = partial(resume_deep_scan, state_dir, scan_id, environment=deep_environment(codex_home))
    other = partial(resume, "other-thread", "--model-thread-id", "other-thread")
    reject("awaiting its owning Codex thread", other)
    scan_command(state_dir, "set-scan-thread", scan_id, "--thread-id", "sdk-thread")
    reject("requires its owning Codex thread", other)
    begun = resume("sdk-thread", "--model-thread-id", "sdk-thread", "--service-tier", "priority")[
        "deepScan"
    ]
    assert begun["serviceTier"] == "priority"
    assert begun["scanId"] == scan_id
    assert begun["scanDir"] == str(scan_dir)
    assert begun["userContext"] == user_context
    scan = DeepScan(state_dir, codex_home, scan_id, scan_dir)
    scan.upsert_worker(new_worker(scan_dir, "worker"), thread_id="worker-thread")
    restore_v53_schema(state_dir)
    # An existing run from a host without tier metadata keeps using its config.
    resumed = resume("sdk-thread", "--service-tier", "default")["deepScan"]
    assert resumed["serviceTier"] is None
    assert resumed["workers"][0]["sdkThreadId"] == "worker-thread"
    reject("owning Codex thread", resume, "another-thread")
    with workbench_transaction(state_dir) as connection:
        assert connection.execute("SELECT COUNT(*) FROM scans").fetchone() == (1,)
        assert connection.execute("SELECT thread_id FROM workspaces").fetchone() == ("sdk-thread",)
        assert connection.execute(
            "SELECT pending_target_project_path FROM deep_scan_runs"
        ).fetchone() == (None,)
        assert connection.execute("SELECT deep_scan_owner_thread_id FROM scans").fetchone() == (
            "sdk-thread",
        )


@pytest.mark.cross_platform
@pytest.mark.parametrize("claim_kind", ("ordinary", "recovery", "legacy"))
def test_sdk_scan_joins_only_with_current_delivered_handoff(
    tmp_path: Path, claim_kind: str, workbench_api
) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir(mode=0o700)
    registered = register_scan(
        state_dir, target, scan_dir, recipe=repository_recipe(target, "deep")
    )
    scan_id = str(registered["scanId"])
    environment = deep_environment(tmp_path / "codex-home")
    resume_deep_scan(state_dir, scan_id, "former-owner", environment=environment)
    token = str(uuid.uuid4())
    stored = {"legacy": None, "ordinary": token, "recovery": f"recovery_{token}"}[claim_kind]
    database = state_dir / "workbench.sqlite3"
    with sqlite_transaction(database) as db:
        db.execute(
            "UPDATE scans SET deep_scan_owner_thread_id = NULL, handoff_claim_token = ?", (stored,)
        )
        db.execute("UPDATE workspaces SET thread_id = NULL")

    def claim(supplied: str | None, *, check: bool = False) -> dict[str, object]:
        return resume_deep_scan(
            state_dir,
            scan_id,
            "requester",
            *(("--claim-token", supplied) if supplied else ()),
            environment=environment,
            check=check,
        )

    with closing(sqlite3.connect(database)) as db:
        db.row_factory = sqlite3.Row

        def ownership():
            row = db.execute(
                "SELECT deep_scan_owner_thread_id, workspaces.thread_id, handoff_claim_token, handoff_status, "
                "scans.updated_at, workspaces.updated_at FROM scans JOIN workspaces ON workspace_id=workspaces.id"
            ).fetchone()
            return tuple(row)

        before = ownership()
        assert before[:4] == (None, None, stored, "delivered")
        wrong = str(uuid.uuid4())
        if claim_kind == "legacy":
            assert "claim-token" in claim("malformed")["stderr"]
            assert ownership() == before
        assert "owned by another continuation" in claim(wrong)["stderr"]
        assert ownership() == before
        if claim_kind == "ordinary":
            assert "owned by another continuation" in claim(None)["stderr"]
            assert ownership() == before
            deep = load_script("deep_scan_workbench")
            deep.configure(workbench_api["_WORKBENCH_DB_CONTEXT"])
            args = argparse.Namespace(claim_token=stored)
            for change in (f"handoff_claim_token = '{wrong}'", "handoff_status = 'pending'"):
                db.execute(
                    "CREATE TEMP TRIGGER replace_claim BEFORE UPDATE OF thread_id ON workspaces "
                    f"BEGIN UPDATE scans SET {change} WHERE workspace_id=NEW.id; END"
                )
                with pytest.raises(SystemExit, match="owning Codex thread"):
                    deep.begin_deep_scan_for_scan(db, scan_id, "requester", args)
                # A failed claim must roll back before its caller closes the connection.
                assert ownership() == before
                db.execute("DROP TRIGGER replace_claim")

        assert claim(stored, check=True)["startDisposition"] == "joined"
        assert ownership()[:4] == ("requester", "requester", stored, "delivered")


def test_replaceable_discovery_failures_count_once_and_reset_on_success(
    tmp_path: Path,
) -> None:
    deep = start_target_scan(tmp_path)
    canceled = deep.dispatch_discovery_worker("user-canceled", succeed=False)
    assert deep.upsert_worker(canceled, status="canceled")["deepScan"]["consecutiveErrors"] == 0
    refused = new_worker(deep.directory, "refused-discovery")
    deep.upsert_worker(refused)

    for _ in range(2):
        result = deep.upsert_worker(
            refused,
            status="canceled",
            error="policy_refusal: request refused by cybersecurity policy",
            replaceable_failure_kind="policy_refusal",
        )["deepScan"]
        assert result["consecutiveErrors"] == 1

    failed_worker = next(worker for worker in result["workers"] if worker["id"] == refused.id)
    assert failed_worker["status"] == "canceled"
    assert "policy_refusal" in str(failed_worker["error"])

    successful_id = deep.dispatch_discovery_worker("successful-replacement").id
    recovered = deep.read()
    assert recovered["consecutiveErrors"] == 0
    assert recovered["dispatchedCount"] == 3
    replacement = next(worker for worker in recovered["workers"] if worker["id"] == successful_id)
    assert replacement["status"] == "succeeded"


def test_target_continuation_reuses_only_the_same_snapshot_across_threads(tmp_path):
    state, target = empty_target_paths(tmp_path)
    source = target / "source.py"
    source.write_text("scanned\n")
    context = "Review authentication only."
    begin = partial(target_request(tmp_path), user_context=context)
    first = begin(thread_id="owner")["deepScan"]
    scan_id = first["scanId"]
    manifest = mark_deep_coordinator_succeeded(state, scan_id, Path(first["scanDir"]))
    invalid = write_deep_config(tmp_path / "codex-home", "[deep_scan]\nsubagents = -1\n")

    retry = begin(thread_id="next")
    assert retry["startDisposition"] == "joined"
    continued = retry["deepScan"]
    assert (continued["scanId"], continued["manifestPath"], continued["userContext"]) == (
        scan_id,
        str(manifest),
        context,
    )
    assert get_scan(state, scan_id)["scan"]["progress"]["independentReviews"] == {
        "active": 0,
        "completed": 0,
        "maximum": 40,
        "consolidating": True,
    }
    with workbench_transaction(state) as db:
        assert db.execute("SELECT deep_scan_owner_thread_id FROM scans").fetchall() == [("owner",)]
        assert db.execute("SELECT scan_id FROM deep_scan_runs").fetchall() == [(scan_id,)]
        assert db.execute("SELECT COUNT(*) FROM workspaces").fetchone() == (1,)

    source.write_text("changed\n")
    invalid.unlink()
    changed = begin(thread_id="next", confirmed_concurrent_scans=(scan_id,))
    assert changed["startDisposition"] == "created"
    assert changed["deepScan"]["scanId"] != scan_id


def test_sealed_target_result_replays_only_the_pending_request(tmp_path: Path) -> None:
    state_dir, target = tmp_path / "state", tmp_path / "target"
    target.mkdir()
    source = target / "source.py"
    source.write_text("print('source')\n")
    project = tmp_path / "selected.yaml"
    project.write_text("scan: {max_time_minutes: 30}\n")
    selected = "../selected.yaml"
    owner, context = "owner-thread", "Review authentication."

    request = target_request(tmp_path)

    def begin(thread, focus=context, selection=selected, *extra):
        return request(
            "--project-config-path", selection, "--user-context", focus, *extra, thread_id=thread
        )

    launched = begin(
        owner,
        context,
        selected,
        "--deep-scan-project-json",
        json.dumps(
            {
                "path": str(project),
                "settings": {"maxTimeHours": 0.5},
            }
        ),
    )["deepScan"]
    scan_id = launched["scanId"]
    assert complete_target_scan(state_dir, launched)["reportAvailable"]
    progress = get_scan(state_dir, scan_id, "--progress-only")["scan"]["progress"]
    assert progress["independentReviews"]["consolidating"] is False
    project.unlink()

    # A probe neither reopens the selected file nor consumes the result.
    for thread in [owner, "continuation-thread"]:
        replay = begin(thread, context, selected, "--join-only")
        assert replay["startDisposition"] == "joined"
        assert replay["deepScan"]["scanId"] == scan_id
        assert replay["deepScan"]["config"]["maxTimeHours"] == 0.5
    new_target = {"newScanTarget": str(target)}
    assert begin(owner, "Other context", selected, "--join-only") == new_target
    assert begin(owner, context, "../other.yaml", "--join-only") == new_target
    source.write_text("print('changed')\n")
    assert begin(owner, context, selected, "--join-only") == new_target
    source.write_text("print('source')\n")
    assert begin(owner, context, selected, "--join-only")["deepScan"]["scanId"] == scan_id
    scan_command(state_dir, "acknowledge-deep-scan-result", scan_id)
    assert begin(owner, context, selected, "--join-only") == new_target


@pytest.mark.parametrize("already_complete", (False, True))
def test_v53_headless_target_recovers_its_unfinished_result_after_upgrade(
    tmp_path: Path, already_complete: bool
) -> None:
    state_dir, target = tmp_path / "state", tmp_path / "target"
    target.mkdir()
    (target / "source.py").write_text("print('source')\n")
    begin = target_request(tmp_path)
    run = begin()["deepScan"]
    scan_id = run["scanId"]
    if already_complete:
        completed = complete_target_scan(state_dir, run)
        assert completed["reportAvailable"]
        [finding] = completed["findings"]
    restore_v53_schema(state_dir)
    if already_complete:
        assert begin()["startDisposition"] == "created"
        assert get_scan(state_dir, scan_id)["scan"]["findings"] == [finding]
        return

    assert begin()["deepScan"]["scanId"] == scan_id
    assert complete_target_scan(state_dir, run)["reportAvailable"]
    different = begin(
        "--project-config-path", "another.yaml", "--join-only", thread_id="replacement-thread"
    )
    assert different == {"newScanTarget": str(target)}
    replay = begin(thread_id="replacement-thread")
    assert replay["startDisposition"] == "joined"
    assert replay["deepScan"]["scanId"] == scan_id
    scan_command(state_dir, "acknowledge-deep-scan-result", scan_id)
    assert begin()["startDisposition"] == "created"


def test_sealed_target_prefers_its_own_pending_scan(tmp_path: Path) -> None:
    state, target = empty_target_paths(tmp_path)
    (target / "source.py").touch()
    begin = target_request(tmp_path)
    first = begin(thread_id="first")["deepScan"]
    second = begin(thread_id="second", confirmed_concurrent_scans=(first["scanId"],))["deepScan"]
    assert first["scanId"] != second["scanId"]
    for run in (first, second):
        complete_target_scan(state, run)
    assert begin(thread_id="first")["deepScan"]["scanId"] == first["scanId"]
    assert begin(thread_id="second")["deepScan"]["scanId"] == second["scanId"]


@pytest.mark.parametrize("sealed", (False, True))
def test_target_continuation_does_not_reuse_another_threads_app_scan(
    tmp_path: Path,
    sealed: bool,
) -> None:
    codex_home = tmp_path / "codex-home"
    state_dir, target = empty_target_paths(tmp_path)
    (target / "fixture.py").write_text("print('app scan')\n")
    scan_root = tmp_path / "scans"
    workspace_id = save_app_workspace(state_dir, target, "app-thread")
    started = start_delivered_scan(
        state_dir,
        workspace_id,
        "--scan-root",
        str(scan_root),
        environment=deep_environment(codex_home),
    )
    app_scan_id = str(started["scanId"])
    begun = begin_deep_scan(
        state_dir, "app-thread", "--scan-id", app_scan_id, environment=deep_environment(codex_home)
    )
    scan_dir = Path(str(begun["deepScan"]["scanDir"]))
    mark_deep_coordinator_succeeded(state_dir, app_scan_id, scan_dir)
    if sealed:
        # A tokenless desktop run remains ineligible through the upgrade and automatic sealing.
        restore_v53_schema(state_dir)
        write_deep_contract(scan_dir, app_scan_id, target, relative_path="fixture.py")
        scan_command(state_dir, "complete-scan", app_scan_id)
    else:
        with workbench_transaction(state_dir) as connection:
            connection.execute(
                """
                UPDATE scans
                SET handoff_status = 'delivered', handoff_claim_token = ?
                WHERE id = ?
                """,
                (str(uuid.uuid4()), app_scan_id),
            )

    headless = begin_target_scan(
        state_dir,
        codex_home,
        target,
        scan_root,
        thread_id="headless-thread",
        confirmed_concurrent_scans=() if sealed else (app_scan_id,),
    )
    assert headless["startDisposition"] == "created"
    assert headless["deepScan"]["scanId"] != app_scan_id


def test_idle_preflight_stops_requiring_consent_and_can_still_be_rejoined(tmp_path: Path) -> None:
    first = start_target_scan(tmp_path)
    generation = first.claim()["deepScan"]["coordinatorGeneration"]
    target = tmp_path / "second"
    target.mkdir()
    launch = partial(
        begin_target_scan,
        first.state_dir,
        first.codex_home,
        target,
        tmp_path / "scans",
        thread_id="second",
    )

    def assert_warns_about_first():
        pending = launch()
        assert pending["confirmationRequired"]
        assert [scan["scanId"] for scan in pending["otherRunningDeepScans"]] == [first.id]

    with workbench_transaction(first.state_dir) as db:
        old = "2000-01-01T00:00:00Z"
        db.execute(
            "UPDATE scans SET started_at = ?, updated_at = ? WHERE id = ?", (old, old, first.id)
        )
    first.expire(seconds=95 * 3600)
    assert_warns_about_first()

    first.expire(seconds=97 * 3600)
    heartbeat = (
        first.directory / f"artifacts/deep_discovery/coordinator-heartbeat-{generation}.json"
    )
    heartbeat.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat()
    heartbeat.write_text(json.dumps({"coordinatorGeneration": generation, "updatedAt": now}))
    assert_warns_about_first()

    heartbeat.unlink()
    if hasattr(os, "mkfifo"):
        # A damaged heartbeat must not block another scan waiting for a writer.
        os.mkfifo(heartbeat)
    result = launch()
    assert not result.get("confirmationRequired")
    assert result["startDisposition"] == "created"
    assert result["deepScan"]["targetPath"] == str(target.resolve())
    rejoined = target_request(tmp_path)()
    assert rejoined["startDisposition"] == "joined"
    assert rejoined["deepScan"]["scanId"] == first.id


def test_competing_native_launches_require_consent_for_the_current_scans(tmp_path: Path) -> None:
    state = tmp_path / "state"
    root = tmp_path / "scans"
    targets = [tmp_path / name for name in ("first", "second", "third")]
    for target in targets:
        target.mkdir()

    def launch(target: Path, *confirmed: str):
        return begin_target_scan(
            state,
            tmp_path / "home",
            target,
            root,
            thread_id=target.name,
            confirmed_concurrent_scans=confirmed,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(launch, targets[:2]))
    (created,) = (result for result in results if "deepScan" in result)
    (pending,) = (result for result in results if result.get("confirmationRequired"))
    first = created["deepScan"]["scanId"]
    assert [scan["scanId"] for scan in pending["otherRunningDeepScans"]] == [first]
    waiting = targets[results.index(pending)]
    assert not (root / waiting.name).exists()
    with workbench_transaction(state) as connection:
        assert connection.execute("SELECT COUNT(*) FROM scans").fetchone() == (1,)
        assert connection.execute("SELECT COUNT(*) FROM workspaces").fetchone() == (1,)

    workspace_id = str(uuid.uuid4())
    create_workspace(state, workspace_id, "--thread-id", "app-thread")
    save_workspace(state, workspace_id, str(targets[2]), ".", "deep")

    def launch_app(*confirmed: str, version: str | None = None):
        return start_scan_command(
            state,
            workspace_id,
            "--scan-root",
            str(root),
            *(("--workspace-version", version) if version else ()),
            *(arg for scan_id in confirmed for arg in ("--confirmed-concurrent-scan-id", scan_id)),
        )

    pending = launch_app()
    assert [scan["scanId"] for scan in pending["otherRunningDeepScans"]] == [first]
    assert not (root / targets[2].name).exists()
    second = launch(waiting, first)["deepScan"]["scanId"]
    assert launch(waiting)["startDisposition"] == "joined"
    stale = launch_app(first, version=pending["workspaceVersion"])
    assert stale["confirmationRequired"]
    assert {scan["scanId"] for scan in stale["otherRunningDeepScans"]} == {first, second}
    app_scan_id = launch_app(first, second, version=stale["workspaceVersion"])["results"]["scanId"]
    assert launch_app()["results"]["scanId"] == app_scan_id
    retry = launch_app(first, second, version=stale["workspaceVersion"])
    assert retry["results"]["scanId"] == app_scan_id


def test_app_workspaces_cannot_start_duplicate_owned_target_scans(tmp_path):
    state, target = empty_target_paths(tmp_path)
    first, second = [save_app_workspace(state, target, "owner") for _ in range(2)]
    launch = partial(start_scan_command, state)
    destination = ("--scan-root", str(tmp_path / "scans"))
    scan_id = launch(first, *destination)["results"]["scanId"]
    reject("already has an active Deep Scan", launch, second, *destination)
    cancel_scan(state, scan_id, "owner")
    assert launch(second, *destination)["results"]["scanId"] != scan_id


@pytest.mark.parametrize("handoff_action", ("release", "takeover"))
def test_stale_deep_continuation_cannot_begin_after_handoff_transfer(tmp_path, handoff_action):
    deep = start_app_scan(tmp_path)
    old, new = ("--claim-token", str(uuid.uuid4())), ("--claim-token", str(uuid.uuid4()))
    deep.command("claim-handoff-delivery", *old)
    deep.command("attach-scan-continuation-thread", *old, "--thread-id", "previous")
    with deep.db() as db:
        db.execute(
            "UPDATE scans SET handoff_claimed_at = '2000-01-01T00:00:00Z', deep_scan_owner_thread_id = 'previous'"
        )
    if handoff_action == "release":
        deep.command("release-handoff-delivery", *old)
        deep.command("claim-handoff-delivery", *new)
    else:
        deep.command("claim-handoff-delivery", *new, "--take-over-stale")
    begin = partial(resume_deep_scan, deep.state_dir, deep.id)
    reject("owning Codex thread", begin, "previous", *old)
    reject("owned by another continuation", begin, "workspace-thread", *old)
    reject("owned by another continuation", begin, "workspace-thread")
    with deep.db() as db:
        assert db.execute("SELECT deep_scan_owner_thread_id FROM scans").fetchone() == (None,)
        assert not db.execute("SELECT 1 FROM deep_scan_runs").fetchone()
    deep.command("attach-scan-continuation-thread", *new, "--thread-id", "successor")
    reject("owning Codex thread", begin, "workspace-thread")
    assert begin("successor", *new)["startDisposition"] == "created"
    setup = new_worker(deep.directory, "setup-worker")
    update = partial(deep.upsert_worker, setup, kind="setup", attempt=None)
    update()
    assert update(status="succeeded")["deepScan"]["workers"][0]["status"] == "succeeded"


def test_pending_app_workspace_does_not_block_target_bootstrap(tmp_path: Path) -> None:
    state, target = empty_target_paths(tmp_path)
    draft = str(uuid.uuid4())
    create_workspace(
        state, draft, "--thread-id", "owner", "--target-path", str(target), "--mode", "deep"
    )
    begin = target_request(tmp_path)
    started = begin(thread_id="owner")
    assert started["startDisposition"] == "created"
    assert started["deepScan"]["status"] == "running"
    with workbench_transaction(state) as db:
        [owner] = db.execute("SELECT workspace_id FROM scans").fetchone()
        assert owner != draft
        assert {row[0] for row in db.execute("SELECT id FROM workspaces")} == {owner, draft}


def test_singleton_iteration_finishes_only_at_cap(tmp_path):
    deep = start_target_scan(tmp_path, config="[deep_scan]\nworkers = 1\nmax_discovery_runs = 1\n")
    manifest = deep.manifest()
    worker = deep.dispatch_discovery_worker("singleton")
    reject("without canonical discovery artifacts", deep.finish, "capped", manifest)
    committed = deep.record_iteration([worker.id], no_new_streak=0)["deepScan"]
    assert committed["status"] == "running"
    assert committed["workers"][0]["mergeState"] == "merged"
    reject("before reaching its no-new-findings threshold", deep.finish, "saturated", manifest)
    capped = deep.finish("capped", manifest)["deepScan"]
    assert (capped["status"], capped["terminalReason"], capped["manifestPath"]) == (
        "succeeded",
        "capped",
        str(manifest),
    )


@pytest.mark.parametrize("limit", [None, 2.5])
def test_discovery_deadline_caps_after_one_completed_scan(tmp_path, limit):
    config = "[deep_scan]\nworkers = 1\nmax_discovery_runs = 3\n"
    if limit is not None:
        config += f"max_time_hours = {limit}\n"
    deep = start_target_scan(tmp_path, config=config)
    worker = deep.dispatch_discovery_worker("deadline-discovery")
    manifest = deep.manifest()
    duration = timedelta(hours=limit or 96)
    deep.age(duration - timedelta(minutes=1))
    reject("before reaching its configured maximum", deep.finish, "capped", manifest)
    deep.age(duration)
    reject("without canonical discovery artifacts", deep.finish, "capped", manifest)
    deep.record_iteration([worker.id], no_new_streak=0)
    ledger = deep.directory / "artifacts/02_discovery/candidate_ledger.jsonl"
    existing = b'{"title": "Finding recorded before the deadline"}\n'
    ledger.write_bytes(existing)
    capped = deep.finish("capped", manifest)["deepScan"]
    assert (capped["status"], capped["terminalReason"]) == ("succeeded", "capped")
    assert ledger.read_bytes() == existing


@pytest.mark.parametrize(("hours", "cancel"), [(0.5, True), (1e-12, False)])
def test_discovery_deadline_caps_without_a_completed_discovery(tmp_path, hours, cancel):
    target = tmp_path / "target"
    target.mkdir()
    (target / "source.py").write_text("print('fixture')\n")
    deep = start_target_scan(tmp_path, config=f"[deep_scan]\nmax_time_hours = {hours}\n")
    canonical = write_canonical_artifacts(deep.directory)
    canonical["inScopeFilesPath"].write_text("source.py\n")
    ledger = canonical["candidateLedgerPath"]
    manifest = deep.manifest()
    if cancel:
        discovery = deep.dispatch_discovery_worker("canceled", succeed=False)
        deep.upsert_worker(discovery, status="canceled")
        reject("before reaching its configured maximum", deep.finish, "capped", manifest)
        deep.age(timedelta(hours=hours))
    pending = '{"candidate_id":"unvalidated"}\n' if cancel else "\n"
    ledger.write_text(pending)
    reject("without a saved iteration", deep.finish, "capped", manifest)
    assert ledger.read_text() == pending
    running = deep.read()
    assert (running["status"], running["canonicalArtifacts"]) == ("running", None)
    ledger.write_text("")
    capped = deep.finish("capped", manifest)["deepScan"]
    assert (capped["status"], capped["terminalReason"], capped["completionSequence"]) == (
        "succeeded",
        "capped",
        0,
    )
    assert capped["manifestPath"] == str(manifest)
    assert (
        deep.read()["canonicalArtifacts"]
        == capped["canonicalArtifacts"]
        == {k: str(v) for k, v in canonical.items()}
    )
    assert canonical["inScopeFilesPath"].read_text() == "source.py\n"
    assert ledger.read_bytes() == b""
    assert [w["status"] for w in capped["workers"]] == (["canceled"] if cancel else [])


def prepare_failure_capped_deep_scan(tmp_path: Path, cap: int = 2) -> DeepScan:
    deep = start_target_scan(
        tmp_path,
        config=f"[deep_scan]\nworkers = 1\nstop_after_no_new = 1\nmax_discovery_runs = {cap}\n",
    )
    worker = deep.dispatch_discovery_worker("accepted")
    deep.record_iteration([worker.id], no_new_streak=1)
    write_completed_contract(
        deep.directory, deep.id, tmp_path / "target", coverage_mode="deep_repository"
    )
    coverage_path = deep.directory / "coverage.json"
    coverage = json.loads(coverage_path.read_text())
    coverage["deferred"].append(
        {"reason": "Deep Scan stopped before completion: reducer retries were exhausted"}
    )
    coverage_path.write_text(json.dumps(coverage))
    return deep


@pytest.mark.parametrize("kind", ("setup", "discovery", "dedup"))
def test_coordinator_and_parent_reject_capped_scan_with_failed_worker(tmp_path, kind):
    deep = prepare_failure_capped_deep_scan(tmp_path, cap=1 if kind == "setup" else 2)
    worker = new_worker(deep.directory, "failed")
    if kind == "dedup":
        discovery = deep.dispatch_discovery_worker("buffered")
        deep.seed_legacy_reducer(worker, [discovery.id])
    deep.upsert_worker(worker, kind=kind)
    deep.upsert_worker(worker, kind=kind, status="failed", error="Worker retries exhausted.")
    artifacts = deep.contract()
    manifest = deep.directory / "scan-manifest.json"
    reject("cannot finish after a worker has failed", deep.finish, "capped", manifest)
    assert deep.read()["status"] == "running"
    assert deep.contract() == artifacts
    deep.seed_success("capped", manifest)
    reject("cannot finish after a worker has failed", deep.command, "complete-scan")
    assert deep.read()["status"] == "succeeded"
    assert deep.contract() == artifacts
    stopped = deep.command("fail-scan", "--message", "Worker retries exhausted.")["scan"]
    assert stopped["progress"]["status"] == "failed"
    assert stopped["findingCount"] == 1
    assert json.loads(manifest.read_text())["scan"]["status"] == "failed"


def test_only_legacy_terminal_replay_can_omit_buffered_discovery(tmp_path):
    deep = prepare_failure_capped_deep_scan(tmp_path)
    worker = deep.dispatch_discovery_worker("omitted")
    manifest = deep.directory / "scan-manifest.json"
    finish = partial(deep.finish, "capped", manifest)
    omission = ("--omitted-worker-id", worker.id)
    artifacts = deep.contract()
    reject("while discovery output remains buffered", finish)
    reject("cannot declare omitted buffered workers", finish, *omission)
    deep.seed_success("capped", manifest)
    assert finish(*omission)["deepScan"]["status"] == "succeeded"
    reject("terminal state is immutable", finish)
    reject("while discovery output remains buffered", deep.command, "complete-scan")
    assert deep.contract() == artifacts


def test_late_worker_rejection_supersedes_stopped_checkpoint_finding(tmp_path: Path) -> None:
    deep = start_target_scan(tmp_path)
    documents = write_completed_contract(
        deep.directory, deep.id, tmp_path / "target", coverage_mode="deep_repository"
    )
    findings_path = deep.directory / "findings.json"
    provisional = documents["findings"]["findings"].pop()
    provisional["extensions"] = {"candidateId": "candidate-late-rejection"}
    findings_path.write_text(json.dumps(documents["findings"]))
    documents["coverage"]["surfaces"] = []
    (deep.directory / "coverage.json").write_text(json.dumps(documents["coverage"]))

    discovery = deep.dispatch_discovery_worker("late-rejection", succeed=False)
    write_checkpoint(
        discovery.artifacts / "checkpoints", saved_draft(deep.id, findings=[provisional])
    )
    stopped = deep.command("fail-scan", "--message", "Stopped after the provisional checkpoint.")[
        "scan"
    ]
    assert stopped["findingCount"] == 1

    discovery.result.write_text(
        json.dumps(
            saved_draft(
                deep.id,
                surfaces=[
                    {
                        "candidateId": "candidate-late-rejection",
                        "label": "Late worker disposition",
                        "disposition": "rejected",
                        "receiptRefs": [],
                    }
                ],
                complete=True,
            )
        )
    )

    recovery_needed = deep.command("get-scan")["scan"]
    assert recovery_needed["resultsRecoveryNeeded"] is True
    recovered = deep.command("recover-scan-results")["scan"]
    final_findings = json.loads(findings_path.read_text())["findings"]
    final_coverage = read_review_state(deep.state_dir, deep.directory)
    assert recovered["findingCount"] == len(final_findings) == 0
    assert any(
        item.get("candidateId") == "candidate-late-rejection"
        and item.get("disposition") == "rejected"
        for item in final_coverage["surfaces"]
    )


def test_finish_cannot_discard_canceled_reducer_inputs(tmp_path):
    deep = prepare_failure_capped_deep_scan(tmp_path)
    manifest = deep.directory / "scan-manifest.json"
    reject("before reaching its configured maximum", deep.finish, "capped", manifest)
    worker = deep.dispatch_discovery_worker("claimed-before-failure")
    reducer = new_worker(deep.directory, "canceled-reducer")
    deep.seed_legacy_reducer(reducer, [worker.id])
    deep.upsert_worker(reducer, kind="dedup")
    finish = partial(deep.finish, "capped", manifest, "--omitted-worker-id", worker.id)
    reject("while workers are active", finish)
    deep.upsert_worker(reducer, kind="dedup", status="canceled")
    reject("while discovery output is merging", finish)
    reject("while discovery output is merging", deep.finish, "saturated", manifest)
    run = deep.read()
    assert run["status"] == "running"
    saved = next(w for w in run["workers"] if w["id"] == worker.id)
    assert saved["mergeState"] == "merging"
    deep.seed_success("capped", manifest)
    reject("while discovery output is merging", deep.command, "complete-scan")


def test_worker_updates_preserve_identity_and_only_accept_exact_terminal_replays(tmp_path):
    deep = start_target_scan(tmp_path)
    worker = new_worker(deep.directory, "worker")
    update = partial(deep.upsert_worker, worker)
    started_at = update()["deepScan"]["workers"][0]["startedAt"]
    for thread in (None, "worker-thread", "worker-thread"):
        run = update(thread_id=thread)["deepScan"]
        assert run["dispatchedCount"] == 1
        (saved,) = run["workers"]
        assert (saved["id"], saved["startedAt"], saved["attempt"], saved["sdkThreadId"]) == (
            worker.id,
            started_at,
            1,
            thread,
        )
    finish = partial(update, status="succeeded", thread_id="worker-thread")
    worker.result.write_text("{}")
    accepted = finish(result_path=worker.result)["deepScan"]["workers"]
    assert finish(result_path=worker.result)["deepScan"]["workers"] == accepted
    replacement = worker.artifacts / "replacement-result.json"
    replacement.write_text("{}")
    reject("terminal state is immutable", finish, result_path=replacement)
    reject("terminal state is immutable", finish, result_path=worker.result, attempt=2)
    assert deep.read()["workers"] == accepted


def test_legacy_success_does_not_advertise_stale_compact_artifacts(tmp_path):
    deep = start_target_scan(tmp_path)
    legacy_dir = deep.directory / "artifacts/legacy-discovery"
    legacy_dir.mkdir(parents=True)
    legacy_files = {
        "canonical_inventory_path": legacy_dir / "canonical_inventory.md",
        "canonical_finding_report_path": legacy_dir / "finding_discovery_report.md",
        "canonical_candidates_path": legacy_dir / "canonical_candidates.jsonl",
        "dedupe_report_path": legacy_dir / "dedupe_report.md",
        "seed_research_path": legacy_dir / "seed_research.md",
        "work_ledger_path": legacy_dir / "work_ledger.jsonl",
        "raw_candidates_path": legacy_dir / "raw_candidates.jsonl",
        "coverage_ledger_path": legacy_dir / "coverage_ledger.md",
        "findings_dir": legacy_dir / "findings",
    }
    for name, path in legacy_files.items():
        if name == "findings_dir":
            path.mkdir()
        else:
            path.write_text("")
    manifest = legacy_dir / "coordinator-manifest.json"
    manifest.write_text('{"status":"succeeded"}\n')
    legacy_updates = ", ".join(f"{name} = ?" for name in legacy_files)
    with deep.db() as connection:
        connection.execute(
            f"""
            UPDATE deep_scan_runs
            SET {legacy_updates}, status = 'succeeded', phase = 'terminal',
                terminal_reason = 'saturated', manifest_path = ?, completed_at = updated_at
            WHERE scan_id = ?
            """,
            (*map(str, legacy_files.values()), str(manifest), deep.id),
        )

    persisted = deep.read()
    assert persisted["status"] == "succeeded"
    assert persisted["manifestPath"] == str(manifest)
    assert persisted["canonicalArtifacts"] is None
    assert all(path.exists() for path in legacy_files.values())
    assert not (deep.directory / "artifacts/02_discovery").exists()
    stale = write_canonical_artifacts(deep.directory)
    stale["candidateLedgerPath"].write_text("stale work\n")
    assert deep.read()["canonicalArtifacts"] is None
    assert stale["candidateLedgerPath"].read_text() == "stale work\n"


def test_legacy_finish_records_missing_manifest_and_locks_terminal_state(tmp_path):
    deep = start_target_scan(tmp_path)
    deep.seed_success("saturated")
    manifest = deep.manifest()
    finish = partial(deep.finish, "saturated")
    saved = finish(manifest)["deepScan"]
    assert saved["manifestPath"] == str(manifest)
    assert saved["status"] == "succeeded"
    assert finish(manifest)["deepScan"] == saved
    replacement = deep.directory / "replacement.json"
    replacement.write_text("{}")
    reject("terminal state is immutable", finish, replacement)
    for status in ("failed", "interrupted"):
        reject(
            "Only a running Deep Scan",
            deep.command,
            "fail-deep-scan",
            "--deep-status",
            status,
            "--message",
            "Late failure.",
        )
    assert deep.read() == saved

    write_deep_contract(deep.directory, deep.id, tmp_path / "target", relative_path="source.py")
    assert deep.command("complete-scan")["scan"]["progress"]["status"] == "complete"
    reject(
        "Only a running scan can be canceled",
        deep.command,
        "cancel-scan",
        "--thread-id",
        "thread-deep-scan",
    )
    persisted = deep.read()
    assert (persisted["status"], persisted["manifestPath"]) == ("succeeded", str(manifest))
    assert persisted["cancelRequested"] is False


def test_cancel_scan_cancels_coordinator_and_active_workers(tmp_path: Path) -> None:
    deep = start_target_scan(tmp_path)
    discovery = new_worker(deep.directory, "worker")
    deep.upsert_worker(discovery)

    cancel_scan(
        deep.state_dir, deep.id, "thread-deep-scan", environment=deep_environment(deep.codex_home)
    )
    canceled = deep.read()
    assert canceled["status"] == "canceled"
    assert canceled["phase"] == "terminal"
    assert canceled["cancelRequested"] is True
    assert canceled["workers"][0]["status"] == "canceled"


def test_failure_manifest_is_confined_persisted_and_exactly_replayable(tmp_path):
    deep = start_target_scan(tmp_path)
    deep.dispatch_discovery_worker("active", succeed=False)
    manifest = deep.manifest()
    message = "Coordinator failed."

    def fail(path=manifest, reason=message, status="failed", check=True):
        return deep.command(
            "fail-deep-scan",
            "--message",
            reason,
            "--deep-status",
            status,
            "--manifest-path",
            str(path),
            check=check,
        )

    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    reject("inside the scan directory", fail, outside)
    failed = fail()["deepScan"]
    assert (failed["status"], failed["manifestPath"]) == ("failed", str(manifest))
    assert failed["workers"][0]["status"] == "canceled"
    parent = deep.command("get-scan")["scan"]
    assert (parent["progress"]["status"], parent["failureMessage"]) == ("failed", message)
    assert fail()["deepScan"] == failed
    replacement = deep.directory / "other.json"
    replacement.write_text("{}")
    reject("terminal failure state is immutable", fail, path=replacement)
    reject("terminal failure state is immutable", fail, reason="Different failure.")
    reject("terminal failure state is immutable", fail, status="interrupted")
    with deep.db() as db:
        db.execute("UPDATE scans SET failure_message = 'Diverged parent failure.'")
    reject("parent failure must exactly match", fail)


@pytest.mark.parametrize("with_manifest", [False, True])
def test_cancel_scan_overrides_succeeded_deep_run_during_parent_tail(
    tmp_path: Path, with_manifest: bool
) -> None:
    deep = start_target_scan(tmp_path)
    manifest = deep.directory / "coordinator-manifest.json"
    if with_manifest:
        manifest.write_text("{}\n")
    deep.seed_success("saturated", manifest if with_manifest else None)
    deep.command("cancel-scan", "--thread-id", "thread-deep-scan")
    canceled = deep.read()
    assert canceled["status"] == "canceled"
    assert canceled["cancelRequested"] is True
    assert canceled["manifestPath"] == (str(manifest) if with_manifest else None)
    scan = deep.command("get-scan")["scan"]
    assert scan["progress"]["status"] == "canceled"
    assert scan["progress"]["independentReviews"]["consolidating"] is False


@pytest.mark.parametrize("deep_status", ["failed", "interrupted"])
def test_saturated_run_without_manifest_can_be_marked_failed_or_interrupted(
    tmp_path: Path, deep_status: str
) -> None:
    deep = start_target_scan(tmp_path)
    deep.seed_success("saturated")
    message = f"The coordinator {deep_status} before its manifest was persisted."
    terminal = deep.command("fail-deep-scan", "--deep-status", deep_status, "--message", message)[
        "deepScan"
    ]
    assert terminal["status"] == deep_status
    assert terminal["error"] == message
    scan = deep.command("get-scan")["scan"]
    assert scan["progress"]["status"] == "failed"
    assert scan["progress"]["independentReviews"]["consolidating"] is False
    assert scan["failureMessage"] == terminal["error"]
    assert scan["logCompletedAt"] == terminal["completedAt"]


@pytest.mark.cross_platform
def test_repeated_usage_limit_refunds_only_unfinished_attempts(tmp_path):
    deep = start_target_scan(tmp_path)
    generation = deep.claim()["deepScan"]["coordinatorGeneration"]
    deep.dispatch_discovery_worker("accepted", coordinator_generation=generation)
    for name in ("first", "second"):
        deep.dispatch_discovery_worker(name, succeed=False, coordinator_generation=generation)
        paused = deep.pause_for_quota(generation=generation)
        assert deep.pause_for_quota(generation=generation) == paused
        assert deep.resume(generation=generation - 1)["deepScan"] == paused
        assert paused["resumeAvailable"]
        reject("Only a running Deep Scan", deep.claim, "--coordinator-generation", str(generation))
        assert deep.command("complete-scan", "--thread-id", "thread-deep-scan", check=False)[
            "returncode"
        ]
        resumed = deep.resume()["deepScan"]
        generation += 1
        assert resumed["coordinatorGeneration"] == generation
        assert resumed["dispatchedCount"] == resumed["completionSequence"] == 1
        assert resumed["quotaResumed"]
    assert not deep.command("get-scan")["scan"].get("warnings")
    assert deep.read()["quotaResumed"]


@pytest.mark.cross_platform
def test_quota_resume_requires_consent_only_for_running_scans(tmp_path):
    first = start_target_scan(tmp_path)
    paused = first.pause_for_quota()
    second = target_request(tmp_path)(thread_id="second")["deepScan"]["scanId"]

    pending = first.resume()
    assert pending["confirmationRequired"]
    assert [scan["scanId"] for scan in pending["otherRunningDeepScans"]] == [second]
    assert first.read() == paused
    resumed = first.resume("--confirmed-concurrent-scan-id", second)
    assert resumed["deepScan"]["status"] == "running"
    assert resumed["coordinatorDisposition"] == "adopted"


@pytest.mark.cross_platform
def test_paused_deep_scan_rejects_drafts_until_resumed(tmp_path):
    deep = start_target_scan(tmp_path)
    generation = deep.claim()["deepScan"]["coordinatorGeneration"]
    paused = deep.pause_for_quota(generation=generation)
    draft = make_draft_contract(
        deep.directory, tmp_path / "target", coverage_mode="deep_repository"
    )
    staged = deep.directory / "drafts" / f"{uuid.uuid4()}.json"
    staged.parent.mkdir(exist_ok=True)
    for complete in (False, True):
        draft["manifest"]["scan"]["complete"] = complete
        staged.write_text(json.dumps(draft))
        reject(
            "Resume the paused Deep Scan",
            deep.command,
            "write-scan-draft",
            "--draft-path",
            str(staged),
        )
    assert deep.read() == paused
    for name in ("checkpoint-head.json", "scan-manifest.json", "findings.json"):
        assert not (deep.directory / name).exists()


@pytest.mark.cross_platform
@pytest.mark.parametrize("rules", [("--cone",), ("--no-cone", "/README.md")])
def test_quota_resume_preserves_sparse_checkout_and_index(tmp_path, rules):
    target = tmp_path / "target"
    initialize_git_repository(target)
    omitted = target / "nested" / "other file.py"
    omitted.parent.mkdir()
    omitted.write_text("print('omitted')\n")
    git_in(target, "add", ".")
    git_in(target, "commit", "-qm", "Add nested source")
    git_in(target, "sparse-checkout", "set", *rules)
    assert not omitted.exists()
    tracked = partial(subprocess.check_output, ["git", "ls-files", "-v", "-z"], cwd=target)
    before = tracked()
    deep = start_target_scan(tmp_path)
    assert deep.pause_for_quota()["resumeAvailable"]
    assert deep.resume()["coordinatorDisposition"] == "adopted"
    assert not omitted.exists() and tracked() == before


@pytest.mark.cross_platform
@pytest.mark.parametrize("versioned", [False, True])
def test_changed_target_blocks_quota_resume_and_still_allows_cancel(tmp_path, versioned):
    target = tmp_path / "target"
    if versioned:
        initialize_git_repository(target)
        (target / "flag.txt").write_text("old")
        git_in(target, "add", "flag.txt")
        git_in(target, "commit", "-qm", "Add fixture")
        git_in(target, "update-index", "--assume-unchanged", "flag.txt")
        (target / ".git/info/attributes").write_text("README.md filter=fixture\n")
        git_in(target, "config", "filter.fixture.clean", "git show HEAD:README.md")
    deep = start_target_scan(tmp_path)
    paused = deep.pause_for_quota()
    (target / "README.md").write_text("changed while paused\n")
    reject("changed", deep.resume)
    if versioned:
        git_in(target, "diff", "--exit-code")  # The clean filter hides the edit.
        git_in(target, "restore", "README.md")
        git_in(
            target, "config", "filter.fixture.clean", "echo new >flag.txt; git show HEAD:README.md"
        )
        os.utime(target / "README.md", (90, 91))
        reject("contents changed", deep.resume)
        assert (target / "flag.txt").read_text().strip() == "new"
        with deep.db() as db:
            db.execute("UPDATE scans SET source_scopes_json = '{}' WHERE id = ?", (deep.id,))
        reject("Cancel the paused scan", deep.resume)
    assert deep.read() == paused
    deep.command("cancel-scan", "--thread-id", "thread-deep-scan")
    assert deep.read()["status"] == "canceled"


@pytest.mark.cross_platform
@pytest.mark.parametrize("flag", ["assume-unchanged", "skip-worktree"])
def test_quota_resume_compares_hidden_files_with_the_scanned_contents(tmp_path, flag):
    target = tmp_path / "target"
    initialize_git_repository(target)
    source = target / "README.md"
    indexed = source.read_bytes()
    git_in(target, "update-index", f"--{flag}", source.name)
    source.write_bytes(b"scanned")
    deep = start_target_scan(tmp_path)
    generation = deep.claim()["deepScan"]["coordinatorGeneration"]
    deep.dispatch_discovery_worker("accepted", coordinator_generation=generation)
    paused = deep.pause_for_quota(generation=generation)
    source.write_bytes(indexed)
    reject("contents changed", deep.resume)
    git_in(target, "update-index", f"--no-{flag}", source.name)
    reject("contents changed", deep.resume)
    assert deep.read() == paused
    git_in(target, "update-index", f"--{flag}", source.name)
    source.write_bytes(b"scanned")
    assert deep.resume()["deepScan"]["completionSequence"] == 1


@pytest.mark.cross_platform
def test_quota_resume_compares_submodule_contents(tmp_path):
    target = tmp_path / "target"
    initialize_git_repository(target)
    child = target / "child"
    revision = initialize_git_repository(child)
    git_in(target, "update-index", "--add", "--cacheinfo", f"160000,{revision},child")
    git_in(target, "commit", "-qm", "Pin child")
    git_in(child, "update-index", "--assume-unchanged", "README.md")
    deep = start_target_scan(tmp_path)
    paused = deep.pause_for_quota()
    (child / "README.md").write_text("changed")
    reject("contents changed", deep.resume)
    child.rename(tmp_path / "saved")
    child.mkdir()
    reject("contents changed", deep.resume)
    git_in(target, "update-index", "--force-remove", "child")
    reject("contents changed", deep.resume)
    assert deep.read() == paused
    git_in(target, "reset", "HEAD", "child")
    child.rmdir()
    (tmp_path / "saved").rename(child)
    git_in(child, "restore", "README.md")
    assert deep.resume()["coordinatorDisposition"] == "adopted"


@pytest.mark.parametrize("during_wait", ["new_pause", "edit"])
def test_quota_resume_rechecks_after_waiting_for_completion_lock(
    tmp_path, monkeypatch, workbench_api, during_wait
):
    deep = start_target_scan(tmp_path)
    paused = deep.pause_for_quota("first interruption")
    module = load_script("deep_scan_workbench")
    context = workbench_api["_WORKBENCH_DB_CONTEXT"]
    module.configure(context)
    lock = context.scan_completion_lock

    def wait_for_lock(scan_id):
        if during_wait == "new_pause":
            run = deep.resume()["deepScan"]
            deep.pause_for_quota("second interruption", run["coordinatorGeneration"])
        else:
            (tmp_path / "target" / "changed.py").write_text("changed\n")
        return lock(scan_id)

    monkeypatch.setattr(context, "scan_completion_lock", wait_for_lock)
    with closing(deep.db()) as db:
        db.row_factory = sqlite3.Row
        thread = "thread-deep-scan"
        args = argparse.Namespace(
            scan_id=deep.id,
            thread_id=thread,
            claim_token=None,
            join_only=False,
            confirmed_concurrent_scan_id=[],
            coordinator_generation=paused["coordinatorGeneration"],
        )
        if during_wait == "edit":
            with pytest.raises(SystemExit, match="checkout revision or contents changed"):
                module.begin_deep_scan_for_scan(db, deep.id, thread, args)
            assert deep.read() == paused
            return
        result = module.begin_deep_scan_for_scan(db, deep.id, thread, args)
    assert result["startDisposition"] == "joined"
    assert result["deepScan"]["status"] == "interrupted"
    assert result["deepScan"]["error"] == "second interruption"


@pytest.mark.cross_platform
def test_quota_pause_is_visible_in_scan_progress_and_history(tmp_path: Path) -> None:
    deep = start_target_scan(tmp_path)

    def check(paused):
        scan = deep.command("get-scan")["scan"]
        (summary,) = run_workbench(deep.state_dir, "list-scans")["scans"]
        assert scan["scanId"] == summary["scanId"] == deep.id
        assert deep.command("get-scan", "--progress-only")["scan"]["progress"] == scan["progress"]
        for progress in (scan["progress"], summary["progress"]):
            assert progress["status"] == "running"
            assert progress.get("resumeAvailable", False) is paused
            assert progress.get("pauseReason") == ("usage_limit" if paused else None)

    check(False)
    deep.pause_for_quota()
    check(True)
    deep.resume()
    check(False)
