"""Check which saved scans a checkout may discover, compare, and use as rerun parents."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import sqlite3
import sys
import uuid
from argparse import Namespace
from contextlib import closing, contextmanager
from functools import partial
from pathlib import Path

import pytest
from test_workbench_native_index_queries import query_args
from test_workbench_scan_history import change_repository_metadata, simulate_legacy_macos
from test_workbench_scan_history_queries import add_occurrence, link
from workbench_test_support import (
    add_detached_worktree,
    call_workbench,
    git_in,
    initialize_git_repository,
    mark_deep_coordinator_succeeded,
    repository_recipe,
)

FOREIGN = "refusing to reuse its target"
ORIGIN = "https://user:SYNTHETIC_PASSWORD@example.test/acme/project.git"


@pytest.fixture
def repository(tmp_path):
    target = tmp_path.resolve() / "repository"
    initialize_git_repository(target)
    git_in(target, "remote", "add", "origin", ORIGIN)
    return target


@pytest.fixture
def linked(repository):
    target = repository.with_name("linked")
    add_detached_worktree(repository, target)
    return target


@pytest.fixture
def clone(repository):
    target = repository.with_name("clone")
    git_in(repository, "clone", "-q", ".", str(target))
    git_in(target, "remote", "set-url", "origin", ORIGIN)
    return target


@pytest.fixture
def register(tmp_path, workbench_api, workbench_db):
    def record(target, parent=None):
        output = tmp_path.resolve() / str(uuid.uuid4())
        output.mkdir(mode=0o700)
        args = Namespace(
            repository=str(target),
            scan_dir=str(output),
            parent_scan_id=parent,
            recipe_json=json.dumps(repository_recipe(target)),
            recipe_json_stdin=False,
            registration_json_stdin=False,
            archive_existing=False,
            archived_scan_dir=None,
        )
        scan = workbench_api["register_cli_scan"](workbench_db, args)
        with workbench_db:
            workbench_db.execute("UPDATE scans SET status='complete' WHERE id=?", (scan["scanId"],))
        return scan["scanId"]

    return record


def row(db, scan):
    return db.execute("SELECT * FROM scans WHERE id=?", (scan,)).fetchone()


def listed(db, target):
    import workbench_scan_history as history

    args = query_args(repository=str(target))
    return sorted(s["scanId"] for s in history.list_scans(db, args)["scans"])


def matching(db, target):
    import workbench_scan_history as history

    return history.list_unmatched_scan_pairs(
        db,
        Namespace(repository=str(target), force=False),
        backfill_finding_details=lambda *_: None,
        read_coverage=lambda _: {},
    )


def component(target, name="Service"):
    scope = target / name
    scope.mkdir()
    (scope / "app.py").write_text("print(1)")
    return scope


@pytest.mark.cross_platform
def test_automatic_history_and_lineage_follow_scoped_generation_through_worktree_removal(
    workbench_db, register, repository, linked, clone
):
    import workbench_scan_history as history
    import workbench_target_state as state

    db = workbench_db
    target = component(repository)
    other = component(linked)
    current = register(target)
    prior = register(other)
    root = register(repository)
    sibling = register(component(repository, "Other"))
    foreign = register(component(clone))
    assert state.repository_relative_path(target) == "Service"
    assert listed(db, target) == sorted([current, prior])
    assert listed(db, repository) == [root]
    # A same-origin clone is eligible for an explicit comparison.
    assert history._same_repository(db, row(db, current), row(db, foreign))
    assert not history._same_repository(db, row(db, current), row(db, sibling))
    git_in(repository, "worktree", "remove", "--force", str(linked))
    assert listed(db, target) == sorted([current, prior])
    assert listed(db, other) == [prior]
    batches = matching(db, target)["batches"]
    assert [(b["afterScanId"], [s["scanId"] for s in b["beforeScans"]]) for b in batches] == [
        (prior, [current])
    ]
    for parent in (foreign, root, sibling):
        with pytest.raises(SystemExit, match="same repository"):
            register(target, parent)
    assert db.execute("SELECT count(*) FROM scans").fetchone()[0] == 5
    rerun = register(target, prior)
    assert row(db, rerun)["parent_scan_id"] == prior


@pytest.mark.cross_platform
def test_git_metadata_edits_dont_rotate_saved_generation(workbench_db, register, repository):
    import workbench_target_state as state

    scan = row(workbench_db, register(repository))
    generation = scan["repository_generation"]
    assert generation
    assert "SYNTHETIC_PASSWORD" not in generation
    git_in(repository, "commit", "--allow-empty", "-qm", "next revision")
    git_in(repository, "remote", "set-url", "origin", "https://example.test/renamed")
    worktree = repository.with_name("new-linked")
    add_detached_worktree(repository, worktree)
    description = repository / ".git" / "description"
    description.write_text("changed")
    description.chmod(0o400)
    assert state.repository_identity(worktree) == generation
    description.chmod(0o600)
    description.unlink()
    assert state.repository_identity(repository) == generation
    forged = repository.with_name("forged")
    forged.mkdir()
    (forged / ".git").write_text(f"gitdir: {repository / '.git'}\n", encoding="utf-8")
    assert state.repository_identity(forged) is None
    assert listed(workbench_db, forged) == []


@pytest.mark.cross_platform
@pytest.mark.parametrize("change", ["linked checkout", "git directory", "root inode"])
def test_replacement_cannot_reuse_a_registered_checkout(
    workbench_db, register, repository, linked, change
):
    import workbench_target_state as state

    target = repository if change == "git directory" else linked
    db = workbench_db
    original = register(target)
    alias = register(linked if target == repository else repository)
    assert listed(db, target) == sorted([original, alias])
    saved = dict(row(db, original))
    retired = repository.with_name("retired")
    if change == "linked checkout":
        git_in(repository, "worktree", "remove", "--force", str(linked))
        initialize_git_repository(linked)
        git_in(linked, "remote", "add", "origin", ORIGIN)
    elif change == "git directory":
        (repository / ".git").rename(retired)
        git_in(repository, "init", "-q")
    else:
        target.rename(retired)
        target.mkdir()
        (target / ".git").write_bytes((retired / ".git").read_bytes())
    generation = state.repository_identity(target)
    assert generation is not None
    assert (generation == saved["repository_generation"]) == (change == "root inode")
    assert listed(db, target) == []
    with pytest.raises(SystemExit, match=FOREIGN):
        state.ensure_security_target(db, str(target))
    with pytest.raises(SystemExit, match=FOREIGN):
        matching(db, target)
    assert dict(row(db, original)) == saved


@pytest.mark.cross_platform
def test_recreated_scoped_directory_keeps_history_and_can_register_again(
    workbench_db, register, repository, linked
):
    db = workbench_db
    scope = component(repository)
    old = register(scope)
    peer = register(component(linked))
    saved = dict(row(db, old))
    scope.rename(repository.with_name("retired"))
    component(repository)
    assert listed(db, scope) == sorted([old, peer])
    new = register(scope)
    after = row(db, new)
    assert after["target_inode"] != saved["target_inode"]
    assert after["target_id"] == saved["target_id"]
    assert after["repository_generation"] == saved["repository_generation"]
    assert listed(db, scope) == sorted([old, peer, new])
    assert dict(row(db, old)) == saved


@pytest.mark.cross_platform
def test_unverified_requester_cannot_borrow_removed_alias_history(
    workbench_db, register, repository, linked
):
    import workbench_target_state as state

    db = workbench_db
    scope = component(repository)
    peer = register(component(linked))
    git_in(repository, "worktree", "remove", "--force", str(linked))
    assert listed(db, scope) == [peer]
    own = register(scope)
    db.execute("UPDATE scans SET target_inode=NULL WHERE id=?", (own,))
    assert listed(db, scope) == []
    db.execute("UPDATE scans SET target_device=NULL WHERE id=?", (own,))
    with pytest.raises(SystemExit, match=FOREIGN):
        state.ensure_security_target(db, str(scope))
    assert listed(db, scope) == []


@pytest.mark.cross_platform
def test_missing_paths_are_case_sensitive_and_legacy_paths_require_ownership(
    workbench_db, register, tmp_path
):
    import workbench_scan_history as history
    import workbench_target_state as state

    db = workbench_db
    upper = component(tmp_path)
    first = register(upper)
    upper.rename(tmp_path / "retired")
    lower = component(tmp_path, "service")
    second = register(lower)
    lower.rename(tmp_path / "also-retired")
    assert listed(db, upper) == [first]
    assert listed(db, lower) == [second]
    assert matching(db, upper)["scanCount"] == 1
    legacy = dict(row(db, first), target_id=None)
    assert legacy["repository_generation"] is None
    assert history._same_repository(db, legacy, row(db, first))
    assert not history._same_repository(db, legacy, dict(row(db, second), target_id=None))
    upper.mkdir()
    with pytest.raises(SystemExit, match=FOREIGN):
        state.ensure_security_target(db, str(upper))
    assert listed(db, upper) == []
    assert not history._same_repository(db, legacy, row(db, first))


@pytest.mark.skipif(sys.platform != "linux", reason="Linux uses libc statx for checkout birth time")
def test_unavailable_statx_hides_history_without_executing_checkout_tools(
    workbench_db, register, repository, linked, monkeypatch
):
    db = workbench_db
    expected = sorted([register(repository), register(linked)])
    executable = repository / "stat"
    executable.write_text('#!/bin/sh\ntouch "$0.ran"\nprintf "42.000000123\\n"\n')
    executable.chmod(0o700)
    monkeypatch.setenv("PATH", str(repository), prepend=os.pathsep)
    assert listed(db, repository) == expected
    changes = db.total_changes

    def unavailable(*args, **kwargs):
        raise OSError("missing libc")

    with monkeypatch.context() as patch:
        patch.setattr(ctypes, "CDLL", unavailable)
        assert listed(db, repository) == []
        assert not (repository / "stat.ran").exists()
    assert listed(db, repository) == expected
    assert db.total_changes == changes


def close(db, occurrence):
    db.execute(
        "INSERT INTO finding_triage VALUES (?, 'closed', 'false_positive', ?, '2026-08-01T00:00:00Z')",
        (occurrence, f"Explained {occurrence}"),
    )


@pytest.mark.cross_platform
def test_persisted_reviews_remain_visible_to_a_fresh_worktree_after_replacement(
    workbench_db, register, repository, linked, clone, monkeypatch
):
    import workbench_target_state as state
    from workbench_feedback import get_scan_feedback
    from workbench_native_indexes import list_global_findings, list_repositories

    db = workbench_db
    local = register(repository)
    current = register(repository)
    unproved = register(linked)
    peer = register(linked)
    foreign = register(clone)
    db.execute("UPDATE scans SET repository_generation=NULL WHERE id IN (?, ?)", (local, unproved))
    for scan, name in [
        (local, "local"),
        (peer, "linked"),
        (unproved, "unproved"),
        (foreign, "foreign"),
    ]:
        add_occurrence(db, scan, name, path="app.py")
        close(db, name)
    add_occurrence(db, current, "current")
    link(db, "unproved", "current")
    git_in(repository, "worktree", "remove", "--force", str(linked))
    initialize_git_repository(linked)
    fresh = linked.with_name("fresh")
    add_detached_worktree(repository, fresh)
    # A candidate's live generation agrees with the requested one, but its scan was saved in a clone.
    clone.rename(clone.with_name("previous-clone"))
    add_detached_worktree(repository, clone)
    changes = db.total_changes
    probes = []
    identity = state._repository_identity_details

    def probe(path, *args):
        probes.append(Path(path))
        return identity(path, *args)

    monkeypatch.setattr(state, "_repository_identity_details", probe)
    assert listed(db, repository) == sorted([local, current, peer])
    assert probes == [repository]
    probes.clear()
    assert matching(db, repository)["scanCount"] == 3
    assert clone not in probes and len(probes) == len(set(probes))
    probes.clear()
    feedback = get_scan_feedback(db, row(db, current))["falsePositives"]
    assert sorted(f["findingId"] for f in feedback) == ["linked", "local"]
    assert clone not in probes and len(probes) == len(set(probes))

    def project(**options):
        result = list_global_findings(db, query_args(**options))
        return result["projectionAvailable"], sorted(
            (f["findingId"], f["status"], f["occurrenceCount"]) for f in result["findings"]
        )

    common = [("current", "open", 1), ("linked", "closed", 1)]
    probes.clear()
    assert project(repository=str(repository)) == (True, [*common, ("local", "closed", 1)])
    assert clone not in probes and len(probes) == len(set(probes))
    assert project(repository=str(fresh)) == (True, common)
    assert project(repository=str(linked)) == (False, [])
    assert project(target_id=row(db, peer)["target_id"]) == (False, [])
    assert project(target_id="unregistered") == (True, [])
    assert listed(db, clone) == []
    counts = list_repositories(db)["repositories"]
    assert {r["targetPath"]: r["openFindingsCount"] for r in counts} == {
        str(repository): 1,
        str(linked): 0,
        str(clone): 0,
    }
    assert db.total_changes == changes


@pytest.mark.cross_platform
def test_absent_alias_counts_renamed_issue_locally_and_filters_before_paging(
    workbench_db, register, repository, linked, clone, monkeypatch
):
    import workbench_target_state as state
    from workbench_native_indexes import list_global_findings, list_repositories

    db = workbench_db
    old = register(repository)
    peer = register(linked)
    empty = register(clone)
    # Newest is empty, then the removed worktree, then the original.
    for index, scan in enumerate([old, peer, empty]):
        db.execute(
            "UPDATE scans SET started_at=? WHERE id=?", (f"2026-01-0{index + 1}T00:00:00Z", scan)
        )
    add_occurrence(db, old, "original")
    add_occurrence(db, old, "separate")
    close(db, "original")
    add_occurrence(db, peer, "renamed")
    link(db, "original", "renamed")

    def open_issues(path):
        query = query_args(repository=str(path), status="open")
        return [f["findingId"] for f in list_global_findings(db, query)["findings"]]

    assert open_issues(linked) == ["separate"]
    git_in(repository, "worktree", "remove", "--force", str(linked))
    assert open_issues(linked) == ["renamed"]
    assert open_issues(repository) == ["separate"]
    page = list_repositories(db, query_args(status="open_findings", limit=1))
    assert page["nextOffset"] == 1
    (removed,) = page["repositories"]
    assert removed["targetPath"] == str(linked) and removed["openFindingsCount"] == 1
    page = list_repositories(db, query_args(status="open_findings", limit=1, offset=1))
    assert page["nextOffset"] is None
    assert [r["targetPath"] for r in page["repositories"]] == [str(repository)]

    inspect = state._inspect_repository_target
    probes = []

    def probe(database, target_id, path, *args, **kwargs):
        probes.append(path)
        return inspect(database, target_id, path, *args, **kwargs)

    monkeypatch.setattr(state, "_inspect_repository_target", probe)
    list_repositories(db, query_args(limit=1, offset=1))
    assert set(probes) <= {str(linked)}
    probes.clear()
    list_repositories(db, query_args(query="no-such-checkout"))
    assert not probes


@pytest.mark.cross_platform
def test_latest_confirmation_keeps_same_named_legacy_and_bound_decisions_separate(
    workbench_db, register, repository, linked
):
    from workbench_native_indexes import list_global_findings

    db = workbench_db
    legacy = register(repository)
    latest = register(linked)
    db.execute("UPDATE scans SET repository_generation=NULL WHERE id=?", (legacy,))
    add_occurrence(db, legacy, "local", finding_id="same")
    close(db, "local")
    add_occurrence(db, latest, "current", finding_id="same")

    def summaries(path=None):
        result = list_global_findings(db, query_args(repository=path))["findings"]
        return {
            r["occurrenceId"]: (r["confirmedInLatestScan"], r["status"], r["occurrenceCount"])
            for r in result
        }

    assert summaries(str(repository)) == {
        "local": (False, "closed", 1),
        "current": (True, "open", 1),
    }
    assert summaries() == {"local": (True, "closed", 1), "current": (True, "open", 1)}


@pytest.mark.cross_platform
def test_late_workspace_binding_only_probes_the_selected_unscanned_target(
    workbench_api, workbench_db, register, repository, linked, clone, monkeypatch
):
    import workbench_target_state as state

    db = workbench_db
    old = register(repository)
    saved = row(db, old)
    peer = state.ensure_security_target(db, str(linked))
    state.ensure_security_target(db, str(clone))
    with db:
        db.execute("UPDATE scans SET repository_generation=NULL")
        db.execute("UPDATE security_targets SET repository_identity=NULL")
    inspect = state._repository_identity_details
    probes = []

    def probe(target, *args):
        probes.append(Path(target))
        return inspect(target, *args)

    monkeypatch.setattr(state, "_repository_identity_details", probe)
    workbench_api["apply_migrations"](db)
    assert probes == []
    assert state.ensure_security_target(db, str(linked)) == peer
    assert set(probes) <= {linked}
    assert dict(db.execute("SELECT current_path, repository_identity FROM security_targets")) == {
        str(repository): None,
        str(linked): saved["repository_generation"],
        str(clone): None,
    }
    legacy = inspect(repository)
    with db:
        db.execute(
            "UPDATE security_targets SET repository_identity=? WHERE id=?",
            (legacy.legacy_value, saved["target_id"]),
        )
    new = register(repository)
    assert row(db, new)["repository_generation"] == saved["repository_generation"]
    assert row(db, old)["repository_generation"] is None
    assert listed(db, linked) == [new]
    assert (
        db.execute(
            "SELECT repository_identity FROM security_targets WHERE id=?", (saved["target_id"],)
        ).fetchone()[0]
        == legacy.legacy_value
    )


@pytest.mark.cross_platform
@pytest.mark.parametrize("timestamp", ["2000-01-01T00:00:00Z", "invalid"])
def test_unknown_historical_owner_cannot_bind_to_a_newer_repository(
    workbench_db, register, repository, linked, timestamp
):
    import workbench_target_state as state

    db = workbench_db
    old = register(repository)
    db.execute(
        "UPDATE scans SET repository_generation=NULL, started_at=? WHERE id=?", (timestamp, old)
    )
    db.execute("UPDATE security_targets SET repository_identity=NULL")
    state.backfill_repository_identities(db)
    with pytest.raises(SystemExit, match=FOREIGN):
        state.ensure_security_target(db, str(repository))
    assert listed(db, linked) == []
    assert db.execute("SELECT repository_identity FROM security_targets").fetchone()[0] is None
    assert row(db, old)["repository_generation"] is None


@contextmanager
def two_connections(tmp_path, db):
    database = tmp_path / "race.db"
    with closing(sqlite3.connect(database)) as reader, closing(sqlite3.connect(database)) as writer:
        db.backup(reader)
        reader.row_factory = sqlite3.Row
        yield reader, writer


@pytest.mark.cross_platform
@pytest.mark.parametrize("changed", ["binding", "target_id", "target_path"])
def test_binding_cannot_overwrite_a_concurrent_owner_or_scan(
    workbench_db, register, repository, linked, tmp_path, monkeypatch, changed
):
    import workbench_target_state as state

    db = workbench_db
    scan = row(db, register(repository))
    target_id = scan["target_id"]
    other_id = state.ensure_security_target(db, str(linked))
    with db:
        db.execute("UPDATE security_targets SET repository_identity=NULL")
        db.execute(
            "UPDATE scans SET target_id=?, target_path=?, repository_generation=NULL",
            (other_id, str(linked)),
        )

    inspect = state._inspect_repository_target
    with two_connections(tmp_path, db) as (reader, writer):

        def claim_after_inspection(*args):
            previous = inspect(*args)
            monkeypatch.setattr(state, "_inspect_repository_target", inspect)
            with writer:
                if changed == "binding":
                    writer.execute(
                        "UPDATE security_targets SET repository_identity='foreign' WHERE id=?",
                        (target_id,),
                    )
                else:
                    writer.execute(f"UPDATE scans SET {changed}=?", (scan[changed],))
            return previous

        monkeypatch.setattr(state, "_inspect_repository_target", claim_after_inspection)
        if changed == "binding":
            with pytest.raises(SystemExit, match=FOREIGN):
                state.ensure_security_target(reader, str(repository))
        else:
            assert state.ensure_security_target(reader, str(repository)) == target_id
        bindings = dict(reader.execute("SELECT id, repository_identity FROM security_targets"))
        assert bindings[target_id] == ("foreign" if changed == "binding" else None)


@pytest.mark.cross_platform
def test_losing_insert_reuses_the_stored_target_id(workbench_db, repository, tmp_path, monkeypatch):
    import workbench_target_state as state

    with two_connections(tmp_path, workbench_db) as (reader, writer):

        def concurrent_insert(path):
            with writer:
                writer.execute(
                    "INSERT INTO security_targets (id,current_path,display_name,created_at,updated_at) "
                    "VALUES ('winner',?, 'other writer', 'then','then')",
                    (str(repository),),
                )
            return "loser"

        monkeypatch.setattr(state, "stable_target_id", concurrent_insert)
        assert state.ensure_security_target(reader, str(repository)) == "winner"
        assert dict(reader.execute("SELECT id,repository_identity FROM security_targets")) == {
            "winner": state.repository_identity(repository)
        }


@pytest.mark.cross_platform
def test_sealed_comparisons_survive_inaccessible_checkouts(
    workbench_db, register, repository, linked, monkeypatch
):
    import workbench_scan_history as history

    db = workbench_db
    before = register(repository)
    after = register(linked)
    legacy = register(repository)
    with db:
        db.execute("UPDATE scans SET repository_generation=NULL WHERE id=?", (legacy,))
    original = Path.resolve

    def denied(path, *args, **kwargs):
        if path == repository:
            raise PermissionError("inaccessible")
        if path == linked:
            raise RuntimeError("symlink loop")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", denied)
    for other in (legacy, after):
        args = Namespace(
            before_scan_id=before,
            after_scan_id=other,
            matches_json_stdin=False,
            matches_json='{"matches":[],"uncertain":[]}',
        )
        read = {"require_scan": row, "read_coverage": lambda _: {"completeness": "complete"}}
        assert history.compare_scans(db, args, **read)["afterScanId"] == other
        history.save_scan_comparison(db, args, now=lambda: "now", **read)
    assert {
        tuple(r) for r in db.execute("SELECT before_scan_id, after_scan_id FROM scan_comparisons")
    } == {(before, legacy), (before, after)}
    contradictory = dict(row(db, before), repository_generation="another")
    assert not history._same_repository(db, row(db, before), contradictory)
    with pytest.raises((PermissionError, SystemExit)):
        matching(db, repository)


@pytest.mark.cross_platform
@pytest.mark.parametrize("entry", ["standard", "deep", "terminal"])
def test_rejoins_revalidate_the_checkout_when_only_its_git_objects_changed(
    repository, tmp_path, workbench_api, entry
):
    import workbench_target_state as state

    database = tmp_path / "state"
    call = partial(call_workbench, database, environment={"CODEX_HOME": str(tmp_path / "home")})
    target_args = (
        "--target-path",
        str(repository),
        "--scope",
        ".",
        "--scan-root",
        str(tmp_path / "output"),
    )
    key, command = (
        ("scan", "start-headless-standard-scan")
        if entry == "standard"
        else ("deepScan", "begin-deep-scan")
    )
    start = partial(call, command, *target_args, "--thread-id")
    answer = start("owner")[key]
    if entry == "terminal":
        mark_deep_coordinator_succeeded(database, answer["scanId"], Path(answer["scanDir"]))
    thread = "resumer" if entry == "terminal" else "owner"
    assert start(thread)[key]["scanId"] == answer["scanId"]
    generation = state.repository_identity(repository)
    objects = repository / ".git" / "objects"
    retired = tmp_path / "retired-objects"
    objects.rename(retired)
    shutil.copytree(retired, objects)
    assert state.repository_identity(repository) != generation
    with pytest.raises(SystemExit, match=FOREIGN):
        start(thread)
    with closing(sqlite3.connect(database / "workbench.sqlite3")) as db:
        assert db.execute("SELECT id, repository_generation FROM scans").fetchall() == [
            (answer["scanId"], generation)
        ]


@pytest.mark.cross_platform
def test_workspace_rejoin_supports_legacy_scans_and_requires_a_live_owner(
    workbench_db, register, repository, workbench_api, tmp_path
):
    db = workbench_db
    old = row(db, register(repository))
    args = Namespace(
        workspace_id=old["workspace_id"],
        scan_root=str(tmp_path / "output"),
        model=None,
        reasoning_effort=None,
    )
    start = partial(workbench_api["start_scan"], db, args)
    current = start()["results"]["scanId"]
    assert current != old["id"]
    assert row(db, current)["repository_generation"] == old["repository_generation"]
    with db:
        db.execute("UPDATE scans SET repository_generation=NULL")
    assert start()["results"]["scanId"] == current
    assert row(db, current)["repository_generation"] is None
    retired = repository.with_name("retired")
    repository.rename(retired)
    with pytest.raises(SystemExit, match="saved scan no longer matches"):
        start()
    initialize_git_repository(repository)
    with pytest.raises(SystemExit, match=FOREIGN):
        start()


@pytest.mark.cross_platform
def test_concurrent_workspace_change_rejects_scan_registration(
    repository, linked, register, workbench_db, workbench_api, tmp_path, monkeypatch
):
    db = workbench_db
    own = row(db, register(repository))
    peer = row(db, register(linked))
    start = workbench_api["start_scan"]
    args = Namespace(
        workspace_id=own["workspace_id"],
        scan_root=str(tmp_path / "output"),
        model=None,
        reasoning_effort=None,
    )
    identity = start.__globals__["scan_target_identity"]
    with two_connections(tmp_path, db) as (reader, writer):

        def retarget(*args, **kwargs):
            with writer:
                writer.execute(
                    "UPDATE workspaces SET target_id=? WHERE id=?",
                    (peer["target_id"], own["workspace_id"]),
                )
            return identity(*args, **kwargs)

        monkeypatch.setitem(start.__globals__, "scan_target_identity", retarget)
        with pytest.raises(SystemExit, match="saved workspace no longer matches"):
            start(reader, args)
        assert not reader.in_transaction
        assert reader.execute("SELECT count(*) FROM scans").fetchone()[0] == 2


@pytest.mark.native_macos
@pytest.mark.parametrize(
    ("earliest", "history"),
    [
        ("2030-01-01T00:00:00Z", "original"),
        ("2030-01-01T01:00:00+01:00", "renumbered"),
        ("0-invalid", "original"),
        ("2030-01-01T00:00:00Z", "missing-device"),
        ("2030-01-01T00:00:00Z", "unbound"),
    ],
)
def test_apfs_restore_cannot_inherit_a_generation_older_than_the_volume(
    earliest,
    history,
    tmp_path,
    workbench_db,
    register,
    repository,
    linked,
    monkeypatch,
):
    set_volume = simulate_legacy_macos(monkeypatch)
    first, second = register(linked), register(repository)
    later = "2030-01-01T00:00:00.000000001Z"
    workbench_db.execute("UPDATE scans SET created_at=?", (later,))
    if history == "unbound":
        workbench_db.execute("UPDATE scans SET repository_generation=NULL")
    if history == "missing-device":
        workbench_db.execute("UPDATE scans SET target_device=NULL WHERE id=?", (first,))
    if history in ("renumbered", "missing-device"):
        change_repository_metadata(monkeypatch, tmp_path, "device")
    volume = ("ab" * 16, 1_893_456_000_000_000_001)
    set_volume(lambda _: volume)
    assert second in listed(workbench_db, repository)

    workbench_db.execute("UPDATE scans SET created_at=? WHERE id=?", (earliest, first))
    workbench_db.commit()
    assert listed(workbench_db, repository) == []
    with pytest.raises(SystemExit, match=FOREIGN):
        register(repository)


@pytest.mark.native_macos
@pytest.mark.parametrize("target_bound", ["first", "peer", "both"])
def test_legacy_volume_upgrade_includes_target_bound_peers(
    target_bound, tmp_path, workbench_db, register, repository, linked, monkeypatch
):
    set_volume = simulate_legacy_macos(monkeypatch)
    first, peer = register(repository), register(linked)
    for name, scan in [("first", first), ("peer", peer)]:
        if target_bound in (name, "both"):
            workbench_db.execute("UPDATE scans SET repository_generation=NULL WHERE id=?", (scan,))
    workbench_db.commit()

    change_repository_metadata(monkeypatch, tmp_path, "device")
    set_volume(lambda _: ("ab" * 16, 1))
    offline = linked.rename(tmp_path / "offline")
    assert first in listed(workbench_db, repository)
    register(repository)
    offline.rename(linked)
    change_repository_metadata(monkeypatch, tmp_path, "device")
    assert peer in listed(workbench_db, linked)
    register(linked)


@pytest.mark.native_macos
@pytest.mark.parametrize("target_bound", [True, False])
def test_offline_peer_keeps_its_generation_until_all_mounts_are_verified(
    target_bound, workbench_db, register, repository, linked, monkeypatch
):
    db = workbench_db
    set_volume = simulate_legacy_macos(monkeypatch)
    root, older, newer = register(repository), register(linked), register(linked)
    generation = row(db, newer)["repository_generation"]
    with db:
        if not target_bound:
            db.execute(
                "UPDATE security_targets SET repository_identity=NULL WHERE current_path=?",
                (str(linked),),
            )
        db.execute(
            "UPDATE scans SET repository_generation=NULL, target_device=target_device+1 WHERE id=?",
            (older,),
        )

    set_volume(lambda _: ("ab" * 16, 1))
    assert listed(db, linked) == sorted([root, older, newer])
    offline = linked.rename(linked.with_name("offline"))
    latest = register(repository)
    offline.rename(linked)
    expected = [root, older, newer, latest]
    assert listed(db, linked) == sorted(expected)
    assert row(db, newer)["repository_generation"] == generation
    assert row(db, older)["target_volume_uuid"] is None

    expected.append(register(linked))
    assert all(row(db, scan)["target_volume_uuid"] == "ab" * 16 for scan in expected)
    assert row(db, newer)["repository_generation"] != generation
    assert row(db, older)["repository_generation"] is None
    assert listed(db, linked) == sorted(expected)


@pytest.mark.native_macos
@pytest.mark.parametrize("binding", ["per-scan", "target", "foreign", "replaced", "peer"])
def test_macos_upgrades_history_across_device_numbers(
    binding, workbench_db, register, repository, linked, monkeypatch
):
    import workbench_target_state as state

    set_volume = simulate_legacy_macos(monkeypatch)
    target = linked if binding == "peer" else repository
    first, second = register(target), register(target)
    expected = [first, second]
    if binding == "peer":
        expected.append(register(repository))
    with monkeypatch.context() as remount:
        change_repository_metadata(remount, repository, "device")
        generation = state.repository_identity(repository)
        device = repository.stat().st_dev
    if binding == "target":
        generation = None
    elif binding == "foreign":
        generation = "repository_sha256_" + "0" * 64
    with workbench_db:
        workbench_db.execute(
            "UPDATE scans SET target_device=?, repository_generation=? WHERE id=?",
            (device, generation, second),
        )
        if binding == "replaced":
            workbench_db.execute(
                "UPDATE scans SET target_inode=target_inode+1 WHERE id=?", (first,)
            )

    # The next boot assigned the original device number again.
    set_volume(lambda _: ("ab" * 16, 1))
    if binding == "per-scan":
        # An offline checkout can miss migration 91. History must work before a write.
        import workbench_scan_history as history

        workbench_db.execute("PRAGMA query_only = ON")
        try:
            assert listed(workbench_db, target) == sorted(expected)
            before, after = row(workbench_db, first), row(workbench_db, second)
            assert history._same_repository(workbench_db, before, after)
            identities = state.RepositoryIdentityCache(workbench_db)
            assert identities.scope_for_scan(after).contains(before)
            state.require_scan_checkout_owner(workbench_db, after)
        finally:
            workbench_db.execute("PRAGMA query_only = OFF")
    if binding == "peer":
        offline = linked.rename(linked.with_name("offline"))
    with workbench_db:
        state.upgrade_repository_generations(workbench_db)
    if binding == "peer":
        offline.rename(linked)
    if binding in {"foreign", "replaced"}:
        with pytest.raises(SystemExit, match=FOREIGN):
            register(repository)
        assert row(workbench_db, second)["target_volume_uuid"] is None
        return

    assert listed(workbench_db, target) == sorted(expected)
    expected.append(register(target))
    assert all(row(workbench_db, scan)["target_volume_uuid"] == "ab" * 16 for scan in expected)
