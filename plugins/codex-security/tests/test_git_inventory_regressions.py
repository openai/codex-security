"""Exercise local Git inventories for root commits, worktree changes, submodules, and optional snapshots."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
from contextlib import closing, nullcontext
from pathlib import Path

import pytest
from workbench_test_support import initialize_git_repository, load_script


def git(target: Path, *args: str, input: bytes | None = None) -> bytes:
    return subprocess.run(
        ["git", "-C", str(target), *args], input=input, capture_output=True, check=True
    ).stdout.strip()


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_root_commit_message_does_not_supply_diff_parent(
    tmp_path, workbench_api, algorithm, monkeypatch
):
    monkeypatch.setenv("GIT_DEFAULT_HASH", algorithm)
    target = tmp_path / "target"
    previous = initialize_git_repository(target)
    assert git(target, "rev-parse", "--show-object-format").decode() == algorithm
    git(target, "commit", "--amend", "-qm", f"Synthetic root\n\nparent {previous}")
    head = git(target, "rev-parse", "HEAD").decode()
    diff = workbench_api["require_diff_target"](target, "commit", None, head, None)
    empty_tree = git(target, "hash-object", "-t", "tree", "--stdin", input=b"").decode()
    assert diff["baseRevision"] == empty_tree
    assert git(target, "diff", "--name-only", empty_tree, diff["headRevision"]) == b"README.md"


def test_blob_batch_preserves_following_blobs_after_tree_and_commit(tmp_path: Path) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    source = target / ("fixture.py" if os.name == "nt" else "line\nbreak.py")
    source.write_bytes(b"print('fixture')\0payload\n")
    git(target, "add", "--", source.name)
    git(target, "commit", "-qm", "Add unusual fixture")
    reader = load_script("workbench_target").git_blob_binary_flags
    assert reader(
        target,
        ["HEAD^{tree}", "HEAD", f"HEAD:{source.name}", "HEAD:missing\nfile", "HEAD:README.md"],
    ) == [
        None,
        None,
        True,
        None,
        False,
    ]


@pytest.mark.cross_platform
def test_working_tree_count_stops_reading_a_local_binary(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "target"
    head = initialize_git_repository(target)
    binary = target / "binary.dat"
    binary.write_bytes(b"\0" + b"x" * (1024 * 1024))
    open_file = Path.open
    diff = {"kind": "working_tree", "baseRevision": head, "headRevision": head}
    with binary.open("rb") as stream:

        def open_counted(path, *args, **kwargs):
            return nullcontext(stream) if path == binary else open_file(path, *args, **kwargs)

        monkeypatch.setattr(Path, "open", open_counted)
        assert load_script("workbench_target").diff_scope_file_count(target, diff) == 0
        assert 0 < stream.tell() < binary.stat().st_size


@pytest.mark.cross_platform
def test_registration_counts_the_selected_git_replacement_view(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "target"
    base = initialize_git_repository(target)
    (target / "added.py").write_text("text\n")
    git(target, "add", ".")
    git(target, "commit", "-qm", "Add text file")
    original = git(target, "rev-parse", "HEAD:added.py").decode()
    replacement = git(target, "hash-object", "-w", "--stdin", input=b"\0binary").decode()
    git(target, "replace", original, replacement)
    diff = {"kind": "range", "baseRevision": base, "headRevision": "HEAD"}
    reader = load_script("workbench_target")
    monkeypatch.delenv("GIT_NO_REPLACE_OBJECTS", raising=False)
    assert reader.diff_scope_file_count(target, diff) == 0
    monkeypatch.setenv("GIT_NO_REPLACE_OBJECTS", "1")
    assert reader.diff_scope_file_count(target, diff) == 1


@pytest.mark.cross_platform
def test_working_tree_uses_base_source_below_a_replaced_directory(tmp_path: Path) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    parent = target / "nested"
    parent.mkdir()
    name = "nested/source.py"
    (target / name).write_text("base line one\nbase line two\n")
    git(target, "add", ".")
    git(target, "commit", "-qm", "Add base file")
    base = git(target, "rev-parse", "HEAD").decode()
    (target / name).write_text("changed\n")
    git(target, "commit", "-qam", "Modify file")
    head = git(target, "rev-parse", "HEAD").decode()
    git(target, "update-index", "--skip-worktree", name)
    (target / name).unlink()
    parent.rmdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "source.py").write_bytes(b"\0binary")
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(parent), str(outside)], check=True)
    else:
        parent.symlink_to(outside, target_is_directory=True)

    reader = load_script("workbench_target")
    diff = {"kind": "working_tree", "baseRevision": base, "headRevision": head}
    assert reader.diff_scope_file_count(target, diff) == 1
    assert reader.candidate_source_lines(target, diff, [], [name]) == {
        name: {"path": name, "lineCount": 2}
    }


def test_plain_directory_inventory_ignores_nested_git_metadata(tmp_path: Path) -> None:
    target = tmp_path / "sources"
    target.mkdir()
    (target / "app.py").write_text("print('fixture')\n")
    nested = target / "nested"
    initialize_git_repository(nested)
    api = load_script("workbench_target")
    before = api.directory_content_digest(target)
    assert api.directory_snapshot_regular_file_count(target) == 2
    (nested / ".git" / "runtime-cache").write_text("bookkeeping\n")
    assert api.directory_content_digest(target) == before
    (nested / "README.md").write_text("changed source\n")
    assert api.directory_content_digest(target) != before


@pytest.mark.native_windows
def test_git_directory_inventory_keeps_nested_bare_repository_contents(tmp_path):
    target = tmp_path / "target"
    initialize_git_repository(target)
    nested = target / "nested.git"
    git(target, "init", "--bare", "--quiet", str(nested))
    (target / ".gitignore").write_text("nested.git/ignored-cache/\n")
    ignored = nested / "ignored-cache"
    ignored.mkdir()
    (ignored / "output.txt").write_text("ignored fixture\n")
    api = load_script("workbench_target")

    paths = api.git_directory_snapshot_paths(target)

    assert nested / "HEAD" in paths
    assert nested / "config" in paths
    assert all(ignored not in path.parents for path in paths)
    before = api.directory_content_digest(target)
    (nested / "description").write_text("changed bare repository fixture\n")
    assert api.directory_content_digest(target) != before


@pytest.mark.cross_platform
def test_excerpt_uses_target_relative_committed_path_across_checkout_change(tmp_path, monkeypatch):
    excerpt = load_script("workbench_source_excerpt").finding_source_excerpt
    from workbench_source_scopes import git_worktree_context

    target = tmp_path / "target"
    initialize_git_repository(target)
    (target / "app.py").write_text("root version\n")
    nested = target / "package"
    nested.mkdir()
    (nested / "app.py").write_text("package version\n")
    git(target, "add", ".")
    git(target, "commit", "-qm", "Add package")
    scan = {
        "target_revision": git(target, "rev-parse", "HEAD").decode(),
        "target_snapshot_digest": None,
        "diff_target_kind": "commit",
    }

    def resolve_then_attach(path):
        context = git_worktree_context(path)
        # A nested checkout of the same revision maps app.py to the root version.
        (nested / ".git").write_text("gitdir: ../.git\n")
        return context

    monkeypatch.setattr("workbench_source_scopes.git_worktree_context", resolve_then_attach)
    assert (
        excerpt(scan, nested, [{"path": "app.py", "startLine": 1}], ["."]) == "1  package version"
    )


@pytest.fixture(scope="module")
def excerpt_repository(tmp_path_factory):
    target = tmp_path_factory.mktemp("source-excerpts") / "target"
    revision = initialize_git_repository(target)
    scopes = load_script("workbench_source_scopes").capture_source_scopes(
        target, (revision, None, 0, 0), ["."]
    )
    (target / "README.md").write_text("uncommitted finding line\n")
    return (
        target,
        revision,
        json.dumps(scopes),
        load_script("workbench_target").worktree_content_digest(target),
    )


@pytest.mark.parametrize(
    "mode,kind,captured,expected",
    [
        ("diff", None, False, None),
        ("diff", "unknown", True, None),
        ("diff", "working_tree", True, None),
        (None, "working_tree", False, None),
        ("diff", "commit", True, "1  fixture"),
        ("diff", "range", False, "1  fixture"),
        ("standard", None, False, "1  fixture"),
        ("standard", None, True, "1  fixture"),
    ],
)
def test_saved_excerpt_requires_a_known_diff_source(
    excerpt_repository, mode: str, kind: str | None, expected: str | None, captured: bool
) -> None:
    target, revision, scopes_json, digest = excerpt_repository
    scan = {
        "diff_target_kind": kind,
        "target_revision": revision,
        "target_snapshot_digest": None,
    }
    if mode is not None:
        scan["mode"] = mode
    if kind == "working_tree":
        scan["diff_content_digest"] = digest
    if captured:
        scan["source_scopes_json"] = scopes_json
    assert (
        load_script("workbench_source_excerpt").finding_source_excerpt(
            scan, target, [{"path": "README.md", "startLine": 1}], ["."]
        )
        == expected
    )


@pytest.mark.skipif(os.name == "nt", reason="Windows paths cannot retain arbitrary non-UTF-8 bytes")
def test_non_utf8_git_subject_and_refs_remain_inspectable(tmp_path: Path) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    tree = git(target, "rev-parse", "HEAD^{tree}")
    commit = (
        b"tree "
        + tree
        + b"\nauthor Fixture <fixture@example.invalid> 1700000000 +0000\ncommitter Fixture <fixture@example.invalid> 1700000000 +0000\n\ncaf\xe9\n"
    )
    oid = git(target, "hash-object", "-t", "commit", "-w", "--stdin", input=commit).decode()
    git(target, "update-ref", "HEAD", oid)
    metadata = load_script("workbench_target").git_target_metadata(target)
    assert metadata["commitSubject"].startswith("caf")
    api = load_script("workbench_finding_workflows")
    with closing(sqlite3.connect(":memory:")) as connection:
        payload = {"id": "fixture", "action": "source", "repository": str(target)}
        before = api.finding_workflow(connection, payload, "2026-01-01T00:00:00Z")["source"]
        # Packed refs preserve raw bytes without requiring a non-UTF-8 filename.
        (target / ".git" / "packed-refs").write_bytes(oid.encode() + b" refs/heads/caf\xe9\n")
        after = api.finding_workflow(connection, payload, "2026-01-01T00:00:00Z")["source"]
        assert after["refsDigest"] != before["refsDigest"]


def test_dirty_submodule_warning_preserves_the_changed_target_detail(tmp_path: Path) -> None:
    origin = tmp_path / "origin"
    target = tmp_path / "target"
    initialize_git_repository(origin)
    initialize_git_repository(target)
    git(target, "-c", "protocol.file.allow=always", "submodule", "add", str(origin), "child")
    git(target, "commit", "-qam", "Add child")
    api = load_script("workbench_target")
    scan = {
        "target_path": str(target),
        "target_inode": target.stat().st_ino,
        "target_revision": git(target, "rev-parse", "HEAD").decode(),
        "target_snapshot_digest": api.worktree_content_digest(target),
        "diff_target_kind": None,
        "scan_dir": str(tmp_path / "artifacts"),
    }
    (target / "child" / "README.md").write_text("changed child source\n")
    warning = api.scan_target_warning(scan)
    assert "Dirty Git submodules" in warning
    assert "child" in warning
    assert "results were saved" in warning


def test_disabled_git_source_snapshot_does_not_inspect_refs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = load_script("workbench_finding_workflows")
    target = tmp_path / "source"
    initialize_git_repository(target)

    def unexpected_git(*args, **kwargs):
        pytest.fail("disabled Git must not inspect revisions or refs")

    monkeypatch.setattr(api, "git_revision", unexpected_git)
    monkeypatch.setattr(api, "git_bytes", unexpected_git)
    with closing(sqlite3.connect(":memory:")) as connection:
        source = api.finding_workflow(
            connection,
            {"id": "fixture", "action": "source", "repository": str(target), "gitDisabled": True},
            "2026-01-01T00:00:00Z",
        )["source"]
    assert source["revision"] == "unversioned"
    assert source["refsDigest"] == hashlib.sha256(b"").hexdigest()
