"""Exercise Git discovery, snapshot identity, scoped inventory, and patch handling across filesystem aliases."""

from __future__ import annotations

import difflib
import errno
import hashlib
import io
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest
from test_workbench_setup_and_migrations import (
    historical_state,
    insert_historical_row,
    insert_legacy_scan,
    install_git_shim,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import workbench_db
import workbench_target
from workbench_test_support import (
    add_detached_worktree,
    git_in,
    initialize_git_repository,
    run_workbench,
)

CASE_ALIAS = pytest.param("case", marks=pytest.mark.native_macos)


@pytest.mark.cross_platform
def test_local_diff_expands_untracked_repositories(tmp_path: Path) -> None:
    target = tmp_path / "repository"
    initialize_git_repository(target)
    nested = target / "nested"
    initialize_git_repository(nested)
    (nested / ".git" / "info" / "exclude").write_text("*.md\n")
    (nested / "ignored.md").write_text("ignored")
    (nested / "new.py").write_text("pass\n")
    expected = [(nested / "README.md", "A"), (nested / "new.py", "A")]
    changed = workbench_target.git_changed_paths(target, "HEAD", "HEAD", "local-patch")
    assert changed == sorted(expected)


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("destination", "missing", "selected"),
    [
        ("new.py", False, [("new.py", "R"), ("old.py", "D")]),
        ("new.py", True, [("old.py", "D")]),
        (".svn/new.py", False, [("old.py", "D")]),
    ],
)
def test_local_diff_selects_renamed_source(tmp_path, destination, missing, selected):
    target = tmp_path / "repository"
    initialize_git_repository(target)
    (target / "old.py").write_bytes(b"historical text\n")
    git_in(target, "add", "old.py")
    git_in(target, "commit", "-qm", "add source")
    git_in(target, "config", "diff.renames", "true")
    (target / destination).parent.mkdir(exist_ok=True)
    git_in(target, "mv", "old.py", destination)
    if missing:
        git_in(target, "update-index", "--skip-worktree", destination)
        (target / destination).unlink()

    assert workbench_target.git_changed_paths(target, "HEAD", "HEAD", "local-patch") == [
        (target / name, status) for name, status in selected
    ]


@pytest.fixture(
    params=[
        pytest.param(False, id="emulated"),
        pytest.param(True, id="native", marks=pytest.mark.native_windows),
    ]
)
def junction_factory(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):

    native = request.param
    if native and os.name != "nt":
        pytest.skip("requires native Windows junctions")
    targets: dict[Path, Path] = {}
    modes: dict[Path, int] = {}
    if not native:
        monkeypatch.setattr(workbench_target, "_WINDOWS", True)
        real_lstat = Path.lstat
        real_readlink = os.readlink

        def metadata(path: Path, *args: Any, **kwargs: Any) -> Any:
            result = real_lstat(path, *args, **kwargs)
            if path in targets:
                fields = {key: getattr(result, key) for key in dir(result) if key.startswith("st_")}
                fields["st_reparse_tag"] = 0xA0000003
                fields["st_mode"] = modes.get(path, result.st_mode)
                return SimpleNamespace(**fields)
            return result

        def readlink(path: Any, *args: Any, **kwargs: Any) -> Any:
            if Path(path) in targets:
                return str(targets[Path(path)])
            return real_readlink(path, *args, **kwargs)

        def copy_junction(source: Path, destination: Path) -> None:
            # Emulate the filesystem result, not the native GET/SET implementation.
            if any(destination.iterdir()):
                raise OSError(errno.ENOTEMPTY, "junction destination is not empty")
            mode = destination.lstat().st_mode
            # Windows readonly directories do not impose POSIX child-write permissions.
            os.chmod(destination, stat.S_IMODE(mode) | stat.S_IWUSR)
            shutil.copytree(source, destination, dirs_exist_ok=True)
            os.chmod(destination, 0o755)
            targets[destination] = targets[source]
            modes[destination] = mode

        monkeypatch.setattr(Path, "lstat", metadata)
        monkeypatch.setattr(os, "readlink", readlink)
        monkeypatch.setattr(workbench_target, "copy_directory_junction", copy_junction)

    def create(link: Path, target: Path) -> None:
        if native:
            if link.exists():
                link.rmdir()
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True)
        else:
            shutil.copytree(target, link, dirs_exist_ok=True)
            targets[link] = target

    return create


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX directory component errors")
def test_recorded_checkout_distinguishes_a_replaced_parent_from_a_missing_path(
    tmp_path: Path,
) -> None:

    parent = tmp_path / "projects"
    checkout = parent / "repository"
    checkout.mkdir(parents=True)
    assert workbench_target.require_remediation_target(str(checkout)) == checkout

    checkout.rmdir()
    with pytest.raises(SystemExit, match="no longer accessible"):
        workbench_target.require_remediation_target(str(checkout))
    parent.rmdir()
    parent.write_text("ordinary file")
    with pytest.raises(SystemExit, match="checkout path was replaced"):
        workbench_target.require_remediation_target(str(checkout))


def write_reviewed_patch(
    tmp_path: Path, source: Path, patch: bytes, revision: str = "unversioned"
) -> dict[str, object]:
    from filesystem_identity import serialize_filesystem_identity

    scan_dir = tmp_path / "scan"
    scan_dir.mkdir(mode=0o700)
    (scan_dir / "reviewed.patch").write_bytes(patch)
    return {
        "target_path": str(source),
        "target_inode": serialize_filesystem_identity(source.stat().st_ino),
        "target_revision": revision,
        "scan_dir": str(scan_dir),
    }


def reviewed_remediation(patch: bytes, revision: str, digest: str) -> dict[str, str]:
    return {
        "base_revision": revision,
        "base_content_digest": digest,
        "patch_digest": "sha256:" + hashlib.sha256(patch).hexdigest(),
    }


@pytest.mark.cross_platform
@pytest.mark.parametrize("layout", ["separate", "linked", "unborn", "unborn-root"])
def test_reviewed_patch_uses_long_source_metadata_in_its_private_replay(
    tmp_path: Path, layout: str, monkeypatch: pytest.MonkeyPatch
) -> None:

    # The metadata argument is long in UTF-8 even on hosts with short temporary paths.
    padding = max(1, (230 - len((tmp_path / "metadata-").as_posix().encode("utf-8")) + 2) // 3)
    metadata = tmp_path / ("metadata-" + "界" * padding)
    source = tmp_path / "source"
    if layout == "unborn-root":
        source, metadata = metadata, metadata / ".git"
        subprocess.run(["git", "init", "-q", str(source)], check=True)
    else:
        subprocess.run(
            ["git", "init", "-q", "--separate-git-dir", str(metadata), str(source)], check=True
        )
    subprocess.run(["git", "-C", str(source), "config", "core.autocrlf", "false"], check=True)
    (source / "file.txt").write_bytes(b"before\n")
    revision = "unversioned"
    if layout in {"separate", "linked"}:
        git_in(source, "add", "file.txt")
        git_in(
            source,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=f@example.invalid",
            "commit",
            "-qm",
            "base",
        )
        if layout == "linked":
            linked = tmp_path / "linked"
            add_detached_worktree(source, linked)
            source = linked
        revision = subprocess.check_output(
            ["git", "-C", str(source), "rev-parse", "HEAD"], text=True
        ).strip()
    marker = source / ".git/HEAD" if layout == "unborn-root" else source / ".git"
    original_marker = marker.read_bytes()
    (metadata / "info/exclude").write_bytes(b"ignored.fixture\n")
    (source / "ignored.fixture").write_bytes(b"outside the recorded content\n")
    if os.name == "nt" and revision == "unversioned":
        # The private copy keeps the original gitdir-conditional visibility when using the retry.
        global_config, included, excludes = (
            tmp_path / name for name in ("global", "include", "excludes")
        )
        excludes.write_bytes(b"conditional.fixture\n")
        subprocess.run(
            ["git", "config", "--file", included, "core.excludesFile", excludes.as_posix()],
            check=True,
        )
        subprocess.run(
            [
                "git",
                "config",
                "--file",
                global_config,
                f"includeIf.gitdir:{metadata.as_posix()}.path",
                included.as_posix(),
            ],
            check=True,
        )
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(global_config))
        (source / "conditional.fixture").write_bytes(b"excluded by the selected Git directory\n")
        ignored = subprocess.check_output(
            ["git", "-C", source, "check-ignore", "conditional.fixture"]
        )
        assert ignored.strip()
    patch = b"diff --git a/file.txt b/file.txt\n--- a/file.txt\n+++ b/file.txt\n@@ -1 +1 @@\n-before\n+after\n"
    scan = write_reviewed_patch(tmp_path, source, patch, revision)
    _, digest = workbench_db.remediation_checkout_snapshot(scan)
    remediation = reviewed_remediation(patch, revision, digest)
    selected_file = source / "file.txt"
    selected_file.write_bytes(b"after\n")
    _, applied_digest = workbench_db.remediation_checkout_snapshot(scan)
    verify = workbench_db.require_reviewed_patch_applied
    assert verify(scan, remediation, "reviewed.patch") == applied_digest
    assert selected_file.read_bytes() == b"after\n"
    selected_file.write_bytes(b"other\n")
    with pytest.raises(SystemExit, match="does not contain the reviewed remediation patch"):
        verify(scan, remediation, "reviewed.patch")
    assert selected_file.read_bytes() == b"other\n"
    selected_file.write_bytes(b"after\n")
    (source / "unrelated.txt").write_bytes(b"keep me\n")
    with pytest.raises(SystemExit, match="changes outside the reviewed patch"):
        verify(scan, remediation, "reviewed.patch")
    assert (source / "unrelated.txt").read_bytes() == b"keep me\n"
    (source / "unrelated.txt").unlink()
    malformed = b"not a patch\n"
    (tmp_path / "scan/reviewed.patch").write_bytes(malformed)
    with pytest.raises(SystemExit, match="does not contain the reviewed remediation patch"):
        verify(scan, reviewed_remediation(malformed, revision, digest), "reviewed.patch")
    assert marker.read_bytes() == original_marker
    assert selected_file.read_bytes() == b"after\n"


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Windows directory and file sharing")
def test_replay_gitfile_remains_bound_until_the_private_replay_is_removed(tmp_path: Path) -> None:
    import tempfile
    from contextlib import ExitStack

    import windows_scan_local_files as windows

    source = tmp_path / "source"
    foreign = tmp_path / "foreign"
    initialize_git_repository(source)
    initialize_git_repository(foreign)
    metadata = source / ".git"
    stages = tmp_path / "replays"
    stages.mkdir()

    def interrupt_replay():
        with tempfile.TemporaryDirectory(dir=stages) as temporary, ExitStack() as pins:
            scratch = Path(temporary)
            checkout = scratch / "checkout"
            checkout.mkdir()
            (checkout / ".git").write_bytes(f"gitdir: {(foreign / '.git').as_posix()}\n".encode())
            assert windows.pin_replay_metadata(pins, metadata, scratch) == metadata
            with pytest.raises(PermissionError):
                scratch.rename(stages / "elsewhere")
            short = pins.enter_context(windows.pinned_replay_gitfile(checkout, metadata))
            assert (
                Path(
                    workbench_target.git_output(
                        checkout,
                        "rev-parse",
                        "--absolute-git-dir",
                        git_dir=short,
                        work_tree=checkout,
                    )
                )
                == metadata
            )
            with pytest.raises(PermissionError):
                (checkout / short).write_bytes(b"other")
            for path in (metadata, checkout, scratch, checkout / short):
                with pytest.raises(PermissionError):
                    path.rename(path.with_name("replaced"))
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        interrupt_replay()
    assert not list(stages.iterdir())
    assert metadata.is_dir() and (foreign / ".git").is_dir()


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Windows regular-file and junction checks")
@pytest.mark.parametrize("change", ["foreign-pointer", "changed-patch", "replaced-parent"])
def test_short_git_reference_refuses_changed_replay_inputs(
    tmp_path: Path, change: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import ExitStack

    import windows_scan_local_files as windows
    import workbench_remediation

    metadata, scratch = tmp_path / "metadata", tmp_path / "scratch"
    metadata.mkdir()
    scratch.mkdir()
    worktree = scratch / "checkout"
    worktree.mkdir()
    patch = scratch / "reviewed.patch"
    patch.write_bytes(b"expected")
    expected = "sha256:" + hashlib.sha256(patch.read_bytes()).hexdigest()
    marker = scratch / "reviewed.git"
    if change == "foreign-pointer":
        marker.write_bytes(b"gitdir: foreign\n")
    elif change == "changed-patch":
        patch.write_bytes(b"changed")
    elif change == "replaced-parent":
        alias = tmp_path / "alias"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(alias), str(scratch)], check=True)
        worktree = alias / "checkout"
    failed = subprocess.CompletedProcess([], 128, b"", b"fatal: '$GIT_DIR' too big\n")
    monkeypatch.setattr(workbench_remediation, "git_command", lambda *args, **kwargs: failed)
    with ExitStack() as pins:
        selected = windows.pin_replay_metadata(pins, metadata, scratch)
        with pytest.raises(SystemExit, match="Could not verify|Patch digest does not match"):
            workbench_remediation.reverse_reviewed_patch(
                tmp_path, worktree, metadata, selected, expected, pins, patch, "."
            )
    if change == "foreign-pointer":
        assert marker.read_bytes() == b"gitdir: foreign\n"
    if change == "replaced-parent":
        assert not marker.exists()


@pytest.mark.parametrize(
    "layout", ["plain", "untracked", "indexed", "ignored", "excluded", "nested-excluded"]
)
def test_reviewed_patch_tracks_junction_destination_only_when_in_scope(
    tmp_path, junction_factory, layout
):
    source = tmp_path / "source"
    source.mkdir()
    if layout != "plain":
        git_in(source, "init", "-q")
    root = source
    if layout == "nested-excluded":
        root = source / "nested"
        initialize_git_repository(root)
    if layout == "ignored":
        (root / ".gitignore").write_text("dependencies/linked/\n")
    if layout in ("excluded", "nested-excluded"):
        (root / ".git/info/exclude").write_text("dependencies/linked/\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "child").write_text("external")
    junction = root / "dependencies" / "linked"
    junction.parent.mkdir()
    junction_factory(junction, outside)
    if layout == "indexed":
        git_in(source, "add", ".")
    verify = prepare_reviewed_change(source, tmp_path)
    applied = verify()
    assert applied
    child = junction / "child"
    child.unlink()
    assert verify() == applied
    child.write_text("repopulated")
    assert verify() == applied
    sibling = tmp_path / "replacement"
    sibling.mkdir()
    (sibling / "child").write_text("repopulated")
    junction_factory(junction, sibling)
    if layout in ("plain", "untracked", "indexed"):
        with pytest.raises(SystemExit, match="changes outside the reviewed patch"):
            verify()
    else:
        assert verify() == applied


@pytest.mark.parametrize(
    ("git_repository", "readonly_target"),
    [(False, False), (True, False), (False, True)],
    ids=["plain", "git", "readonly-empty-target"],
)
def test_reviewed_patch_preserves_readonly_junction(
    tmp_path: Path,
    junction_factory: Callable[[Path, Path], None],
    git_repository: bool,
    readonly_target: bool,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    if git_repository:
        git_in(source, "init", "-q")
    outside = tmp_path / "outside"
    outside.mkdir()
    if readonly_target:
        os.chmod(outside, stat.S_IREAD | stat.S_IEXEC)
    else:
        (outside / "file.txt").write_text("external contents\n")
    outside_mode = outside.stat().st_mode
    junction = source / "linked"
    junction_factory(junction, outside)
    os.chmod(junction, stat.S_IREAD | stat.S_IEXEC)
    try:
        assert not junction.lstat().st_mode & stat.S_IWRITE
        assert outside.stat().st_mode == outside_mode
        verify = prepare_reviewed_change(source, tmp_path)
        assert verify()
        assert outside.stat().st_mode == outside_mode
        if not readonly_target:
            assert (outside / "file.txt").read_text() == "external contents\n"
    finally:
        os.chmod(junction, stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC)


@pytest.mark.parametrize(("scope", "populated"), [(".", False), ("component", True)])
def test_versioned_reviewed_patch_preserves_nested_junctions(
    tmp_path, junction_factory, scope, populated, monkeypatch
):
    import workbench_remediation

    repo = tmp_path / "repository"
    initialize_git_repository(repo)
    target = repo / scope
    target.mkdir(exist_ok=True)
    (target / "app.txt").write_text("before\n")
    git_in(repo, "add", ".")
    git_in(repo, "commit", "-qm", "target")
    nested = target / "nested"
    initialize_git_repository(nested)
    outside = tmp_path / "outside"
    outside.mkdir()
    if populated:
        (outside / "private").write_text("outside contents")
    junction = nested / "linked"
    junction_factory(junction, outside)
    run = workbench_remediation.git_command

    def check_scratch(path, *args, **kwargs):
        if "apply" in args:
            copied = kwargs["work_tree"] / junction.relative_to(repo)
            assert not getattr(copied.lstat(), "st_reparse_tag", 0)
            assert list(copied.iterdir()) == []
        return run(path, *args, **kwargs)

    monkeypatch.setattr(workbench_remediation, "git_command", check_scratch)
    verify = prepare_reviewed_change(target, tmp_path, revision=workbench_db.git_revision(target))
    assert verify()
    expected = {"private": "outside contents"} if populated else {}
    assert {f.name: f.read_text() for f in outside.iterdir()} == expected


@pytest.mark.parametrize(
    "link_kind",
    [
        pytest.param("absolute", marks=pytest.mark.cross_platform),
        pytest.param("relative", marks=pytest.mark.cross_platform),
        pytest.param(
            "junction",
            marks=[
                pytest.mark.native_windows,
                pytest.mark.skipif(os.name != "nt", reason="requires native Windows junctions"),
            ],
        ),
    ],
)
@pytest.mark.parametrize("nested", [False, True], ids=["direct", "nested"])
def test_reviewed_patch_does_not_copy_through_indexed_directory_links(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    link_kind: str,
    nested: bool,
) -> None:

    repository = tmp_path / "source" / "repository"
    repository.parent.mkdir()
    revision = initialize_git_repository(repository)
    source = repository / "component"
    link = source / ("linked/nested" if nested else "linked")
    link.mkdir(parents=True)
    (link / "file.txt").write_text("indexed child\n")
    (source / "app.txt").write_text("before\n")
    git_in(repository, "add", "component")
    add_submodule_gitlink(repository, revision, link.relative_to(repository).as_posix())
    shutil.rmtree(link)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file.txt").write_text("original outside contents\n")
    (outside / "submodule").mkdir()
    (outside / "submodule" / "file.txt").touch()
    if link_kind == "junction":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True)
    else:
        link_target = (
            "../" * (4 if nested else 3) + "outside" if link_kind == "relative" else str(outside)
        )
        link.symlink_to(link_target, target_is_directory=True)
    original_link = os.readlink(link)

    staging = tmp_path / "staging"
    sentinel = staging / "outside"
    sentinel.mkdir(parents=True)
    (sentinel / "file.txt").write_text("staged outside sentinel\n")
    # A relative link resolves to this different directory after materialization.
    monkeypatch.setattr(workbench_db.tempfile, "tempdir", str(staging))
    verify = prepare_reviewed_change(source, tmp_path, revision=revision)
    assert verify() == workbench_target.worktree_content_digest(source)
    (source / "unrelated.txt").write_text("outside the reviewed patch")
    with pytest.raises(SystemExit, match="changes outside the reviewed patch"):
        verify()
    assert (outside / "file.txt").read_text() == "original outside contents\n"
    assert (sentinel / "file.txt").read_text() == "staged outside sentinel\n"
    assert (source / "app.txt").read_text() == "after\n"
    assert os.readlink(link) == original_link
    assert list(staging.iterdir()) == [sentinel]


@pytest.mark.parametrize(
    "case",
    [
        "ordering",
        "ignore_add",
        "ignore_remove",
        "git_metadata",
        "git_metadata_crlf",
        "git_metadata_lf",
        "git_objects",
    ],
)
def test_reviewed_patch_restores_junction_git_context(
    tmp_path: Path,
    junction_factory: Callable[[Path, Path], None],
    case: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    initialize_unborn_git_repository(source)
    newline = None
    if case in {"git_metadata_crlf", "git_metadata_lf"}:
        global_config = tmp_path / "global.gitconfig"
        global_config.write_text("[core]\n\tautocrlf = false\n")
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(global_config))
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        git_in(source, "config", "core.autocrlf", "true")
        newline = "\r\n" if case == "git_metadata_crlf" else "\n"
    (source / "src").mkdir()
    (source / "src" / "app.txt").write_text("stable contents\n")
    (source / "src.py").write_text("adjacent contents\n")
    (source / "Alpha.txt").write_text("mixed case ordering\n")
    (source / ".gitignore").write_text("cache/\n")
    (source / "cache").mkdir()
    (source / "cache" / "output.txt").write_text("ignored output\n")
    outside = tmp_path / "outside"
    if case.startswith("git_metadata") or case == "git_objects":
        junction = source / (".git" if case.startswith("git_metadata") else ".git/objects")
        junction.rename(outside)
    else:
        outside.mkdir()
        (outside / "file.txt").write_text("external contents\n")
        junction = source / "linked"
    junction_factory(junction, outside)
    patched = ".gitignore" if case.startswith("ignore_") else "app.txt"
    before = (
        "# fixture\nlinked/\n"
        if case == "ignore_remove"
        else "# fixture\n"
        if case == "ignore_add"
        else "before\n"
    )
    after = (
        "# fixture\nlinked/\n"
        if case == "ignore_add"
        else "# fixture\n"
        if case == "ignore_remove"
        else "after\n"
    )
    metadata = (outside / "config").read_bytes() if case.startswith("git_metadata") else None
    verify = prepare_reviewed_change(source, tmp_path, patched, before, after, newline=newline)
    assert verify()
    assert outside.is_dir()
    if metadata is not None:
        assert (outside / "config").read_bytes() == metadata
    if newline is not None:
        assert (source / patched).read_bytes() == after.replace("\n", newline).encode()


@pytest.mark.parametrize(
    "short_reference",
    [
        pytest.param(False, marks=pytest.mark.cross_platform),
        pytest.param(
            True,
            marks=[
                pytest.mark.native_windows,
                pytest.mark.skipif(os.name != "nt", reason="requires Windows replay binding"),
            ],
        ),
    ],
    ids=["ordinary", "short-reference"],
)
def test_reviewed_patch_preserves_scoped_unborn_lf_bytes(
    tmp_path: Path, short_reference: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    import workbench_remediation

    repository = tmp_path / "repository"
    initialize_unborn_git_repository(repository)
    references = []
    reverse = workbench_remediation.reverse_reviewed_patch
    git = workbench_remediation.git_command

    def record_references(*args, **kwargs):
        selected = reverse(*args, **kwargs)
        references.append(selected)
        return selected

    def require_short_reference(target, *args, **kwargs):
        if short_reference and kwargs.get("git_dir") == repository / ".git":
            return subprocess.CompletedProcess([], 128, b"", b"fatal: '$GIT_DIR' too big\n")
        return git(target, *args, **kwargs)

    monkeypatch.setattr(workbench_remediation, "reverse_reviewed_patch", record_references)
    monkeypatch.setattr(workbench_remediation, "git_command", require_short_reference)
    attributes = tmp_path / "attributes"
    attributes.write_text("*.txt text eol=crlf\n")
    git_in(repository, "config", "core.attributesFile", str(attributes))
    source = repository / "component"
    source.mkdir()

    verify = prepare_reviewed_change(source, tmp_path, newline="\n")
    assert verify()

    assert (source / "app.txt").read_bytes() == b"after\n"
    if short_reference:
        assert references[0][0] is not None


def prepare_reviewed_change(
    source: Path,
    tmp_path: Path,
    relative="app.txt",
    before="before\n",
    after="after\n",
    *,
    newline: str | None = None,
    revision: str = "unversioned",
):
    patch = (
        f"diff --git a/{relative} b/{relative}\n"
        + "".join(
            difflib.unified_diff(
                before.splitlines(True),
                after.splitlines(True),
                fromfile=f"a/{relative}",
                tofile=f"b/{relative}",
            )
        )
    ).encode()
    scan = write_reviewed_patch(tmp_path, source, patch, revision)
    (source / relative).write_text(before, newline=newline)
    revision, digest = workbench_db.remediation_checkout_snapshot(scan)
    remediation = reviewed_remediation(patch, revision, digest)
    (source / relative).write_text(after, newline=newline)
    return partial(workbench_db.require_reviewed_patch_applied, scan, remediation, "reviewed.patch")


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires native Windows path casing")
def test_native_reviewed_patch_preserves_indexed_junction_spelling(tmp_path: Path) -> None:
    source = tmp_path / "source"
    initialize_unborn_git_repository(source)
    git_in(source, "config", "core.ignorecase", "true")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file.txt").write_text("external contents\n")
    junction = source / "linked"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(outside)], check=True)
    (source / "app.txt").write_text("before\n")
    git_in(source, "add", ".")
    junction.rename(source / "Linked")
    verify = prepare_reviewed_change(source, tmp_path)
    assert verify()


def test_indexed_junction_case_aliases_keep_snapshot_identity(
    tmp_path: Path,
    junction_factory: Callable[[Path, Path], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    source = tmp_path / "source"
    initialize_unborn_git_repository(source)
    git_in(source, "config", "core.ignorecase", "true")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file.txt").write_text("external contents\n")
    junction = source / "linked"
    junction_factory(junction, outside)
    git_in(source, "add", ".")
    metadata = junction.lstat()
    renamed = junction.rename(source / "Linked")
    if not getattr(renamed.lstat(), "st_reparse_tag", 0):
        # Supply case aliases for the emulated junction on a case-sensitive volume.
        real_lstat = Path.lstat
        real_readlink = os.readlink
        monkeypatch.setattr(
            Path,
            "lstat",
            lambda path: metadata if path in (junction, renamed) else real_lstat(path),
        )
        monkeypatch.setattr(
            os,
            "readlink",
            lambda path: str(outside) if Path(path) in (junction, renamed) else real_readlink(path),
        )
    before = workbench_target.directory_content_digest(source)

    (renamed / "new.txt").write_text("new external contents\n")
    assert workbench_target.directory_content_digest(source) == before
    (renamed / "file.txt").unlink()
    (renamed / "new.txt").unlink()
    assert workbench_target.directory_content_digest(source) == before


def test_reverse_patch_cannot_write_through_junction(
    tmp_path: Path, junction_factory: Callable[[Path, Path], None]
) -> None:

    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("outside contents\n")
    junction = source / "linked"
    junction_factory(junction, outside)
    patch = b"diff --git a/linked/deleted.txt b/linked/deleted.txt\ndeleted file mode 100644\n--- a/linked/deleted.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-removed\n"
    scan = write_reviewed_patch(tmp_path, source, patch)
    remediation = reviewed_remediation(patch, "unversioned", "different base")
    with pytest.raises(OSError):
        workbench_db.require_reviewed_patch_applied(scan, remediation, "reviewed.patch")
    assert sorted(path.name for path in outside.iterdir()) == ["keep.txt"]
    assert (outside / "keep.txt").read_text() == "outside contents\n"


def test_reverse_patch_cannot_redirect_junction_restoration(
    tmp_path: Path,
    junction_factory: Callable[[Path, Path], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    source = tmp_path / "source"
    (source / "dep").mkdir(parents=True)
    original_target = tmp_path / "original"
    original_target.mkdir()
    (original_target / "keep.txt").write_text("original contents\n")
    junction = source / "dep" / "linked"
    junction_factory(junction, original_target)
    os.chmod(junction, stat.S_IREAD | stat.S_IEXEC)
    outside = tmp_path / "outside"
    external = outside / "linked"
    external.mkdir(parents=True)
    original_mode = external.stat().st_mode
    config = tmp_path / "gitconfig"
    config.write_text("[core]\n\tsymlinks = true\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    patch = f"""diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-before
+after
diff --git a/dep b/dep
deleted file mode 120000
--- a/dep
+++ /dev/null
@@ -1 +0,0 @@
-{outside.as_posix()}
\\ No newline at end of file
diff --git a/dep/linked b/dep/linked
new file mode 160000
index {"0" * 40}..{"1" * 40}
--- /dev/null
+++ b/dep/linked
@@ -0,0 +1 @@
+Subproject commit {"1" * 40}
""".encode()
    scan = write_reviewed_patch(tmp_path, source, patch)
    (source / "app.txt").write_text("before\n")
    remediation = reviewed_remediation(
        patch, "unversioned", workbench_db.directory_content_digest(source)
    )
    (source / "app.txt").write_text("after\n")
    try:
        with pytest.raises(SystemExit, match="checkout path was replaced"):
            workbench_db.require_reviewed_patch_applied(scan, remediation, "reviewed.patch")
        assert external.lstat().st_mode == original_mode
        assert not getattr(external.lstat(), "st_reparse_tag", 0)
        assert list(external.iterdir()) == []
        assert (original_target / "keep.txt").read_text() == "original contents\n"
    finally:
        os.chmod(junction, stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC)


def initialize_unborn_git_repository(target: Path) -> None:
    target.mkdir()
    git_in(target, "init", "-q")


@pytest.mark.parametrize("git", [False, True])
def test_directory_snapshots_exclude_svn_metadata(tmp_path: Path, git: bool) -> None:
    target = tmp_path / "target"
    if git:
        initialize_unborn_git_repository(target)
    else:
        target.mkdir()
    source = target / "app.py"
    source.write_text("source\n")
    metadata = [target / ".svn" / "wc.db", target / "nested" / ".svn" / "pristine" / "base"]
    for path in metadata:
        path.parent.mkdir(parents=True)
        path.write_text("metadata\n")
    if git:
        git_in(target, "add", "--force", ".")

    original = workbench_target.directory_content_digest(target)
    for path in metadata:
        path.write_text("metadata changed\n")
    assert workbench_target.directory_content_digest(target) == original
    source.write_text("source changed\n")
    assert workbench_target.directory_content_digest(target) != original


@pytest.mark.parametrize("tracked", [False, True])
@pytest.mark.parametrize("scope", [".", "nested[scope]"])
def test_worktree_snapshots_exclude_svn_metadata(tmp_path: Path, tracked: bool, scope: str) -> None:
    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    target = repository / scope
    target.mkdir(exist_ok=True)
    source = target / ".svn-backup" / "app.py"
    source.parent.mkdir()
    source.write_text("source\n")
    metadata = [target / ".svn" / "wc.db", target / "nested" / ".svn" / "entries"]
    for path in metadata:
        path.parent.mkdir(parents=True)
        path.write_text("metadata\n")
    git_in(repository, "add", str(source))
    if tracked:
        git_in(repository, "add", ".")
    git_in(repository, "commit", "-qm", "Synthetic source and metadata")

    original = workbench_target.worktree_content_digest(target)
    for path in metadata:
        path.write_text("updated metadata\n")
    assert workbench_target.worktree_content_digest(target) == original
    source.write_text("updated source\n")
    assert workbench_target.worktree_content_digest(target) != original


@pytest.mark.parametrize("scope", [".svn", "nested/.svn"])
def test_git_directory_snapshots_exclude_svn_junctions(
    tmp_path: Path, junction_factory: Callable[[Path, Path], None], scope: str
) -> None:

    target = tmp_path / "target"
    initialize_unborn_git_repository(target)
    source = target / "app.py"
    source.write_text("source\n")
    metadata = target / scope
    metadata.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "state").write_text("metadata\n")
    junction_factory(metadata / "linked", outside)

    assert workbench_target.git_directory_snapshot_paths(target) == [source]


def test_windows_inventory_batches_wide_untracked_trees(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    target = tmp_path / "target"
    initialize_unborn_git_repository(target)
    monkeypatch.setattr(workbench_target, "_WINDOWS", True)
    run_git = workbench_target.git_command
    calls = 0

    def counted_git(*args: Any, **kwargs: Any):
        nonlocal calls
        calls += 1
        return run_git(*args, **kwargs)

    monkeypatch.setattr(workbench_target, "git_command", counted_git)
    sources = []
    for index in range(16):
        source = target / f"component-{index}" / "src" / "app.py"
        source.parent.mkdir(parents=True)
        source.write_text("print('fixture')\n")
        sources.append(source)
        if index == 0:
            assert workbench_target.git_directory_snapshot_paths(target) == sources
            single_directory_calls = calls
            calls = 0

    assert set(workbench_target.git_directory_snapshot_paths(target)) == set(sources)
    assert calls <= single_directory_calls


def test_reviewed_patch_ignores_only_untracked_excluded_files_in_unborn_checkout(tmp_path):
    root = tmp_path / "source"
    initialize_unborn_git_repository(root)
    (root / "src").mkdir()
    (root / "src/app.txt").write_text("before\n")
    (root / ".gitignore").write_text("cache/\n")
    (root / "cache").mkdir()
    (root / "cache/tracked").write_text("indexed")
    git_in(root, "add", "-f", ".")
    verify = prepare_reviewed_change(root, tmp_path, "src/app.txt")
    (root / "cache/untracked").write_text("excluded")
    assert verify()
    (root / "cache/tracked").write_text("changed")
    with pytest.raises(SystemExit, match="changes outside the reviewed patch"):
        verify()


def add_submodule_gitlink(repository: Path, revision: str, scope: str) -> None:
    git_in(
        repository,
        "update-index",
        "--add",
        "--cacheinfo",
        f"160000,{revision},{(Path(scope) / 'submodule').as_posix()}",
    )


def set_default_subprocess_encoding(monkeypatch: pytest.MonkeyPatch, encoding: str) -> None:
    run = subprocess.run

    def run_with_default_encoding(*args: Any, **kwargs: Any):
        if kwargs.get("text") and kwargs.get("encoding") is None:
            kwargs["encoding"] = encoding
        return run(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run_with_default_encoding)


def test_stale_git_binding_does_not_spawn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODEX_SECURITY_GIT", str(tmp_path / "missing-git"))

    def unexpected_spawn(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("stale Git binding reached subprocess.run")

    monkeypatch.setattr(subprocess, "run", unexpected_spawn)
    result = workbench_target.git_command(tmp_path, "status", text=True)
    assert result.returncode == 127
    assert result.stdout == ""
    assert result.args[0] == "git"


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("encoding", "log_encoding", "subject"),
    [("cp932", "UTF-8", "docs: 日本語 한국어 🔧"), ("cp949", "ISO-8859-1", "docs: café")],
)
def test_git_metadata_preserves_unicode_commit_subject(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    encoding: str,
    log_encoding: str,
    subject: str,
) -> None:
    target = tmp_path / "José-日本語-한국어"
    initialize_git_repository(target)
    git_in(target, "commit", "--allow-empty", "-qm", subject)
    git_in(target, "config", "i18n.logOutputEncoding", log_encoding)
    set_default_subprocess_encoding(monkeypatch, encoding)

    assert workbench_target.git_target_metadata(target)["commitSubject"] == subject
    assert Path(workbench_target.git_output(target, "rev-parse", "--show-toplevel")) == target
    assert workbench_target.git_bytes(
        target, "show", "-s", "--format=%s", "HEAD"
    ) == f"{subject}\n".encode("utf-8")


@pytest.mark.cross_platform
def test_git_metadata_ignores_signature_output_in_commit_subject(tmp_path: Path) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    headers = subprocess.check_output(["git", "cat-file", "commit", "HEAD"], cwd=target).split(
        b"\n\n", 1
    )[0]
    # A synthetic signature reproduces Git's extra output without a signing tool.
    commit = headers + (
        b"\ngpgsig -----BEGIN SSH SIGNATURE-----\n synthetic\n -----END SSH SIGNATURE-----"
        b"\n\nSigned subject\n"
    )
    revision = (
        subprocess.check_output(
            ["git", "hash-object", "-t", "commit", "-w", "--stdin"], cwd=target, input=commit
        )
        .decode()
        .strip()
    )
    git_in(target, "update-ref", "HEAD", revision)
    git_in(target, "config", "log.showSignature", "true")

    assert workbench_target.git_target_metadata(target)["commitSubject"] == "Signed subject"


@pytest.mark.skipif(os.name == "nt", reason="requires trailing whitespace in directory names")
@pytest.mark.parametrize("suffix", [" ", "\t", "\r", "\n"])
def test_git_worktree_preserves_whitespace_beside_trimmed_sibling(tmp_path, suffix):
    root = tmp_path / ("target" + suffix)
    revision = initialize_git_repository(root)
    initialize_git_repository(tmp_path / "target")
    scoped = root / ("component with spaces" + suffix)
    scoped.mkdir()
    assert workbench_target.git_worktree_context(root) == (root.resolve(), ".")
    assert workbench_target.git_worktree_context(scoped) == (root.resolve(), scoped.name)
    metadata = workbench_target.git_target_metadata(root)
    assert metadata["reviewChangesSupported"]
    assert (metadata["revision"], metadata["branch"]) == (revision, "main")
    digest = workbench_target.worktree_content_digest(root)
    (root / "README.md").write_text("selected")
    assert workbench_target.worktree_content_digest(root) != digest
    copy = tmp_path / "copy"
    workbench_target.copy_git_worktree_files(root, copy, ())
    assert (copy / "README.md").read_text() == "selected"


@pytest.mark.parametrize(
    ("platform", "stdout", "expected"),
    [
        ("linux", b"/repo\r\n", "/repo\r"),
        ("linux", b"/repo\n\n", "/repo\n"),
        ("win32", b"C:/repo\r\n", "C:/repo"),
        ("win32", b"C:/repo\n", "C:/repo"),
    ],
)
def test_git_output_removes_only_the_record_terminator(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    stdout: bytes,
    expected: str,
) -> None:
    git_output = workbench_target.git_output
    monkeypatch.setattr(workbench_target, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(
        workbench_target,
        "git_command",
        lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, stdout=stdout),
    )

    assert git_output(tmp_path, "rev-parse", "--show-toplevel") == expected


@pytest.mark.cross_platform
@pytest.mark.parametrize("noglob", ["0", "1"])
def test_windows_directory_query_preserves_exclusions_with_inherited_noglob(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, noglob: str
) -> None:

    repository = tmp_path / "repository"
    initialize_git_repository(repository)
    (repository / ".gitignore").write_text("locally-ignored/\n")
    excludes = tmp_path / "global-excludes"
    excludes.write_text("globally-ignored/\n")
    for directory in ["src", "locally-ignored", "globally-ignored"]:
        source = repository / "pkg" / directory
        source.mkdir(parents=True)
        (source / "app.py").write_text("source fixture\n")
    monkeypatch.setattr(workbench_target, "_WINDOWS", True)
    monkeypatch.setenv("GIT_NOGLOB_PATHSPECS", noglob)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.excludesFile")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(excludes))
    environment = os.environ.copy()

    paths = workbench_target.git_directory_snapshot_paths(repository)

    assert paths is not None
    assert {path.relative_to(repository).as_posix() for path in paths} == {
        ".gitignore",
        "README.md",
        "pkg/src/app.py",
    }
    assert dict(os.environ) == environment


@pytest.mark.parametrize("pathspec_mode", ["GIT_GLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"])
def test_directory_content_digest_uses_git_file_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pathspec_mode: str
) -> None:
    target = tmp_path / "target"
    initialize_unborn_git_repository(target)
    (target / ".gitignore").write_text("ignored-cache/\n")
    source = target / "app.py"
    source.write_text("print('fixture')\n")
    original_digest = workbench_target.directory_content_digest(target)
    monkeypatch.setenv(pathspec_mode, "1")

    source.write_text("print('changed')\n")
    assert workbench_target.directory_content_digest(target) != original_digest

    source.write_text("print('fixture')\n")
    (target / ".git" / "runtime-cache").write_text("runtime metadata\n")
    ignored_cache = target / "ignored-cache"
    ignored_cache.mkdir()
    (ignored_cache / "build-output").write_text("ignored runtime data\n")

    assert workbench_target.directory_content_digest(target) == original_digest


@pytest.mark.parametrize("scope", [".", "component"])
def test_directory_snapshot_preserves_target_alias_spelling(tmp_path: Path, scope: str) -> None:
    target = tmp_path / "target"
    initialize_unborn_git_repository(target)
    (target / "component").mkdir()
    (target / "component" / "app.py").write_text("print('fixture')\n")
    (target / "root.py").write_text("print('root')\n")
    alias = tmp_path / "alias"
    alias.symlink_to(target, target_is_directory=True)
    scoped = target / scope
    selected = alias / scope
    expected = [alias / "component/app.py"]
    if scope == ".":
        expected.append(alias / "root.py")

    paths = workbench_target.git_directory_snapshot_paths(selected)
    assert [str(path) for path in paths] == [str(path) for path in expected]
    original_digest = workbench_target.directory_content_digest(selected)
    assert original_digest == workbench_target.directory_content_digest(scoped)
    (selected / "changed.py").write_text("print('changed')\n")
    assert workbench_target.directory_content_digest(
        selected
    ) == workbench_target.directory_content_digest(scoped)
    assert workbench_target.directory_content_digest(selected) != original_digest


@pytest.mark.parametrize("scope", [".", "component"])
@pytest.mark.parametrize("alias_kind", ["symlink", CASE_ALIAS])
def test_submodule_checks_preserve_target_alias_spelling(
    tmp_path: Path, scope: str, alias_kind: str
) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    scoped = target / scope
    scoped.mkdir(exist_ok=True)
    submodule = scoped / "submodule"
    revision = initialize_git_repository(submodule)
    add_submodule_gitlink(target, revision, scope)
    alias = tmp_path / ("alias" if alias_kind == "symlink" else "TARGET")
    if alias_kind == "symlink":
        alias.symlink_to(target, target_is_directory=True)
    elif not alias.exists():
        pytest.skip("filesystem does not support case aliases")
    selected = alias / scope
    entries = workbench_target.git_submodule_entries(selected)
    assert entries == ((selected / "submodule", revision),)
    workbench_target.require_clean_submodule_worktrees(selected)
    (submodule / "README.md").write_text("changed after commit\n")
    with pytest.raises(SystemExit, match="Dirty Git submodules.*submodule"):
        workbench_target.require_clean_submodule_worktrees(selected)

    shutil.rmtree(submodule)
    submodule.mkdir()
    workbench_target.require_clean_submodule_worktrees(selected)
    (selected / "app.py").write_text("selected")
    for i, excluded in enumerate((selected / "submodule", submodule)):
        copied, _ = workbench_target.copy_git_worktree_files(
            selected, tmp_path / f"copy-{i}", (excluded,)
        )
        assert (copied / "app.py").read_text() == "selected"
        assert not (copied / "submodule").exists()


@pytest.mark.cross_platform
def test_nested_git_pointer_survives_non_utf8_locale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    nested = repository / "nested-漢字"
    checkout = tmp_path / "checkout"
    initialize_git_repository(repository)
    initialize_unborn_git_repository(nested)
    (nested / "source.py").write_bytes(b"authored source")
    write_text = Path.write_text

    def locale_write(path, data, encoding=None, **kwargs):
        return write_text(path, data, encoding=encoding or "cp1252", **kwargs)

    monkeypatch.setattr(Path, "write_text", locale_write)
    workbench_target.copy_git_worktree_files(repository, checkout, ())
    pointer = workbench_target.git_output(checkout / nested.name, "rev-parse", "--absolute-git-dir")
    assert pointer is not None
    assert Path(pointer).samefile(nested / ".git")
    assert (checkout / nested.name / "source.py").read_bytes() == b"authored source"
    projected = workbench_target.worktree_content_digest_for_context(
        checkout, ".", git_dir=repository / ".git", work_tree=checkout
    )
    assert projected == workbench_target.worktree_content_digest(repository)


@pytest.mark.parametrize(
    "content_digest",
    [workbench_target.directory_content_digest, workbench_target.worktree_content_digest],
)
@pytest.mark.parametrize("alias_kind", ["original", "symlink", CASE_ALIAS])
def test_content_digest_expands_nested_git_repositories(
    tmp_path: Path, content_digest: Callable[[Path], str], alias_kind: str
) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    nested = target / "nested"
    initialize_git_repository(nested)
    (nested / ".gitignore").write_text("ignored-cache/\n")
    nested_source = nested / "app.py"
    nested_source.write_text("print('fixture')\n")
    ignored_cache = nested / "ignored-cache"
    ignored_cache.mkdir()
    ignored_output = ignored_cache / "build-output"
    ignored_output.write_text("ignored runtime data\n")
    selected = target
    if alias_kind != "original":
        selected = tmp_path / ("alias" if alias_kind == "symlink" else "TARGET")
        if alias_kind == "symlink":
            selected.symlink_to(target, target_is_directory=True)
        elif not selected.exists():
            pytest.skip("filesystem does not support case aliases")
    original_digest = content_digest(selected)

    nested_source.write_text("print('changed')\n")
    assert content_digest(selected) != original_digest

    nested_source.write_text("print('fixture')\n")
    (nested / "README.md").write_text("changed after commit\n")
    assert content_digest(selected) != original_digest

    (nested / "README.md").write_text("fixture\n")
    (nested / ".git" / "runtime-cache").write_text("runtime metadata\n")
    ignored_output.write_text("changed ignored runtime data\n")
    assert content_digest(selected) == original_digest


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX directory permissions")
@pytest.mark.parametrize("inventory", ["plain", "git", "git-junctions"])
def test_directory_inventory_skips_inaccessible_descendants(
    tmp_path: Path, inventory: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    if inventory != "plain":
        initialize_unborn_git_repository(target)
    else:
        target.mkdir()
    if inventory == "git-junctions":
        monkeypatch.setattr(workbench_target, "_WINDOWS", True)
    source = target / "app.py"
    source.write_text("before\n")
    inaccessible = target / "unreadable"
    inaccessible.mkdir()
    (inaccessible / "private.txt").write_text("inaccessible fixture\n")
    inaccessible.chmod(0)
    try:
        if os.access(inaccessible, os.R_OK | os.X_OK):
            pytest.skip("directory permissions are not enforced for the current user")
        before = workbench_target.directory_content_digest(target)
        source.write_text("after\n")
        assert workbench_target.directory_content_digest(target) != before
    finally:
        inaccessible.chmod(0o700)


def test_directory_content_digest_skips_missing_cached_paths(tmp_path: Path) -> None:
    target = tmp_path / "target"
    initialize_unborn_git_repository(target)
    original_digest = workbench_target.directory_content_digest(target)
    cached_source = target / "cached.py"
    cached_source.write_text("print('cached')\n")
    git_in(target, "add", cached_source.name)
    cached_source.unlink()

    assert workbench_target.directory_content_digest(target) == original_digest


def legacy_diff_digest(patch):
    # v1 stores two length-prefixed fields. Git is free to vary the patch bytes by version.
    header = bytes.fromhex("00000006") + b"format" + bytes.fromhex("000000000000001a")
    header += b"codex-security-snapshot/v1" + bytes.fromhex("0000000c") + b"tracked-diff"
    digest = hashlib.sha256(header + len(patch).to_bytes(8, "big") + patch).hexdigest()
    return "codex-security-snapshot/v1:sha256:" + digest


def assert_git_settings_preserve_snapshot(api, target, path, configure):
    def select(expected=None):
        return api["require_diff_target"](target, "working_tree", None, None, expected)[
            "contentDigest"
        ]

    selected = select()
    configure()
    legacy = legacy_diff_digest(
        subprocess.check_output(
            ["git", "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", "HEAD"],
            cwd=target,
        )
    )
    assert legacy != selected
    assert select() == select(selected) == selected
    assert select(legacy) == legacy
    path.write_bytes(b"changed after selection\n")
    for reference in (selected, legacy):
        with pytest.raises(SystemExit, match="contents changed"):
            select(reference)


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("color.ui", "always"),
        ("color.diff", "always"),
        ("diff.noprefix", "true"),
        ("diff.mnemonicPrefix", "true"),
        ("diff.context", "0"),
        ("diff.algorithm", "histogram"),
        ("diff.indentHeuristic", "false"),
        ("diff.interHunkContext", "20"),
        ("diff.suppressBlankEmpty", "true"),
        ("diff.orderFile", "order"),
        ("diff.renames", "false"),
        ("diff.renameLimit", "1"),
        ("core.quotePath", "false"),
        ("GIT_DIFF_OPTS", "--unified=0"),
    ],
)
def test_git_diff_display_settings_preserve_selected_working_content(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    workbench_api: dict[str, Any],
    option: str,
    value: str,
) -> None:
    target = tmp_path / "source"
    initialize_git_repository(target)
    path = target / "café.txt"
    path.write_bytes(b"heading\none\nC\nB\nB\nthree\n")
    lines = target / "z-lines.txt"
    original_lines = ["start", "", *(f"line {n}" for n in range(20)), "end"]
    lines.write_text("\n".join(original_lines) + "\n", encoding="utf-8")
    indent = target / "indent.txt"
    indent.write_bytes(b"\ndone()\ndef sample():\n")
    moved = [("first.txt", "new-first.txt"), ("second.txt", "new-second.txt")]
    for name, _ in moved:
        (target / name).write_text(
            "".join(f"{name} line {n}\n" for n in range(20)), encoding="utf-8"
        )
    git_in(target, "add", "--", ".")
    git_in(target, "commit", "-qm", "Track fixture")
    indent.write_bytes(b"\ndone()\ndone()\ndef sample():\n")
    for name, destination in moved:
        git_in(target, "mv", name, destination)
        with (target / destination).open("ab") as stream:
            stream.write(b"added line\n")
        git_in(target, "add", "--", destination)
    path.write_bytes(b"heading\none\nB\nC\nC\nthree\n")
    original_lines[0] = "changed start"
    original_lines[-1] = "changed end"
    lines.write_text("\n".join(original_lines) + "\n", encoding="utf-8")
    if option == "diff.orderFile":
        order_file = tmp_path / "diff order"
        order_file.write_text(lines.name + "\n", encoding="utf-8", newline="\n")
        value = str(order_file)

    def configure():
        if option == "GIT_DIFF_OPTS":
            monkeypatch.setenv(option, value)
        else:
            git_in(target, "config", option, value)

    assert_git_settings_preserve_snapshot(workbench_api, target, path, configure)


@pytest.mark.cross_platform
@pytest.mark.parametrize("display", ["log", "diff"])
def test_git_submodule_display_preserves_selected_working_content(
    tmp_path: Path, workbench_api: dict[str, Any], display: str
) -> None:
    target = tmp_path / "parent"
    initialize_git_repository(target)
    child = target / "submodule"
    initial = initialize_git_repository(child)
    add_submodule_gitlink(target, initial, ".")
    git_in(target, "commit", "-qm", "Pin child")

    def advance_child(content: str) -> None:
        (child / "README.md").write_text(content + "\n", encoding="utf-8")
        git_in(child, "commit", "-qam", content)
        git_in(target, "add", "--", "submodule")

    advance_child("Selected child")
    require_target = workbench_api["require_diff_target"]
    selected = require_target(target, "working_tree", None, None, None)["contentDigest"]
    diff = ["git", "diff", "HEAD", "--", "submodule"]
    original = subprocess.check_output(diff, cwd=target)
    git_in(target, "config", "--local", "diff.submodule", display)
    configured = subprocess.check_output(diff, cwd=target)
    assert configured != original
    assert require_target(target, "working_tree", None, None, selected)["contentDigest"] == selected

    advance_child("Changed child")
    with pytest.raises(SystemExit, match="contents changed"):
        require_target(target, "working_tree", None, None, selected)


@pytest.mark.cross_platform
@pytest.mark.parametrize(
    ("key", "value", "binary"),
    [
        ("diff.python.xfuncname", "^class.*$", False),
        ("diff.python.binary", "true", False),
        ("diff.Mixed=driver.binary", "true", False),
        ("diff.python.binary", "false", True),
        ("core.compression", "0", True),
    ],
)
def test_git_driver_settings_preserve_selected_working_content(
    tmp_path: Path, workbench_api: dict[str, Any], key: str, value: str, binary: bool
) -> None:
    target = tmp_path / "source"
    initialize_git_repository(target)
    driver = "Mixed=driver" if key == "diff.Mixed=driver.binary" else "python"
    (target / ".gitattributes").write_bytes(f"*.py diff={driver}\n".encode())
    source = target / "example.py"
    initial = (
        b"class Example:\n    def sample(self):\n"
        + b"".join(f"        a = {n}\n".encode() for n in range(24))
        + (b"\0" + b"abcde" * 4096 if binary else b"")
    )
    source.write_bytes(initial)
    git_in(target, "add", "--", ".")
    git_in(target, "commit", "-qm", "Track example")
    source.write_bytes(initial.replace(b"a = 15", b"a = 42"))
    configure = partial(git_in, target, "config", key, value)
    assert_git_settings_preserve_snapshot(workbench_api, target, source, configure)


def test_snapshot_keeps_hunk_coordinates_and_long_source_lines() -> None:
    header = b"@@ -12,4 +12,5 @@"
    # The next read starts with a header-shaped string in the middle of an added line.
    long_line = b"+" + b"x" * (1024 * 1024 - 1) + header + b" literal content\n"
    patch = header + b" def sample():\n" + long_line + header + b"\n"
    chunks = workbench_target._canonical_patch_chunks(io.BytesIO(patch))
    assert b"".join(chunks) == header + b"\n" + long_line + header + b"\n"


def test_worktree_content_digest_streams_tracked_binary_patch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    binary = target / "fixture.bin"
    # Incompressible fixture bytes keep the binary patch larger than one hash read.
    fixture_size = 1024 * 1024 + 17
    binary.write_bytes(hashlib.shake_256(b"original binary fixture").digest(fixture_size))
    git_in(target, "add", binary.name)
    git_in(target, "commit", "-qm", "Add binary fixture")
    binary.write_bytes(hashlib.shake_256(b"changed binary fixture").digest(fixture_size))

    tracked = subprocess.check_output(
        ["git", "diff", "--binary", "--full-index", "HEAD"], cwd=target
    )
    assert b"GIT binary patch" in tracked and len(tracked) > 1024 * 1024
    git = workbench_target.git_command

    def require_stream(repository, *args, **kwargs):
        if "diff" in args:
            assert kwargs.get("stdout_file") is not None
        return git(repository, *args, **kwargs)

    monkeypatch.setattr(workbench_target, "git_command", require_stream)
    assert workbench_target.worktree_content_digest(target) == legacy_diff_digest(tracked)


def test_windows_git_candidates_reject_batch_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    (repository / ".git").mkdir(parents=True)
    native = tmp_path / "git.com"
    batch = tmp_path / "git.cmd"
    extensionless = tmp_path / "git-native"
    for candidate in (native, batch, extensionless):
        candidate.write_text("synthetic executable fixture\n")
    native_alias = tmp_path / "trusted.exe"
    batch_alias = tmp_path / "untrusted.exe"
    extensionless_alias = tmp_path / "native-alias.exe"
    native_alias.symlink_to(native)
    batch_alias.symlink_to(batch)
    extensionless_alias.symlink_to(extensionless)
    monkeypatch.setattr(workbench_target, "sys", SimpleNamespace(platform="win32"))
    for candidate, expected in (
        (native, native),
        (native_alias, native_alias),
        (batch, None),
        (batch_alias, None),
        (extensionless, None),
        (extensionless_alias, extensionless_alias),
    ):
        monkeypatch.setenv("CODEX_SECURITY_GIT", str(candidate))
        assert workbench_target.trusted_git_executable(repository) == (
            str(expected) if expected else None
        )


@pytest.mark.cross_platform
def test_git_discovery_continues_past_repository_tools_and_batch_shims(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    repository_bin = repository / "bin"
    repository_bin.mkdir(parents=True)
    (repository / ".git").mkdir()
    batch_bin = tmp_path / "batch-bin"
    batch_bin.mkdir()
    name = "git.exe" if os.name == "nt" else "git"
    found = shutil.which(name)
    assert found
    host_git = Path(found)
    for executable in (repository_bin / name, batch_bin / "git.cmd", batch_bin / "git.bat"):
        executable.write_text("synthetic executable fixture\n")
        executable.chmod(0o700)
    monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
    monkeypatch.setenv(
        "PATH", os.pathsep.join(map(str, (repository_bin, batch_bin, host_git.parent)))
    )
    version = workbench_target.git_command(repository, "--version", text=True)
    assert Path(version.args[0]).samefile(host_git)
    assert version.returncode == 0
    assert version.stdout.startswith("git version ")

    # An explicit unavailable binding must not fall back to a different Git.
    for binding in ("", str(tmp_path / "missing-git")):
        monkeypatch.setenv("CODEX_SECURITY_GIT", binding)
        assert workbench_target.trusted_git_executable(repository) is None
    monkeypatch.setenv("CODEX_SECURITY_GIT", str(repository_bin / name))
    with pytest.raises(SystemExit, match="outside the protected repository"):
        workbench_target.trusted_git_executable(repository)


def fake_git(root):
    root.mkdir(parents=True, exist_ok=True)
    name = "git.exe" if os.name == "nt" else "git"
    binary = root / name
    binary.write_text("executable fixture")
    binary.chmod(0o700)
    return str(binary)


@pytest.mark.cross_platform
def test_scoped_git_discovery_pins_all_target_roots_and_restores_discovery(tmp_path, monkeypatch):
    first, second, host = (tmp_path / x for x in ("first", "second", "host"))
    for repository in (first, second):
        (repository / ".git").mkdir(parents=True)
    local, trusted = fake_git(second), fake_git(host)
    monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (second, host))))
    with workbench_target.scoped_git_discovery(lambda: (first, second)):
        assert workbench_target.trusted_git_executable(first) == trusted
        monkeypatch.setenv("PATH", str(second))
        assert workbench_target.trusted_git_executable(second) == trusted
    assert workbench_target.trusted_git_executable(first) == local


@pytest.mark.cross_platform
def test_unvalidated_workspace_paths_exclude_tools_without_blocking_host_git(tmp_path, monkeypatch):
    current, missing, host = (tmp_path / x for x in ("repo", "candidate", "host"))
    (current / ".git").mkdir(parents=True)
    trusted = fake_git(host)
    monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (missing, host))))

    def resolve():
        with workbench_target.scoped_git_discovery(
            lambda: (current,), recorded_git_roots=lambda: (missing,)
        ):
            return workbench_target.trusted_git_executable(current)

    assert resolve() == trusted
    fake_git(missing)
    assert resolve() == trusted


@pytest.mark.cross_platform
@pytest.mark.parametrize("missing", [False, True])
def test_scoped_git_discovery_excludes_unavailable_target_ancestor_tools(
    tmp_path, monkeypatch, missing
):
    current, old, host = (tmp_path / x for x in ("repo", "historical", "host"))
    (current / ".git").mkdir(parents=True)
    local, trusted = fake_git(old), fake_git(host)
    saved = old / "component"
    saved.mkdir()
    unknown = None
    if missing:
        saved /= "missing"
        unknown = ()
    monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (old, host))))

    def resolve(roots):
        with workbench_target.scoped_git_discovery(
            lambda: (current, saved), recorded_git_roots=lambda: roots
        ):
            return workbench_target.trusted_git_executable(current)

    assert resolve(unknown) is None
    assert resolve((old,)) == trusted
    monkeypatch.setenv("CODEX_SECURITY_GIT", local)
    assert resolve(unknown) == local


@pytest.mark.skipif(os.name == "nt", reason="requires a POSIX executable shim")
@pytest.mark.parametrize(
    ("operation", "configured"),
    [
        ("current-query", False),
        ("missing-query", False),
        ("missing-migration", False),
        ("missing-migration", True),
    ],
)
def test_workbench_commands_exclude_saved_checkout_git(
    tmp_path, monkeypatch, operation, configured
):
    current, historical = tmp_path / "requested", tmp_path / "historical"
    for target in [current, historical]:
        initialize_git_repository(target)
    saved = historical
    if operation.startswith("missing"):
        shutil.rmtree(historical / ".git")
        (historical / "surviving").mkdir()
        saved = historical / "surviving" / "missing"
    state = tmp_path / "state"
    migrating = operation == "missing-migration"
    with historical_state(state, 53 if migrating else None) as db:
        for name, path in [("current", current), ("saved", saved)]:
            insert_historical_row(
                db,
                "security_targets",
                "created",
                id=name,
                current_path=str(path),
                display_name=name,
            )
    marker = install_git_shim(
        monkeypatch, historical / "bin", tmp_path / "pinned" if configured else None
    )
    monkeypatch.chdir(current)
    if migrating:
        assert run_workbench(state, "list-scans")["scans"] == []
        with sqlite3.connect(state / "workbench.sqlite3") as db:
            identities = dict(db.execute("SELECT id, repository_identity FROM security_targets"))
        assert (identities["current"] is not None) is configured
        assert identities["saved"] is None
    else:
        assert (
            run_workbench(state, "list-global-findings", "--repository", str(current))["findings"]
            == []
        )
    assert not marker.exists()


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX executable shim")
@pytest.mark.parametrize(
    ("evidence", "configured"),
    [
        ("identity", False),
        ("generation", False),
        ("revision", False),
        ("legacy-revision", False),
        ("legacy-revision", True),
        ("legacy-unborn", False),
        ("legacy-workspace", False),
        ("legacy-directory", False),
        ("directory", False),
        ("directory", True),
    ],
)
def test_saved_git_boundary_removal_does_not_select_its_parent_tool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    workbench_api: dict[str, Any],
    evidence: str,
    configured: bool,
) -> None:
    from workbench_target_state import repository_identity

    host_git = shutil.which("git")
    assert host_git is not None
    requested, historical = (tmp_path / name for name in ("requested", "historical"))
    initialize_git_repository(requested)
    if evidence in {"legacy-unborn", "legacy-workspace"}:
        subprocess.run([host_git, "init", "-q", str(historical)], check=True)
        revision = workbench_target.git_revision(historical)
        assert revision == "unversioned"
    elif evidence in {"directory", "legacy-directory"}:
        historical.mkdir()
        revision = "unversioned"
    else:
        revision = initialize_git_repository(historical)
    saved = historical / "surviving" / "component"
    saved.mkdir(parents=True)
    identity = repository_identity(saved)
    if identity is None and evidence in {"identity", "generation"}:
        pytest.skip("filesystem does not expose repository generation evidence")
    state = tmp_path / "state"
    version = 53 if evidence == "legacy-revision" else 61 if evidence.startswith("legacy") else None
    with historical_state(state, version) as connection:
        register = workbench_api["register_security_target"]
        historical_id = register(connection, str(saved)).target_id
        if not evidence.startswith("legacy-") or evidence == "legacy-revision":
            register(connection, str(requested))
        if evidence in {"identity", "generation", "revision"}:
            # These rows predate recorded roots, but retain distinct kinds of Git evidence.
            connection.execute(
                "UPDATE security_targets SET git_checkout_root = NULL, repository_identity = ? "
                "WHERE id = ?",
                (identity if evidence == "identity" else None, historical_id),
            )
        if evidence != "identity":
            insert_historical_row(
                connection,
                "workspaces",
                "created",
                id="workspace",
                target_id=historical_id,
                target_path=str(saved),
            )
        if evidence not in {"identity", "legacy-workspace"}:
            insert_legacy_scan(
                connection,
                "created",
                id="scan",
                workspace_id="workspace",
                target_id=historical_id,
                target_path=str(saved),
                target_revision="unversioned" if evidence == "generation" else revision,
                scan_dir=str(tmp_path / "saved-scan"),
                status="complete",
                phase="reporting",
            )
            if evidence == "generation":
                connection.execute("UPDATE scans SET repository_generation = ?", (identity,))
    if evidence not in {"directory", "legacy-directory"}:
        shutil.rmtree(historical / ".git")
    tools = (
        tmp_path / "host-tools"
        if evidence in {"directory", "legacy-directory"}
        else historical / "bin"
    )
    pinned = tmp_path / "trusted-git"
    marker = install_git_shim(monkeypatch, tools, pinned if configured else None)
    monkeypatch.chdir(requested)
    assert run_workbench(state, "list-scans", "--repository", str(requested))["scans"] == []
    assert marker.exists() is (evidence == "directory" and not configured)
    assert pinned.with_suffix(".ran").exists() is configured
    if evidence == "legacy-directory":
        with sqlite3.connect(state / "workbench.sqlite3") as connection:
            connection.row_factory = sqlite3.Row
            register(connection, str(saved))
            assert (
                connection.execute(
                    "SELECT git_checkout_root FROM security_targets WHERE id = ?", (historical_id,)
                ).fetchone()[0]
                is None
            )
    if evidence == "legacy-revision":
        with sqlite3.connect(state / "workbench.sqlite3") as connection:
            identities = dict(
                connection.execute("SELECT current_path, repository_identity FROM security_targets")
            )
        assert (identities[str(requested)] is not None) is configured
        assert identities[str(saved)] is None


@pytest.mark.skipif(os.name == "nt", reason="requires a POSIX executable shim")
@pytest.mark.parametrize(("migrate", "configured"), [(False, False), (True, False), (True, True)])
def test_new_workspace_skips_git_in_its_unregistered_checkout(
    tmp_path, monkeypatch, migrate, configured
):
    repo = tmp_path / "repository"
    initialize_git_repository(repo)
    state = tmp_path / "state"
    saved = tmp_path / "saved"
    if migrate:
        initialize_git_repository(saved)
        with historical_state(state, 54) as db:
            insert_historical_row(
                db,
                "security_targets",
                "2099-01-01T00:00:00Z",
                id="saved",
                current_path=str(saved),
                display_name="Saved",
            )
    marker = install_git_shim(
        monkeypatch, repo / "bin", tmp_path / "pinned" if configured else None
    )
    monkeypatch.chdir(tmp_path)
    spelling = "~/" + os.path.relpath(repo, Path.home())
    result = run_workbench(
        state,
        "create-workspace",
        "--workspace-id",
        "00000000-0000-4000-8000-000000000001",
        "--target-path",
        spelling,
    )
    assert result["targetPath"] == str(repo)
    assert not marker.exists()
    with sqlite3.connect(state / "workbench.sqlite3") as db:
        identities = dict(
            db.execute("SELECT current_path, repository_identity FROM security_targets")
        )
    assert (identities[str(repo)] is not None) is (configured or not migrate)
    if migrate:
        assert (identities[str(saved)] is not None) is configured


def test_git_discovery_does_not_invoke_through_repository_directory_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    repository_bin = repository / "bin"
    repository_bin.mkdir(parents=True)
    (repository / ".git").mkdir()
    host_bin = tmp_path / "host-bin"
    host_bin.mkdir()
    name = "git.exe" if os.name == "nt" else "git"
    host_git = host_bin / name
    host_git.write_text("synthetic host executable\n")
    host_git.chmod(0o700)
    (repository_bin / name).symlink_to(host_git)
    alias = tmp_path / "directory-alias"
    alias.symlink_to(repository_bin, target_is_directory=True)
    monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (alias, host_bin))))
    assert workbench_target.trusted_git_executable(repository) == str(host_git)
    monkeypatch.setenv("CODEX_SECURITY_GIT", str(alias / name))
    with pytest.raises(SystemExit, match="outside the protected repository"):
        workbench_target.trusted_git_executable(repository)

    host_alias = repository / "host-alias"
    host_alias.symlink_to(host_bin, target_is_directory=True)
    monkeypatch.setenv("CODEX_SECURITY_GIT", str(host_alias / name))
    with pytest.raises(SystemExit, match="outside the protected repository"):
        workbench_target.trusted_git_executable(repository)


def test_git_discovery_preserves_symlink_parent_traversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    (repository / ".git").mkdir(parents=True)
    tools = tmp_path / "tools"
    version = tmp_path / "versions" / "v1"
    (tools / "bin").mkdir(parents=True)
    (version / "lib").mkdir(parents=True)
    (version / "bin").mkdir()
    (tools / "current").symlink_to(version / "lib", target_is_directory=True)
    name = "git.exe" if os.name == "nt" else "git"
    host_git = version / "bin" / name
    for executable in (tools / "bin" / name, host_git):
        executable.write_text("synthetic executable fixture\n")
        executable.chmod(0o700)
    path_entry = tools / "current" / ".." / "bin"
    monkeypatch.delenv("CODEX_SECURITY_GIT", raising=False)
    monkeypatch.setenv("PATH", str(path_entry))
    expected = (path_entry / name).resolve(strict=True)
    if os.name != "nt":
        assert expected == host_git
    assert workbench_target.trusted_git_executable(repository) == str(expected)


@pytest.mark.native_macos
@pytest.mark.native_windows
def test_git_target_accepts_filesystem_case_aliases(tmp_path: Path) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    alias = tmp_path / "TARGET"
    if not alias.exists():
        pytest.skip("filesystem does not support case aliases")
    assert workbench_target.git_target_metadata(alias)["reviewChangesSupported"]
    repository, pathspec = workbench_target.git_worktree_context(alias)
    assert repository.samefile(target)
    assert pathspec == "."
    scoped = target / "component"
    scoped.mkdir()
    repository, pathspec = workbench_target.git_worktree_context(alias / "COMPONENT")
    assert repository.samefile(target)
    assert (repository / pathspec).samefile(scoped)
    (scoped / "app.py").write_text("inner")
    (target / "root.py").write_text("outer")
    root_digest = workbench_target.directory_content_digest(target)
    scoped_digest = workbench_target.directory_content_digest(scoped)
    assert root_digest != scoped_digest
    assert workbench_target.directory_content_digest(alias) == root_digest
    assert workbench_target.directory_content_digest(target / "COMPONENT") == scoped_digest


@pytest.mark.cross_platform
def test_scan_paths_through_directory_aliases(tmp_path, monkeypatch, workbench_api):
    import finalize_scan_contract as finalizer

    deep_scan = workbench_api["deep_scan"]
    monkeypatch.setattr(deep_scan, "dependencies", lambda: SimpleNamespace(**workbench_api))
    parent = tmp_path.resolve() / "Scans"
    scan = parent / "Scan"
    prompts = scan / "Prompts"
    prompts.mkdir(parents=True)
    prompt = prompts / "prompt.txt"
    prompt.write_text("worker prompt")
    alias = parent.with_name("scans")
    nested = scan / "prompts"
    if os.name != "nt":
        if alias.exists():
            alias = parent.with_name("linked-scans")
            nested = scan / "linked-prompts"
        alias.symlink_to(parent, target_is_directory=True)
        nested.symlink_to(prompts, target_is_directory=True)
    root = alias / "Scan"
    file = nested / "prompt.txt"
    assert file.samefile(prompt)
    checks = [
        (lambda: workbench_api["require_canonical_scan_directory"](root), scan),
        (lambda: finalizer._require_scan_directory(root), scan),
        (
            lambda: workbench_api["artifact_path"](
                scan, str(file.relative_to(scan)), required=True
            ),
            prompt,
        ),
        (
            lambda: deep_scan.deep_scan_path(
                {"scan_dir": str(scan)}, str(file), "Prompt", kind="file"
            ),
            prompt,
        ),
        (
            lambda: finalizer._validate_scan_local_output_path(
                scan, nested / "new.json", "new.json"
            ),
            None,
        ),
    ]
    for read, expected in checks:
        if os.name == "nt":
            result = read()
            if expected is not None:
                assert Path(result).samefile(expected)
        else:
            with pytest.raises((SystemExit, finalizer.ContractError), match="non-symlink"):
                read()


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="Windows symlinks record the target type")
def test_copy_git_worktree_preserves_dangling_windows_directory_symlink(tmp_path: Path) -> None:
    source = tmp_path / "source"
    initialize_unborn_git_repository(source)
    link = source / "directory-link"
    link.symlink_to("missing", target_is_directory=True)

    destination = tmp_path / "copy"
    workbench_target.copy_git_worktree_files(source, destination, ())

    copied = destination / link.name
    assert os.readlink(copied) == os.readlink(link)
    assert copied.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_DIRECTORY


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Windows directory sharing")
@pytest.mark.parametrize(
    "case",
    [
        "in-tree",
        "separate",
        "localized",
        "scoped",
        "failed-retry",
        "check-ignore-unmatched",
        "different-pointer",
        "case-marker",
        "relative-pointer",
        "conditional",
        "scoped-conditional",
        "deep-gitfile",
    ],
)
def test_windows_root_inventory_retries_the_selected_git_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    import ctypes

    if len(tmp_path.drive) != 2 or ctypes.windll.kernel32.GetDriveTypeW(tmp_path.anchor) != 3:
        pytest.skip("requires an ordinary fixed local drive")
    source = tmp_path / "source"
    initialize_git_repository(source)
    metadata = source / ".git"
    worktree = source
    if case != "in-tree":
        worktree = tmp_path / "checkout"
        worktree.mkdir()
        spelling = metadata.as_posix()
        if case == "different-pointer":
            spelling = (tmp_path / "other-metadata").as_posix()
        if case == "relative-pointer":
            spelling = os.path.relpath(metadata, worktree)
        marker_name = ".GIT" if case == "case-marker" else ".git"
        (worktree / marker_name).write_text(f"gitdir: {spelling}\n", encoding="utf-8")
    cwd = worktree
    expected = b"README.md\0"
    scoped = case in {"scoped", "scoped-conditional"}
    if scoped:
        scope = Path("component[ab]", "nested")
        cwd = worktree / scope
        cwd.mkdir(parents=True)
        (source / scope).mkdir(parents=True)
        (source / scope / "selected.txt").write_text("selected\n", encoding="utf-8")
        git_in(source, "add", "--", (scope / "selected.txt").as_posix())
        expected = b"selected.txt\0"
    if case == "deep-gitfile":
        while len(os.fsencode(os.path.relpath(worktree / ".git", cwd))) <= len(
            os.fsencode(worktree / ".git")
        ):
            cwd /= "d"
        cwd.mkdir(parents=True)
    native = workbench_target.git_command
    args = ("ls-files", "--cached", "-z", "--", ".")
    marker = Path("..", "..", ".git") if scoped else Path(".git")
    if case == "deep-gitfile":
        marker = worktree / ".git"
    expected_status = 0
    input_data = None
    overrides = {"GIT_TRACE_SETUP": "1"}
    if case == "check-ignore-unmatched":
        for name in ("visible one", "visible two"):
            (worktree / name).mkdir()
        (worktree / ".gitignore").write_text("!visible one/\n!visible two/\n", encoding="utf-8")
        args = ("--no-literal-pathspecs", "check-ignore", "-z", "--stdin")
        input_data = b"visible one\0visible two\0"
        overrides["GIT_NOGLOB_PATHSPECS"] = "0"
        expected_status = 1
        expected = b""
    if case in {"conditional", "scoped-conditional"}:
        excludes = tmp_path / "ignore"
        excludes.write_text("visible.fixture\n", encoding="utf-8")
        include = tmp_path / "included"
        include.write_text(f'[core]\n  excludesFile = "{excludes.as_posix()}"\n', encoding="utf-8")
        config = tmp_path / "gitconfig"
        pattern = "./source/.git" if scoped else "./checkout/**"
        config.write_text(f'[includeIf "gitdir:{pattern}"]\n  path = included\n', encoding="utf-8")
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        (cwd / "visible.fixture").write_text("selected\n", encoding="utf-8")
        args = ("ls-files", "--others", "--exclude-standard", "-z", "--", "visible.fixture")
        expected = b"" if scoped else b"visible.fixture\0"
    english = subprocess.CompletedProcess([], 128, b"", b"fatal: '$GIT_DIR' too big\n")
    first = (
        subprocess.CompletedProcess([], 128, b"", b"fatal: '$GIT_DIR' zu gro\xc3\x9f\n")
        if case == "localized"
        else english
    )
    calls = []

    def reject_long_argument(target, *args, **kwargs):
        directory = kwargs["git_dir"]
        calls.append(directory)
        assert str(target) == str(cwd) and str(kwargs["work_tree"]) == str(worktree)
        if directory == metadata:
            return (
                english if (kwargs["environment_overrides"] or {}).get("LC_ALL") == "C" else first
            )
        assert directory == marker
        assert kwargs["environment_overrides"] == overrides
        assert kwargs["input_data"] == input_data
        with pytest.raises(PermissionError):
            metadata.rename(source / "moved")
        if scoped:
            for pinned in (cwd, cwd.parent):
                with pytest.raises(PermissionError):
                    pinned.rename(pinned.with_name("moved"))
        if worktree != source:
            with pytest.raises(PermissionError), (worktree / ".git").open("r+b"):
                pass
        if case == "failed-retry":
            return subprocess.CompletedProcess([], 1, b"", b"fixture read failed")
        if case == "deep-gitfile":
            return subprocess.CompletedProcess([], 0, expected, b"trace verified gitfile")
        return native(target, *args, **kwargs)

    monkeypatch.setattr(workbench_target, "git_command", reject_long_argument)
    result = workbench_target._windows_inventory_query(
        cwd,
        *args,
        git_dir=metadata,
        work_tree=worktree,
        input_data=input_data,
        environment_overrides=overrides.copy(),
    )
    if case in {"different-pointer", "relative-pointer", "case-marker"}:
        assert result is first and calls == [metadata]
    else:
        initial = [metadata, metadata] if case == "localized" else [metadata]
        assert calls == [*initial, marker]
        if case == "failed-retry":
            assert result is first
        else:
            assert result.returncode == expected_status and result.stdout == expected
            assert b"trace" in result.stderr


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Windows path semantics")
def test_root_git_marker_declines_unsupported_paths_without_opening_directories(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import windows_scan_local_files as windows_files

    monkeypatch.setattr(
        windows_files, "_GetDriveTypeW", lambda anchor: 4 if anchor == "D:\\" else 3
    )

    def unexpected_open(*_args, **_kwargs):
        pytest.fail("unsupported paths must be declined before opening directories")

    monkeypatch.setattr(windows_files, "_open_directory", unexpected_open)
    for target, metadata in (
        (r"C:\repo", r"D:\metadata"),
        (r"C:\repo", r"\\server.invalid\share\metadata"),
        (r"\\?\C:\repo", r"\\?\C:\metadata"),
        (r"\\server.invalid\share\repo", r"\\server.invalid\share\metadata"),
        (r"C:checkout", r"C:\metadata"),
        ("C:\\", r"C:\metadata"),
    ):
        with windows_files.pinned_root_git_marker(Path(target), Path(metadata)) as selected:
            assert selected is None
    root = Path(r"C:\repo")
    for cwd in (Path(r"C:\repo-other\scope"), root / ".." / "scope", Path(r"D:\repo\scope")):
        with windows_files.pinned_root_git_marker(cwd, root / ".git", work_tree=root) as selected:
            assert selected is None


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Windows drive semantics")
def test_root_git_marker_pins_the_checkout_and_metadata_on_independent_fixed_drives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from unittest.mock import MagicMock

    import windows_scan_local_files as windows_files

    root, metadata = Path(r"C:\worktree"), Path(r"D:\metadata")
    scope = root / "selected"
    marker = tmp_path / "gitfile"
    marker.write_bytes(f"gitdir: {metadata.as_posix()}\n".encode())
    drives = []
    opened = []

    def fixed_drive(anchor):
        drives.append(anchor)
        return 3

    def open_fixture(path):
        opened.append(path)
        return MagicMock(value=path)

    monkeypatch.setattr(windows_files, "_GetDriveTypeW", fixed_drive)
    monkeypatch.setattr(windows_files, "_open_directory", open_fixture)

    monkeypatch.setattr(windows_files, "_final_path", windows_files._extended_path)

    def open_marker(parent, name, context):
        assert (parent, name) == (root, ".git")
        return os.open(marker, os.O_RDONLY | os.O_BINARY), name

    monkeypatch.setattr(windows_files, "open_read_fd_with_path", open_marker)
    with windows_files.pinned_root_git_marker(scope, metadata, work_tree=root) as selected:
        assert selected == Path("..", ".git")
        assert opened == [
            Path(root.anchor),
            root,
            scope,
            Path(metadata.anchor),
            metadata,
        ]
    assert set(drives) == {root.anchor, metadata.anchor}


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Windows directory junctions")
@pytest.mark.parametrize("inside_scope", [False, True])
def test_root_git_marker_refuses_a_reparse_ancestor_before_descending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, inside_scope: bool
) -> None:
    import _winapi
    import ctypes

    import windows_scan_local_files as windows_files

    if len(tmp_path.drive) != 2 or ctypes.windll.kernel32.GetDriveTypeW(tmp_path.anchor) != 3:
        pytest.skip("requires an ordinary fixed local drive")
    cwd = tmp_path / "checkout"
    cwd.mkdir()
    ordinary = tmp_path / "ordinary"
    (ordinary / "metadata").mkdir(parents=True)
    link = (cwd if inside_scope else tmp_path) / "link"
    _winapi.CreateJunction(str(ordinary), str(link))
    metadata = cwd / ".git" if inside_scope else link / "metadata"
    scope = link / "metadata" if inside_scope else cwd
    if inside_scope:
        metadata.mkdir()
    visited = []
    open_directory = windows_files._open_directory
    resolve = Path.resolve

    def observe(path, **kwargs):
        assert link not in path.parents
        visited.append(path)
        return open_directory(path, **kwargs)

    def no_link_resolution(path, *args, **kwargs):
        assert path != link and link not in path.parents
        return resolve(path, *args, **kwargs)

    monkeypatch.setattr(windows_files, "_open_directory", observe)
    monkeypatch.setattr(Path, "resolve", no_link_resolution)
    with windows_files.pinned_root_git_marker(scope, metadata, work_tree=cwd) as selected:
        assert selected is None
    assert link in visited


@pytest.mark.native_windows
@pytest.mark.skipif(os.name != "nt", reason="requires Windows Git directory inventory")
def test_long_git_metadata_keeps_nested_directory_inventory_scoped(tmp_path: Path) -> None:
    import _winapi
    import ctypes

    if len(tmp_path.drive) != 2 or ctypes.windll.kernel32.GetDriveTypeW(tmp_path.anchor) != 3:
        pytest.skip("requires an ordinary fixed local drive")
    seed = tmp_path / "seed"
    initialize_git_repository(seed)
    git_in(seed, "config", "core.longpaths", "true")
    # More than 220 UTF-8 bytes in --git-dir without requiring a long Win32 component.
    checkout = tmp_path / ("界" * 75)
    shutil.copytree(seed, checkout)
    scope = checkout / "selected[ab]" / "component"
    scope.mkdir(parents=True)
    (scope / "source.txt").write_text("selected\n")
    (checkout / "selecteda").mkdir()
    (checkout / "selecteda" / "outside.txt").write_text("sibling\n")
    (checkout / ".gitignore").write_text("ignored/\n")
    (scope / "ignored").mkdir()
    (scope / "ignored" / "excluded.txt").write_text("ignored\n")
    external = tmp_path / "external"
    external.mkdir()
    _winapi.CreateJunction(str(external), str(scope / "empty-junction"))

    assert set(workbench_target.git_directory_snapshot_paths(scope)) == {
        scope / "source.txt",
        scope / "empty-junction",
    }


def test_copy_skips_index_paths_under_a_directory_replaced_by_a_file(tmp_path: Path) -> None:
    target = tmp_path / "target"
    initialize_git_repository(target)
    (target / "config").mkdir()
    (target / "config" / "settings.py").write_text("tracked = True\n")
    git_in(target, "add", "config")
    git_in(target, "commit", "-qm", "Add config")
    shutil.rmtree(target / "config")
    (target / "config").write_text("replacement file\n")
    destination = tmp_path / "copied"
    workbench_target.copy_git_worktree_files(target, destination, ())
    assert (destination / "config").read_text() == "replacement file\n"


@pytest.mark.cross_platform
@pytest.mark.parametrize("replacement", ["file-to-directory", "gitlink-to-file"])
def test_reviewed_patch_keeps_replaced_index_paths(tmp_path: Path, replacement: str) -> None:
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    if replacement == "gitlink-to-file":
        add_submodule_gitlink(target, revision, ".")
        git_in(target, "commit", "-qm", "record gitlink")
        revision = workbench_target.git_revision(target)
        child = target / "submodule"
    else:
        tracked = target / "README.md"
        tracked.unlink()
        tracked.mkdir()
        child = tracked / "settings.py"
    child.write_text("replacement = True\n")
    verify = prepare_reviewed_change(target, tmp_path, revision=revision)
    assert verify() == workbench_target.worktree_content_digest(target)
    child.write_text("replacement = False\n")
    with pytest.raises(SystemExit, match="changes outside the reviewed patch"):
        verify()


@pytest.mark.cross_platform
@pytest.mark.parametrize("initialized", [False, True])
def test_reviewed_patch_replays_an_unchanged_gitlink(tmp_path: Path, initialized: bool) -> None:
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    child = target / "submodule"
    if initialized:
        revision = initialize_git_repository(child)
    else:
        child.mkdir()
    add_submodule_gitlink(target, revision, ".")
    git_in(target, "commit", "-qm", "record gitlink")
    verify = prepare_reviewed_change(
        target, tmp_path, revision=workbench_target.git_revision(target)
    )
    assert verify() == workbench_target.worktree_content_digest(target)
    child.rename(tmp_path / "removed")
    with pytest.raises(SystemExit, match="changes outside the reviewed patch"):
        verify()


@pytest.mark.cross_platform
@pytest.mark.parametrize("kind", ["gitlink", "bare"])
def test_reviewed_patch_rejects_an_uninspectable_nested_checkout(tmp_path: Path, kind: str) -> None:
    target = tmp_path / "target"
    revision = initialize_git_repository(target)
    verify = prepare_reviewed_change(target, tmp_path, revision=revision)
    hidden = target / "hidden"
    if kind == "gitlink":
        git_in(target, "update-index", "--add", "--cacheinfo", f"160000,{revision},hidden")
        hidden.mkdir()
    else:
        hidden.touch()
        git_in(target, "add", "hidden")
        hidden.unlink()
        git_in(target, "init", "--bare", "hidden")
    (hidden / "extra.py").write_text("unreviewed = True\n")
    with pytest.raises(SystemExit, match="Could not inspect .*: hidden"):
        verify()


@pytest.mark.cross_platform
def test_git_context_rejects_an_unrelated_configured_worktree(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    revision = initialize_git_repository(outer)
    verify = prepare_reviewed_change(outer, tmp_path, revision=revision)
    target = outer / "target"
    unrelated = tmp_path / "unrelated"
    initialize_git_repository(target)
    unrelated.mkdir()
    git_in(target, "config", "core.worktree", str(unrelated))
    with pytest.raises(SystemExit, match="inside its Git working tree"):
        workbench_target.git_worktree_context(target)
    with pytest.raises(SystemExit, match="inside its Git working tree"):
        workbench_target.worktree_content_digest(target)
    destination = tmp_path / "copied"
    with pytest.raises(SystemExit, match="inside its Git working tree"):
        workbench_target.copy_git_worktree_files(target, destination, ())
    assert not destination.exists()
    with pytest.raises(SystemExit, match="nested Git working tree"):
        workbench_target.copy_git_worktree_files(outer, destination, ())
    # The target lies within this configured root, so only replay catches the redirect.
    git_in(target, "config", "core.worktree", outer.as_posix())
    with pytest.raises(SystemExit, match="nested Git working tree"):
        verify()


@pytest.mark.cross_platform
@pytest.mark.parametrize("case_insensitive", [False, True])
def test_deleted_candidate_sources_keep_selected_blob_despite_replacements(
    tmp_path, case_insensitive
):
    target = tmp_path / "repository"
    initialize_git_repository(target)
    files = {
        "directory.ts": b"one\rtwo\r\nthree\nfour",
        "ignored.ts": b"original\nsource",
        "link.ts": b"private\n",
    }
    for name, source in files.items():
        (target / name).write_bytes(source)
    git_in(target, "add", ".")
    git_in(target, "commit", "-qm", "sources")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()
    git_in(target, "rm", "-q", *files)
    (target / revision).write_text("revision-named file")
    (target / ".git/info/exclude").write_text("*.ts\n")
    (target / "directory.ts").mkdir()
    (target / "ignored.ts").write_text("replacement")
    outside = tmp_path / "outside"
    outside.mkdir()
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(outside), str(target / "link.ts"))
    else:
        (target / "link.ts").symlink_to(outside, target_is_directory=True)
    changes = dict(workbench_target.git_changed_paths(target, revision, revision, "local-patch"))
    assert [changes[target / name] for name in files] == ["D", "D", "D"]
    diff = {"kind": "working_tree", "baseRevision": revision, "headRevision": revision}
    sources = workbench_target.candidate_source_lines(
        target, diff, list(files), [*files, "IGNORED.TS"], case_insensitive=case_insensitive
    )
    expected = {
        "directory.ts": {"path": "directory.ts", "lineCount": 4},
        "ignored.ts": {"path": "ignored.ts", "lineCount": 2},
        "link.ts": {"path": "link.ts", "lineCount": 1},
    }
    if case_insensitive:
        expected["IGNORED.TS"] = expected["ignored.ts"]
    assert sources == expected


@pytest.mark.parametrize("case_insensitive", [False, True])
def test_candidate_aliases_use_selected_tree_and_preserve_ambiguity(
    tmp_path: Path, case_insensitive: bool
) -> None:
    target = tmp_path / "repository"
    initialize_git_repository(target)
    support = target / "Support.ts"
    support.write_text("support\nsecond\n")
    git_in(target, "add", "Support.ts")
    git_in(target, "commit", "-qm", "support source")
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()
    for name, mode, content in (
        ("Foo.ts", "100644", b"upper\n"),
        ("foo.ts", "100644", b"lower\nsecond\nthird\n"),
        ("folder/file.ts", "100644", b"nested\n"),
        ("link.ts", "120000", b"Support.ts"),
    ):
        blob = (
            subprocess.check_output(
                ["git", "hash-object", "-w", "--stdin"], cwd=target, input=content
            )
            .decode()
            .strip()
        )
        git_in(target, "update-index", "--add", "--cacheinfo", f"{mode},{blob},{name}")
    git_in(target, "commit", "-qm", "selected tree")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()
    support.unlink()
    git_in(target, "update-index", "--force-remove", "Support.ts", "Foo.ts")
    git_in(target, "commit", "-qm", "later tree")
    (target / "foo.ts").write_text("different current content\n")
    requested = ["Foo.ts", "foo.ts", "FOO.ts", "SUPPORT.TS", "./SUPPORT.TS", "LINK.TS", "FOLDER"]
    sources = workbench_target.candidate_source_lines(
        target,
        {"kind": "range", "baseRevision": base, "headRevision": head},
        ["Foo.ts", "foo.ts"],
        requested,
        case_insensitive=case_insensitive,
    )
    assert sources["Foo.ts"] == {"path": "Foo.ts", "lineCount": 1}
    assert sources["foo.ts"] == {"path": "foo.ts", "lineCount": 3}
    assert sources["FOO.ts"] == {"error": "missing"}
    for name in ("SUPPORT.TS", "./SUPPORT.TS"):
        assert sources[name] == (
            {"path": "Support.ts", "lineCount": 2} if case_insensitive else {"error": "missing"}
        )
    for name in ("LINK.TS", "FOLDER"):
        assert sources[name] == {"error": "not_file" if case_insensitive else "missing"}


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink fixture")
def test_local_diff_uses_worktree_after_staged_type_change(tmp_path: Path) -> None:
    target = tmp_path / "repository"
    initialize_git_repository(target)
    path = target / "rule.conf"
    path.write_text("original\n")
    git_in(target, "add", "rule.conf")
    git_in(target, "commit", "-qm", "add rule")
    path.unlink()
    path.symlink_to("replacement")
    git_in(target, "add", "rule.conf")
    assert workbench_target.git_changed_paths(target, "HEAD", "HEAD", "local-patch") == [
        (path, "D")
    ]
    path.unlink()
    path.write_text("original\n")
    assert workbench_target.git_changed_paths(target, "HEAD", "HEAD", "local-patch") == []
    # Restored files should resolve on disk without a baseline blob override.
    diff = {"kind": "working_tree", "baseRevision": "HEAD", "headRevision": "HEAD"}
    assert workbench_target.candidate_source_lines(target, diff, [path.name], [path.name]) == {}


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink fixture")
def test_diff_removals_read_only_the_original_regular_blobs(tmp_path: Path) -> None:
    target = tmp_path / "repository"
    initialize_git_repository(target)
    (target / "strict.conf").write_text("deny\n")
    (target / "entry.py").write_text("safe()\n")
    git_in(target, "add", ".")
    git_in(target, "commit", "-qm", "initial policy")
    git_in(target, "mv", "strict.conf", "retired.conf")
    (target / "entry.py").unlink()
    (target / "entry.py").symlink_to(tmp_path / "missing")
    git_in(target, "add", ".")
    git_in(target, "commit", "-qm", "remove original controls")
    diff = {"kind": "range", "baseRevision": "HEAD~1", "headRevision": "HEAD"}
    for detection in ("true", "false"):
        git_in(target, "config", "diff.renames", detection)
        changes = dict(workbench_target.git_changed_paths(target, "HEAD~1", "HEAD", "revisions"))
        assert changes[target / "strict.conf"] == changes[target / "entry.py"] == "D"
        for path in ("strict.conf", "entry.py"):
            source = workbench_target.candidate_source_lines(target, diff, [path], [path])
            assert source[path] == {"path": path, "lineCount": 1}


@pytest.mark.cross_platform
@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_snapshot_binds_materialized_hidden_edits_without_changing_index(tmp_path: Path, flag: str):
    target = tmp_path / "repo"
    initialize_git_repository(target)
    file = target / "README.md"
    clean = workbench_target.worktree_content_digest(target)
    git_in(target, "update-index", flag, file.name)
    git_in(target, "config", "core.hooksPath", ".git")
    hook = target / ".git" / "post-index-change"
    hook.write_bytes(b"#!/bin/sh\n: > .git/hook-ran\n")
    hook.chmod(0o700)
    os.utime(file, (1, 1))  # A stale timestamp can make git diff refresh the index.
    index = (target / ".git" / "index").read_bytes()
    assert workbench_target.worktree_content_digest(target) == clean
    assert not (target / ".git" / "hook-ran").exists()
    file.write_text("edited behind index flag")
    edited = workbench_target.worktree_content_digest(target, expected_digest=clean)
    assert edited != clean
    assert workbench_target.git_changed_paths(target, "HEAD", "HEAD", "local-patch") == [
        (file, "M")
    ]
    assert (target / ".git" / "index").read_bytes() == index
    if flag == "--skip-worktree":
        file.unlink()
        assert workbench_target.worktree_content_digest(target) == clean


@pytest.mark.cross_platform
def test_skipped_files_under_a_directory_link_do_not_depend_on_external_contents(tmp_path: Path):
    target = tmp_path / "repo"
    initialize_git_repository(target)
    directory = target / "dir"
    directory.mkdir()
    (directory / "file").write_text("tracked")
    git_in(target, "add", "dir")
    git_in(target, "commit", "-qm", "track nested file")
    git_in(target, "update-index", "--skip-worktree", "dir/file")
    shutil.rmtree(directory)
    outside = tmp_path / "outside"
    outside.mkdir()
    directory.symlink_to(outside, target_is_directory=True)
    snapshot = workbench_target.worktree_content_digest(target)
    changes = partial(workbench_target.git_changed_paths, target, "HEAD", "HEAD", "local-patch")
    original = changes()
    (outside / "file").write_text("external")
    assert changes() == original
    assert workbench_target.worktree_content_digest(target) == snapshot


@pytest.mark.cross_platform
def test_snapshot_includes_only_explicitly_selected_ignored_files(tmp_path: Path):
    target = tmp_path / "repo"
    initialize_git_repository(target)
    (target / ".git" / "info" / "exclude").write_text("*.tmp\n")
    selected = target / "selected.tmp"
    selected.write_text("original")
    snapshot = partial(
        workbench_target.worktree_content_digest, target, scope_files=(selected.name,)
    )
    original = snapshot()
    (target / "other.tmp").write_text("unrelated")
    checkout = tmp_path / "copy"
    workbench_target.copy_git_worktree_files(target, checkout, (), scope_files=(selected.name,))
    assert (checkout / selected.name).read_text() == "original"
    assert not (checkout / "other.tmp").exists()
    assert snapshot() == original
    selected.write_text("changed")
    assert snapshot() != original
    assert (
        workbench_target.worktree_content_digest(target)
        == workbench_target.clean_worktree_content_digest()
    )
