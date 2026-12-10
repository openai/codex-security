"""Exercise patch verification and retries after failed remediation steps, including offline Git reads."""

from __future__ import annotations

import errno
import os
import sqlite3
import subprocess
import sys
import uuid
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from workbench_test_support import (
    RemediationRequest,
    close_finding,
    empty_target_paths,
    git_in,
    initialize_git_repository,
    scan_command,
    set_triage,
    start_saved_scan,
    write_completed_contract,
    write_remediation_patch,
)


@pytest.mark.parametrize("column", ["pending_action_claimed_at", "pending_action_delivered_at"])
def test_resend_compares_lease_timestamps_by_instant(pending_generation, column):
    attempt = pending_generation
    attempt.args.action_token = str(uuid.uuid4())
    resend = attempt.api["claim_finding_remediation_resend"]

    def set_timestamp(instant, offset):
        value = instant.astimezone(timezone(timedelta(hours=offset))).isoformat()
        with attempt.connection:
            attempt.connection.execute(
                f"UPDATE finding_remediation_attempts SET {column} = ? WHERE request_id = ?",
                (value, attempt.args.request_id),
            )

    now = datetime.now(timezone.utc)
    set_timestamp(now, -8)
    with pytest.raises(SystemExit, match="lease"):
        resend(attempt.connection, attempt.args)

    set_timestamp(now - timedelta(hours=1), 8)
    scan = resend(attempt.connection, attempt.args)["scan"]
    assert scan["findings"][0]["remediationState"]["actionClaimToken"] == attempt.args.action_token


def update_remediation(
    request: RemediationRequest, action_token: str, expected_version: int, state: str, *extra: str
) -> dict[str, Any]:
    result = request.update(action_token, str(expected_version), state, *extra)
    return result["scan"]["findings"][0]["remediationState"]


@pytest.mark.cross_platform
def test_generated_patch_does_not_fetch_missing_git_objects(tmp_path, workbench_api, monkeypatch):
    from workbench_source_scopes import offline_git_bytes

    repo = tmp_path / "repo"
    revision = initialize_git_repository(repo)
    missing = "e" * len(revision)
    marker = tmp_path / "remote-called"
    monkeypatch.setenv("TEST_REMOTE_MARKER", marker.as_posix())
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "file")
    monkeypatch.delenv("GIT_NO_LAZY_FETCH", raising=False)
    for key, value in {
        "attr.tree": missing,
        "core.repositoryformatversion": "1",
        "extensions.partialclone": "origin",
        "remote.origin.promisor": "true",
        "remote.origin.partialclonefilter": "blob:none",
        "remote.origin.url": repo.as_uri(),
        "remote.origin.uploadpack": 'echo invoked > "$TEST_REMOTE_MARKER"; exit 1;',
    }.items():
        git_in(repo, "config", key, value)

    patch = b"--- /dev/null\n+++ b/added\n@@ -0,0 +1 @@\n+new\n"
    workbench_api["remediation_state"].require_valid_patch(repo, patch)
    assert offline_git_bytes(repo, "cat-file", "blob", missing) is None
    assert not marker.exists()
    # An explicit transport can reach the same helper through the caller's environment.
    assert subprocess.run(["git", "ls-remote", "origin"], cwd=repo).returncode != 0
    assert marker.exists()


@pytest.mark.cross_platform
def test_patch_line_counts_can_be_zero_padded(tmp_path: Path, workbench_api):
    validate = workbench_api["remediation_state"].require_valid_patch
    patch = b"--- a/file\n+++ b/file\n@@ -1,%s +1,%s @@\n-old\n+new\n"
    padded = b"0" * 5000 + b"1"
    validate(tmp_path, patch % (padded, padded))
    with pytest.raises(SystemExit, match="omits file content"):
        validate(tmp_path, patch % (b"1", b"9" * 5000))


@pytest.mark.cross_platform
def test_binary_hunk_sizes_are_checked_before_git(tmp_path: Path, workbench_api, monkeypatch):
    remediation = workbench_api["remediation_state"]
    marker = b"GIT binary patch\nliteral 1072693248\n"
    text = b"--- /dev/null\n+++ b/note\n@@ -0,0 +1,2 @@\n+GIT binary patch\n+literal 1072693248\n"
    remediation.require_valid_patch(tmp_path, MAIL + b"\n" + marker + b"\n" + text)

    def no_git(*args, **kwargs):
        pytest.fail("Oversized binary hunk reached Git")

    monkeypatch.setattr(remediation, "git_command", no_git)
    header = b"diff --git a/asset b/asset\nindex abcd..def0 100644\n"
    forward = b"GIT binary patch\nliteral 2\nJcmZQb0ssJH0Am0E\n\n"
    saved = tmp_path / "reviewed.patch"
    for patch in (
        header + marker,
        b"diff --git a/z b/z\nGIT binary patch\nliteral 2\n" + header + marker,
        header + forward + b"delta 1072693249\n",
        header + forward + header + marker,  # No reverse hunk in the first file.
    ):
        with pytest.raises(SystemExit, match="Binary patch hunk exceeds Git"):
            remediation.require_valid_patch(tmp_path, patch)
        saved.write_bytes(patch)
        with ExitStack() as pins, pytest.raises(SystemExit, match="Binary patch hunk exceeds Git"):
            remediation.reverse_reviewed_patch(
                tmp_path, tmp_path, None, None, "", pins, saved, None
            )


@pytest.mark.cross_platform
def test_generated_patch_requires_binary_contents(
    tmp_path: Path, workbench_api, monkeypatch
) -> None:
    repository = tmp_path / "repo"
    initialize_git_repository(repository)
    target = repository / "nested" / "scan" / "target"
    target.mkdir(parents=True)
    asset = target / "asset.bin"
    asset.write_bytes(b"\0before")
    git_in(target, "add", "asset.bin")
    diff = ["git", "diff", "--relative"]
    added = subprocess.check_output([*diff, "--cached", "--binary"], cwd=target)
    git_in(target, "commit", "-qm", "Add asset")
    asset.write_bytes(b"\0after")
    summary = subprocess.check_output(diff, cwd=target)
    binary = subprocess.check_output([*diff, "--binary"], cwd=target)
    notice = summary.splitlines(keepends=True)[-1]
    prose = (
        notice.decode()
        + "Only in target: new-file\nindex 1234567..89abcde 100644\nGIT binary patch"
    )
    git_in(target, "commit", "-qam", "Update asset", "-m", prose)
    email = ["git", "format-patch", "-1", "--stdout", "--relative", "--signature", prose]
    mail = subprocess.check_output(email, cwd=target)
    mail_summary = subprocess.check_output([*email, "--no-binary"], cwd=target)
    asset.write_bytes(b"\0before")

    validate = workbench_api["remediation_state"].require_valid_patch
    hunk = b"--- a/note\n+++ b/note\n@@ -1 +1 @@\n-old\n+Binary files a/a and b/a differ\n"
    with pytest.raises(SystemExit, match="Could not parse the remediation patch"):
        validate(target, summary.removesuffix(notice))
    for incomplete in (
        summary,
        summary.rstrip(b"\n"),
        hunk + summary,
        mail_summary,
        notice + hunk,
        hunk + notice,
        hunk + b"Only in tree: new-file\n",
    ):
        with pytest.raises(SystemExit, match="--binary option"):
            validate(target, incomplete)

    data_line = binary.split(b"GIT binary patch\n", 1)[1].splitlines()[1]
    corrupt = binary.replace(data_line, b"!", 1)
    monkeypatch.setenv("GIT_TRACE", "1")
    with pytest.raises(SystemExit, match="error: corrupt binary patch"):
        validate(target, hunk + corrupt)
    validate(target, hunk + binary)
    padded = binary.replace(b" 100644\nGIT binary patch", b" 100644 \t\nGIT binary patch")
    assert padded != binary
    validate(target, padded)
    validate(target, mail)
    message = MAIL + b"\n" + binary.splitlines()[0] + b"\nThis header is an example.\n\n"
    validate(target, message + binary)
    near_miss = b"---\n" + b" 1 file changed\n" * 10000 + b"end of message\n"
    validate(target, mail.replace(b"\n---\n", b"\n" + near_miss + b"---\n", 1))
    # --no-stat with diff.suppressBlankEmpty can look like a diffstat between two files.
    deleted_dash = b"diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1,3 +1,2 @@\n---\n stays\n\n"
    validate(target, mail.partition(b"\n---\n")[0] + b"\n\n" + deleted_dash + binary)
    validate(target, mail + b"diff --git a/signature b/signature\n")
    message, signature = mail.rsplit(b"\n-- \n", 1)
    with pytest.raises(SystemExit, match="omits file content"):
        validate(target, message + b"\ndiff --git a/test b/test\n-- \n" + signature)
    validate(target, b"Files changed: note\n" + hunk)
    validate(target, added.partition(b"\n\n")[0] + b"\n\n")
    index_line = next(
        line for line in added.splitlines(keepends=True) if line.startswith(b"index ")
    )
    with pytest.raises(SystemExit, match="full object IDs"):
        validate(target, added.replace(index_line, b""))
    assert asset.read_bytes() == b"\0before"


MAIL = b"From aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa Mon Sep 17 00:00:00 2001\n"
HEADER = b"diff --git a/file b/file\n"
EDIT = b"--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n"


@pytest.mark.cross_platform
def test_quoted_no_stat_header_is_ignored_only_for_an_in_place_edit(tmp_path, workbench_api):
    validate = workbench_api["remediation_state"].require_valid_patch
    message = MAIL + b"\n" + HEADER + b"This header is an example.\n\n"
    validate(tmp_path, message + HEADER + b"index 6a69f92..3e75765 100644\n" + EDIT)
    mode = b"old mode 100644\nnew mode 100755\nindex 6a69f92..3e75765\n"
    validate(tmp_path, message + HEADER + mode + EDIT)
    # Git retains the quoted preimage of this empty deletion and cannot reverse it.
    with pytest.raises(SystemExit, match="omits file content"):
        validate(tmp_path, message + HEADER + b"deleted file mode 100644\nindex e69de29..0000000\n")


@pytest.mark.cross_platform
def test_generated_patch_compares_decoded_git_paths(tmp_path: Path, workbench_api) -> None:
    raw = (b"a/source file", b"b/source file")
    quoted = (b'"a/source file"', rb'"b/\163ource\040file"')
    mixed = (rb'"original/\163ource\040file"', b"updated/source file")
    for git_paths, (old, new) in ((raw, quoted), (quoted, raw), (raw, mixed), (quoted, mixed)):
        patch = b"diff --git %s %s\n--- %s\n+++ %s\n@@ -1 +1 @@\n-old\n+new\n" % (
            *git_paths,
            old,
            new,
        )
        workbench_api["remediation_state"].require_valid_patch(tmp_path, patch)

    # Git uses the unified paths even if the Git header names another file.
    # A suffix following a space in a directory name is still a different target.
    for header in (b"a/other b/source file", b"a/source file b/other dir/source file"):
        unrelated = patch.replace(patch.splitlines()[0], b"diff --git " + header)
        with pytest.raises(SystemExit, match="omits file content"):
            workbench_api["remediation_state"].require_valid_patch(tmp_path, unrelated)


@pytest.mark.cross_platform
def test_generated_patch_rejects_truncated_hunk_header(tmp_path: Path, workbench_api) -> None:
    validate = workbench_api["remediation_state"].require_valid_patch
    patch = EDIT + b"@@ -14 +14 @@\n-before last\n+after last\n"
    validate(tmp_path, b"@@ - a quoted header\n" + patch + b"\nPostscript\n@@ -")
    for tail in (b"@@ -", b"@@ -12,2 +12,2 @\n"):
        with pytest.raises(SystemExit, match="omits file content"):
            validate(tmp_path, EDIT + tail)
    no_newline = b"--- a/one\n+++ b/one\n@@ -1 +1 @@\n-@@ -\n+@@ -\n\\ No newline at end of file\n"
    validate(tmp_path, no_newline)
    with pytest.raises(SystemExit, match="omits file content"):
        validate(tmp_path, no_newline + b"@@ -")


@pytest.mark.cross_platform
def test_generated_patch_requires_complete_file_sections(tmp_path: Path, workbench_api) -> None:
    validate = workbench_api["remediation_state"].require_valid_patch
    hunk = b"--- a/one\n+++ b/one\n@@ -1 +1 @@\n-old\n+new\n"
    validate(tmp_path, b"Binary files " + b"path and " * 10000 + b"other text\n" + hunk)
    added = (
        b"diff --git a/added b/added\nnew file mode 100644 \t\n"
        b"--- /dev/null\n+++ b/added\n@@ -0,0 +1 @@\n+contents\n"
    )
    validate(tmp_path, added)
    with pytest.raises(SystemExit, match="omits file content"):
        validate(tmp_path, added.replace(b"100644", b"10064"))
    third = hunk.replace(b"one", b"three")
    for incomplete in (
        b"diff --git a/two b/two",
        b"diff --git a/two b/two\nnew file m\ndiff --git a/three b/three\n" + third,
        b"diff --git a/two b/two\nnew file mode 100\r\n\n",
        b"--- a/two\n",
        b"--- a/two\n+++ b/two\n" + third,
    ):
        with pytest.raises(SystemExit, match="omits file content|Could not parse"):
            validate(tmp_path, hunk + incomplete)
    validate(tmp_path, hunk + b"--- a/two\n+++ b/two\n@@ -1 +1 @@\n--- a/three\n+++ b/three\n")
    validate(tmp_path, b"--- a/one\n+++ b/one\n@@ -1 +0,0 @@\n--- a/two\n")

    for section in (
        b"diff --git a/two b/two\nold mode 100644\nnew mode 100755\n",
        b"diff --git a/two b/three\nsimilarity index 100%\nrename from two\nrename to three\n",
    ):
        validate(tmp_path, hunk + section)
        validate(tmp_path, hunk + section + b"index 1234567..1234567\n")
        with pytest.raises(SystemExit, match="omits file content"):
            validate(tmp_path, hunk + section + b"index 1234567..7654321\n")

    copy = b"diff --git a/two b/three\nsimilarity index 100%\ncopy from two\ncopy to three\n"
    validate(tmp_path, hunk + copy)


@pytest.mark.cross_platform
def test_generated_patch_rejects_gitlink_changes(tmp_path, workbench_api):
    # Even an otherwise usable text edit must not hide a gitlink section.
    for mode in (
        b"new file mode 160000",
        b"deleted file mode 160000",
        b"index 1234567..89abcde 0160000 ",
    ):
        with pytest.raises(SystemExit, match="cannot update Git submodules"):
            workbench_api["remediation_state"].require_valid_patch(
                tmp_path, EDIT + HEADER + mode + b"\n"
            )


@pytest.mark.cross_platform
def test_generated_patch_distinguishes_submodule_summaries_from_quoted_prose(
    tmp_path, workbench_api
):
    validate = workbench_api["remediation_state"].require_valid_patch
    summary = b"Submodule nested/a dependency 1234567..89abcde (rewind):\n"
    prose = MAIL + b"\n" + summary + b"\n"
    change = HEADER + EDIT.replace(b"new\n", summary) + b"-- \n" + summary
    for stat in (b"", b"---\n 1 file changed\n\n"):
        validate(tmp_path, prose + stat + change)
        with pytest.raises(SystemExit, match="cannot update Git submodules"):
            validate(tmp_path, MAIL + b"\n" + stat + summary + change)
    for entry in (
        b"Submodule nested/a dependency 0000000...1234567 (new submodule)\n",
        b"Submodule nested/a dependency contains modified content\n",
        b"Submodule nested/a dependency 1234567..89abcde:\n  > updated\n",
    ):
        with pytest.raises(SystemExit, match="cannot update Git submodules"):
            validate(tmp_path, entry + HEADER + EDIT)


@pytest.mark.cross_platform
@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_generated_patch_preserves_deletions_and_uses_target_binary_ids(
    tmp_path: Path, workbench_api, object_format: str
) -> None:
    repo = tmp_path / object_format
    other_format = "sha256" if object_format == "sha1" else "sha1"
    other = tmp_path / other_format
    for directory in (repo, other):
        subprocess.run(
            ["git", "init", "-q", f"--object-format={directory.name}", directory], check=True
        )

    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", *args], cwd=repo)

    (repo / "text").write_bytes(b"old\n")
    (repo / "empty").touch()
    (repo / "asset").write_bytes(b"\0old")
    git("add", ".")
    added = git("diff", "--cached", "--", "text")
    added_empty = git("diff", "--cached", "--abbrev=4", "--", "empty")
    (repo / "text").unlink()
    (repo / "empty").unlink()
    (repo / "asset").write_bytes(b"\0new")
    validate = workbench_api["remediation_state"].require_valid_patch
    for marker in (b"--- /dev/null", b"+++ b/text", b"@@ "):
        with pytest.raises(SystemExit, match="omits file content"):
            validate(repo, added.partition(marker)[0])
    with pytest.raises(SystemExit, match="omits file content"):
        validate(repo, git("diff", "--irreversible-delete", "--", "text"))
    text = git("diff", "--full-index", "--", "text")
    empty = git("diff", "--abbrev=4", "--", "empty")
    for patch in (text, empty, added, added_empty):
        validate(other, patch)

    binary = git("diff", "--binary", "--", "asset")
    forward_only = binary.partition(b"\n\n")[0] + b"\n\n"
    validate(repo, forward_only)
    (repo / "asset").write_bytes(b"\0old")
    subprocess.run(["git", "apply", "--no-index", "-"], cwd=repo, input=forward_only, check=True)
    assert (repo / "asset").read_bytes() == b"\0new"
    index = next(line for line in binary.splitlines() if line.startswith(b"index "))
    with pytest.raises(SystemExit, match="full object IDs"):
        validate(repo, binary.replace(index, b"index 1234567..89abcde 100644"))
    with pytest.raises(SystemExit, match="Git object format"):
        validate(other, binary)
    if object_format == "sha1":
        validate(tmp_path, binary)
    else:
        with pytest.raises(SystemExit, match="Git object format"):
            validate(tmp_path, binary)


@pytest.mark.cross_platform
def test_generate_legacy_patch_validates_seal_before_taking_writer_lock(
    pending_generation, monkeypatch
):
    attempt = pending_generation
    with attempt.connection:
        attempt.connection.execute(
            "UPDATE scans SET seal_manifest_digest = NULL WHERE id = ?", (attempt.scan_id,)
        )
    manifest = attempt.output / "scan-manifest.json"
    manifest.write_bytes(manifest.read_bytes() + b"\n")
    remediation = attempt.api["remediation_state"]
    read_seal = remediation._read_sealed_scan

    def change_after_validation(*args):
        with sqlite3.connect(attempt.database, timeout=0) as writer:
            writer.execute("BEGIN IMMEDIATE")
            sealed = read_seal(*args)
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        return sealed

    with monkeypatch.context() as patch:
        patch.setattr(remediation, "_read_sealed_scan", change_after_validation)
        with pytest.raises(SystemExit, match="sealed scan manifest changed"):
            attempt.generate()
    attempt.assert_pending()
    assert not attempt.destination.exists()
    sys.stdin.seek(0)
    result = attempt.generate()
    relative = result["findings"][0]["remediationState"]["patchPath"]
    assert (attempt.output / relative).read_bytes() == attempt.patch


@pytest.mark.cross_platform
def test_generate_hashes_and_rechecks_the_manifest(pending_generation, monkeypatch):
    attempt = pending_generation
    manifest = attempt.output / "scan-manifest.json"
    original = manifest.stat()
    fdopen = os.fdopen
    reads = []

    def check_manifest_reads(fd, *options, **kwargs):
        stream = fdopen(fd, *options, **kwargs)
        if os.path.samestat(original, os.fstat(fd)):
            read = stream.read

            def read_with_writer(*args):
                with sqlite3.connect(attempt.database, timeout=0) as writer:
                    writer.execute("BEGIN IMMEDIATE")
                    reads.append(True)
                    return read(*args)

            stream.read = read_with_writer
        return stream

    remediation = attempt.api["remediation_state"]
    stage = remediation.stage_scan_local_bytes

    @contextmanager
    def stage_and_replace(*args, **kwargs):
        with stage(*args, **kwargs) as publish:
            replacement = manifest.with_suffix(".new")
            replacement.write_bytes(manifest.read_bytes())
            os.utime(replacement, ns=(original.st_atime_ns, original.st_mtime_ns))
            replacement.replace(manifest)
            yield publish

    monkeypatch.setattr(os, "fdopen", check_manifest_reads)
    monkeypatch.setattr(remediation, "stage_scan_local_bytes", stage_and_replace)
    with pytest.raises(SystemExit, match="sealed scan manifest changed"):
        attempt.generate()
    assert reads
    attempt.assert_pending()
    assert not attempt.destination.exists()


@pytest.mark.cross_platform
@pytest.mark.parametrize("published", [False, True], ids=["staging", "digest"])
def test_cancellation_during_patch_io_wins_before_final_admission(
    pending_generation, monkeypatch, published
):
    attempt = pending_generation
    remediation = attempt.api["remediation_state"]
    with sqlite3.connect(attempt.database, timeout=0) as writer:
        writer.row_factory = sqlite3.Row

        def cancel():
            writer.commit()
            remediation.cancel_finding_remediation_request(writer, attempt.args)

        if published:
            verify = remediation.matching_patch_metadata

            def verify_with_writer(*args):
                writer.execute("BEGIN IMMEDIATE")
                result = verify(*args)
                cancel()
                return result

            monkeypatch.setattr(remediation, "matching_patch_metadata", verify_with_writer)
        else:
            stage = remediation.stage_scan_local_bytes

            @contextmanager
            def stage_with_writer(*args, **options):
                writer.execute("BEGIN IMMEDIATE")
                with stage(*args, **options) as publish:
                    cancel()
                    yield publish

            monkeypatch.setattr(remediation, "stage_scan_local_bytes", stage_with_writer)
        with pytest.raises(SystemExit, match="remediation request changed"):
            attempt.generate()
        assert writer.execute("SELECT * FROM finding_remediation_attempts").fetchall() == []
    if published:
        assert attempt.destination.read_bytes() == attempt.patch
    else:
        assert not attempt.destination.exists()
    assert not list(attempt.destination.parent.glob("*.tmp"))


@pytest.mark.cross_platform
@pytest.mark.parametrize("matching", [False, True], ids=["different-patch", "identical-patch"])
def test_generate_preserves_patch_published_by_another_writer(
    pending_generation, monkeypatch, matching
):
    attempt = pending_generation
    destination, patch = attempt.destination, attempt.patch
    winner = patch if matching else patch.replace(b"+after", b"+another")
    remediation = attempt.api["remediation_state"]
    stage = remediation.stage_scan_local_bytes
    existing = None

    @contextmanager
    def competing_patch(*args, **kwargs):
        nonlocal existing
        with stage(*args, **kwargs) as publish:
            with destination.open("xb") as other:
                other.write(winner)
            existing = destination.stat()
            yield publish

    monkeypatch.setattr(remediation, "stage_scan_local_bytes", competing_patch)
    if matching:
        result = attempt.generate()
        assert result["findings"][0]["remediationState"]["state"] == "generated"
    else:
        with pytest.raises(SystemExit, match="Patch digest does not match"):
            attempt.generate()
        attempt.assert_pending()
    assert os.path.samestat(existing, destination.stat())
    assert destination.read_bytes() == winner
    assert list(destination.parent.iterdir()) == [destination]


@pytest.mark.native_macos
@pytest.mark.skipif(os.name != "posix", reason="requires POSIX hard-link publication")
def test_generate_rejects_changed_patch_bytes_even_with_the_original_mtime(
    pending_generation, monkeypatch
):
    attempt = pending_generation
    destination, patch = attempt.destination, attempt.patch
    changed = patch.replace(b"+after", b"+other")
    link = os.link

    def overwrite_after_link(*args, **kwargs):
        link(*args, **kwargs)
        published = destination.stat()
        destination.write_bytes(changed)
        os.utime(destination, ns=(published.st_atime_ns, published.st_mtime_ns))

    monkeypatch.setattr(os, "link", overwrite_after_link)
    with pytest.raises(SystemExit, match="Patch digest does not match"):
        attempt.generate()
    attempt.assert_pending()
    assert destination.read_bytes() == changed


@pytest.mark.native_macos
@pytest.mark.skipif(os.name != "posix", reason="POSIX directory fsync")
def test_generate_retries_syncing_patch_and_new_directories_before_commit(
    pending_generation, monkeypatch
):
    attempt = pending_generation
    destination, patch = attempt.destination, attempt.patch
    parent = destination.parent
    fsync = os.fsync
    synced = []

    def fail_directory_sync(fd):
        metadata = os.fstat(fd)
        if destination.exists() and os.path.samestat(metadata, parent.stat()):
            raise OSError(errno.ENOSPC, "patch directory sync failed")
        fsync(fd)

    def record_sync(fd):
        fsync(fd)
        synced.append(os.fstat(fd))

    monkeypatch.setattr(os, "fsync", fail_directory_sync)
    with pytest.raises(SystemExit, match="patch directory sync failed"):
        attempt.generate()
    attempt.assert_pending()
    assert destination.read_bytes() == patch
    monkeypatch.setattr(os, "fsync", record_sync)
    sys.stdin.seek(0)
    result = attempt.generate()
    assert result["findings"][0]["remediationState"]["state"] == "generated"
    entry = destination
    while entry != attempt.output.parent:
        assert any(os.path.samestat(entry.stat(), info) for info in synced), entry
        entry = entry.parent


@pytest.mark.cross_platform
def test_generate_requires_the_published_patch_at_its_recorded_path(
    pending_generation, monkeypatch
):
    attempt = pending_generation
    destination, patch = attempt.destination, attempt.patch
    remediation = attempt.api["remediation_state"]
    stage = remediation.stage_scan_local_bytes
    request_dir = destination.parent
    moved = request_dir.with_name("moved-request")

    @contextmanager
    def move_published_patch(*args, **kwargs):
        with stage(*args, **kwargs) as publish:
            yield publish
        request_dir.rename(moved)

    monkeypatch.setattr(remediation, "stage_scan_local_bytes", move_published_patch)
    with pytest.raises(SystemExit, match="scan-local regular file"):
        attempt.generate()
    attempt.assert_pending()
    assert not request_dir.exists()
    assert (moved / destination.name).read_bytes() == patch


def test_failed_remediation_steps_can_retry_or_regenerate(tmp_path):
    def cancel_replacement(request, failed):
        replacement = RemediationRequest(state_dir, occurrence_id)
        token = str(uuid.uuid4())
        replacement.start(token)
        stale = request.claim_resend(str(uuid.uuid4()), check=False)
        assert "Only the latest remediation attempt" in stale["stderr"]
        assert replacement.cancel(token)["scan"]["findings"][0]["remediationState"] == failed

    state_dir, target = empty_target_paths(tmp_path)
    source = target / "source.txt"
    source.write_text("vulnerable\n")
    scan_id, scan_dir = start_saved_scan(state_dir, target, tmp_path / "scans")
    write_completed_contract(scan_dir, scan_id, target, relative_path=source.name)
    completed = scan_command(state_dir, "complete-scan", scan_id)["scan"]
    occurrence_id = str(completed["findings"][0]["occurrenceId"])

    request = RemediationRequest(state_dir, occurrence_id)
    action_token = str(uuid.uuid4())
    request.start(action_token)
    request.mark_delivered(action_token)
    destination = (
        scan_dir / f"artifacts/remediation/{occurrence_id}/{request.id}/{action_token}.patch"
    )
    generation = (action_token, "1", "generated", "--patch-stdin")
    proposed_patch = "--- a/source.txt\n+++ b/source.txt\n@@ -1 +1 @@\n-vulnerable\n+updated\n"
    for invalid_patch in ("", " \t\n", "Updated the source.\n", proposed_patch.removesuffix("\n")):
        rejected = request.update(*generation, input_text=invalid_patch, check=False)
        assert rejected["returncode"] != 0
        assert "Could not parse the remediation patch" in rejected["stderr"]
        assert not destination.exists()

    destination.parent.mkdir(parents=True, exist_ok=True)
    write_remediation_patch(destination)
    existing_patch = destination.read_bytes()
    rejected = request.update(*generation, input_text=proposed_patch, check=False)
    assert rejected["returncode"] != 0
    save_error = rejected["stderr"].strip()
    assert "Could not save the remediation patch" in save_error
    assert destination.read_bytes() == existing_patch
    failed = update_remediation(
        request,
        action_token,
        1,
        "failed",
        "--summary",
        save_error,
    )
    assert failed["summary"] == save_error
    assert failed["pendingAction"] == "generate"
    cancel_replacement(request, failed)
    assert failed["actionClaimToken"] is None
    assert failed["actionDeliveredAt"] is None

    closed = close_finding(
        state_dir,
        occurrence_id,
        "wont_fix",
        "Closing is allowed after the remediation worker has failed.",
    )["scan"]
    assert closed["findings"][0]["triage"]["status"] == "closed"
    set_triage(state_dir, occurrence_id, "open")

    resend_token = str(uuid.uuid4())
    resent = request.claim_resend(resend_token)["scan"]
    assert resent["findings"][0]["remediationState"]["actionClaimToken"] == resend_token
    delivered = request.mark_delivered(resend_token)["scan"]
    assert delivered["findings"][0]["remediationState"]["actionDeliveredAt"]
    canceled = request.cancel(resend_token)["scan"]["findings"][0]["remediationState"]
    assert canceled["state"] == "failed"
    assert canceled["pendingAction"] == "generate"
    assert canceled["actionClaimToken"] is None
    replayed = request.cancel(resend_token)["scan"]["findings"][0]["remediationState"]
    assert replayed == canceled

    resend_token = str(uuid.uuid4())
    request.claim_resend(resend_token)

    failed_request_id = request.id
    request = RemediationRequest(state_dir, occurrence_id)
    action_token = str(uuid.uuid4())
    blocked = request.start(action_token, check=False)
    assert blocked["returncode"] != 0
    with sqlite3.connect(state_dir / "workbench.sqlite3") as connection:
        connection.execute(
            """
            UPDATE finding_remediation_attempts
            SET pending_action_claimed_at = ?
            WHERE request_id = ?
            """,
            ("2000-01-01T00:00:00Z", failed_request_id),
        )
    regenerated = request.start(action_token)["scan"]["findings"][0]["remediationState"]
    assert regenerated["state"] == "requested"

    no_newline_patch = proposed_patch + r"\ No newline at end of file"
    generated = request.update(
        action_token,
        "1",
        "generated",
        "--patch-stdin",
        input_text=no_newline_patch,
    )["scan"]["findings"][0]["remediationState"]
    patch_path = scan_dir / generated["patchPath"]
    assert patch_path.read_text(encoding="utf-8") == no_newline_patch

    apply_token = str(uuid.uuid4())
    request.request_action("2", "apply", apply_token)
    apply_command = ["git", "apply", "--no-index", str(patch_path)]
    for version in (3, 4):
        failed = update_remediation(
            request, apply_token, version, "failed", "--summary", "Interrupted apply"
        )
        assert failed["pendingAction"] == "apply"
        if version == 3:
            cancel_replacement(request, failed)
        apply_token = str(uuid.uuid4())
        request.claim_resend(apply_token)
        if version == 3:
            assert source.read_text() == "vulnerable\n"
            subprocess.run(apply_command, cwd=target, check=True)
        assert source.read_text() == "updated"
    applied = update_remediation(
        request, apply_token, 5, "applied", "--base-revision", "unversioned"
    )
    assert applied["state"] == "applied"
    assert applied["summary"] is None

    verify_token = str(uuid.uuid4())
    request.request_action("6", "verify", verify_token)
    request.mark_delivered(verify_token)
    update_remediation(request, verify_token, 7, "verifying", "--base-revision", "unversioned")
    failed = update_remediation(
        request,
        verify_token,
        8,
        "failed",
        "--summary",
        "Verification could not reach the dependency registry from the sandbox.",
    )
    assert failed["pendingAction"] == "verify"
    assert failed["actionClaimToken"] is None
    assert failed["actionDeliveredAt"] is None
    canceled = request.cancel(verify_token)["scan"]["findings"][0]["remediationState"]
    assert canceled == failed
    cancel_replacement(request, failed)
    verify_retry_token = str(uuid.uuid4())
    request.claim_resend(verify_retry_token)
    delivered = request.mark_delivered(verify_retry_token)["scan"]["findings"][0][
        "remediationState"
    ]
    assert delivered["actionDeliveredAt"]
    canceled = request.cancel(verify_retry_token)["scan"]["findings"][0]["remediationState"]
    assert canceled["state"] == "failed"
    assert canceled["pendingAction"] == "verify"
    assert canceled["summary"] == failed["summary"]
    assert canceled["version"] == failed["version"]
    assert canceled["actionClaimToken"] is None
    assert canceled["actionClaimedAt"] is None
    assert canceled["actionDeliveredAt"] is None
    verify_retry_token = str(uuid.uuid4())
    request.claim_resend(verify_retry_token)
    verified = update_remediation(
        request,
        verify_retry_token,
        9,
        "verified",
        "--base-revision",
        "unversioned",
        "--verification-summary",
        "Focused regression tests passed after permission was granted.",
    )
    assert verified["state"] == "verified"
    assert verified["summary"] is None
