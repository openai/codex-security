"""Check registered Deep Scan targets before their first worker starts."""

from __future__ import annotations

import errno
import json
import os
import sqlite3
import stat
import sys
from collections.abc import Sequence
from contextlib import ExitStack, closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from snapshot_sqlite import readonly_sqlite_uri
from workbench_schema import migration_target_paths, recorded_git_checkout_roots
from workbench_target import SOURCE_METADATA_DIRECTORIES, git_directory_paths, scoped_git_discovery


def check_selected_targets(
    root: Path, selections: list[str], file_paths: list[str], exclusions: Sequence[str] = ()
) -> None:
    files = set(file_paths)
    omitted = set(exclusions)

    def excluded(path: Path) -> bool:
        if not omitted:
            return False
        relative = path.relative_to(root)
        return relative.as_posix() in omitted or any(
            parent.as_posix() in omitted for parent in relative.parents
        )

    def check_path(selection: str) -> tuple[Path, bool]:
        relative = Path(selection)
        if (
            not selection
            or relative.anchor
            or ".." in relative.parts
            or (os.name == "nt" and ":" in selection)
        ):
            raise ValueError(f"Scope must be inside repo: {selection}")
        mode = root.lstat().st_mode
        if not stat.S_ISDIR(mode):
            raise ValueError(f"Deep Scan repository is no longer a directory: {root}")
        target = root
        for part in relative.parts:
            target /= part
            info = target.lstat()
            mode = info.st_mode
            if stat.S_ISLNK(mode) or getattr(info, "st_reparse_tag", 0) & 0x20000000:
                raise ValueError(f"Requested scope must not contain symbolic links: {target}")
        if not target.resolve(strict=True).is_relative_to(root):
            raise ValueError(f"Scope must be inside repo: {target}")
        regular = stat.S_ISREG(mode)
        if selection in files and not regular:
            raise ValueError(f"Selected file is no longer a regular file: {selection}")
        if not regular and not stat.S_ISDIR(mode):
            raise OSError(errno.ENOTDIR, "Expected a regular file or directory", str(target))
        return target, regular

    # Every selection must be valid, even when another file or directory is usable.
    selected = []
    for selection in selections:
        target, _ = check_path(selection)
        if not excluded(target):
            selected.append(selection)
    if not files.isdisjoint(selected):
        return

    failure = None

    def record_error(exc: OSError) -> None:
        nonlocal failure
        if failure is None:
            failure = exc

    def has_content(selection: str) -> bool:
        target, regular = check_path(selection)
        if regular:
            return True
        paths = git_directory_paths(target, onerror=record_error)
        if paths is not None:
            for path in paths:
                if excluded(path):
                    continue
                try:
                    info = path.lstat()
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except OSError as exc:
                    record_error(exc)
                    continue
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or getattr(info, "st_reparse_tag", 0) & 0x20000000
                ):
                    return True
            return False

        # Unlike os.walk, scandir can stop before reading the rest of a large directory.
        pending = [selection]
        while pending:
            current = pending.pop()
            try:
                target, regular = check_path(current)
                if regular:
                    return True
                with os.scandir(target) as entries:
                    for entry in entries:
                        if entry.name in SOURCE_METADATA_DIRECTORIES or (
                            omitted and excluded(target / entry.name)
                        ):
                            continue
                        if not entry.is_dir(follow_symlinks=False):
                            return True
                        # Preserve link entries as content without traversing their targets.
                        if (
                            getattr(entry.stat(follow_symlinks=False), "st_reparse_tag", 0)
                            & 0x20000000
                        ):
                            return True
                        pending.append(str(Path(entry.path).relative_to(root)))
            except OSError as exc:
                record_error(exc)
        return False

    for selection in selected:
        try:
            if has_content(selection):
                return
        except OSError as exc:
            record_error(exc)
    if failure is not None:
        raise failure
    raise ValueError("Deep Scan target is empty; no security audit was performed.")


if __name__ == "__main__":
    request = json.load(sys.stdin)
    try:
        root = Path(request["targetPath"])
        with ExitStack() as stack:
            database = request.get("workbenchDatabasePath")
            if database and "CODEX_SECURITY_GIT" not in os.environ:
                connection = stack.enter_context(
                    closing(sqlite3.connect(readonly_sqlite_uri(Path(database)), uri=True))
                )
                connection.row_factory = sqlite3.Row
                stack.enter_context(
                    scoped_git_discovery(
                        lambda: [*migration_target_paths(connection), root],
                        recorded_git_roots=lambda: recorded_git_checkout_roots(connection),
                    )
                )
            check_selected_targets(
                root, request["includePaths"], request["filePaths"], request.get("excludePaths", ())
            )
    except (OSError, ValueError, sqlite3.Error) as exc:
        sys.exit(str(exc))
