from __future__ import annotations

import json
import runpy
import sqlite3
import subprocess
import uuid
from pathlib import Path

import pytest
from test_workbench_scan_history import (
    compare_scan_pair,
    confirmed_match,
    create_cli_scan,
    save_scan_matches,
)
from workbench_test_support import (
    add_detached_worktree,
    close_finding,
    finding_detail,
    initialize_git_repository,
    run_workbench,
    scan_finding,
)

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "workbench_db.py"


@pytest.mark.parametrize("command", ["triage", "remediation"])
def test_previous_owner_cannot_mutate_or_replay_finding_actions(tmp_path, command):
    state, root, repository = tmp_path / "state", tmp_path / "scans", tmp_path / "repository"
    revision = initialize_git_repository(repository)
    previous = create_cli_scan(state, root, repository, target_revision=revision)
    occurrence = scan_finding(state, previous)["occurrenceId"]
    request, token = str(uuid.uuid4()), str(uuid.uuid4())
    arguments = (
        ["set-finding-triage", "--occurrence-id", occurrence, "--status", "open"]
        if command == "triage"
        else [
            "request-finding-remediation",
            "--occurrence-id",
            occurrence,
            "--request-id",
            request,
            "--action-token",
            token,
        ]
    )
    run_workbench(state, *arguments)
    repository.rename(tmp_path / "previous-checkout")
    initialize_git_repository(repository)
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        before = connection.execute("SELECT * FROM finding_triage").fetchall()
    result = run_workbench(state, *arguments, check=False)
    assert result["returncode"] != 0
    assert "checkout owner" in result["stderr"]
    with sqlite3.connect(state / "workbench.sqlite3") as connection:
        assert connection.execute("SELECT * FROM finding_triage").fetchall() == before


def test_feedback_cites_the_selected_occurrence_of_an_existing_match(tmp_path):
    state, root, repository = tmp_path / "state", tmp_path / "scans", tmp_path / "repository"
    repository.mkdir()
    scans = [
        create_cli_scan(
            state, root, repository, identity_anchor=name, relative_path=f"src/{name}.py"
        )
        for name in ("first", "second")
    ]
    findings = [scan_finding(state, scan) for scan in scans]
    save_scan_matches(state, *scans, confirmed_match(*(row["occurrenceId"] for row in findings)))
    current = create_cli_scan(state, root, repository, complete=False)
    note = "Reviewed this synthetic occurrence."
    for index, expected_decisions, retry in ((0, 2, False), (1, 3, False), (1, 3, True)):
        if retry:
            unrelated = tmp_path / "unrelated"
            unrelated.mkdir()
            create_cli_scan(state, root, unrelated)
        reviewed = findings[index]
        close_finding(state, reviewed["occurrenceId"], "false_positive", note)
        (feedback,) = run_workbench(state, "get-scan-feedback", "--scan-id", current["scanId"])[
            "falsePositives"
        ]
        assert feedback["sourceScanId"] == scans[index]["scanId"]
        assert feedback["findingId"] == reviewed["findingId"]
        assert feedback["locations"][0]["path"] == reviewed["locations"][0]["path"]
        with sqlite3.connect(state / "workbench.sqlite3") as connection:
            assert (
                connection.execute("SELECT COUNT(*) FROM finding_decisions").fetchone()[0]
                == expected_decisions
            )
            assert (
                connection.execute(
                    "SELECT COUNT(*) FROM finding_triage WHERE status = 'closed'"
                ).fetchone()[0]
                == 2
            )


def test_replacement_checkout_does_not_receive_previous_owner_feedback(tmp_path):
    state, root, repository = tmp_path / "state", tmp_path / "scans", tmp_path / "repository"
    repository.mkdir()
    previous = create_cli_scan(state, root, repository)
    close_finding(
        state,
        scan_finding(state, previous)["occurrenceId"],
        "false_positive",
        "Synthetic previous-owner rationale.",
    )
    current = create_cli_scan(state, root, repository, complete=False)
    repository.rename(tmp_path / "previous-checkout")
    repository.mkdir()
    feedback = run_workbench(state, "get-scan-feedback", "--scan-id", current["scanId"])
    assert feedback["falsePositives"] == []


@pytest.mark.parametrize("linked", [False, True])
def test_related_findings_respect_the_current_owner_of_both_scans(tmp_path, linked, workbench_api):
    state, root, repository = tmp_path / "state", tmp_path / "scans", tmp_path / "repository"
    current = repository
    revision = None
    if linked:
        revision = initialize_git_repository(repository)
        current = tmp_path / "linked"
        add_detached_worktree(repository, current)
        current, repository = repository, current
    else:
        repository.mkdir()
    before = create_cli_scan(
        state, root, repository, identity_anchor="before", target_revision=revision
    )
    old_finding = scan_finding(state, before)
    after = create_cli_scan(state, root, current, identity_anchor="after", target_revision=revision)
    current_finding = scan_finding(state, after)
    # A persisted comparison may survive a later checkout replacement.
    run_workbench(
        state,
        "save-scan-comparison",
        "--before-scan-id",
        before["scanId"],
        "--after-scan-id",
        after["scanId"],
        "--matches-json",
        json.dumps(
            {
                "matches": [],
                "uncertain": [],
                "related": [
                    {
                        "beforeOccurrenceId": old_finding["occurrenceId"],
                        "afterOccurrenceId": current_finding["occurrenceId"],
                        "reason": "Synthetic related issue.",
                    }
                ],
            }
        ),
    )
    [related] = finding_detail(state, current_finding["occurrenceId"])["related"]
    assert related["occurrenceId"] == old_finding["occurrenceId"]
    repository.rename(tmp_path / "previous-checkout")
    repository.mkdir()
    if not linked:
        # A saved database from before registration enforced checkout ownership can
        # contain a scan from each owner. Keep the selected occurrence on the live one.
        identity = workbench_api["scan_history"]._stat_identity(repository.stat())
        with sqlite3.connect(state / "workbench.sqlite3") as connection:
            connection.execute(
                "UPDATE scans SET target_device = ?, target_inode = ? WHERE id = ?",
                (*identity, after["scanId"]),
            )
    detail = finding_detail(state, current_finding["occurrenceId"])
    assert detail.get("related", []) == []


def test_finding_artifacts_include_all_safe_files_and_directories(tmp_path):
    namespace = runpy.run_path(str(SCRIPT.with_name("workbench_finding_results.py")))
    relative = Path("findings/synthetic/synthetic.md")
    (tmp_path / relative).parent.mkdir(parents=True)
    (tmp_path / relative).write_text("Synthetic report.")
    expected = [relative.as_posix()]
    poc = relative.parent / "poc"
    for index in range(90):
        path = poc / f"directory-{index:03}" / "example.txt"
        (tmp_path / path).parent.mkdir(parents=True)
        (tmp_path / path).write_text("Synthetic PoC data.")
        expected.append(path.as_posix())
    for index in range(50):
        path = poc / f"example-{index:03}.txt"
        (tmp_path / path).write_text("Synthetic PoC data.")
        expected.append(path.as_posix())
    actual = namespace["finding_artifact_paths"](
        tmp_path, {"writeup": {"reportPath": relative.as_posix()}}, full_details=True
    )
    assert set(actual) == set(expected)


@pytest.mark.parametrize(
    ("left_remote", "right_remote", "related"),
    [
        ("alice@git.example:project.git", "bob@git.example:project.git", False),
        ("alice@git.example:~", "bob@git.example:~", False),
        ("alice@git.example:/~/project.git", "bob@git.example:/~/project.git", False),
        ("alice@git.example:/~/project.git", "ssh://alice@git.example/~/project.git", True),
        ("ssh://alice@git.example/%7E/project.git", "ssh://bob@git.example/%7E/project.git", False),
        ("ssh://%61lice@git.example/%7E/project.git", "alice@git.example:~/project.git", True),
        ("ssh://alice@git.example/%7E/project.git", "alice@git.example:%7E/project.git", False),
        ("ssh://%61lice@git.example/~/project.git", "%61lice@git.example:~/project.git", False),
        ("git.example:project.git", "git.example:/project.git", False),
        ("git.example:project.git", "git.example:project.git", True),
        ("alice@git.example:project.git", "alice@git.example:project.git", True),
        ("Alice@git.example:project.git", "alice@git.example:project.git", False),
        ("alice@git.example:/srv/project.git", "bob@git.example:/srv/project.git", True),
        ("ssh://alice@git.example/srv/project.git", "ssh://bob@git.example/srv/project.git", True),
        ("alice@git.example:~owner/project.git", "bob@git.example:~owner/project.git", True),
        ("ssh://alice@git.example/~/project.git", "ssh://bob@git.example/~/project.git", False),
        ("https://github.com/example/project.git", "git@github.com:example/project.git", True),
        ("https://gitlab.com/group/project.git", "git@gitlab.com:group/project.git", True),
        (
            "https://gitlab.com/group/subgroup/project.git",
            "git@GITLAB.com:group/subgroup/project.git",
            True,
        ),
        (
            "git@gitlab.com:group/project.git",
            "ssh://git@gitlab.com:22/group/project.git",
            True,
        ),
        (
            "https://gitlab.com/group/project.git",
            "ssh://git@gitlab.com:2222/group/project.git",
            False,
        ),
        ("git@gitlab.com:group/project.git", "alice@gitlab.com:group/project.git", False),
        ("git@gitlab.com:group/project.git", "git@gitlab.com:~/group/project.git", False),
        (
            "git@gitlab.com:group/project.git",
            "ssh://git@gitlab.com/~/group/project.git",
            False,
        ),
        (
            "https://bitbucket.org/workspace/project.git",
            "git@bitbucket.org:workspace/project.git",
            True,
        ),
        (
            "https://alice@bitbucket.org/workspace/project.git",
            "git@BITBUCKET.org:workspace/project.git",
            True,
        ),
        (
            "git@bitbucket.org:workspace/project.git",
            "ssh://git@bitbucket.org:22/workspace/project.git",
            True,
        ),
        (
            "https://bitbucket.org/workspace/project.git",
            "ssh://git@bitbucket.org:2222/workspace/project.git",
            False,
        ),
        (
            "git@bitbucket.org:workspace/project.git",
            "alice@bitbucket.org:workspace/project.git",
            False,
        ),
        (
            "git@bitbucket.org:workspace/project.git",
            "git@bitbucket.org:~/workspace/project.git",
            False,
        ),
        (
            "git@bitbucket.org:workspace/project.git",
            "ssh://git@bitbucket.org/~/workspace/project.git",
            False,
        ),
        (
            "https://bitbucket.org.example/workspace/project.git",
            "git@bitbucket.org.example:workspace/project.git",
            False,
        ),
        ("https://git.example/group/project.git", "git@git.example:group/project.git", False),
    ],
)
def test_explicit_clone_comparison_preserves_ssh_accounts(
    tmp_path, left_remote, right_remote, related
):
    state, root = tmp_path / "state", tmp_path / "scans"
    scans = []
    repositories = [tmp_path / "left", tmp_path / "right"]
    for repository, remote in zip(repositories, (left_remote, right_remote), strict=True):
        revision = initialize_git_repository(repository)
        subprocess.run(
            ["git", "-C", str(repository), "remote", "add", "origin", remote], check=True
        )
        scans.append(create_cli_scan(state, root, repository, target_revision=revision))
    pending = run_workbench(
        state, "list-unmatched-scan-pairs", "--repository", str(repositories[0])
    )
    assert pending["scanCount"] == 1
    compared = compare_scan_pair(state, *scans, check=False)
    assert compared["returncode"] == 0 if related else compared["returncode"] != 0
