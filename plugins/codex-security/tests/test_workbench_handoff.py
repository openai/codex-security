"""Check handoff claims, releases, and continuation ownership across concurrent workbench requests."""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

import pytest
from workbench_test_support import (
    attach_continuation,
    cancel_scan,
    empty_target_paths,
    get_scan,
    mark_handoff_delivered,
    reject,
    scan_claim_command,
    scan_command,
    start_pending_scan,
    update_progress,
    workbench_transaction,
)


def new_claim(state, scan_id):
    token = str(uuid.uuid4())
    scan_claim_command(state, "claim-handoff-delivery", scan_id, token)
    return token


@pytest.mark.parametrize("mode", ("standard", "deep"))
def test_continuation_owns_scan_context_and_can_cancel_the_pending_scan(tmp_path, mode):
    state, target = empty_target_paths(tmp_path)
    _, scan_id = start_pending_scan(state, target, thread_id="original", mode=mode)
    token = new_claim(state, scan_id)
    attach_continuation(state, scan_id, token, "continuation")
    update = partial(scan_claim_command, state, "update-scan-context", scan_id)
    context = "Prioritize password reset."
    saved = update(token, "--thread-id", "continuation", "--user-context", context)
    for thread, claim, error in [
        ("original", token, "current Codex thread"),
        ("unrelated", token, "current Codex thread"),
        ("continuation", str(uuid.uuid4()), "owned by another continuation"),
    ]:
        reject(error, update, claim, "--thread-id", thread, "--user-context", "Replacement")
    for response in [saved, get_scan(state, scan_id)]:
        assert response["scan"]["userContext"] == response["workspace"]["userContext"] == context
    canceled = cancel_scan(state, scan_id, "continuation")
    assert canceled["results"]["progress"]["status"] == "canceled"


def test_racing_claims_and_confirmations_begin_one_standard_review(tmp_path):
    state, target = empty_target_paths(tmp_path)
    _, scan_id = start_pending_scan(state, target, thread_id="owner")
    tokens = [str(uuid.uuid4()), str(uuid.uuid4())]
    claim = partial(scan_claim_command, state, "claim-handoff-delivery", scan_id)
    deliver = partial(mark_handoff_delivered, state, scan_id)
    with ThreadPoolExecutor(max_workers=2) as executor:
        claims = list(executor.map(claim, tokens))
        (owner,) = {row["results"]["handoffClaimToken"] for row in claims}
        assert owner in tokens
        other = next(token for token in tokens if token != owner)
        wrong_release = scan_claim_command(state, "release-handoff-delivery", scan_id, other)
        assert wrong_release["results"]["handoffClaimToken"] == owner
        reject("delivery could not be recorded", deliver, other)
        reject("owning Codex thread", deliver, owner, "--thread-id", "other")
        deliveries = list(executor.map(deliver, [owner, owner]))
        for row in deliveries:
            result = row["results"]
            assert (result["handoffStatus"], result["handoffClaimToken"]) == ("delivered", owner)
            progress = result["progress"]
            assert progress["phase"] == "preflight"
            assert progress["phaseProgress"] == {"completed": 0, "total": 0, "unit": "checks"}
            assert progress["preflightProgress"] == {"completed": 0, "total": 0}
        reject("owned by another continuation", deliver, other, "--thread-id", "owner")
        with workbench_transaction(state) as db:
            db.execute("UPDATE scans SET target_inode=NULL WHERE id=?", (scan_id,))
        assert get_scan(state, scan_id)["scan"]["progress"]["phase"] == "preflight"
        contexts = [
            executor.submit(deliver, owner, "--thread-id", "owner", "--return-context")
            for _ in range(2)
        ]
        pair = [f.result() for f in contexts]
    [started] = [response for response in pair if "beganStandardReview" in response]
    assert started["beganStandardReview"] is True
    for response in pair:
        assert response["scan"]["targetPath"] == str(target)
        assert response["scan"]["progress"]["phase"] == "threat_model"
        assert "securityPolicyPaths" not in response


def test_deep_handoff_leaves_preflight_progress_to_coordinator(tmp_path: Path) -> None:
    state_dir, target = empty_target_paths(tmp_path)
    context = "Triage archive writes."
    _, scan_id = start_pending_scan(state_dir, target, mode="deep", user_context=context)
    claim_token = new_claim(state_dir, scan_id)

    delivered = mark_handoff_delivered(state_dir, scan_id, claim_token)

    assert delivered["results"]["progress"]["phaseProgress"] == {
        "completed": 0,
        "total": 0,
        "unit": None,
    }
    assert delivered["results"]["progress"]["preflightProgress"] == {
        "completed": 0,
        "total": 0,
    }

    with workbench_transaction(state_dir) as other_writer:
        other_writer.execute("BEGIN IMMEDIATE")
        model_progress = update_progress(
            state_dir,
            scan_id,
            "--model-update",
            "--phase",
            "discovery",
            "--claim-token",
            claim_token,
        )
    # Model progress reads database counters. The full handoff also inspects saved candidates.
    progress = delivered["results"]["progress"]
    assert progress["candidates"] == {"reportable": 0, "unresolved": 0}
    assert model_progress == {
        "deepPreflight": True,
        "scan": {
            "scanId": scan_id,
            "userContext": context,
            "progress": {**progress, "candidates": {"reportable": 0}},
        },
    }
    reject("owned by another continuation", update_progress, state_dir, scan_id, "--model-update")


def test_legacy_cleanup_reopens_a_delivered_scan_without_releasing_a_pending_claim(tmp_path):
    state, target = empty_target_paths(tmp_path)
    _, delivered = start_pending_scan(state, target)
    _, pending = start_pending_scan(state, target)
    token = new_claim(state, delivered)
    mark_handoff_delivered(state, delivered, token)
    replacement = new_claim(state, pending)
    with workbench_transaction(state) as db:
        db.execute("DELETE FROM schema_migrations WHERE version=18")
    changed = update_progress(state, delivered, "--phase", "discovery")["scan"]
    assert changed["progress"]["phase"] == "discovery"
    assert changed["handoffClaimToken"] is None
    reject("owned by another continuation", update_progress, state, pending, "--phase", "discovery")
    assert (
        mark_handoff_delivered(state, pending, replacement)["results"]["handoffStatus"]
        == "delivered"
    )


@pytest.mark.parametrize("transfer", ["expired", "released"])
def test_only_the_replacement_continuation_can_deliver_after_transfer(tmp_path, transfer):
    state, target = empty_target_paths(tmp_path)
    _, scan_id = start_pending_scan(state, target, thread_id="owner")
    token = new_claim(state, scan_id)
    replacement = str(uuid.uuid4())
    claim = partial(scan_claim_command, state, "claim-handoff-delivery", scan_id, replacement)
    attach = partial(attach_continuation, state, scan_id)
    deliver = partial(mark_handoff_delivered, state, scan_id)
    assert attach(token, "first")["results"]["continuationThreadId"] == "first"
    if transfer == "expired":
        assert claim("--take-over-stale")["results"]["handoffClaimToken"] == token
        with workbench_transaction(state) as db:
            db.execute("UPDATE scans SET handoff_claimed_at='2000-01-01T00:00:00Z'")
        assert claim()["results"]["handoffClaimToken"] == token
        claimed = claim("--take-over-stale")["results"]
    else:
        released = scan_claim_command(state, "release-handoff-delivery", scan_id, token)["results"]
        assert released["handoffClaimToken"] is released["continuationThreadId"] is None
        for command, *args in (
            ("update-progress", "--phase", "discovery"),
            ("complete-scan",),
            ("fail-scan", "--message", "Previous continuation stopped."),
        ):
            reject("owned by another continuation", scan_command, state, command, scan_id, *args)
        assert get_scan(state, scan_id)["scan"]["handoffStatus"] == "pending"
        claimed = claim()["results"]

    assert claimed["handoffClaimToken"] == replacement
    assert claimed["continuationThreadId"] is None
    for args in [(), ("--claim-token", token)]:
        reject(
            "owned by another continuation",
            update_progress,
            state,
            scan_id,
            "--phase",
            "discovery",
            *args,
        )
    assert attach(replacement, "second")["results"]["continuationThreadId"] == "second"
    reject("owning Codex thread", deliver, replacement, "--thread-id", "owner")
    saved = deliver(replacement, "--thread-id", "second")["results"]
    assert (saved["handoffStatus"], saved["handoffClaimToken"]) == ("delivered", replacement)
    assert attach(replacement, "second")["results"]["continuationThreadId"] == "second"
    reject("claim token does not match", attach, token, "second")
    reject("owned by another continuation", attach, replacement, "first")
    reject("owned by another continuation", deliver, token)
