"""Require recovered deadline findings and worker closeouts to satisfy the completed scan contract."""

from __future__ import annotations

import copy
import json
import os

import pytest
from publication_fixtures import worker_finding
from workbench_test_support import (
    pending_review,
    review_surface,
    saved_draft,
    select_checkpoint,
    write_checkpoint,
    write_result_draft,
)


def save_worker_result(output, draft, *, checkpoint):
    if checkpoint:
        result = write_checkpoint(output / "checkpoints", draft, mtime_ns=200)
        select_checkpoint(output, result, mtime_ns=300)
    else:
        result = output / "result.json"
        write_result_draft(result, draft, mtime_ns=200)
    return result


def assert_preserved(scan, original):
    sources = scan.manifest()["preservedSources"]
    for path, contents in original.items():
        assert path.relative_to(scan.scan_dir).as_posix() in sources
        assert path.read_bytes() == contents


@pytest.mark.parametrize(
    "source,marker",
    [
        ("result", "false"),
        ("checkpoint", None),
        ("archived-checkpoint", 0),
        ("result", 1),
        ("checkpoint", 1),
        ("result", False),
        ("result", True),
        ("result", "omitted"),
        ("archived-checkpoint", True),
    ],
)
def test_deadline_requires_boolean_completion_before_superseding_worker_history(
    deadline_scan, source, marker
):
    scan = deadline_scan
    _, output = scan.canceled_discovery_output(attempt=2)
    if source == "archived-checkpoint":
        output = output.parent / "attempts" / "attempt-1"
    earlier = worker_finding(scan, "earlier-worker-finding")
    rejected = worker_finding(scan, "rejected-worker-finding")
    rejected["provenance"]["candidateId"] = "rejected-worker-finding"
    checkpoint = scan.checkpoint(
        output,
        findings=[earlier, rejected],
        deferred=[{"id": "review", "reason": "Review remains."}],
        mtime_ns=100,
    )
    sibling = worker_finding(scan, "latest-valid-sibling")
    latest = saved_draft(
        scan.scan_id,
        complete=marker,
        findings=[sibling],
        surfaces=[
            review_surface(
                "rejected-outcome",
                "Rejected after review",
                "rejected",
                candidate_id="rejected-worker-finding",
            )
        ],
        closures=[{"id": "review", "reason": "Review completed."}],
    )
    if marker == "omitted":
        latest.pop("complete")
    result = save_worker_result(output, latest, checkpoint=source != "result")
    original = {path: path.read_bytes() for path in (checkpoint, result)}

    completed = scan.finish_deadline()

    terminal = marker is True or marker == "omitted"
    invalid = not isinstance(marker, bool) and marker != "omitted"
    findings = scan.published_findings()
    titles = {finding["title"] for finding in findings}
    assert sibling["title"] in titles
    assert rejected["title"] not in titles
    if not terminal or source == "result":
        assert (earlier["title"] in titles) == (not terminal)
    coverage = scan.review()
    assert any(row["reason"] == "Review remains." for row in coverage["deferred"]) == (not terminal)
    assert (
        any(
            "Invalid complete marker" in warning and result.name in warning
            for warning in completed["warnings"]
        )
        == invalid
    )
    assert_preserved(scan, original)


# Each source feeds the same per-finding validator. Exercise each rejection in isolation.
@pytest.mark.parametrize(
    ("source", "invalid"),
    [
        ("result", "rationale"),
        ("result", "remediation"),
        ("checkpoint", "code_evidence"),
        ("archived-result", "sourceFindingIds"),
    ],
)
def test_deadline_validates_each_recovered_finding_against_the_completed_contract(
    deadline_scan, source, invalid
):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output(attempt=2)
    if source == "archived-result":
        scan.checkpoint(output, deferred=[{"reason": "Retry review remains unfinished."}])
        output = output.parent / "attempts" / "attempt-1"
    earlier = worker_finding(scan, "earlier-worker-finding")
    rejected = worker_finding(scan, "rejected-worker-finding")
    rejected["provenance"]["candidateId"] = "rejected-worker-finding"
    checkpoint = scan.checkpoint(
        output,
        findings=[earlier, rejected],
        deferred=[
            {"id": "review", "reason": "Review remains."},
            {"id": "finished", "reason": "Separate review remains."},
        ],
        mtime_ns=100,
    )
    sibling = worker_finding(scan, "valid-worker-sibling")
    malformed = (
        copy.deepcopy(earlier)
        if invalid == "remediation"
        else worker_finding(scan, "malformed-worker-finding")
    )
    malformed["provenance"]["candidateId"] = "malformed-worker-finding"
    if invalid == "rationale":
        malformed["severity"]["rationale"] = " \t "
    elif invalid == "remediation":
        malformed.pop(invalid)
    elif invalid == "code_evidence":
        malformed["code_evidence"] = []
    else:
        malformed["provenance"]["sourceFindingIds"] = ["source-finding", "source-finding"]
    latest = saved_draft(
        scan.scan_id,
        complete=True,
        findings=[malformed, sibling],
        surfaces=[
            review_surface(
                "reported-outcome",
                "Unverified finding",
                "reported",
                candidate_id="malformed-worker-finding",
            ),
            review_surface(
                "rejected-outcome",
                "Rejected after review",
                "rejected",
                candidate_id="rejected-worker-finding",
            ),
        ],
        closures=[{"id": "finished", "reason": "Separate review completed."}],
    )
    result = save_worker_result(output, latest, checkpoint=source == "checkpoint")
    original = {path: path.read_bytes() for path in (checkpoint, result)}
    if source == "archived-result":
        selected = write_checkpoint(output / "checkpoints", latest, mtime_ns=200)
        select_checkpoint(output, selected, mtime_ns=300)
        original[selected] = selected.read_bytes()

    completed = scan.finish_deadline()

    findings = scan.published_findings()
    assert {finding["title"] for finding in findings} == {
        scan.findings[0]["title"],
        earlier["title"],
        sibling["title"],
    }
    retained = next(finding for finding in findings if finding["title"] == sibling["title"])
    assert retained["provenance"]["workerId"] == worker_id
    coverage = scan.review()
    assert any(row["reason"] == "Review remains." for row in coverage["deferred"])
    assert not any(row["reason"] == "Separate review remains." for row in coverage["deferred"])
    surfaces = {row["label"]: row for row in coverage["surfaces"]}
    assert surfaces["Unverified finding"]["disposition"] == "needs_follow_up"
    assert surfaces["Rejected after review"]["disposition"] == "rejected"
    assert any(invalid in warning and result.name in warning for warning in completed["warnings"])
    assert any(invalid in item["reason"] for item in coverage["deferred"])
    assert_preserved(scan, original)


def test_deadline_salvages_valid_sibling_from_an_archived_result_without_a_head(deadline_scan):
    scan = deadline_scan
    worker, output = scan.canceled_discovery_output(attempt=2)
    archived = output.parent / "attempts" / "attempt-1"
    archived.mkdir(parents=True)
    invalid = worker_finding(scan, "malformed")
    invalid.pop("remediation")
    draft = saved_draft(
        scan.scan_id, complete=True, findings=[worker_finding(scan, "valid"), invalid]
    )
    result = save_worker_result(archived, draft, checkpoint=False)
    original = result.read_bytes()
    scan.checkpoint(output, deferred=[{"reason": "Retry remains unfinished."}])
    completed = scan.finish_deadline()
    assert completed["findingCount"] == 2
    findings = {row["title"]: row for row in scan.published_findings()}
    assert findings["valid"]["provenance"]["workerId"] == worker
    assert "malformed" not in findings
    assert any("remediation" in warning for warning in completed["warnings"])
    assert_preserved(scan, {result: original})


@pytest.mark.parametrize(
    "model",
    [
        {"assets": []},
        {"summary": "Invalid " + chr(0xD800)},
        {"summary": "Reviewed boundaries."},
        {"format": "markdown", "content": "# Reviewed boundaries"},
    ],
)
def test_deadline_recovers_optional_worker_model_without_losing_findings(deadline_scan, model):
    scan = deadline_scan
    _, output = scan.canceled_discovery_output()
    finding = worker_finding(scan, "worker-model-finding")
    draft = {**saved_draft(scan.scan_id, findings=[finding]), "threatModel": model}
    checkpoint = write_checkpoint(output / "checkpoints", draft)
    original = checkpoint.read_bytes()

    completed = scan.finish_deadline()

    assert len(scan.published_findings()) == 2
    manifest = scan.manifest()
    invalid = "assets" in model or chr(0xD800) in model.get("summary", "")
    if invalid:
        assert "threatModel" not in manifest
        assert any(
            "threat model" in warning and checkpoint.name in warning
            for warning in completed["warnings"]
        )
    else:
        assert manifest["threatModel"] == {**model, "origin": "recovered"}
    assert checkpoint.read_bytes() == original


@pytest.mark.parametrize(
    "invalid", ["threatModel", "rationale", "remediation", "reportPath", "surfaces", "receiptRefs"]
)
def test_deadline_rejects_invalid_reduced_files_before_worker_salvage(deadline_scan, invalid):
    scan = deadline_scan
    _, output = scan.canceled_discovery_output()
    scan.checkpoint(output, findings=[worker_finding(scan, "valid-worker-finding")])
    if invalid == "threatModel":
        file = scan.scan_dir / "scan-manifest.json"
        document = json.loads(file.read_text())
        document["scan"]["threatModel"] = {"assets": []}
    elif invalid in {"surfaces", "receiptRefs"}:
        file = scan.scan_dir / "coverage.json"
        surfaces = [
            review_surface(
                "accepted", "Accepted review", "no_issue_found", receipts=["artifacts/missing.txt"]
            )
        ]
        document = {**scan.coverage, "surfaces": "invalid" if invalid == "surfaces" else surfaces}
    else:
        file = scan.scan_dir / "findings.json"
        finding = scan.findings[0]
        if invalid == "rationale":
            finding["severity"]["rationale"] = " \t "
        elif invalid == "remediation":
            finding.pop("remediation")
        else:
            finding["writeup"] = {"reportPath": "../invalid.md"}
        document = {"findings": [finding]}
    valid = file.read_bytes()
    file.write_text(json.dumps(document))
    before = file.read_bytes()
    with pytest.raises(scan.api["saved_results"].ContractError, match=invalid):
        scan.finish(terminal_reason="capped")
    assert file.read_bytes() == before
    assert scan.run_row()["status"] == "running"
    file.write_bytes(valid)
    assert scan.finish_deadline()["findingCount"] == 2


def test_deadline_validates_unicode_per_record_and_keeps_valid_siblings(deadline_scan):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output()
    good = "Reviewed Résumé 😀"
    label = f"  {good}  "
    bad = "Review " + chr(0xD800)
    texts = [good, bad]
    scan.checkpoint(
        output,
        mtime_ns=100,
        deferred=[
            {"id": "closed", "reason": "Closed review."},
            {"id": "pending", "reason": "Open review."},
        ],
    )
    draft = saved_draft(
        scan.scan_id,
        complete=True,
        findings=[
            {**worker_finding(scan, key), "summary": text}
            for key, text in zip(("good", "bad"), texts)
        ],
        surfaces=[
            review_surface(str(i), text, "reported") for i, text in enumerate([label, bad, " \t "])
        ],
        deferred=[{"id": str(i), "reason": text} for i, text in enumerate(texts)],
        closures=[{"id": "closed", "reason": good}, {"id": "pending", "reason": bad}],
    )
    draft["coverage"].update(
        openQuestions=texts,
        explicitExclusions=[
            {"pattern": f"vendor/{i}", "reason": text} for i, text in enumerate(texts)
        ],
    )
    result = save_worker_result(output, draft, checkpoint=True)
    original = result.read_bytes()
    completed = scan.finish_deadline()
    findings = {row["title"]: row["summary"] for row in scan.published_findings()}
    assert findings["good"] == good
    assert "bad" not in findings
    coverage = scan.review()
    surfaces = [row["label"] for row in coverage["surfaces"] if row.get("workerId") == worker_id]
    assert surfaces == [label]
    assert [row["question"] for row in coverage["openQuestions"]] == [good]
    assert [row["reason"] for row in coverage["explicitExclusions"]] == [good]
    reasons = {item["reason"] for item in coverage["deferred"]}
    assert {good, "Open review."} <= reasons
    assert "Closed review." not in reasons
    assert bad not in json.dumps(coverage, ensure_ascii=False)
    warnings = completed["warnings"]
    for field in (
        "finding",
        "surfaces",
        "openQuestions",
        "explicitExclusions",
        "deferred",
        "resolvedDeferred",
    ):
        assert any(field in warning and "well-formed Unicode" in warning for warning in warnings), (
            warnings
        )
    assert any("label: expected a non-empty string" in warning for warning in warnings)
    assert_preserved(scan, {result: original})


def test_deadline_recovers_historical_closure_text_without_losing_a_valid_sibling(deadline_scan):
    scan = deadline_scan
    _, output = scan.canceled_discovery_output()
    previous = scan.checkpoint(
        output,
        deferred=[
            {"id": "review", "reason": "First review pending."},
            {"id": "sibling", "reason": "Valid sibling review pending."},
        ],
        mtime_ns=100,
    )
    draft = saved_draft(
        scan.scan_id,
        complete=True,
        closures=[
            {"id": "review", "reason": "\u0085"},
            {"id": "sibling", "reason": "Valid sibling review completed."},
        ],
    )
    checkpoint = write_checkpoint(output / "checkpoints", draft)
    result = output / "result.json"
    result.write_text(json.dumps(draft))
    head = select_checkpoint(output, checkpoint)
    for path in (checkpoint, result, head):
        os.utime(path, ns=(200, 200))
    original = {path: path.read_bytes() for path in (previous, checkpoint, result)}

    completed = scan.finish_deadline()

    assert completed["progress"]["status"] == "complete"
    coverage = scan.review()
    pending = {row["reason"] for row in coverage["deferred"]}
    assert "First review pending." in pending
    assert "Valid sibling review pending." not in pending
    report = (scan.scan_dir / "report.md").read_text()
    assert "First review pending." not in report
    assert "Valid sibling review pending." not in report
    assert any("expected a non-empty string" in warning for warning in completed["warnings"])
    assert_preserved(scan, original)


@pytest.mark.parametrize(
    "terminal_findings,malformed,selected_head",
    [
        (True, None, False),
        (False, None, False),
        (True, "surface", True),
        (False, "surface", False),
        (True, "closure", False),
        (False, "missing-receipt", False),
        (True, "disposition", False),
        (False, "receipt-array", False),
    ],
)
def test_malformed_terminal_coverage_preserves_only_earlier_coverage(
    deadline_scan, terminal_findings, malformed, selected_head
):
    scan = deadline_scan
    worker_id, output = scan.canceled_discovery_output()
    finding = worker_finding(scan, "earlier-worker-finding")
    rejected = worker_finding(scan, "rejected-sibling")
    rejected["provenance"]["candidateId"] = "rejected-sibling"
    surface = review_surface("entry", "Unfinished review")
    checkpoint = scan.checkpoint(
        output,
        findings=[finding, rejected],
        surfaces=[surface],
        deferred=[
            pending_review("review", "Review remains.", "entry"),
            {"id": "finished", "reason": "Separate review remains."},
        ],
        mtime_ns=100,
    )
    invalid_surface = copy.deepcopy(surface)
    if malformed == "surface":
        invalid_surface.pop("label")
    else:
        invalid_surface.update(id="latest", label="Latest review", disposition="no_issue_found")
        if malformed == "missing-receipt":
            invalid_surface["receiptRefs"] = ["artifacts/missing.txt"]
        elif malformed == "disposition":
            invalid_surface["disposition"] = "unknown"
        elif malformed == "receipt-array":
            invalid_surface["receiptRefs"] = "invalid"
    closures = [{"id": "finished", "reason": "Separate review completed."}]
    if malformed == "closure":
        closures.append({"id": "review", "reason": "Invalid " + chr(0xD800)})
    terminal = saved_draft(
        scan.scan_id,
        complete=True,
        findings=[finding] if terminal_findings else [],
        surfaces=[
            review_surface(
                "sibling-outcome", "Sibling reviewed", "rejected", candidate_id="rejected-sibling"
            ),
            *([invalid_surface] if malformed not in (None, "closure") else []),
        ],
        closures=closures,
    )
    result = save_worker_result(output, terminal, checkpoint=selected_head)
    original = {path: path.read_bytes() for path in (checkpoint, result)}

    scan.finish_deadline()

    findings = scan.published_findings()
    assert any(row["title"] == finding["title"] for row in findings) == terminal_findings
    assert all(row["title"] != rejected["title"] for row in findings)
    coverage = scan.review()
    assert any(
        row.get("workerId") == worker_id and row["label"] == surface["label"]
        for row in coverage["surfaces"]
    ) == bool(malformed)
    assert any(row["reason"] == "Review remains." for row in coverage["deferred"]) == bool(
        malformed
    )
    assert not any(row["reason"] == "Separate review remains." for row in coverage["deferred"])
    assert (
        next(row for row in coverage["surfaces"] if row["label"] == "Sibling reviewed")[
            "disposition"
        ]
        == "rejected"
    )
    if malformed in {"missing-receipt", "disposition", "receipt-array"}:
        latest = next(row for row in coverage["surfaces"] if row["label"] == "Latest review")
        assert latest["disposition"] == "needs_follow_up"
        assert latest["receiptRefs"] == []
    assert {path: path.read_bytes() for path in original} == original


@pytest.mark.parametrize("canceled_worker", [False, True])
def test_optional_export_failure_does_not_block_deadline(
    deadline_scan, tmp_path, capsys, canceled_worker
):
    scan = deadline_scan
    sentinel = tmp_path / "untouched.sarif"
    sentinel.write_text("Preserve this file.\n")
    export = scan.scan_dir / "exports" / "results.sarif"
    export.parent.mkdir()
    export.symlink_to(sentinel)
    if canceled_worker:
        _, output = scan.canceled_discovery_output()
        scan.checkpoint(output, findings=[worker_finding(scan, "saved-worker-finding")])

    completed = scan.finish_deadline()

    assert completed["progress"]["status"] == "complete"
    assert "automatic SARIF export failed" in capsys.readouterr().err
    assert export.is_symlink()
    assert sentinel.read_text() == "Preserve this file.\n"


def test_standard_parent_closure_preserves_unrelated_task_without_id(publication_scan):
    scan = publication_scan(mode="standard")
    scan.coverage["resolvedDeferred"] = [{"id": "finished", "reason": "Review completed."}]
    scan.coverage["deferred"] = [{"reason": "Unrelated pending review."}]
    (scan.scan_dir / "coverage.json").write_text(json.dumps(scan.coverage))

    scan.complete()

    coverage = scan.review()
    assert len(coverage["deferred"]) == 1
    assert coverage["deferred"][0]["id"]
    assert coverage["deferred"][0]["reason"] == "Unrelated pending review."
