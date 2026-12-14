"""Exercise the offline report contract without starting a scan or fetching sources."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

pytestmark = pytest.mark.cross_platform
SKILL = Path(__file__).resolve().parents[1] / "skills/encryption-pqc-audit"
SCHEMA = json.loads((SKILL / "assets/report.schema.json").read_text(encoding="utf-8"))


def validator(field: str) -> Draft202012Validator:
    return Draft202012Validator(
        {"$defs": SCHEMA["$defs"], **SCHEMA["properties"][field]}, format_checker=FormatChecker()
    )


def test_key_domains_cannot_mask_missing_coverage() -> None:
    Draft202012Validator.check_schema(SCHEMA)
    coverage = validator("key_management")
    domains = SCHEMA["$defs"]["key_coverage"]["properties"]["domain"]["enum"]
    unknown = {"status": "unknown", "scope": "app", "statement": "", "limit": "", "next_check": ""}
    rows = [dict(domain=d, evidence_refs=[], **unknown) for d in reversed(domains)]
    coverage.validate(rows)
    rows[0].update(domain=rows[1]["domain"], statement="Another observation of the same domain")
    assert not coverage.is_valid(rows)


def observed_control() -> dict:
    ref = {
        "source_id": "edge",
        "locator": "edge.conf:3",
        "sha256": None,
        "evidence_role": "configured",
    }
    return {
        "id": "one",
        "category": "configuration",
        "status": "observed",
        "title": "No peer check",
        "assertion": "Verification disabled",
        "limit": "Saved config",
        "evidence_refs": [ref],
        "risk": {"status": "not-assessed", "basis": "No likelihood assessment"},
        "recommended_action": "Verify peers",
        "owner": None,
        "next_check": "Confirm deployment",
    }


def test_a_rating_requires_an_observation_with_locatable_evidence() -> None:
    check = validator("observations")
    row = observed_control()
    ref = row["evidence_refs"][0]
    factor = {"level": "High", "rationale": "Test scenario", "evidence_refs": [ref]}
    risk = {
        "status": "rated",
        "basis": "Known path",
        "nist_result": "High",
        "scenario": {"asset": "edge"},
        "confidence": {"level": "high"},
        "impact": factor,
        "likelihood": {"initiation": factor, "adverse_impact": factor, "overall": "High"},
        "what_would_change_rating": "An override",
    }
    row["risk"] = risk
    check.validate([row])
    assert not check.is_valid([dict(row, risk=dict(risk, severity="High"))])
    for status in ("unknown", "review-candidate", "conflicting-evidence", "human-review-required"):
        assert not check.is_valid([dict(row, status=status)])
    assert not check.is_valid([dict(row, category="coverage-gap")])
    assert not check.is_valid([dict(row, evidence_refs=[])])
    for field in ("locator", "source_id"):
        assert not check.is_valid([dict(row, evidence_refs=[{**ref, field: " "}])])
    for field, empty in (
        ("scenario", {}),
        ("confidence", None),
        ("confidence", {}),
        ("basis", " "),
        ("what_would_change_rating", ""),
        ("impact", dict(factor, rationale=" ")),
    ):
        assert not check.is_valid([dict(row, risk={**risk, field: empty})]), field
    unrated = {"status": "inconclusive", "basis": "No deployment evidence"}
    check.validate([dict(row, status="unknown", evidence_refs=[], risk=unrated)])
    assert not check.is_valid([dict(row, risk=dict(unrated, nist_result="High"))])
    assert not check.is_valid([dict(row, risk=dict(unrated, severity="High"))])


def test_only_observed_controls_can_reference_native_findings() -> None:
    check = validator("observations")
    control = observed_control()
    link = {"scanId": "example", "findingId": "csf_" + "a" * 24, "occurrenceId": "occ_" + "b" * 24}
    linked = dict(control, native_finding=link)
    check.validate([control])
    check.validate([linked])
    assert not check.is_valid([dict(linked, status="review-candidate")])
    assert not check.is_valid([dict(control, native_finding=dict(link, severity="high"))])
    for category in ("pqc-migration", "policy", "coverage-gap"):
        check.validate([dict(control, category=category)])
        assert not check.is_valid([dict(linked, category=category)])


def test_offline_citations_need_a_source_but_no_fetch_time() -> None:
    check = validator("guidance")
    record = {
        "catalog_id": "FIPS 203",
        "url": "https://csrc.nist.gov/pubs/fips/203/final",
        "revision": "2024",
        "published_at": "2024-08-13",
        "retrieved_at": None,
        "publication_status": "final",
        "authority_type": "standard",
        "scope": "ML-KEM",
        "applicability": "Key establishment",
        "currency_status": "Offline, confirm errata",
    }
    check.validate([record])
    for field in ("catalog_id", "url", "currency_status", "retrieved_at"):
        assert not check.is_valid([{**record, field: " "}])
