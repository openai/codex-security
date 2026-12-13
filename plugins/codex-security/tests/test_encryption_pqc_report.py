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


def test_a_rating_requires_an_observed_finding_with_locatable_evidence() -> None:
    check = validator("findings")
    ref = {
        "source_id": "edge",
        "locator": "edge.conf:3",
        "sha256": None,
        "evidence_role": "configured",
    }
    factor = {"level": "High", "rationale": "Test scenario", "evidence_refs": [ref]}
    risk = {
        "status": "rated",
        "severity": "High",
        "basis": "Known path",
        "nist_result": "High",
        "scenario": {"asset": "edge"},
        "confidence": {"level": "high"},
        "impact": factor,
        "likelihood": {"initiation": factor, "adverse_impact": factor, "overall": "High"},
        "what_would_change_rating": "An override",
    }
    row = {
        "id": "one",
        "category": "current-misconfiguration",
        "status": "observed",
        "title": "No peer check",
        "assertion": "Verification disabled",
        "limit": "Saved config",
        "evidence_refs": [ref],
        "risk": risk,
        "recommended_action": "Verify peers",
        "owner": None,
        "next_check": "Confirm deployment",
    }
    check.validate([row])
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
    unrated = {"status": "inconclusive", "basis": "No deployment evidence", "severity": None}
    check.validate([dict(row, status="unknown", evidence_refs=[], risk=unrated)])
    assert not check.is_valid([dict(row, risk=dict(unrated, nist_result="High"))])
    assert not check.is_valid([dict(row, risk=dict(unrated, severity="High"))])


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
