"""Finding evidence references and compatibility for sealed scan details."""

from __future__ import annotations

import copy
from collections.abc import Iterator
from typing import Any

import report_projection

_ATTACK_PATH_DETAILS = ("dataFlow", "dataflow", "data_flow", "reachability")


def evidence_reference_fields(
    finding: dict[str, Any],
) -> Iterator[tuple[str, dict[str, Any], str]]:
    sections = [
        (name, finding.get(name))
        for name in ("rootCause", "root_cause", "validation", "attackPath")
    ]
    attack = finding.get("attackPath")
    if isinstance(attack, dict):
        sections.extend((f"attackPath.{name}", attack.get(name)) for name in _ATTACK_PATH_DETAILS)
    for name, section in sections:
        if isinstance(section, dict):
            for key in ("evidenceRefs", "evidence_refs"):
                if key in section:
                    yield f"{name}.{key}", section, key


def legacy_strings(value: Any) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [item for item in values if isinstance(item, str) and item.strip()]


def _normalize_fields(
    section: dict[str, Any], scalars: tuple[str, ...], lists: tuple[str, ...] = ()
) -> None:
    for field in scalars:
        value = section.get(field)
        if not isinstance(value, str) or not value:
            section.pop(field, None)
    for field in lists:
        values = legacy_strings(section.get(field))
        if values:
            section[field] = values
        else:
            section.pop(field, None)


def _normalize_detail(
    parent: dict[str, Any],
    field: str,
    scalars: tuple[str, ...],
    lists: tuple[str, ...] = (),
    *,
    nullable: bool = False,
) -> None:
    detail = parent.get(field)
    if isinstance(detail, dict):
        _normalize_fields(detail, scalars, lists)
    elif detail is None and nullable:
        return
    elif not isinstance(detail, str) or not detail:
        parent.pop(field, None)


def _legacy_sealed_findings_for_validation(findings: dict[str, Any]) -> dict[str, Any]:
    compatible = copy.deepcopy(findings)
    finding_items = compatible.get("findings")
    if not isinstance(finding_items, list):
        return compatible
    for finding in finding_items:
        if not isinstance(finding, dict):
            continue
        canonical_evidence = finding.get("codeEvidence")
        canonical_evidence = canonical_evidence if isinstance(canonical_evidence, list) else []
        evidence_ids = {
            evidence["id"]
            for evidence in canonical_evidence
            if isinstance(evidence, dict) and isinstance(evidence.get("id"), str) and evidence["id"]
        }
        legacy_evidence = finding.get("code_evidence")
        if isinstance(legacy_evidence, list):
            compatible_legacy_evidence = []
            for evidence in report_projection.code_evidence_rows(legacy_evidence):
                evidence_id = evidence.get("id")
                if not isinstance(evidence_id, str) or not evidence_id.strip():
                    continue
                if evidence_id in evidence_ids:
                    continue
                evidence_ids.add(evidence_id)
                compatible_legacy_evidence.append(evidence)
            finding["code_evidence"] = compatible_legacy_evidence
        elif "code_evidence" in finding:
            finding.pop("code_evidence")
        for _, section, field in evidence_reference_fields(finding):
            refs = legacy_strings(section[field])
            if refs:
                section[field] = [ref for ref in refs if ref in evidence_ids]
            else:
                section.pop(field)

        _normalize_detail(finding, "root_cause", ("summary", "code", "language"), nullable=True)
        validation = finding.get("validation")
        if isinstance(validation, dict):
            _normalize_fields(
                validation,
                ("method", "status", "summary", "disposition", "result"),
                ("assertions", "counterEvidence", "evidence", "limitations"),
            )
        attack_path = finding.get("attackPath")
        if not isinstance(attack_path, dict):
            continue
        _normalize_fields(
            attack_path,
            ("summary",),
            ("assumptions", "blindspots", "controls", "limitations", "preconditions", "steps"),
        )
        for field in _ATTACK_PATH_DETAILS:
            scalars = ("summary", "source", "sink", "outcome")
            lists = ("transformations",)
            if field == "reachability":
                scalars += ("attacker", "entrypoint")
                lists += ("preconditions",)
            _normalize_detail(attack_path, field, scalars, lists)
        for field in ("impact", "likelihood"):
            _normalize_detail(attack_path, field, ("level", "rationale", "why"), nullable=True)
    return compatible
