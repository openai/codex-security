"""Bound structured finding details for workbench list responses."""

from __future__ import annotations

import argparse
import json
import re
import sys
from bisect import bisect_right
from itertools import islice
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_projection import code_evidence_rows, merged_root_cause
from workbench_constants import (
    FINDING_ATTACK_PATH_PREVIEW_BYTES,
    FINDING_CODE_EVIDENCE_LIMIT,
    FINDING_CODE_EVIDENCE_SNIPPET_BYTES,
    FINDING_DETAILS_PREVIEW_BYTES,
    FINDING_EVIDENCE_EXCERPT_BYTES,
    FINDING_LEVEL_BYTES,
    FINDING_ROOT_CAUSE_PREVIEW_BYTES,
    FINDING_SUMMARY_BYTES,
    FINDING_VALIDATION_PREVIEW_BYTES,
)


def bounded_finding_details(value: Any) -> dict[str, Any]:
    """Build the workbench preview of a stored finding, returning an empty dict for non-object input.

    Budget for writeup text, diagnostics, and guidance alongside code evidence so a
    large snippet cannot consume the whole preview.
    """
    if not isinstance(value, dict):
        return {}
    core: dict[str, Any] = {}
    writeup = value.get("writeup")
    if isinstance(writeup, dict) and isinstance(writeup.get("reportPath"), str):
        core["writeup"] = {"reportPath": bounded_json_text(writeup["reportPath"], 512)}

    root_key, root_cause = merged_root_cause(value)
    for key, maximum_bytes, priority_keys, reserved_fields in (
        (
            root_key,
            FINDING_ROOT_CAUSE_PREVIEW_BYTES,
            (
                "description",
                "detail",
                "cause",
                "rationale",
                "why",
                "explanation",
                "evidence_refs",
            ),
            (
                (("summary", "description", "detail", "cause", "rationale", "why"), 1_000),
                (("evidenceRefs", "evidence_refs"), 400),
            ),
        ),
        (
            "validation",
            FINDING_VALIDATION_PREVIEW_BYTES,
            (
                "conclusion",
                "disposition",
                "result",
                "rationale",
                "evidenceRef",
                "evidence_ref",
                "evidence_refs",
            ),
            (
                (("summary", "conclusion", "rationale", "detail", "disposition"), 800),
                (("method",), 256),
                (("status",), 128),
                (("evidenceRefs", "evidence_refs"), 400),
                (("assertions",), 400),
                (("evidence",), 400),
                (("counterEvidence",), 400),
                (("limitations",), 400),
            ),
        ),
        (
            "attackPath",
            FINDING_ATTACK_PATH_PREVIEW_BYTES,
            (
                "summary",
                "description",
                "data_flow",
                "dataflow",
                "path",
                "auth_scope",
                "impact",
                "likelihood",
                "evidence_refs",
            ),
            (
                (("narrative", "summary", "description"), 600),
                (("dataFlow", "data_flow", "dataflow", "path"), 600),
                (("reachability",), 500),
                (("steps",), 500),
                (("authScope", "auth_scope"), 200),
                (("vector",), 200),
                (("preconditions",), 500),
                (("assumptions",), 300),
                (("evidenceRefs", "evidence_refs"), 300),
            ),
        ),
    ):
        if key is None or key not in value:
            continue
        section = root_cause if key == root_key else value[key]
        if key == "attackPath" and isinstance(section, dict):
            section = dict(section)
            for assessment in ("impact", "likelihood"):
                if isinstance(section.get(assessment), str):
                    assessment_value = section[assessment]
                    assessment_key = (
                        "level"
                        if re.fullmatch(
                            r"critical|high|medium|low|informational|ignore|unknown",
                            assessment_value,
                            flags=re.IGNORECASE,
                        )
                        else "rationale"
                    )
                    section[assessment] = {assessment_key: assessment_value}
        core[key] = bounded_finding_section(section, maximum_bytes, priority_keys, reserved_fields)

    evidence_key, evidence = merged_bounded_code_evidence(value)
    if evidence_key is not None:
        core[evidence_key] = evidence
    for key in ("provenance", "evidence", "evidenceExcerpt"):
        if key in value:
            core[key] = value[key]
    if isinstance(core.get("evidenceExcerpt"), str):
        core["evidenceExcerpt"] = bounded_json_text(
            core["evidenceExcerpt"], FINDING_EVIDENCE_EXCERPT_BYTES
        )

    metadata = {}
    for key in ("ruleId", "status", "detectedAt", "identity", "taxonomy", "severity", "confidence"):
        if key not in value:
            continue
        item = value[key]
        if key in ("severity", "confidence"):
            item = bounded_finding_section(
                item, FINDING_SUMMARY_BYTES, ("level",), ((("level",), FINDING_LEVEL_BYTES),)
            )
        elif key == "taxonomy":
            item = bounded_finding_section(item, FINDING_SUMMARY_BYTES, ("cwe",), ())
        metadata[key] = bounded_json_value(item, FINDING_SUMMARY_BYTES)
    metadata = dict(sorted(metadata.items(), key=lambda item: json_size(item[1])))
    metadata_budget = FINDING_SUMMARY_BYTES - 2 - sum(json_size(key) + 2 for key in metadata)
    for index, (key, item) in enumerate(metadata.items()):
        metadata[key] = bounded_json_value(item, metadata_budget // (len(metadata) - index))
        metadata_budget -= json_size(metadata[key])

    guidance_keys = ("remediationTests", "preventiveControls")
    guidance = {key: value[key] for key in guidance_keys if isinstance(value.get(key), list)}
    # Non-list guidance comes last, with controls before tests.
    non_list_guidance = {
        key: value[key] for key in reversed(guidance_keys) if key in value and key not in guidance
    }
    complete_guidance = {key: items[:1] for key, items in guidance.items()}
    minimum_guidance = {
        key: [items[0][:1]] if items and isinstance(items[0], str) else []
        for key, items in guidance.items()
    }
    projected_core = {}
    for selected_guidance in (complete_guidance, minimum_guidance):
        # Keep raw guidance inline to preserve its JSON-encoding recursion boundary.
        reserved = (
            len(json.dumps(selected_guidance, separators=(",", ":"))) - 1
            if selected_guidance
            else 0
        )
        if metadata:
            reserved += json_size(metadata) - 1
        if reserved >= FINDING_DETAILS_PREVIEW_BYTES:
            continue
        projected_core = bounded_json_value(
            core, FINDING_DETAILS_PREVIEW_BYTES - reserved, max_depth=5
        )
        if all(key in projected_core for key in core):
            break
    ordered_guidance = dict(sorted(guidance.items(), key=lambda entry: bool(entry[1])))
    return bounded_json_value(
        {**metadata, **projected_core, **ordered_guidance, **non_list_guidance},
        FINDING_DETAILS_PREVIEW_BYTES,
        max_depth=5,
    )


def bounded_finding_section(
    value: Any,
    maximum_bytes: int,
    priority_keys: tuple[str, ...],
    reserved_fields: tuple[tuple[tuple[str, ...], int], ...],
) -> Any:
    """Apply each field group’s size cap before selecting fields in priority order under the section cap."""
    if not isinstance(value, dict):
        return bounded_json_value(value, maximum_bytes)
    ordered: dict[str, Any] = {}
    for aliases, field_bytes in reserved_fields:
        key = next((alias for alias in aliases if alias in value), None)
        if key is not None:
            ordered[key] = bounded_json_value(value[key], field_bytes)
    # Reserved fields already come first. Order the remaining aliases and fields next.
    for key in (*priority_keys, *value):
        if key in value and key not in ordered:
            ordered[key] = value[key]
    evidence_key, evidence = merged_bounded_code_evidence(ordered)
    if evidence_key is not None:
        ordered[evidence_key] = evidence
        ordered.pop("code_evidence" if evidence_key == "codeEvidence" else "codeEvidence", None)
    return bounded_json_value(ordered, maximum_bytes)


def merged_bounded_code_evidence(value: dict[str, Any]) -> tuple[str | None, Any]:
    """Return the preferred evidence key and the preview data to store under it.

    Merge camelCase and snake_case catalogs by evidence ID, keeping the first
    eligible snippet per ID. Return (None, None) if both keys are absent.
    If neither value is a list, preserve the first supplied value.
    """
    evidence_keys = [key for key in ("codeEvidence", "code_evidence") if key in value]
    if not evidence_keys:
        return None, None
    catalogs = [value[key] for key in evidence_keys if isinstance(value[key], list)]
    if not catalogs:
        return evidence_keys[0], value[evidence_keys[0]]
    bounded = {}
    for item in code_evidence_rows(*catalogs):
        if not isinstance(item.get("id"), str) or not item["id"].strip():
            continue
        if item["id"] in bounded:
            continue
        if len(bounded) >= FINDING_CODE_EVIDENCE_LIMIT:
            return evidence_keys[0], list(bounded.values())
        evidence = dict(item)
        for field in ("explanation", "label", "language", "path"):
            if field in evidence and not isinstance(evidence[field], str):
                evidence.pop(field)
        if (
            "role" in evidence
            and evidence["role"] is not None
            and not isinstance(evidence["role"], str)
        ):
            evidence.pop("role")
        start_line = evidence.get("startLine")
        if "startLine" in evidence and (
            not isinstance(start_line, int) or isinstance(start_line, bool) or start_line < 1
        ):
            evidence.pop("startLine")
        end_line = evidence.get("endLine")
        if (
            "endLine" in evidence
            and end_line is not None
            and (not isinstance(end_line, int) or isinstance(end_line, bool) or end_line < 1)
        ):
            evidence.pop("endLine")
        evidence["code"] = bounded_json_text(
            evidence["code"],
            FINDING_CODE_EVIDENCE_SNIPPET_BYTES,
        )
        bounded[item["id"]] = evidence
    return evidence_keys[0], list(bounded.values())


def json_size(value: Any) -> int:
    """Return the byte count of the compact, ASCII-escaped JSON representation."""
    # ASCII output gives byte length; strings can use the cached default encoder.
    return len(json.dumps(value, separators=None if isinstance(value, str) else (",", ":")))


def bounded_json_value(
    value: Any,
    budget: int,
    *,
    depth: int = 0,
    max_depth: int = 4,
) -> Any:
    """Bound each child independently and charge its final JSON size to the parent."""
    if budget <= 0 or depth >= max_depth:
        return None
    if isinstance(value, str):
        return bounded_json_text(value, budget)
    if value is None or isinstance(value, (bool, int, float)):
        return value

    # Reserve both delimiters and, after each entry, the comma before the next one.
    remaining = budget - 2
    if isinstance(value, list):
        result = []
        for item in value:
            if remaining <= 0:
                break
            bounded_item = bounded_json_value(item, remaining, depth=depth + 1, max_depth=max_depth)
            size = json_size(bounded_item)
            if size > remaining or (isinstance(item, str) and item and bounded_item == ""):
                break
            remaining -= size + 1
            result.append(bounded_item)
        return result
    if isinstance(value, dict):
        result = {}
        for key, item in islice(value.items(), 20):
            if remaining <= 0 or not isinstance(key, str):
                break
            bounded_key = bounded_json_text(key, min(remaining, 512))
            remaining -= json_size(bounded_key) + 1
            if remaining <= 0:
                break
            item_budget = remaining
            if depth == 0 and key == "remediationTests":
                controls = value.get("preventiveControls")
                if (
                    isinstance(item, list)
                    and item
                    and isinstance(item[0], str)
                    and item[0]
                    and isinstance(controls, list)
                    and controls
                    and isinstance(controls[0], str)
                    and controls[0]
                ):
                    minimum_tests = json_size([item[0][0]])
                    for control in (controls[0], controls[0][0]):
                        reserved = json_size({"preventiveControls": [control]}) - 1
                        if remaining >= minimum_tests + reserved:
                            item_budget = remaining - reserved
                            break
            bounded_item = bounded_json_value(
                item, item_budget, depth=depth + 1, max_depth=max_depth
            )
            size = json_size(bounded_item)
            if size > remaining or (isinstance(item, str) and item and bounded_item == ""):
                break
            remaining -= size + 1
            result[bounded_key] = bounded_item
        return result
    return None


def bounded_json_text(value: str, maximum_bytes: int) -> str:
    """Find the longest prefix that fits, counting quotes and JSON escapes. Default to empty."""
    # Excluding the quotes, each code point costs 1 to 12 ASCII-escaped bytes.
    capacity = maximum_bytes - 2
    if 12 * len(value) <= capacity:
        return value
    if capacity <= 0:
        return ""
    prefix = value[:capacity]
    excess = json_size(prefix) - maximum_bytes
    if excess <= 0:
        return prefix
    # Removing k characters saves between k and 12*k bytes. When the
    # excess is small this bounds the search to the tail of the prefix.
    lower = max(capacity // 12, len(prefix) - excess)
    upper = len(prefix) - (excess + 11) // 12
    length = bisect_right(
        range(1, upper + 1), maximum_bytes, lo=lower, key=lambda n: json_size(prefix[:n])
    )
    return prefix[:length]


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
