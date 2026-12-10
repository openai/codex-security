"""Bound structured finding details for workbench list responses."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from itertools import islice
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_projection import code_evidence_rows, merged_root_cause
from workbench_constants import (
    FINDING_ATTACK_PATH_PREVIEW_BYTES,
    FINDING_CODE_EVIDENCE_RESERVED_ROWS,
    FINDING_CODE_EVIDENCE_SNIPPET_BYTES,
    FINDING_DETAILS_PREVIEW_BYTES,
    FINDING_EVIDENCE_EXCERPT_BYTES,
    FINDING_LEVEL_BYTES,
    FINDING_ROOT_CAUSE_PREVIEW_BYTES,
    FINDING_SUMMARY_BYTES,
    FINDING_VALIDATION_PREVIEW_BYTES,
)

_COMPACT_JSON = json.JSONEncoder(separators=(",", ":"))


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
        core["writeup"] = {"reportPath": writeup["reportPath"]}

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

    for key in ("codeEvidence", "code_evidence", "provenance", "evidence", "evidenceExcerpt"):
        if key in value:
            core[key] = value[key]
    evidence_key, more = reserve_code_evidence(core)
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
    for selected_guidance in (complete_guidance, minimum_guidance):
        fixed = {**metadata, **selected_guidance}
        reserved = json_size(fixed) - 1 if fixed else 0
        budget = FINDING_DETAILS_PREVIEW_BYTES - reserved
        projected_core = bounded_json_value(core, budget, max_depth=5) or {}
        rows = core.get(evidence_key)
        if isinstance(rows, list) and rows and projected_core.get(evidence_key) != rows:
            # Budget after diagnostics. Only drop metadata on rows that overflow their share.
            remaining = budget - json_size({**projected_core, evidence_key: []})
            share = remaining // len(rows) - 1
            compact = [_compact_snippet(row, share) for row in rows]
            if selected_guidance is complete_guidance and any("code" not in row for row in compact):
                continue
            projected_core = (
                bounded_json_value({**core, evidence_key: compact}, budget, max_depth=5) or {}
            )
        if projected_core.keys() == core.keys() and projected_core.get("writeup") == core.get(
            "writeup"
        ):
            break
    ordered_guidance = dict(sorted(guidance.items(), key=lambda entry: bool(entry[1])))
    preview = bounded_json_value(
        {**metadata, **projected_core, **ordered_guidance, **non_list_guidance},
        FINDING_DETAILS_PREVIEW_BYTES,
        max_depth=5,
    )
    # Fill spare space with complete evidence rows after budgeting all other fields.
    selected = preview.get(evidence_key)
    if isinstance(selected, list) and len(selected) == FINDING_CODE_EVIDENCE_RESERVED_ROWS:
        remaining = FINDING_DETAILS_PREVIEW_BYTES - json_size(preview)
        for row in more:
            if remaining <= 1:
                break
            if bounded_json_value(row, remaining - 1, max_depth=3) != row:
                continue
            selected.append(row)
            remaining -= json_size(row) + 1
    return preview


def _compact_snippet(row: dict[str, Any], budget: int) -> dict[str, Any]:
    """Keep ID and code first, spending spare bytes on complete metadata fields."""
    snippet = {"id": row["id"], "code": row["code"]}
    bounded = bounded_json_value({**snippet, **row}, budget, max_depth=3) or {}
    return {key: value for key, value in bounded.items() if key in snippet or value == row[key]}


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
    reserve_code_evidence(ordered)
    return bounded_json_value(ordered, maximum_bytes)


def reserve_code_evidence(fields: dict[str, Any]) -> tuple[str, Iterator[dict[str, Any]]]:
    """Store the first four merged snippets and return their field name and remaining rows."""
    key = "codeEvidence" if "codeEvidence" in fields else "code_evidence"
    primary = fields.get(key)
    alias = fields.pop("code_evidence", None) if key == "codeEvidence" else None
    rows = _preview_evidence_rows(primary, alias)
    if isinstance(primary, list) or isinstance(alias, list):
        fields[key] = list(islice(rows, FINDING_CODE_EVIDENCE_RESERVED_ROWS))
    return key, rows


def _preview_evidence_rows(primary: Any, alias: Any) -> Iterator[dict[str, Any]]:
    seen = set()
    for item in code_evidence_rows(primary, alias):
        key = item.get("id")
        if not isinstance(key, str) or not key.strip() or key in seen:
            continue
        seen.add(key)
        code = bounded_json_text(item["code"], FINDING_CODE_EVIDENCE_SNIPPET_BYTES)
        if len(seen) > FINDING_CODE_EVIDENCE_RESERVED_ROWS and code != item["code"]:
            continue
        evidence = {**item, "code": code}
        for field in ("explanation", "label", "language", "path", "role"):
            text = evidence.get(field)
            if not isinstance(text, str) and not (field == "role" and text is None):
                evidence.pop(field, None)
        for field in ("startLine", "endLine"):
            line = evidence.get(field)
            if field == "endLine" and line is None:
                continue
            if not isinstance(line, int) or isinstance(line, bool) or line < 1:
                evidence.pop(field, None)
        yield evidence


def json_size(value: Any) -> int:
    """Return the byte count of the compact, ASCII-escaped JSON representation."""
    return len(_COMPACT_JSON.encode(value))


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
            key_size = json_size(key[:512])
            if key_size > 512 or key_size + 1 >= remaining:
                continue
            remaining -= key_size + 1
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
            result[key] = bounded_item
        return result
    return None


def bounded_json_text(value: str, maximum_bytes: int) -> str:
    """Find the longest prefix that fits, counting quotes and JSON escapes. Default to empty."""
    remaining = maximum_bytes - 2  # Exclude the surrounding quotes.
    # ASCII controls use one Unicode escape, supplementary characters use two.
    widest = 6 if value.isascii() else 12
    accepted = 0
    limit = min(len(value), remaining)
    end = limit
    while accepted < limit:
        if widest * (limit - accepted) <= remaining:
            return value[:limit]
        size = json_size(value[accepted:end]) - 2
        if size <= remaining:
            accepted = end
            remaining -= size
        else:
            # Discard at least ceil(excess / widest) characters before bisecting.
            limit = end - (size - remaining + widest - 1) // widest
        end = (accepted + limit + 1) // 2
    return value[:accepted]


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
