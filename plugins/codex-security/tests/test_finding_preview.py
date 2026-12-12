"""Check how workbench previews allocate space among diagnostics, details and guidance."""

from __future__ import annotations

import json
from copy import deepcopy
from unittest.mock import patch

import pytest
from workbench_test_support import load_script

preview = load_script("finding_preview")
pytestmark = pytest.mark.cross_platform


def encoded_size(value):
    return len(json.dumps(value, separators=(",", ":")).encode("ascii"))


def bounded(finding):
    original = deepcopy(finding)
    result = preview.bounded_finding_details(finding)
    assert encoded_size(result) <= 16_000
    assert finding == original
    return result


def test_compact_metadata_survives_verbose_code():
    metadata = {
        "severity": {"level": "high", "rationale": "Impact"},
        "confidence": {"level": "medium", "rationale": "Validation"},
        "ruleId": "rule",
        "status": "validated",
        "identity": {"anchor": "anchor"},
    }
    evidence = {"id": "source", "code": "c" * 20_000, "explanation": "e" * 20_000}
    result = bounded({**metadata, "codeEvidence": [evidence]})
    (source,) = result.pop("codeEvidence")
    assert source["code"] == "c" * 1_498
    assert result == metadata


def test_verbose_metadata_retains_each_level_and_diagnostics():
    diagnostics = {
        "status": "validated",
        "writeup": {"reportPath": "findings/example/example.md"},
        "rootCause": {"summary": "Cause"},
        "validation": {"summary": "Validation"},
        "attackPath": {"summary": "Path"},
        "codeEvidence": [{"id": "source", "code": "call()"}],
    }
    result = bounded(
        {
            **diagnostics,
            "root_cause": {"summary": "superseded " * 3_000},
            "severity": {"rationale": "severity " * 3_000, "level": "high"},
            "confidence": {"rationale": "confidence " * 3_000, "level": "medium"},
            "identity": {"anchor": "identity " * 3_000},
            "ruleId": "rule " * 5_000,
            "taxonomy": {"category": "category " * 3_000, "cwe": ["CWE-79"]},
        }
    )
    assert {key: result[key] for key in diagnostics} == diagnostics
    assert result["severity"]["level"] == "high"
    assert result["severity"]["rationale"].startswith("severity")
    assert result["confidence"]["level"] == "medium"
    assert result["confidence"]["rationale"].startswith("confidence")
    assert result["identity"]["anchor"].startswith("identity")
    assert result["ruleId"].startswith("rule")
    assert result["taxonomy"]["category"].startswith("category")
    assert result["taxonomy"]["cwe"] == ["CWE-79"]


def test_nested_attack_path_respects_encoded_byte_budget():
    attack_path = {
        f"branch-{branch}": {f"node-{node}": "\n😀" * 40 for node in range(3)}
        for branch in range(3)
    }
    value = bounded({"attackPath": attack_path})["attackPath"]
    assert value["branch-0"]["node-0"] == "\n😀" * 40
    assert encoded_size(value) <= 4_000


@pytest.mark.parametrize(
    ("assessment", "expected"),
    [
        (
            {"impact": "Memory corruption.", "likelihood": "medium"},
            {"impact": {"rationale": "Memory corruption."}, "likelihood": {"level": "medium"}},
        ),
        (
            {"impact": {"level": "high", "why": "Writable"}, "likelihood": None},
            {"impact": {"level": "high", "why": "Writable"}, "likelihood": None},
        ),
        ({"summary": "Upload"}, {"summary": "Upload"}),
    ],
)
def test_normalizes_only_scalar_assessments(assessment, expected):
    assert bounded({"attackPath": assessment})["attackPath"] == expected


def test_preserves_nested_attack_path_lists_at_supported_depth():
    dataflow = {"evidenceRefs": ["source"], "nested": {"evidenceRefs": ["too deep"]}}
    reachability = {"preconditions": ["Handler reached"]}
    attack_path = bounded({"attackPath": {"dataflow": dataflow, "reachability": reachability}})[
        "attackPath"
    ]
    assert attack_path["dataflow"] == {
        "evidenceRefs": ["source"],
        "nested": {"evidenceRefs": [None]},
    }
    assert attack_path["reachability"] == reachability


def test_merges_root_cause_without_mixing_code_and_language():
    finding = {
        "rootCause": {"code": "SELECT * FROM records", "summary": 42},
        "root_cause": {
            "code": "write()",
            "language": "python",
            "evidence_refs": ["source"],
            "summary": "Unchecked destination.",
        },
    }
    assert bounded(finding) == {
        "rootCause": {
            "code": "SELECT * FROM records",
            "evidenceRefs": ["source"],
            "summary": "Unchecked destination.",
        },
    }


def test_keeps_only_renderable_legacy_evidence_fields():
    valid = {"id": "source", "code": "call()"}
    malformed = {**valid, "startLine": 0, "endLine": "12", "label": 7, "role": {"kind": "sink"}}
    assert bounded({"code_evidence": [malformed]}) == {"code_evidence": [valid]}


def test_reserves_diagnostics_and_writeup_amid_oversized_core_fields():
    long = "x" * 20_000
    finding = {
        "attackPath": {
            "blindspots": [long],
            "summary": "Attack " + long,
            "reachability": "Uploader",
            "preconditions": ["Extraction"],
            "evidenceRefs": ["0"],
        },
        "codeEvidence": [
            {"id": str(index), "code": "\\\n😀" * 5_000, "role": "user_input"} for index in range(5)
        ],
        "rootCause": {"code": long, "summary": "Root " + long, "evidenceRefs": ["0"]},
        "validation": {
            "evidence": [long],
            "summary": "Validation " + long,
            "method": "Traversal",
            "evidenceRefs": ["0"],
            "futureMetadata": long,
            "counterEvidence": ["Mitigation"],
        },
        "writeup": {"reportPath": "findings/x/x.md", "extra": long},
        "evidenceExcerpt": long,
    }

    result = bounded(finding)
    for key in ("attackPath", "rootCause", "validation"):
        assert result[key]["summary"].startswith(finding[key]["summary"][:10])
        assert result[key]["evidenceRefs"] == ["0"]
    assert result["attackPath"]["reachability"] == "Uploader"
    assert result["attackPath"]["preconditions"] == ["Extraction"]
    assert result["validation"]["method"] == "Traversal"
    assert result["validation"]["counterEvidence"] == ["Mitigation"]
    assert result["writeup"] == {"reportPath": "findings/x/x.md"}
    near_limit = bounded({"writeup": finding["writeup"], "remediationTests": ["x" * 15_950]})
    assert near_limit["writeup"] == result["writeup"]
    assert len(result["codeEvidence"]) == 4
    for item in result["codeEvidence"]:
        assert item["role"] == "user_input"
        assert item["code"].startswith("\\\n😀")
        assert encoded_size(item["code"]) <= 1_500


def test_keeps_all_short_cited_snippets_across_legacy_catalogs():
    valid = [{"id": str(i), "code": f"call_{i}()"} for i in range(5)]
    duplicate = {"id": "0", "code": "shadowed()"}
    oversized = {"id": "large", "code": "call()", "explanation": "x" * 16_000}
    guidance = {"remediationTests": ["Reject traversal"], "preventiveControls": ["Contain paths"]}
    extra = {"id": "context", "code": "x" * 2_000}
    guidance["rootCause"] = {"evidenceRefs": [item["id"] for item in valid]}
    primary = [
        {"id": "0", "code": " "},
        {"id": " ", "code": "unidentified()"},
        valid[0],
        duplicate,
        valid[1],
    ]
    legacy = [
        duplicate,
        None,
        {},
        {"id": "blank", "code": ""},
        *valid[2:4],
        extra,
        valid[4],
        oversized,
    ]
    result = bounded({**guidance, "codeEvidence": primary, "code_evidence": legacy})
    assert result == {**guidance, "codeEvidence": valid}


def test_legacy_rows_fill_a_malformed_preferred_catalog():
    rows = [{"id": str(i), "code": "call()"} for i in range(5)]
    mixed = {"codeEvidence": None, "code_evidence": rows}
    assert bounded({**mixed, "validation": mixed}) == {
        "codeEvidence": rows,
        "validation": {"codeEvidence": rows[:4]},
    }


@pytest.mark.parametrize("position", [0, 4, 5])
def test_oversized_evidence_metadata_leaves_room_for_later_citations(position):
    rows = [{"id": str(i), "code": f"call_{i}()"} for i in range(4)]
    cited = {"id": "cited", "code": "check()"}
    rows.append(cited)
    rows.insert(position, {"explanation": "😀" * 2_000, "code": "long()", "id": "verbose"})
    result = bounded({"rootCause": {"evidenceRefs": ["cited"]}, "codeEvidence": rows})
    snippets = result["codeEvidence"]
    assert cited in snippets
    assert [row["id"] for row in snippets if row["id"] != "verbose"] == [
        "0",
        "1",
        "2",
        "3",
        "cited",
    ]
    if position == 0:
        assert snippets[0]["id"] == "verbose"
        assert snippets[0]["code"] == "long()"
    else:
        assert len(snippets) == 5


def test_long_explanations_leave_reserved_and_cited_snippets_identifiable():
    snippets = [{"id": str(index), "code": "read()"} for index in range(4)]
    rows = [{"explanation": "😀" * 2_000, **row} for row in snippets]
    cited = {"id": "cited", "code": "check()"}
    finding = {"rootCause": {"evidenceRefs": ["cited"]}, "codeEvidence": [*rows, cited]}
    diagnostics = {"validation": {"summary": "confirmed", "evidence": "x" * 2_000}}
    assert bounded({**finding, **diagnostics})["codeEvidence"] == [*snippets, cited]

    # Guidance gets spare bytes before extra snippets, but cannot crowd out the reserved four.
    result = bounded({**finding, "remediationTests": ["test" + "x" * 15_900]})
    assert result["codeEvidence"] == snippets
    assert result["remediationTests"][0].startswith("test")


def test_large_code_preview_avoids_oversized_encoding_probes(monkeypatch):
    original = preview.json_size

    def limited_size(value):
        if isinstance(value, str):
            assert len(value) <= 1_500
        return original(value)

    monkeypatch.setattr(preview, "json_size", limited_size)
    finding = {"codeEvidence": [{"id": "source", "code": "x" * (64 * 1024)}]}
    assert bounded(finding)["codeEvidence"][0]["code"] == "x" * 1_498


@pytest.mark.parametrize(
    "value",
    ["", "plain", '"\\\n\t\x00', "é", "😀", "a😀é\n", "\ud800"],
    ids=["empty", "ascii", "escapes", "bmp", "supplementary", "mixed", "lone-surrogate"],
)
def test_bounded_json_text_matches_exhaustive_prefix_oracle(value: str) -> None:
    prefixes = [
        (value[:end], len(json.dumps(value[:end]).encode("ascii"))) for end in range(len(value) + 1)
    ]
    budgets = {-3, 0, 1, 2}
    for _, size in prefixes:
        budgets.update((size - 1, size, size + 1))

    for budget in sorted(budgets):
        expected = next((text for text, size in reversed(prefixes) if size <= budget), "")
        assert preview.bounded_json_text(value, budget) == expected, (repr(value), budget)
        if budget <= 0:
            assert preview.bounded_json_value(value, budget) is None


@pytest.mark.parametrize("text", ["🍊🍊", "\x00\x7f"])
def test_bounded_json_text_skips_sizing_when_longest_escapes_fit(text: str) -> None:
    budget = preview.json_size(text)
    with patch.object(preview, "json_size", wraps=preview.json_size) as size:
        assert preview.bounded_json_text(text, budget) == text
        size.assert_not_called()
    assert preview.bounded_json_text(text, budget - 1) == text[:1]
