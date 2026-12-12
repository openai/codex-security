"""Exercise numeric types and constraints on referenced nodes in the finalizer's schema checker."""

from __future__ import annotations

import pytest
from workbench_test_support import load_script

FINALIZER = load_script("finalize_scan_contract")


@pytest.mark.parametrize(("expected", "value"), [("integer", 1), ("number", 1.5)])
def test_schema_numeric_types_do_not_accept_booleans(expected, value) -> None:
    schema = {"type": expected}
    FINALIZER._validate_schema_node(value, schema, "value")
    with pytest.raises(FINALIZER.ContractError, match="expected schema type"):
        FINALIZER._validate_schema_node(True, schema, "value")


def test_schema_references_preserve_constraints_siblings_and_cycle_errors() -> None:
    root = {"$defs": {"text": {"type": "string", "minLength": 1}}}
    reference = {"$ref": "#/$defs/text"}
    FINALIZER._validate_schema_node("yes", reference, "value", root)
    with pytest.raises(FINALIZER.ContractError, match="string is too short"):
        FINALIZER._validate_schema_node("", reference, "value", root)
    with pytest.raises(FINALIZER.ContractError, match="string does not match schema pattern"):
        FINALIZER._validate_schema_node("no", {**reference, "pattern": "^yes$"}, "value", root)
    with pytest.raises(RecursionError):
        FINALIZER._validate_schema_node("yes", {"$ref": "#"}, "value")


def test_schema_pattern_preserves_literals_and_partial_matches() -> None:
    FINALIZER._validate_schema_node("prefix.$\n", {"pattern": r"\.[$]\n$"}, "value")


@pytest.mark.parametrize(
    ("pattern", "value"),
    [(r"digest$|other", "digest\n"), (r"^artifacts/.+$", "artifacts/a\u2028b")],
)
def test_schema_pattern_line_terminators(pattern: str, value: str) -> None:
    with pytest.raises(FINALIZER.ContractError, match="schema pattern"):
        FINALIZER._validate_schema_node(value, {"pattern": pattern}, "value")


@pytest.mark.parametrize("space", ["\ufeff", "\ufeff\r\n", "\u2028", "\u3000"])
def test_schema_requires_content_beyond_ecmascript_whitespace(space):
    schema = {"pattern": r"^[\s\S]*\S[\s\S]*$"}
    with pytest.raises(FINALIZER.ContractError, match="schema pattern"):
        FINALIZER._validate_schema_node(space, schema, "content")
    content = FINALIZER.report_projection.markdown_threat_model_content
    assert content({"format": "markdown", "content": space}) is None
    for extra in ("text", "\u0085", "\u001c"):
        FINALIZER._validate_schema_node(space + extra, schema, "content")
        assert content({"format": "markdown", "content": space + extra}) == space + extra
