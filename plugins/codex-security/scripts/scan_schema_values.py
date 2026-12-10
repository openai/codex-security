"""Compare and normalize scan schema values across Python and JavaScript."""

from __future__ import annotations

import re
from functools import cache
from typing import Any

# Match JavaScript String.trim and the scan schema's standalone whitespace escapes.
ECMASCRIPT_WHITESPACE = (
    "\u0009\u000a\u000b\u000c\u000d\u0020\u00a0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)


@cache
def schema_pattern(pattern: str) -> re.Pattern[str]:
    # Match ECMAScript line terminators and end anchors outside escapes and character classes.
    tokens = r"\\.|\[(?:\\.|[^\]\\])*\]|[.$]"
    # ECMAScript includes the BOM and excludes Python's extra control separators.
    spaces = re.escape(ECMASCRIPT_WHITESPACE)
    replacements = {
        ".": r"[^\r\n\u2028\u2029]",
        "$": r"\Z",
        r"\s": f"[{spaces}]",
        r"\S": f"[^{spaces}]",
    }
    return re.compile(re.sub(tokens, lambda match: replacements.get(match[0], match[0]), pattern))


def _schema_values_equal(left: Any, right: Any) -> bool:
    if (
        isinstance(left, (int, float))
        and not isinstance(left, bool)
        and isinstance(right, (int, float))
        and not isinstance(right, bool)
    ):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _schema_values_equal(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _schema_values_equal(left_item, right_item)
            for left_item, right_item in zip(left, right, strict=True)
        )
    return left == right


def schema_items_unique(items: list[Any], item_schema: Any) -> bool:
    if isinstance(item_schema, dict) and item_schema.get("type") == "string":
        seen = set()
        for item in items:
            if not isinstance(item, str):
                continue  # Item validation reports the type mismatch.
            if item in seen:
                return False
            seen.add(item)
        return True
    return not any(
        _schema_values_equal(item, previous)
        for index, item in enumerate(items)
        for previous in items[:index]
    )


def matches_sealed_path_exclusion(value: str, one_of: Any) -> bool:
    # The empty alternative always matches, so a path must not match the second one.
    if not isinstance(one_of, list) or len(one_of) != 2 or one_of[0] != {}:
        return False
    excluded = one_of[1]
    return (
        isinstance(excluded, dict)
        and excluded.keys() == {"$comment", "type", "pattern"}
        and excluded["$comment"] == "invalidSealedDeferredPath"
        and excluded["type"] == "string"
        and isinstance(excluded["pattern"], str)
        and schema_pattern(excluded["pattern"]).search(value) is not None
    )


def normalize_integers(record: Any, *fields: str) -> None:
    # Only schema integer fields accept integral decimals. Worker attempt IDs
    # must retain their original JSON type when saved coverage is recovered.
    if isinstance(record, dict):
        for field in fields:
            value = record.get(field)
            if isinstance(value, float) and value.is_integer():
                record[field] = int(value)


def normalize_finding_lines(findings: dict[str, Any]) -> None:
    rows = findings.get("findings")
    if not isinstance(rows, list):
        return
    for finding in rows:
        if not isinstance(finding, dict):
            continue
        for field in ("locations", "codeEvidence"):
            if isinstance(items := finding.get(field), list):
                for item in items:
                    normalize_integers(item, "startLine", "endLine")
