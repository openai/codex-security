"""Allocate semantic finding identities from saved draft and publication observations."""

from __future__ import annotations

import copy
from collections.abc import Iterator
from typing import Any

from finalize_scan_contract import _finding_strength, _has_identity_text, finding_candidate_id
from workbench.retained_records import (
    _ensure_finding_identity,
    _finding_content,
    _finding_identity,
    _identity_candidate,
    _report_ids,
    _semantic_identifier,
    _semantic_identity_key,
    raw_owner,
    raw_scope,
    same_raw_value,
)
from workbench.saved_sources import _digest, _encoded


def _legacy_identity_key(finding: dict[str, Any], owner: str | None) -> str:
    content = _finding_content(finding)
    locations = content.get("locations")
    if isinstance(locations, list):
        content["locations"] = sorted(
            [
                {**row, "endLine": row.get("endLine", row.get("startLine"))}
                if isinstance(row, dict)
                else row
                for row in locations
            ],
            key=_encoded,
        )
    return _digest([owner, _identity_candidate(finding), content])


def _historical_content(finding: dict[str, Any]) -> str:
    # Candidate identity can be serialized in either extensions or provenance.
    content = _finding_content(finding)
    extensions = content.get("extensions")
    if isinstance(extensions, dict) and "candidateId" in extensions:
        content["extensions"] = {
            key: value for key, value in extensions.items() if key != "candidateId"
        }
        if not content["extensions"]:
            del content["extensions"]
    return _digest(content)


def _retained_findings(finding: dict[str, Any]) -> Iterator[dict[str, Any]]:
    return (row for row, _ in _retained_source_findings(finding, ()))


def _retained_source_findings(finding, workers):
    """Yield saved observations with the registered worker from their source reference."""
    pending = [(finding, None)]
    seen: set[int] = set()
    while pending:
        current, owner = pending.pop()
        marker = id(current)
        if marker in seen:
            continue
        seen.add(marker)
        yield current, owner
        provenance = current.get("provenance")
        if not isinstance(provenance, dict):
            continue
        previous = provenance.get("previousFindings")
        if isinstance(previous, list):
            pending.extend((item, owner) for item in reversed(previous) if isinstance(item, dict))
        sources = provenance.get("sourceFindings")
        if isinstance(sources, list):
            for source in reversed(sources):
                if isinstance(source, dict) and isinstance(source.get("finding"), dict):
                    reference = source.get("id")
                    worker = reference.rpartition(":")[0] if isinstance(reference, str) else None
                    pending.append((source["finding"], worker if worker in workers else owner))


def _finding_locations(
    finding: dict[str, Any], *, include_role: bool = False
) -> list[tuple[Any, ...]]:
    locations = finding.get("locations", [])
    return sorted(
        (
            (
                location.get("path"),
                location.get("startLine"),
                location.get("endLine", location.get("startLine")),
                *((location.get("role"),) if include_role else ()),
            )
            for location in (locations if isinstance(locations, list) else [])
            if isinstance(location, dict)
        ),
        key=_encoded,
    )


def _distinct_report_rows(first: dict[str, Any], second: dict[str, Any]) -> bool:
    return (
        isinstance(first.get("identity"), dict)
        and isinstance(second.get("identity"), dict)
        and _semantic_identity_key(first) != _semantic_identity_key(second)
    ) or any(
        a is not None and b is not None and a != b
        for a, b in zip(_report_ids(first), _report_ids(second), strict=True)
    )


def bind_saved_candidate_identities(
    findings: list[dict[str, Any]], observations: dict[int, tuple[str, dict[str, Any], str | None]]
) -> dict[int, str]:
    """Bind same-batch identities and return worker scopes for collision detection."""
    bound_owners: dict[int, str] = {}

    def observation_content(raw: dict[str, Any]) -> dict[str, Any]:
        title = _semantic_identifier(raw["title"], "finding")
        identity = raw.get("identity", {})
        return {
            **{
                key: value
                for key, value in _finding_content(raw).items()
                if key not in ("severity", "confidence")
            },
            "locations": _finding_locations(raw, include_role=True),
            "identity": [
                None if identity.get(key) == title else identity.get(key)
                for key in ("anchor", "instance")
            ],
        }

    def contents_agree(rows, known=None):
        expected = observation_content(rows[0][1])

        def matches(row):
            return same_raw_value(expected, observation_content(row[1]))

        return all(matches(row) for row in rows[1:]) and (
            known is None or any(matches(row) for row in known)
        )

    exact = {}
    for source, raw, owner in observations.values():
        if isinstance(raw.get("identity"), dict):
            owner = owner or raw["provenance"].get("workerId")
            key = _encoded((source, owner, _identity_candidate(raw), _finding_content(raw)))
            exact.setdefault(key, set()).add(raw["identity"]["anchor"])

    scopes = {}
    for index, (source, raw, owner) in observations.items():
        extensions = raw.get("extensions", {})
        qualified = any(
            _has_identity_text(extensions.get(key))
            for key in ("reportId", "ledgerRowId", "candidateId")
        )
        candidate = _identity_candidate(raw)
        owner = owner or raw["provenance"].get("workerId")
        title_anchor = _semantic_identifier(raw["title"], "finding")
        anchor = raw.get("identity", {}).get("anchor")
        if anchor is None:
            key = _encoded((source, owner, candidate, _finding_content(raw)))
            authored = exact.get(key, set())
            anchor = next(iter(authored)) if len(authored) == 1 else title_anchor
        if candidate and anchor == _semantic_identifier(candidate, "finding"):
            anchor = title_anchor
        scope = source, raw["ruleId"], raw["title"], anchor, tuple(_finding_locations(raw))
        key = (owner if isinstance(owner, str) and owner else None, finding_candidate_id(raw))
        rows = scopes.setdefault(scope, {}).setdefault(key, [])
        if not qualified:
            rows.append((index, raw))

    for groups in scopes.values():
        for owner, candidate in list(groups):
            if owner is not None and candidate is not None:
                continue
            matches = [
                key
                for key in groups
                if key != (owner, candidate)
                and key[1] is not None
                and (owner is None or owner == key[0])
                and (candidate is None or candidate == key[1])
            ]
            if len(matches) != 1:
                continue
            rows = groups[(owner, candidate)]
            other = groups[matches[0]]
            if not rows or not other:
                continue
            if candidate is None and not contents_agree(rows, other):
                continue
            strengths = {_finding_strength(value) for _, value in (*rows, *other)}
            if len(strengths) > 1 or (
                candidate is None and any("identity" in value for _, value in rows)
            ):
                other.extend(groups.pop((owner, candidate)))
        for (owner, candidate), rows in groups.items():
            if len(rows) < 2:
                continue
            explicit = [(index, value) for index, value in rows if "identity" in value]
            conflicting = len({_semantic_identity_key(row) for _, row in explicit}) > 1
            if conflicting:
                rows = [(index, value) for index, value in rows if "identity" not in value]
                if not candidate or len(rows) < 2:
                    continue
                explicit = []
            annotations = {
                _encoded(value)
                for _, row in rows
                if (value := row["provenance"].get("workerId")) is not None
                and not isinstance(value, str)
            }
            if len(annotations) > 1:
                continue
            if (conflicting or not candidate) and not contents_agree(rows):
                continue
            known = [(index, raw) for index, raw in rows if _identity_candidate(raw) == candidate]
            first, _ = min(explicit or known or rows, key=lambda item: item[0])
            identity = findings[first]["identity"]
            for index, _ in rows:
                finding = findings[index]
                for field in ("anchor", "instance"):
                    if field in identity:
                        finding["identity"][field] = identity[field]
                    else:
                        finding["identity"].pop(field, None)
                provenance = finding["provenance"]
                if candidate is not None and _identity_candidate(finding) is None:
                    provenance["candidateId"] = candidate
                if owner is not None:
                    bound_owners[index] = owner
    return bound_owners


def _finding_key(
    finding: dict[str, Any], owner: str | None = None, *, include_candidate: bool = True
) -> str:
    # Wording and evidence may improve between checkpoints; distinct source locations
    # must not collide merely because two workers chose the same semantic identity.
    provenance = finding.get("provenance")
    identity = _finding_identity(finding)
    if not isinstance(identity, dict):
        normalized = dict(finding)
        normalized.pop("identity", None)
        _ensure_finding_identity(normalized)
        identity = normalized["identity"]
    owner = provenance.get("workerId", owner) if isinstance(provenance, dict) else owner
    parts = [
        finding.get("ruleId"),
        identity.get("anchor"),
        identity.get("instance"),
        _finding_locations(finding),
    ]
    if include_candidate and (candidate := _identity_candidate(finding)):
        parts.extend((candidate, owner))
    elif owner is not None and finding_candidate_id(finding):
        parts.append(owner)
    return _digest(parts)


def _append_previous_finding(
    item: dict[str, Any], finding: dict[str, Any], *, clone: bool = False
) -> None:
    if not isinstance(item.get("previousFindings"), list):
        item["previousFindings"] = []
    history = item["previousFindings"]
    if history:
        key, content = _finding_key(finding), _finding_content(finding)
        if any(
            isinstance(previous, dict)
            and _finding_key(previous) == key
            and _finding_content(previous) == content
            for previous in history
        ):
            return
    history.append(copy.deepcopy(finding) if clone else finding)


def same_raw_finding(
    left: dict[str, Any], right: dict[str, Any], *, allow_relabel: bool = False
) -> bool:
    candidates = (_identity_candidate(left), _identity_candidate(right))
    if all(candidates) and candidates[0] != candidates[1]:
        # A later revision of one authored finding can replace its candidate label.
        return (
            allow_relabel
            and "identity" in left
            and "identity" in right
            and _semantic_identity_key(left) == _semantic_identity_key(right)
            and raw_scope(left) == raw_scope(right)
            and _report_ids(left) == _report_ids(right)
        )
    if isinstance(left.get("identity"), dict) and isinstance(right.get("identity"), dict):
        if all("preservedIdentity" in row["provenance"] for row in (left, right)):
            same_identity = _semantic_identity_key(left) == _semantic_identity_key(right)
        else:
            same_identity = _semantic_identity_key(
                left, _finding_identity(left)
            ) == _semantic_identity_key(right, _finding_identity(right))
        # At a different site the same anchor can describe a separate report.
        if not same_identity or raw_scope(left) == raw_scope(right):
            return same_identity
    left_ids, right_ids = _report_ids(left), _report_ids(right)
    if left_ids == (None, None) or right_ids == (None, None):
        return True
    shared = [
        (a, b) for a, b in zip(left_ids, right_ids, strict=True) if a is not None and b is not None
    ]
    return bool(shared) and all(a == b for a, b in shared)


def index_candidate_reports(
    finding_sources, *, scoped_recovery, valid_finding, retained_finding_scope
):
    candidate_reports = {}
    ambiguous_scoped_identities = set()
    for relative, draft, source_owner in finding_sources:
        visibility = {}
        for finding in draft["findings"]:
            if not valid_finding(finding):
                continue
            candidate = _identity_candidate(finding)
            if source_owner and candidate and retained_finding_scope(relative, finding):
                reports = candidate_reports.setdefault((raw_scope(finding), candidate), {})
                reports.setdefault(source_owner, []).append(finding)
            if not scoped_recovery or not isinstance(finding.get("identity"), dict):
                continue
            key = (
                raw_owner(finding, source_owner),
                _semantic_identity_key(finding, _finding_identity(finding)),
                candidate,
            )
            in_scope = retained_finding_scope(relative, finding)
            reports = visibility.setdefault(key, ({}, {}))
            report_ids = _report_ids(finding)
            for other_ids, other in reports[not in_scope].items():
                if same_raw_finding(finding, other):
                    ambiguous_scoped_identities.add((*key, report_ids))
                    ambiguous_scoped_identities.add((*key, other_ids))
            reports[in_scope][report_ids] = finding
    return candidate_reports, ambiguous_scoped_identities


def unambiguous_finding_owner(value, owner, group, candidate_reports):
    if owner == group["owner"]:
        return True
    reports = candidate_reports.get((raw_scope(value), finding_candidate_id(value)), {})
    if len(reports) < 2:
        return True
    parent = value if owner is None else group["latest"]
    worker = group["owner"] if owner is None else owner
    return {
        registered
        for registered, rows in reports.items()
        if any(not _distinct_report_rows(parent, row) for row in rows)
    } == {worker}


def same_published_finding(left: dict[str, Any], right: dict[str, Any], *, valid_finding) -> bool:
    if not valid_finding(left) or not valid_finding(right):
        return False
    return (
        same_raw_value(_finding_content(left), _finding_content(right))
        and (
            "identity" not in left
            or same_raw_value(_finding_identity(left), _finding_identity(right))
        )
        and same_raw_value(
            {
                key: value
                for key, value in left.get("provenance", {}).items()
                if key not in ("previousFindings", "preservedIdentity")
            },
            {
                key: value
                for key, value in right.get("provenance", {}).items()
                if key not in ("previousFindings", "preservedIdentity")
            },
        )
    )


def distinct_finding_groups(left: dict[str, Any] | None, right: dict[str, Any] | None) -> bool:
    return (
        left is not None
        and right is not None
        and _distinct_report_rows(left["latest"], right["latest"])
    )


def resolve_finding_identity_collisions(
    findings,
    identity_order,
    retained_groups,
    published_identity_positions,
    bound_owners,
    *,
    stopped,
    valid_finding,
):
    """Reserve published identities before allocating separate instances to siblings."""
    identities: dict[bytes, list[tuple[str, dict[str, Any] | None, str | None]]] = {}
    reserved_identities = {_semantic_identity_key(finding) for finding in identity_order}
    # A restored historical anchor may coincide with a sibling's authored identity.
    positions = sorted(
        range(len(findings)),
        key=lambda position: (
            position not in published_identity_positions,
            position in retained_groups and "identity" not in retained_groups[position]["latest"],
        ),
    )
    for position in positions:
        finding = findings[position]
        if not valid_finding(finding):
            continue
        identity = finding.get("identity")
        if not isinstance(identity, dict):
            continue
        key = _semantic_identity_key(finding)
        variant = _finding_key(
            finding,
            bound_owners.get(position),
            include_candidate=stopped or position not in published_identity_positions,
        )
        group = retained_groups.get(position)
        previous = next(
            (
                entry
                for entry in identities.get(key, [])
                if entry[0] == variant and not distinct_finding_groups(group, entry[1])
            ),
            None,
        )
        if previous is not None and previous[2] is not None:
            if identity.get("instance") != previous[2]:
                finding.setdefault("provenance", {}).setdefault(
                    "preservedIdentity", copy.deepcopy(identity)
                )
                identity["instance"] = previous[2]
        elif previous is None and key in identities:
            finding.setdefault("provenance", {}).setdefault(
                "preservedIdentity", copy.deepcopy(identity)
            )
            base_instance = identity.get("instance", "saved")
            suffix = 2
            while True:
                identity["instance"] = f"{base_instance}-{suffix}"
                distinct = _semantic_identity_key(finding)
                if distinct not in reserved_identities:
                    reserved_identities.add(distinct)
                    break
                suffix += 1
        identities.setdefault(key, []).append((variant, group, identity.get("instance")))
