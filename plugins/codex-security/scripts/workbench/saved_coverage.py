"""Project saved worker coverage and reconcile its published parent copies."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from collections.abc import Iterator
from decimal import Decimal
from functools import cache
from pathlib import Path
from typing import Any

from finalize_scan_contract import (
    ContractError,
    _normalize_unsealed_open_questions,
    _read_json,
    _require_portable_relative_path,
    _sha256_scan_local_file,
    _validate_resolved_deferred,
    _validate_schema_node,
)
from workbench_validation import javascript_utf8


def _has_candidate_metadata(row: dict[str, Any]) -> bool:
    return any(key in row for key in ("candidateId", "candidate", "finding"))


def add_review(coverage, worker_id, attempt, source):
    reviews = coverage.setdefault("reviews", [])
    if isinstance(reviews, list) and not any(
        isinstance(row, dict) and (row.get("workerId"), row.get("attempt")) == (worker_id, attempt)
        for row in reviews
    ):
        reviews.append(
            {
                "workerId": worker_id,
                "attempt": attempt,
                "completeness": source.get("completeness", "partial"),
            }
        )
        return True
    return False


def _coverage_rows(coverage: dict[str, Any], field: str) -> list[Any]:
    rows = coverage.get(field, [])
    return rows if isinstance(rows, list) else []


def _inherit_coverage_sources(
    row: Any,
    originals: list[Any],
    sources: dict[int, tuple[dict[str, Any], list[str]]],
) -> None:
    if not isinstance(row, dict):
        return
    for original in originals:
        saved = sources.get(id(original))
        if saved is None:
            continue
        # Retain the object as well as its ID while copies are reconciled.
        paths = sources.setdefault(id(row), (row, []))[1]
        for relative in saved[1]:
            if relative not in paths:
                paths.append(relative)


def _reserved_coverage_ids(rows: list[Any], field: str) -> set[str]:
    keys = ("id", "candidateId") if field == "deferred" else ("id",)
    return {
        value
        for row in rows
        if isinstance(row, dict)
        for key in keys
        if isinstance(value := row.get(key), str)
    }


def _infer_saved_coverage_ids(all_sources) -> set[int]:
    inferred_coverage_ids: set[int] = set()
    for field in ("deferred", "surfaces"):
        named_rows: dict[str | None, list[dict[str, Any]]] = {}
        for _, draft, owner in all_sources:
            named_rows.setdefault(owner, []).extend(
                row
                for row in _coverage_rows(draft["reviewState"], field)
                if isinstance(row, dict) and isinstance(row.get("id"), str)
            )
        for _, draft, owner in all_sources:
            rows = _coverage_rows(draft["reviewState"], field)
            reserved = _reserved_coverage_ids(rows, field)
            for row in rows:
                if not isinstance(row, dict) or "id" in row:
                    continue
                if field == "deferred" and _has_candidate_metadata(row):
                    continue
                content = {"receiptRefs": [], **row} if field == "surfaces" else row
                identity = next(
                    (
                        named["id"]
                        for named in named_rows[owner]
                        if named["id"] not in reserved
                        and {
                            **({"receiptRefs": []} if field == "surfaces" else {}),
                            **{key: value for key, value in named.items() if key != "id"},
                        }
                        == content
                    ),
                    None,
                )
                if identity is not None:
                    inferred_coverage_ids.add(id(row))
                    row["id"] = identity
                    reserved.add(identity)

    return inferred_coverage_ids


def _saved_coverage_id(item: dict[str, Any]) -> str:
    if candidate_id := item.get("candidateId"):
        return candidate_id
    payload = json.dumps(
        item, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()
    return f"saved-{hashlib.sha256(payload).hexdigest()[:16]}"


def _project_worker_coverage_row(item: Any, worker_id: str | None, field: str) -> Any:
    row = copy.deepcopy(item)
    if worker_id is None or not isinstance(row, dict):
        return row
    row["workerId"] = worker_id
    if field == "openQuestions":
        return row
    # Reconcile raw checkpoint identities first. Anonymous output rows use the
    # existing content identity, never their position in an earlier snapshot.
    row.setdefault("id", _saved_coverage_id(row))
    if isinstance(row.get("id"), str):
        row["id"] = f"{worker_id}/{row['id']}"
    if field == "deferred" and isinstance(row.get("surfaceIds"), list):
        row["surfaceIds"] = [
            f"{worker_id}/{identity}" if isinstance(identity, str) else identity
            for identity in row["surfaceIds"]
        ]
    return row


def _coverage_comparison_row(row: Any, field: str) -> Any:
    if field == "surfaces" and isinstance(row, dict):
        row = {"receiptRefs": [], **row}
        if isinstance(row["receiptRefs"], list):
            refs = []
            for ref in row["receiptRefs"]:
                if isinstance(ref, str):
                    try:
                        ref = _require_portable_relative_path(ref, "Saved coverage receipt")
                    except ContractError:
                        pass  # Leave malformed refs to the existing per-record recovery.
                refs.append(ref)
            row["receiptRefs"] = refs
        return row
    if field == "openQuestions":
        coverage = {"openQuestions": [copy.deepcopy(row)]}
        _normalize_unsealed_open_questions(coverage)
        return next(iter(coverage["openQuestions"]), row)
    return row


def _worker_coverage_ids(
    rows: list[Any], *, reserved_ids=(), generated_id=None
) -> Iterator[tuple[str | None, Any]]:
    """Allocate the existing per-snapshot worker IDs without changing source rows."""
    reserved = {
        row["id"] for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)
    }
    reserved.update(reserved_ids)
    emitted: set[str] = set()
    for index, original in enumerate(rows):
        identity = None
        if isinstance(original, dict):
            generated = not isinstance(original.get("id"), str)
            identity = (
                (generated_id(original) if generated_id else str(index))
                if generated
                else original["id"]
            )
            base = identity
            if generated or identity in emitted:
                suffix = 2
                while identity in reserved:
                    identity = f"{base}-{suffix}"
                    suffix += 1
            reserved.add(identity)
            emitted.add(identity)
        yield identity, original


def _worker_coverage_sources(
    rows: list[Any], worker_id: str, field: str
) -> Iterator[tuple[Any, Any]]:
    """Match accepted aggregate IDs without changing raw recovery identities."""
    for identity, original in _worker_coverage_ids(rows):
        row = (
            {**original, "id": identity}
            if identity is not None and field != "openQuestions"
            else original
        )
        qualified = _project_worker_coverage_row(row, worker_id, field)
        yield _coverage_comparison_row(qualified, field), original


_Row = dict[str, Any]
_LegacySurfaceLink = tuple[_Row, str, _Row, _Row, _Row | None]


def prepare_saved_coverage_projection(
    sources: list[tuple[str, dict[str, Any], str | None]],
    parent: dict[str, Any] | None,
    source_order: dict[str, tuple[int, int]],
    *,
    project_worker_coverage: bool,
    receipt_resolver,
    preserve_canonical_parent=False,
) -> tuple[bool, list[_LegacySurfaceLink]]:
    """Put bound worker evidence in parent coordinates without changing source files."""
    if preserve_canonical_parent:
        return False, []
    # Older parent publications use worker/id identities. Reconcile those copies
    # against their bound sources before projecting accepted attempt provenance.
    workers = {owner for _, _, owner in sources if owner is not None}
    parents = [
        draft
        for _, draft, owner in sorted(
            sources, key=lambda source: source_order[source[0]], reverse=True
        )
        if owner is None
    ]
    if parent is not None:
        # Prefer the selected parent over historical copies of a task's surface.
        parents.insert(0, parent)
    fields = ("surfaces", "explicitExclusions", "deferred", "openQuestions")
    if not project_worker_coverage:
        project_worker_coverage = any(
            isinstance(row, dict)
            and isinstance(row.get("workerId"), str)
            and row["workerId"] in workers
            and (
                field == "openQuestions"
                or (isinstance(row.get("id"), str) and row["id"].startswith(f"{row['workerId']}/"))
            )
            for draft in parents
            for field in fields
            for row in _coverage_rows(draft["reviewState"], field)
        )
    if not project_worker_coverage:
        return False, []
    missing = object()
    original_owners = {}
    projected: dict[str, list[tuple[Any, Any]]] = {field: [] for field in fields}
    surface_links: list[_LegacySurfaceLink] = []
    for relative, draft, owner in sources:
        if owner is None:
            continue
        for field in fields:
            rows = _coverage_rows(draft["reviewState"], field)
            for index, row in enumerate(rows):
                if field == "openQuestions" and isinstance(row, str):
                    row = {"question": row}
                    rows[index] = row
                if not isinstance(row, dict):
                    continue
                original_owners.setdefault(id(row), row.get("workerId", missing))
                row["workerId"] = owner
                if field == "surfaces":
                    row["receiptRefs"] = receipt_resolver(relative, row, owner)
            projected[field].extend(_worker_coverage_sources(rows, owner, field))

    def originals(field: str, row: Any):
        comparison = _coverage_comparison_row(row, field)
        return (
            original
            for aggregate, original in projected[field]
            if aggregate is comparison or aggregate == comparison
        )

    # A canonical aggregate contains copies of the same worker evidence. Let
    # the existing per-worker chronology reconcile those originals exactly once.
    # Keep parent-only evidence when its bound worker source is unavailable.
    for draft in parents:
        review = draft["reviewState"]
        if not review:
            continue
        for field in fields:
            rows = review.get(field, [])
            if not isinstance(rows, list):
                continue
            remaining = []
            for row in rows:
                matches = originals(field, row)
                first = next(matches, missing)
                if first is missing:
                    remaining.append(row)
                    continue
                if (
                    field != "surfaces"
                    or not isinstance(row, dict)
                    or not isinstance(row.get("id"), str)
                ):
                    continue
                surface_sources = [first, *matches]
                for task in _coverage_rows(review, "deferred"):
                    if (
                        isinstance(task, dict)
                        and isinstance(task.get("surfaceIds"), list)
                        and row["id"] in task["surfaceIds"]
                    ):
                        source_task = next(originals("deferred", task), None)
                        surface_links.extend(
                            (task, row["id"], source, row, source_task)
                            for source in surface_sources
                        )
            review[field] = remaining
    # A selected parent may also be the result registered for a worker.
    # Restore the retained input rows after comparing the published worker IDs.
    for _, draft, owner in sources:
        if owner is not None:
            for field in fields:
                for row in _coverage_rows(draft["reviewState"], field):
                    if isinstance(row, dict):
                        previous = original_owners[id(row)]
                        if previous is missing:
                            row.pop("workerId", None)
                        else:
                            row["workerId"] = previous
    return True, surface_links


def _surface_hash_json(value: Any) -> str:
    """Match JSON.stringify for the writer's anonymous surface hash input."""
    if value is None or isinstance(value, (str, bool)):
        return re.sub(
            r"[\ud800-\udfff]",
            lambda match: f"\\u{ord(match[0]):04x}",
            json.dumps(value, ensure_ascii=False),
        )
    if isinstance(value, (int, float)):
        try:
            number = float(value)
        except OverflowError:
            return "null"
        if not math.isfinite(number):
            return "null"
        if number == 0:
            return "0"
        text = repr(number)
        if 1e-6 <= abs(number) < 1e21:
            text = format(Decimal(text), "f")
            return text.rstrip("0").rstrip(".") if "." in text else text
        mantissa, exponent = text.split("e")
        return (
            mantissa.removesuffix(".0")
            + "e"
            + ("+" if int(exponent) >= 0 else "-")
            + str(abs(int(exponent)))
        )
    if isinstance(value, list):
        return "[" + ",".join(map(_surface_hash_json, value)) + "]"

    def key_order(key):
        return (
            int(key)
            if len(key) <= 10
            and key.isascii()
            and key.isdecimal()
            and str(int(key)) == key
            and int(key) < 2**32 - 1
            else 2**32 - 1
        )

    return (
        "{"
        + ",".join(
            _surface_hash_json(key) + ":" + _surface_hash_json(value[key])
            for key in sorted(value, key=key_order)
        )
        + "}"
    )


@cache
def _surface_fields():
    schema = _read_json(
        Path(__file__).resolve().parents[2] / "schemas/tools/scan-draft.schema.json"
    )
    return tuple(schema["$defs"]["surface"]["properties"])


def _surface_normalization(rows):
    def generated_id(row):
        # The writer hashes parsed fields in schema order, before defaulting receiptRefs.
        parsed = {key: row[key] for key in _surface_fields() if key in row}
        # The surface parser omits this outer key; nested extension objects stay intact.
        parsed.update((key, value) for key, value in row.items() if key != "__proto__")
        digest = hashlib.sha256(javascript_utf8(_surface_hash_json(parsed))).hexdigest()
        return f"surface-{digest[:16]}"

    allocated = list(
        _worker_coverage_ids(
            rows,
            reserved_ids=(
                row["candidateId"]
                for row in rows
                if isinstance(row, dict) and isinstance(row.get("candidateId"), str)
            ),
            generated_id=generated_id,
        )
    )
    groups = {}
    for identity, row in allocated:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            groups.setdefault(row["id"], set()).add(identity)
    return [
        (identity, groups[row["id"]])
        if isinstance(row, dict) and isinstance(row.get("id"), str)
        else (identity, set())
        for identity, row in allocated
    ]


def saved_surface_views(sources):
    """Capture comparison identities before receipt qualification or inferred names."""
    return {
        relative: _surface_normalization(_coverage_rows(draft["reviewState"], "surfaces"))
        for relative, draft, owner in sources
        if owner is not None
    }


class SavedCoverageOrigins:
    """Match saved occurrences before publication assigns attempt-specific IDs."""

    def __init__(
        self, sources, inferred_ids, worker_attempts, receipt_resolver, scan_dir, surface_views=None
    ):
        self.sources = {
            relative: (copy.deepcopy(draft["reviewState"]), owner)
            for relative, draft, owner in sources
        }
        # Match authored identities chronologically, before later snapshots infer missing IDs.
        self.inferred_rows = {
            (relative, field, index)
            for relative, draft, _ in sources
            for field in ("surfaces", "deferred")
            for index, row in enumerate(_coverage_rows(draft["reviewState"], field), 1)
            if id(row) in inferred_ids
        }
        self.surface_views = surface_views
        self.paths = {id(draft["reviewState"]): relative for relative, draft, _ in sources}
        self.worker_attempts = worker_attempts
        self.receipt_resolver = receipt_resolver
        self.scan_dir = scan_dir
        self.receipt_digests = {}
        self.origins = {}
        self.origin_sources = {}
        self.relinked_deferred = []

    @staticmethod
    def ordered_sources(sources, source_order, authoritative_heads):
        return sorted(
            sources,
            key=lambda source: (
                Path(source[0]).name == "result.json",
                source_order[source[0]],
                source[0] in authoritative_heads,
                source[0],
            ),
            reverse=True,
        )

    @staticmethod
    def directory(relative):
        directory = Path(relative).parent
        return directory.parent if directory.name == "checkpoints" else directory

    @staticmethod
    def row(field, value):
        if field == "openQuestions" and isinstance(value, str):
            return {"question": value.strip()}
        result = copy.deepcopy(value)
        if field == "surfaces" and isinstance(result, dict):
            result.pop("__proto__", None)
        if (
            field == "openQuestions"
            and isinstance(result, dict)
            and isinstance(result.get("question"), str)
        ):
            result["question"] = result["question"].strip()
        return result

    def receipt_digest(self, ref):
        if not isinstance(ref, str):
            return None
        if ref not in self.receipt_digests:
            try:
                self.receipt_digests[ref] = _sha256_scan_local_file(
                    self.scan_dir, ref, "Saved discovery receipt"
                )
            except (ContractError, OSError):
                self.receipt_digests[ref] = None
        return self.receipt_digests[ref]

    def same_row(self, field, left, left_path, right, right_path, owner):
        left, right = self.row(field, left), self.row(field, right)
        for row in (left, right):
            provenance = row.get("provenance") if isinstance(row, dict) else None
            if isinstance(provenance, dict):
                for key in ("workerId", "attempt", "sourceId", "candidateId"):
                    provenance.pop(key, None)
                if not provenance:
                    del row["provenance"]
        if not isinstance(left, dict) or not isinstance(right, dict):
            return left == right
        if "id" not in left:
            right.pop("id", None)
        if field != "surfaces":
            return left == right
        left_refs = self.receipt_resolver(left_path, left, owner)
        right_refs = self.receipt_resolver(right_path, right, owner)
        shared_refs = []
        for row in (left, right):
            provenance = row.get("provenance")
            shared = provenance.pop("scanReceiptRefs", []) if isinstance(provenance, dict) else []
            shared_refs.append(shared if isinstance(shared, list) else [])
            if isinstance(provenance, dict) and not provenance:
                row.pop("provenance")
            row.pop("receiptRefs", None)
        if left != right:
            return False
        if left_refs == right_refs and (
            not isinstance(left_refs, list)
            or all((ref in shared_refs[0]) == (ref in shared_refs[1]) for ref in left_refs)
        ):
            return True
        if not isinstance(left_refs, list) or not isinstance(right_refs, list):
            return False

        def receipt_identities(refs, path, shared):
            identities = []
            for ref in refs:
                digest = self.receipt_digest(ref)
                scan_owned = ref in shared
                directory = None
                if digest is not None:
                    directory = next(
                        (
                            parent
                            for parent in Path(ref).parents
                            if parent == self.directory(path)
                            or self.worker_attempts.get(parent.as_posix(), (None, None))[0] == owner
                        ),
                        None,
                    )
                local = not scan_owned and directory is not None
                logical = (
                    re.sub(
                        r"^(?:artifacts/archived-receipts/attempt-[0-9]+/)+",
                        "",
                        ref.removeprefix(directory.as_posix() + "/"),
                    )
                    if local
                    else ref
                )
                identity = (scan_owned, local, logical, digest)
                if identity not in identities:
                    identities.append(identity)
            return identities

        left_identities = receipt_identities(left_refs, left_path, shared_refs[0])
        return left_identities == receipt_identities(right_refs, right_path, shared_refs[1])

    def attempt(self, field, index, worker, source):
        relative = self.paths.get(id(source))
        if relative is None:
            return worker["attempt"]
        key = (relative, field, index)
        if key in self.origins:
            return self.origins[key][0]
        attempt = self.worker_attempts.get(
            self.directory(relative).as_posix(), (worker["id"], worker["attempt"])
        )[1]
        rows = self.sources[relative][0].get(field, [])
        if attempt <= 0 or not isinstance(rows, list) or not 0 < index <= len(rows):
            return attempt
        snapshots = sorted(
            (
                self.worker_attempts.get(
                    self.directory(path).as_posix(), (owner, worker["attempt"])
                )[1],
                order,
                path,
                coverage,
            )
            for order, (path, (coverage, owner)) in enumerate(self.sources.items())
            if owner == worker["id"]
        )
        occurrences = []
        forms = ("raw", "normalized", "group") if field == "surfaces" else ("raw",)

        def matches(origin, current, path, reserved, form, surface):
            previous, previous_path = origin["row"], origin["row_path"]
            comparison = current
            if form != "raw":
                if (
                    not isinstance(previous, dict)
                    or not isinstance(current, dict)
                    or previous.get("id") == current.get("id")
                ):
                    return False
                previous_id, previous_aliases = origin["surface"]
                current_id, current_aliases = surface
                identity = None
                if form == "normalized":
                    if previous_id == current_id:
                        identity = previous_id
                elif previous_id != current_id:
                    if isinstance(current.get("id"), str) and current["id"] in previous_aliases:
                        identity = current["id"]
                    elif isinstance(previous.get("id"), str) and previous["id"] in current_aliases:
                        identity = previous["id"]
                if not isinstance(identity, str):
                    return False
                previous, comparison = {**previous, "id": identity}, {**current, "id": identity}
            if (
                isinstance(current, dict)
                and "id" not in current
                and isinstance(previous, dict)
                and isinstance(previous.get("id"), str)
                and previous["id"] not in reserved
                and (
                    field == "surfaces"
                    or (field == "deferred" and not _has_candidate_metadata(current))
                )
            ):
                comparison = {**current, "id": previous["id"]}
            return self.same_row(field, previous, previous_path, comparison, path, worker["id"])

        for snapshot_attempt, _, path, coverage in snapshots:
            if snapshot_attempt <= 0:
                continue
            current_rows = coverage.get(field, [])
            if not isinstance(current_rows, list):
                continue
            current_rows = [
                {key: value for key, value in row.items() if key != "id"}
                if (path, field, offset) in self.inferred_rows
                else row
                for offset, row in enumerate(current_rows, 1)
            ]
            normalized = (
                (
                    self.surface_views[path]
                    if self.surface_views is not None
                    else _surface_normalization(current_rows)
                )
                if field == "surfaces"
                else None
            )
            reserved = _reserved_coverage_ids(current_rows, field)
            # One snapshot can consume each established occurrence only once.
            unmatched = list(occurrences)
            added = []
            for offset, current in enumerate(current_rows, 1):
                surface = normalized[offset - 1] if normalized is not None else None
                match = next(
                    (
                        i
                        for named in (True, False)
                        for form in forms
                        for i, origin in enumerate(unmatched)
                        if (
                            isinstance(origin["row"], dict)
                            and isinstance(origin["row"].get("id"), str)
                        )
                        == named
                        and matches(origin, current, path, reserved, form, surface)
                    ),
                    None,
                )
                if match is None:
                    origin = {
                        "row": current,
                        "row_path": path,
                        "attempt": snapshot_attempt,
                        "source_path": path,
                        "source_index": offset,
                        "surface": surface,
                    }
                    added.append(origin)
                else:
                    origin = unmatched.pop(match)
                    if isinstance(current, dict) and "id" in current:
                        # A later name binds this occurrence; row order cannot reassign it.
                        origin["row"], origin["row_path"] = current, path
                        origin["surface"] = surface
                current_key = (path, field, offset)
                self.origins[current_key] = (
                    origin["attempt"],
                    origin["source_path"],
                    origin["source_index"],
                )
                if origin["attempt"] < snapshot_attempt:
                    self.origin_sources[current_key] = origin["source_path"]
            occurrences.extend(added)
        return self.origins[key][0]

    def project_closure(self, closure, worker, source, published, reviewed, coverage):
        relative = self.paths.get(id(source))
        if relative is None or self.sources[relative][1] != worker["id"]:
            return None
        rows = self.sources[relative][0].get("resolvedDeferred", [])
        if not isinstance(rows, list):
            return None
        for index, row in enumerate(rows, 1):
            if row != closure:
                continue
            attempt = self.attempt("resolvedDeferred", index, worker, source)
            candidate = {
                "id": f"{worker['id']}-attempt-{attempt}-resolved-{closure['id']}",
                "reason": closure["reason"],
            }
            canonical = published.get("resolvedDeferred", [])
            if isinstance(canonical, list):
                for accepted_attempt in sorted(
                    saved_attempt
                    for owner, saved_attempt in reviewed
                    if owner == worker["id"] and saved_attempt >= attempt
                ):
                    accepted = {
                        **candidate,
                        "id": f"{worker['id']}-attempt-{accepted_attempt}-resolved-{closure['id']}",
                    }
                    if accepted in canonical:
                        return accepted
            if coverage is not None:
                origin = self.origin_sources.get((relative, "resolvedDeferred", index), relative)
                if add_review(coverage, worker["id"], attempt, self.sources[origin][0]):
                    reviewed.add((worker["id"], attempt))
                return candidate
        return None

    def relink_deferred(self, retained, source_ids, resolved_ids):
        surface_ids = [
            resolved_ids.get(source_id, previous) if isinstance(source_id, str) else previous
            for source_id, previous in zip(source_ids, retained.get("surfaceIds", []))
        ]
        if retained.get("surfaceIds") != surface_ids:
            previous = copy.deepcopy(retained)
            retained["surfaceIds"] = surface_ids
            self.relinked_deferred.append((previous, copy.deepcopy(retained)))
        return copy.deepcopy(retained)

    def updated_deferred(self, item):
        for previous, current in self.relinked_deferred:
            if item == previous:
                item = copy.deepcopy(current)
        return item

    def retain_review(self, coverage, field, index, worker, source, retained, reviewed):
        key = (self.paths.get(id(source)), field, index)
        origin = self.origin_sources.get(key)
        if origin is None or not isinstance(retained, dict):
            return
        provenance = retained.get("provenance")
        if not isinstance(provenance, dict) or (
            provenance.get("workerId"),
            provenance.get("attempt"),
        ) != (worker["id"], self.origins[key][0]):
            return
        attempt = self.origins[key][0]
        if add_review(coverage, worker["id"], attempt, self.sources[origin][0]):
            reviewed.add((worker["id"], attempt))

    def retained_record(self, field, item, index, worker, source, published, reviewed):
        relative = self.paths.get(id(source))
        if relative is None or field not in {
            "surfaces",
            "deferred",
            "openQuestions",
            "explicitExclusions",
        }:
            return None
        published_rows = _coverage_rows(published, field)
        if not published_rows:
            return None

        linked_surfaces = {}
        if (
            field == "deferred"
            and isinstance(item, dict)
            and isinstance(item.get("surfaceIds"), list)
        ):
            links = {link for link in item["surfaceIds"] if isinstance(link, str)}
            for offset, surface in enumerate(_coverage_rows(source, "surfaces"), 1):
                identity = surface.get("id") if isinstance(surface, dict) else None
                if not isinstance(identity, str) or identity not in links:
                    continue
                links.remove(identity)
                retained = self.retained_record(
                    "surfaces", surface, offset, worker, source, published, reviewed
                )
                if retained is not None and isinstance(retained.get("id"), str):
                    linked_surfaces[retained["id"]] = identity

        def comparable(value, projected=False, inferred_identity=False, source_path=relative):
            original = value
            value = self.row(field, value)
            if not isinstance(value, dict):
                return value
            provenance = value.pop("provenance", None)
            if projected:
                value.pop("id", None)
                if isinstance(provenance, dict):
                    for key, destination in (("sourceId", "id"), ("candidateId", "candidateId")):
                        if key in provenance:
                            value[destination] = provenance[key]
                if field == "deferred" and isinstance(value.get("surfaceIds"), list):
                    aliases = {}
                    for surface in _coverage_rows(published, "surfaces"):
                        metadata = surface.get("provenance") if isinstance(surface, dict) else None
                        if (
                            isinstance(metadata, dict)
                            and metadata.get("workerId") == worker["id"]
                            and isinstance(surface.get("id"), str)
                            and "sourceId" in metadata
                        ):
                            aliases[surface["id"]] = metadata["sourceId"]
                    aliases.update(linked_surfaces)
                    for offset, surface in enumerate(_coverage_rows(source, "surfaces"), 1):
                        if isinstance(surface, dict) and isinstance(surface.get("id"), str):
                            aliases.setdefault(
                                f"{worker['id']}-attempt-{provenance['attempt']}-surface-{offset}",
                                surface["id"],
                            )
                            aliases.setdefault(
                                f"{worker['id']}-attempt-{worker['attempt']}-surface-{offset}",
                                surface["id"],
                            )
                            aliases.setdefault(f"{worker['id']}/{surface['id']}", surface["id"])
                    value["surfaceIds"] = [
                        aliases.get(link, link) if isinstance(link, str) else link
                        for link in value["surfaceIds"]
                    ]
            elif inferred_identity:
                value.pop("id", None)
            value.pop("workerId", None)
            if isinstance(provenance, dict):
                descriptions = {
                    key: value
                    for key, value in provenance.items()
                    if key
                    not in {"workerId", "attempt", "sourceId", "candidateId", "scanReceiptRefs"}
                }
                if descriptions:
                    value["provenance"] = descriptions
            if field == "surfaces":
                refs = value.get("receiptRefs", [])
                if not projected:
                    refs = self.receipt_resolver(source_path, original, worker["id"])
                value["receiptRefs"] = refs
            return value

        def retained_at(path, offset, value):
            expected = comparable(
                value,
                inferred_identity=(path, field, offset) in self.inferred_rows,
                source_path=path,
            )
            original_rows = _coverage_rows(self.sources[path][0], field)
            occurrence = sum(
                comparable(
                    row,
                    inferred_identity=(path, field, position) in self.inferred_rows,
                    source_path=path,
                )
                == expected
                for position, row in enumerate(original_rows[:offset], 1)
            )
            matches = []
            for row in published_rows:
                if not isinstance(row, dict):
                    continue
                provenance = row.get("provenance")
                if (
                    isinstance(provenance, dict)
                    and provenance.get("workerId") == worker["id"]
                    and isinstance(provenance.get("attempt"), int)
                    and (worker["id"], provenance["attempt"]) in reviewed
                    and comparable(row, True) == expected
                ):
                    matches.append(row)
            if not 0 < occurrence <= len(matches):
                return None
            retained = matches[occurrence - 1]
            # An older parent path can now contain different retry receipt bytes.
            # Keep newer accepted copies, but do not assign newer evidence to an older review.
            if retained["provenance"]["attempt"] < self.attempt(field, index, worker, source):
                return None
            return retained

        retained = retained_at(relative, index, item)
        if retained is not None or field != "surfaces":
            return retained
        self.attempt(field, index, worker, source)
        origin = self.origins.get((relative, field, index))
        if origin is not None:
            for (path, kind, offset), matched in self.origins.items():
                if kind != field or path == relative or matched != origin:
                    continue
                # Reuse the exact occurrence match; names alone cannot establish an alias.
                retained = retained_at(
                    path, offset, _coverage_rows(self.sources[path][0], field)[offset - 1]
                )
                if retained is not None:
                    return retained
        return None


class SavedCoverageProjection:
    """Track which worker supplied a coverage row so reconstructed links can resolve to the retained surface."""

    def __init__(self, project_worker_coverage, legacy_surface_links, projection_origins):
        self.project_worker_coverage = project_worker_coverage
        self.legacy_surface_links = legacy_surface_links
        self.legacy_source_outputs: dict[int, dict[str, Any]] = {}
        self.worker_row_owners: dict[int, str] = {}
        self.worker_surface_outputs: dict[tuple[str, str], dict[int, dict[str, Any]]] = {}
        self.projection_origins = projection_origins

    def source_owner(self, row, fallback=None):
        origin = self.projection_origins.get(id(row))
        return origin[0] if origin is not None else fallback

    def record_coverage_owner(self, retained, original, owner, field):
        if self.project_worker_coverage and owner is not None and isinstance(retained, dict):
            self.worker_row_owners[id(retained)] = owner
            if field == "surfaces" and isinstance(original.get("id"), str):
                self.worker_surface_outputs.setdefault((owner, original["id"]), {})[
                    id(retained)
                ] = retained

    def retain_coverage_row(self, output, item, owner, field, original=None, qualified=False):
        retained = (
            copy.deepcopy(item)
            if qualified or not self.project_worker_coverage
            else _project_worker_coverage_row(item, owner, field)
        )
        if retained not in output:
            output.append(retained)
        retained = output[output.index(retained)]
        if isinstance(retained, dict) and original is not None:
            self.legacy_source_outputs[id(original)] = retained
        self.record_coverage_owner(
            retained, original if original is not None else item, owner, field
        )
        return retained

    def projection_key(self, field, item, canonical_coverage_record, _digest):
        # Publication may rename canonical IDs and add retained finding history.
        ignored = {"id", "previousFindings"} if field == "surfaces" else {"id"}
        content = {
            key: value
            for key, value in canonical_coverage_record(field, item).items()
            if key not in ignored
        }
        return field, _digest(content)

    def retained_record(self, coverage, field, item, canonical_record):
        item = canonical_record(field, item)
        if field == "surfaces":
            # Canonical IDs can change while source content and ownership stay the same.
            item = {key: value for key, value in item.items() if key != "id"}
        for record in _coverage_rows(coverage, field):
            if not isinstance(record, dict):
                continue
            original = dict(canonical_record(field, record))
            if "id" not in item:
                original.pop("id", None)  # Canonical publication can assign an ID.
            if field == "openQuestions":
                # Compare the same canonical form that publication writes.
                previous_question = {"openQuestions": [original]}
                source_question = {"openQuestions": [item]}
                _normalize_unsealed_open_questions(previous_question)
                _normalize_unsealed_open_questions(source_question)
                if previous_question == source_question:
                    return record
            elif original == item:
                return record
        return None

    def linked_surface(self, surface, outputs, named_outputs):
        owner = self.source_owner(surface, surface.get("workerId"))
        retained = outputs.get(id(surface))
        if retained is None and isinstance(owner, str) and isinstance(surface.get("id"), str):
            matches = named_outputs.get((owner, surface["id"]), {})
            if len(matches) == 1:
                retained = next(iter(matches.values()))
        return retained

    def is_reviewed_worker(self, canonical, worker):
        if (
            worker is None
            or not {"status", "merge_state", "attempt"}.issubset(worker.keys())
            or worker["status"] != "succeeded"
            or worker["merge_state"] != "merged"
        ):
            return False
        return any(
            isinstance(review, dict)
            and review.get("workerId") == worker["id"]
            and review.get("attempt") == worker["attempt"]
            for review in _coverage_rows(canonical, "reviews")
        )

    def repair_reviewed_surface(
        self, coverage, canonical, worker, source, surface, *, replaced_sources, published=None
    ):
        if not self.is_reviewed_worker(canonical, worker):
            return None
        if published is None:
            published = next(
                (
                    row
                    for row in canonical.get("surfaces", [])
                    if isinstance(row, dict)
                    and isinstance(provenance := row.get("provenance"), dict)
                    and provenance.get("workerId") == worker["id"]
                    and provenance.get("attempt") == worker["attempt"]
                    and provenance.get("sourceId") == surface.get("id")
                    and row.get("disposition") == surface.get("disposition")
                ),
                None,
            )
        if published is None or published.get("disposition") != surface.get("disposition"):
            return None
        retained = next(
            (
                row
                for row in coverage["surfaces"]
                if row.get("id") == published.get("id")
                and row.get("provenance") == published.get("provenance")
            ),
            None,
        )
        if retained is None:
            retained = copy.deepcopy(published)
        # Receipt repair can recover earlier evidence without replacing the
        # accepted surface's identity, disposition, or host-owned provenance.
        retained["receiptRefs"] = surface["receiptRefs"]
        replaced_sources.add(id(published))
        return self.retain_coverage_row(
            coverage["surfaces"], retained, worker["id"], "surfaces", source, True
        )

    def task_surface_links(self, candidates):
        for task, published_id, surface, parent_surface, task_source in self.legacy_surface_links:
            expected = None
            if task_source is not None:
                task_owner = self.source_owner(task_source)
                expected = self.legacy_source_outputs.get(id(task_source))
                if expected is None:
                    expected = _project_worker_coverage_row(task_source, task_owner, "deferred")
            for owner, retained in candidates:
                if retained == task or (
                    expected is not None
                    and (
                        retained is expected
                        or (
                            owner == task_owner
                            and isinstance(retained, dict)
                            and retained.get("id") == expected.get("id")
                            and isinstance(retained.get("surfaceIds"), list)
                            and published_id in retained["surfaceIds"]
                        )
                    )
                ):
                    yield retained, published_id, surface, parent_surface

    def finalize(
        self,
        coverage,
        canonical_rows,
        digest,
        *,
        preserve_canonical_parent,
        all_sources,
        source_order,
        coverage_sources,
        surface_ids_by_source,
        retained_surface_rows,
        resolved,
    ):

        source_owners = {relative: owner for relative, _, owner in all_sources}
        recovered_worker_ids = {
            worker_id for _, _, worker_id in all_sources if worker_id is not None
        }
        surface_positions: dict[str, int] = {}
        resolved_surface_targets: dict[tuple[str | None, str], list[str]] = {}

        def remember_surface_id(item: dict[str, Any], local_id: str) -> None:
            final_id = item["id"]
            surface_positions.setdefault(final_id, len(surface_positions))
            shadowed_alias = (
                self.project_worker_coverage
                and id(item) not in named_surface_outputs
                and (named := worker_surfaces.get((self.worker_row_owners.get(id(item)), local_id)))
                is not None
                and id(named) in named_surface_outputs
            )
            for relative in coverage_sources.get(id(item), (item, []))[1]:
                # A candidate-derived ID cannot claim a link explicitly naming another surface.
                if not shadowed_alias:
                    targets = surface_ids_by_source.setdefault((relative, local_id), [])
                    if final_id not in targets:
                        targets.append(final_id)
                candidate_id = item.get("candidateId")
                if isinstance(candidate_id, str):
                    key = (source_owners[relative], candidate_id)
                    if key in resolved and resolved[key] == item.get("disposition"):
                        targets = resolved_surface_targets.setdefault(key, [])
                        if final_id not in targets:
                            targets.append(final_id)

        retained_legacy_surface_links: dict[
            int, tuple[dict[str, Any], dict[str, dict[str, Any]]]
        ] = {}
        output_tasks = _coverage_rows(coverage, "deferred")
        task_candidates = [(self.worker_row_owners.get(id(row)), row) for row in output_tasks]
        for task, published_id, surface, _ in self.task_surface_links(task_candidates):
            retained_surface = self.linked_surface(
                surface,
                self.legacy_source_outputs,
                self.worker_surface_outputs,
            )
            if retained_surface is not None and isinstance(retained_surface.get("id"), str):
                _, links = retained_legacy_surface_links.setdefault(id(task), (task, {}))
                links.setdefault(published_id, retained_surface)
        # A newer worker checkpoint may omit a surface still needed by a retained
        # task. Restore its parent copy only when no worker replacement survived.
        for task, published_id, surface, parent_surface in self.task_surface_links(task_candidates):
            _, links = retained_legacy_surface_links.setdefault(id(task), (task, {}))
            if published_id not in links and isinstance(coverage.get("surfaces"), list):
                retained_surface = self.retain_coverage_row(
                    coverage["surfaces"], parent_surface, None, "surfaces"
                )
                self.record_coverage_owner(
                    retained_surface,
                    surface,
                    self.source_owner(surface, surface.get("workerId")),
                    "surfaces",
                )
                _inherit_coverage_sources(retained_surface, [parent_surface], coverage_sources)
                links[published_id] = retained_surface
        if self.project_worker_coverage:
            worker_surfaces: dict[tuple[str, str], dict[str, Any]] = {}
            named_surface_outputs = {
                identity for outputs in self.worker_surface_outputs.values() for identity in outputs
            }
            for surface in _coverage_rows(coverage, "surfaces"):
                if not isinstance(surface, dict):
                    continue
                owner, identity = self.worker_row_owners.get(id(surface)), surface.get("id")
                if isinstance(owner, str) and isinstance(identity, str):
                    key = (owner, identity)
                    existing = worker_surfaces.get(key)
                    # An anonymous candidate ID can collide with an explicit surface ID.
                    # Bind a named worker link to the explicitly named source.
                    if existing is None or (
                        id(surface) in named_surface_outputs
                        and id(existing) not in named_surface_outputs
                    ):
                        worker_surfaces[key] = surface
            for task in output_tasks:
                if (
                    not isinstance(task, dict)
                    or (owner := self.worker_row_owners.get(id(task))) is None
                    or not isinstance(task.get("surfaceIds"), list)
                ):
                    continue
                for identity in task["surfaceIds"]:
                    if (
                        isinstance(identity, str)
                        and (surface := worker_surfaces.get((owner, identity))) is not None
                    ):
                        _, links = retained_legacy_surface_links.setdefault(id(task), (task, {}))
                        links.setdefault(identity, surface)
        for field in ("surfaces", "explicitExclusions", "deferred"):
            used: set[str] = set()
            items = coverage.setdefault(field, [])
            reserved = {
                row["id"]
                for row in (items if isinstance(items, list) else [])
                if isinstance(row, dict) and isinstance(row.get("id"), str)
            }
            normalized_items = []
            for item in items if isinstance(items, list) else []:
                normalized_items.append(item)
                if not isinstance(item, dict):
                    continue
                if id(item) in canonical_rows:
                    if isinstance(item.get("id"), str):
                        used.add(item["id"])
                        if field == "surfaces":
                            remember_surface_id(item, item["id"])
                    continue
                item.setdefault("id", _saved_coverage_id(item))
                if not isinstance(item["id"], str):
                    # Preserve malformed rows for per-record recovery, including frozen replay.
                    continue
                local_id = item["id"]
                scoped = (
                    preserve_canonical_parent
                    and isinstance(worker_id := item.get("workerId"), str)
                    and worker_id in recovered_worker_ids
                )
                if scoped:
                    # Resolve worker-local candidate/deferred history before scoping IDs.
                    item["id"] = f"{worker_id}/{item['id']}"
                if isinstance(item.get("surfaceIds"), list):
                    links: list[Any] = []
                    for surface_id in item["surfaceIds"]:
                        targets: list[str] = []
                        declared = False
                        if field == "deferred" and isinstance(surface_id, str):
                            for relative in coverage_sources.get(id(item), (item, []))[1]:
                                source_key = (relative, surface_id)
                                history_keys = [source_key]
                                if source_key not in surface_ids_by_source:
                                    # A deferred-only checkpoint can refer to an earlier
                                    # observation from this logical worker, including retries.
                                    # Reused IDs can denote several retained observations.
                                    history_keys = [
                                        (historical, surface_id)
                                        for historical, _, owner in all_sources
                                        if owner == source_owners[relative]
                                        and source_order[historical] <= source_order[relative]
                                    ]
                                for key in history_keys:
                                    declared |= key in surface_ids_by_source
                                    for target in surface_ids_by_source.get(key, []):
                                        if target not in targets:
                                            targets.append(target)
                        if targets:
                            targets.sort(key=surface_positions.__getitem__)
                            for target in targets:
                                if target not in links:
                                    links.append(target)
                        elif not declared:
                            links.append(
                                f"{worker_id}/{surface_id}"
                                if scoped and isinstance(surface_id, str)
                                else surface_id
                            )
                    item["surfaceIds"] = links
                if scoped:
                    if preserve_canonical_parent and item in normalized_items[:-1]:
                        # A previous finish may have published files before its DB commit.
                        if field == "surfaces":
                            remember_surface_id(item, local_id)
                        normalized_items.pop()
                        continue
                if item["id"] in used:
                    if self.project_worker_coverage:
                        base = item["id"]
                        suffix = 2
                        while item["id"] in used or item["id"] in reserved:
                            item["id"] = f"{base}-{suffix}"
                            suffix += 1
                    else:
                        item["id"] = f"{item['id']}-{digest(item)[:16]}"
                if preserve_canonical_parent and item in normalized_items[:-1]:
                    if field == "surfaces":
                        remember_surface_id(item, local_id)
                    normalized_items.pop()
                    continue
                used.add(item["id"])
                if field == "surfaces":
                    item.setdefault("receiptRefs", [])
                    remember_surface_id(item, local_id)
            if preserve_canonical_parent and isinstance(items, list):
                coverage[field] = normalized_items
            if field == "surfaces":
                # Candidate resolution replaces pending surfaces independently of generic
                # tasks. Preserve their original links, even when the outcome changes ID
                # or a distinct retained surface shares the old source-local ID.
                for relative, draft, owner in all_sources:
                    for original in _coverage_rows(draft["reviewState"], "surfaces"):
                        if (
                            not isinstance(original, dict)
                            or id(original) in retained_surface_rows
                            or original.get("disposition") != "needs_follow_up"
                            or not isinstance(local_id := original.get("id"), str)
                            or not isinstance(candidate_id := original.get("candidateId"), str)
                        ):
                            continue
                        targets = surface_ids_by_source.setdefault((relative, local_id), [])
                        for target in resolved_surface_targets.get((owner, candidate_id), []):
                            if target not in targets:
                                targets.append(target)
        for task, links in retained_legacy_surface_links.values():
            task["surfaceIds"] = [
                links[identity]["id"]
                if isinstance(identity, str) and identity in links
                else identity
                for identity in task["surfaceIds"]
            ]

    def fallback_surfaces(
        self,
        coverage,
        all_sources,
        prospective_tasks,
        *,
        surface_is_retained,
        ambiguous_surface_ids,
    ):
        fallback_surfaces = []
        if self.legacy_surface_links and isinstance(coverage.get("surfaces"), list):
            # Plan the surviving associations before historical receipts can claim
            # a spelling needed by a surface that must be restored for its task.
            prospective_tasks = [
                (owner, _project_worker_coverage_row(row, owner, "deferred"))
                for owner, row in prospective_tasks
            ]
            prospective_surfaces = {}
            prospective_named = {}
            for relative, draft, owner in all_sources:
                for row in _coverage_rows(draft["reviewState"], "surfaces"):
                    if owner is None or not isinstance(row, dict):
                        continue
                    emitted = surface_is_retained(relative, owner, row)
                    ambiguous = (
                        isinstance(row.get("id"), str)
                        and (owner, row["id"]) in ambiguous_surface_ids
                        and row.get("disposition") == "needs_follow_up"
                        and not any(key in row for key in ("candidateId", "candidate", "finding"))
                    )
                    if not emitted and not ambiguous:
                        continue
                    projected = _project_worker_coverage_row(row, owner, "surfaces")
                    if isinstance(row.get("id"), str):
                        named = prospective_named.setdefault((owner, row["id"]), {})
                        projected = next(
                            (existing for existing in named.values() if existing == projected),
                            projected,
                        )
                        named[id(projected)] = projected
                    if emitted:
                        prospective_surfaces[id(row)] = projected
            bound = {
                (id(retained), published_id)
                for retained, published_id, surface, _ in self.task_surface_links(prospective_tasks)
                if self.linked_surface(surface, prospective_surfaces, prospective_named) is not None
            }
            for retained, published_id, _, parent_surface in self.task_surface_links(
                prospective_tasks
            ):
                key = (id(retained), published_id)
                if key not in bound:
                    fallback_surfaces.append(parent_surface)
                    bound.add(key)
        return fallback_surfaces


def _resolved_deferred_rows(draft: dict[str, Any], schema: dict[str, Any]) -> list[dict[str, Any]]:
    if draft.get("complete") is False:
        return []
    coverage = draft["reviewState"]
    rows = coverage.get("resolvedDeferred", [])
    try:
        # Invalid closure metadata cannot discard the evidence it names.
        _validate_schema_node(rows, schema, "coverage.resolvedDeferred")
        _validate_resolved_deferred({**coverage, "deferred": _coverage_rows(coverage, "deferred")})
    except ContractError:
        return []
    return rows


def _project_worker_closure(
    relative: str,
    owner: str,
    closure: dict[str, Any],
    worker_attempts: dict[str, tuple[str, int]],
    source_order: dict[str, tuple[int, int]],
) -> dict[str, Any]:
    directory = Path(relative).parent
    if directory.name == "checkpoints":
        directory = directory.parent
    _, attempt = worker_attempts.get(directory.as_posix(), (owner, source_order[relative][0]))
    return {
        "id": f"{owner}-attempt-{attempt}-resolved-{closure['id']}",
        "reason": closure["reason"],
    }


def _projected_worker_closure_sources(
    sources: list[tuple[str, dict[str, Any], str | None]],
    source_order: dict[str, tuple[int, int]],
    worker_attempts: dict[str, tuple[str, int]],
    schema: dict[str, Any],
) -> dict[tuple[str, str], tuple[str, dict[str, Any], str]]:
    projected: dict[tuple[str, str], tuple[str, dict[str, Any], str]] = {}
    for relative, draft, owner in sources:
        if owner is None:
            continue
        for closure in _resolved_deferred_rows(draft, schema):
            row = _project_worker_closure(relative, owner, closure, worker_attempts, source_order)
            # Both fields identify the full strict closeout row, including its reason.
            key = (row["id"], row["reason"])
            previous = projected.get(key)
            if previous is None or source_order[relative] > source_order[previous[2]]:
                projected[key] = (owner, closure, relative)
    return projected


def _parent_observation_content(parent: dict[str, Any]) -> dict[str, Any]:
    # Frozen recovery ancestry does not change the observed scan result.
    return {
        key: value
        for key, value in parent.items()
        if key not in {"previousParentCheckpoints", "canonicalParent"}
    }


def _merge_tied_parent_observations(
    current: dict[str, Any], previous: dict[str, Any]
) -> dict[str, Any]:
    merged = copy.deepcopy(current)
    for finding in previous["findings"]:
        if finding not in merged["findings"]:
            merged["findings"].append(copy.deepcopy(finding))
    coverage = merged["reviewState"]
    for field in ("surfaces", "explicitExclusions", "deferred", "openQuestions"):
        rows = previous["reviewState"].get(field, [])
        output = coverage.setdefault(field, [])
        if isinstance(rows, list) and isinstance(output, list):
            for row in rows:
                if row not in output:
                    output.append(copy.deepcopy(row))
    pending_ids = {
        identity
        for row in _coverage_rows(coverage, "deferred")
        if isinstance(row, dict)
        for identity in (row.get("id"), row.get("candidateId"))
        if isinstance(identity, str)
    }
    closure_schema = _read_json(
        Path(__file__).resolve().parents[2] / "schemas" / "coverage.schema.json"
    )["properties"]["resolvedDeferred"]
    closures = {}
    for observed in (current, previous):
        for row in _resolved_deferred_rows(observed, closure_schema):
            if row["id"] not in pending_ids:
                closures.setdefault(row["id"], copy.deepcopy(row))
    coverage.pop("resolvedDeferred", None)
    if closures:
        coverage["resolvedDeferred"] = list(closures.values())
    if current.get("complete") is False or previous.get("complete") is False:
        merged["complete"] = False
    coverage.pop("completeness", None)
    return merged
