"""Read-only native findings and repository indexes for the Security workbench."""

import argparse
import json
import os
import sqlite3
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from functools import cache
from itertools import islice
from pathlib import Path
from typing import Any

# Some plugin hosts launch Python with safe-path isolation enabled.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import workbench_scan_history as scan_history
from workbench_constants import (
    DEFAULT_PAGE_SIZE,
    FINDING_SUMMARY_BYTES,
    FINDING_TITLE_BYTES,
    PRIMARY_FINDING_LOCATION_SQL,
)
from workbench_target_state import RepositoryIdentityCache, RepositoryScanScope
from workbench_validation import bounded_output_text, timestamp_key


def list_global_findings(
    connection: sqlite3.Connection,
    args: argparse.Namespace,
) -> dict[str, Any]:
    """Return a page of indexed findings after applying the requested filters, with nextOffset for continuation."""
    limit = args.limit
    query = args.query.strip().casefold() if args.query else ""
    identities = RepositoryIdentityCache(connection)
    repository = getattr(args, "repository", None)
    requested = None
    scan_scope = None
    allowed_ids = None
    if repository is not None:
        repository = identities.history_path(str(Path(repository).expanduser().absolute()))
        requested = identities.for_path(repository)
        if (
            requested.stored_identity
            or identities.supports_generation
            and requested.ownership_matches
            and (requested.live_identity or requested.target_id)
        ):
            scan_scope = identities.scope_for_path(repository)
        else:
            clauses, parameters = scan_history.repository_scan_scope(
                connection, repository, identities=identities
            )
            allowed_ids = {
                row[0]
                for row in connection.execute(
                    f"SELECT scans.id FROM scans WHERE {' AND '.join(clauses)}", parameters
                )
            }
    elif args.target_id is not None or getattr(args, "target_path", None) is not None:
        ids = [args.target_id] if isinstance(args.target_id, str) else args.target_id or []
        paths = getattr(args, "target_path", None)
        if isinstance(paths, str):
            paths = [paths]
        if len(ids) == 1 and not paths:
            scan_scope = identities.scope(ids[0])
            target = identities.targets.get(ids[0])
            if target is not None:
                requested = identities.for_row(target)
                if not identities.supports_generation:
                    scan_scope = RepositoryScanScope(target_id=ids[0], exact_target=True)
        else:
            allowed_ids = {
                row[0]
                for row in connection.execute(
                    "SELECT id FROM scans WHERE target_id IN (SELECT value FROM json_each(?)) "
                    "OR target_path IN (SELECT value FROM json_each(?))",
                    (json.dumps(ids), json.dumps(paths or [])),
                )
            }
    findings = (
        row
        for row in _indexed_findings(
            connection,
            identities=identities,
            scan_scope=scan_scope,
            allowed_scan_ids=allowed_ids,
            query=query,
        )
        if (args.severity is None or row["severity"] == args.severity)
        and (args.status is None or row["status"] == args.status)
        and (
            not query
            or row["query_match"]
            or (repository is None and query in row["target_path"].casefold())
        )
    )
    rows = list(islice(findings, args.offset, args.offset + limit + 1))
    has_more = len(rows) > limit
    return {
        "findings": [
            {
                "confirmedInLatestScan": row["confirmed_in_latest_scan"],
                "createdAt": row["created_at"],
                "findingId": row["finding_id"],
                "knownSince": row["known_since"],
                "knownScanIds": row["known_scan_ids"],
                "locationPath": row["location_path"],
                "matchedFindingIds": row["matched_finding_ids"],
                "occurrenceCount": row["occurrence_count"],
                "occurrenceId": row["occurrence_id"],
                "scanId": row["scan_id"],
                "scope": row["scope"],
                "severity": {"level": row["severity"]},
                "status": row["status"],
                "summary": bounded_output_text(row["summary"], FINDING_SUMMARY_BYTES),
                "targetId": row["target_id"],
                "targetPath": row["target_path"],
                "title": bounded_output_text(row["title"], FINDING_TITLE_BYTES),
                "updatedAt": row["updated_at"],
            }
            for row in rows[:limit]
        ],
        "limit": limit,
        "nextOffset": args.offset + limit if has_more else None,
        "offset": args.offset,
        "projectionAvailable": requested is None or requested.ownership_matches,
    }


def _legacy_generations(
    connection: sqlite3.Connection, identities: RepositoryIdentityCache
) -> dict[str, str]:
    return (
        {
            row["target_id"]: row["generation"]
            for row in connection.execute(
                "SELECT target_id, MIN(repository_generation) AS generation FROM scans "
                "WHERE repository_generation IS NOT NULL GROUP BY target_id "
                "HAVING COUNT(DISTINCT repository_generation) = 1"
            )
        }
        if identities.supports_generation
        else {}
    )


def _indexed_findings(
    connection: sqlite3.Connection,
    *,
    identities: RepositoryIdentityCache | None = None,
    scan_scope: RepositoryScanScope | None = None,
    legacy_generations: dict[str, str] | None = None,
    allowed_scan_ids: set[str] | None = None,
    through_admission_sequence: int | None = None,
    exclude_scan_id: str | None = None,
    require_current_owners: bool = False,
    query: str = "",
    status_only: bool = False,
) -> Iterator[dict[str, Any]]:
    identities = identities or RepositoryIdentityCache(connection)

    def repository_filter(alias: str) -> tuple[str, tuple]:
        if scan_scope is None:
            return "1", ()
        return scan_scope.sql(alias, supports_generation=identities.supports_generation)

    selected_filter, selected_values = repository_filter("scans")
    if allowed_scan_ids is not None:
        selected_filter += " AND scans.id IN (SELECT value FROM json_each(?))"
        selected_values = (*selected_values, json.dumps(sorted(allowed_scan_ids)))
    selected_filter += " AND (scans.status = 'complete' OR (scans.status = 'failed' AND scans.seal_manifest_digest IS NOT NULL))"
    if exclude_scan_id is not None:
        selected_filter += " AND scans.id != ?"
        selected_values = (*selected_values, exclude_scan_id)
    admitted = json.dumps(
        [
            row["id"]
            for row in connection.execute(
                f"SELECT scans.*, scans.rowid AS scan_sequence FROM scans WHERE {selected_filter}",
                selected_values,
            )
            if (
                not require_current_owners
                and scan_scope is not None
                and scan_scope.generation is not None
                and row["repository_generation"] == scan_scope.generation
            )
            or scan_history.scan_has_current_owner(connection, row, identities)
        ]
    )

    def admitted_filter(alias: str) -> tuple[str, tuple]:
        clause, values = repository_filter(alias)
        return f"{clause} AND {alias}.id IN (SELECT value FROM json_each(?))", (*values, admitted)

    target_filter, target_values = admitted_filter("scans")
    before_filter, before_values = admitted_filter("before_scans")
    after_filter, after_values = admitted_filter("after_scans")

    def generation_sql(alias: str) -> str:
        return f"{alias}.repository_generation" if identities.supports_generation else "NULL"

    if legacy_generations is None:
        legacy_generations = _legacy_generations(connection, identities)

    def repository_group(
        row: sqlite3.Row, prefix: str = "", *, infer_legacy: bool = True
    ) -> tuple[str, str]:
        target_id = row[prefix + "target_id"]
        generation = row[prefix + "repository_generation"]
        if target_id is None:
            return ("path", row[prefix + "target_path"])
        if generation is None and infer_legacy:
            generation = legacy_generations.get(target_id)
        return ("repository", generation) if generation is not None else ("target", target_id)

    before_generation = generation_sql("before_scans")
    after_generation = generation_sql("after_scans")
    # Check the saved generations before inferring groups for legacy scans.
    # If either generation is missing, only the same target can share a match.
    matches = connection.execute(
        f"""
        SELECT before_scans.target_id AS before_target_id,
            before_scans.target_path AS before_target_path,
            after_scans.target_id AS after_target_id,
            after_scans.target_path AS after_target_path,
            {before_generation} AS before_repository_generation,
            {after_generation} AS after_repository_generation,
            before.finding_id AS before_finding_id,
            after.finding_id AS after_finding_id
        FROM scan_comparison_matches AS matches
        JOIN finding_occurrences AS before ON before.id = matches.before_occurrence_id
        JOIN scans AS before_scans ON before_scans.id = before.scan_id
        JOIN finding_occurrences AS after ON after.id = matches.after_occurrence_id
        JOIN scans AS after_scans ON after_scans.id = after.scan_id
        WHERE {before_filter} AND {after_filter}
            AND COALESCE({before_generation} = {after_generation},
                         before_scans.target_id = after_scans.target_id,
                         before_scans.target_id IS NULL AND after_scans.target_id IS NULL
                             AND before_scans.target_path = after_scans.target_path)
        """,
        (*before_values, *after_values),
    )

    aliases = scan_history._finding_aliases(
        (
            (repository_group(match, "before_"), match["before_finding_id"]),
            (repository_group(match, "after_"), match["after_finding_id"]),
        )
        for match in matches
    )
    completion_column = (
        "scans.completion_sequence" if "completion_sequence" in identities.scan_columns else "NULL"
    )
    completed_at_column = (
        "scans.completed_at" if "completed_at" in identities.scan_columns else "NULL"
    )
    completed_scans = (
        []
        if status_only
        else sorted(
            connection.execute(
                f"""
            SELECT scans.target_id, scans.id, scans.target_path, scans.started_at,
                {generation_sql("scans")} AS repository_generation,
                {completed_at_column} AS completed_at,
                {completion_column} AS completion_sequence
            FROM scans
            WHERE scans.status = 'complete' AND {target_filter}
            """,
                target_values,
            ),
            key=scan_history._scan_completion_order,
        )
    )
    # Keep the sorted position so linked findings can compare repositories
    # without parsing the same completion timestamps for each finding.
    latest_scan_by_repository = {
        repository_group(row): rank for rank, row in enumerate(completed_scans)
    }
    selected_latest_scan_id = completed_scans[-1]["id"] if completed_scans else None

    if query:
        connection.create_function("codex_security_casefold", 1, str.casefold, deterministic=True)
    secondary_match = (
        "EXISTS (SELECT 1 FROM finding_locations WHERE occurrence_id = occurrences.id "
        "AND instr(codex_security_casefold(relative_path), ?) > 0)"
        if query
        else "0"
    )
    # Saved links establish identity even when a later scan proved the match.
    # The comparison boundary limits the evidence used to determine triage.
    if through_admission_sequence is not None:
        target_filter += " AND admissions.sequence <= ?"
        target_values = (*target_values, through_admission_sequence)
    details = (
        ""
        if status_only
        else f"""
            occurrences.title,
            occurrences.summary,
            occurrences.severity,
            {secondary_match} AS secondary_location_match,
            scans.scope,
            (SELECT relative_path {PRIMARY_FINDING_LOCATION_SQL}) AS location_path,
    """
    )
    grouped: dict[tuple[tuple[str, str], str], list[sqlite3.Row]] = {}
    for row in connection.execute(
        f"""
        SELECT
            occurrences.id AS occurrence_id,
            occurrences.finding_id,
            {details}
            occurrences.created_at,
            scans.id AS scan_id,
            scans.started_at AS scan_started_at,
            scans.target_id,
            {generation_sql("scans")} AS repository_generation,
            COALESCE(targets.current_path, scans.target_path) AS target_path,
            scans.updated_at,
            triage.status AS decision_status,
            triage.close_reason,
            triage.updated_at AS decision_updated_at,
            COALESCE(decision.decision_sequence, triage.rowid) AS decision_sequence,
            decision.scan_sequence AS decision_scan_sequence,
            decision.admission_sequence AS decision_admission_sequence,
            scans.rowid AS scan_sequence,
            admissions.sequence AS admission_sequence,
            COALESCE(scans.target_id, scans.target_path) AS indexed_target_id
        FROM finding_occurrences AS occurrences
        JOIN scans ON scans.id = occurrences.scan_id
        LEFT JOIN security_targets AS targets ON targets.id = scans.target_id
        LEFT JOIN scan_admissions AS admissions ON admissions.scan_id = scans.id
        LEFT JOIN finding_triage AS triage ON triage.occurrence_id = occurrences.id
        LEFT JOIN finding_decisions AS decision ON decision.rowid = (
            SELECT rowid FROM finding_decisions WHERE occurrence_id = occurrences.id
            ORDER BY decision_sequence DESC LIMIT 1
        )
        WHERE {target_filter}
        """,
        ((query,) if query else ()) + target_values,
    ):
        key = (repository_group(row), row["finding_id"])
        grouped.setdefault(aliases.get(key, key), []).append(row)

    # When a match group spans current targets, keep decisions within each verified
    # generation or legacy target in that group. Scoped queries already select their history.
    finding_groups = []
    for occurrences in grouped.values():
        current_targets = {
            row["target_id"] for row in occurrences if row["repository_generation"] is not None
        }
        if len(current_targets) <= 1 or scan_scope is not None:
            finding_groups.append(occurrences)
            continue
        partitions: dict[tuple[str, str], list[sqlite3.Row]] = {}
        for row in occurrences:
            partitions.setdefault(repository_group(row, infer_legacy=False), []).append(row)
        finding_groups.extend(partitions.values())

    # Findings from a scan share timestamps. Limit reuse to this query.
    parse_time = cache(timestamp_key)
    findings = []
    for occurrences in finding_groups:
        latest = max(
            occurrences,
            key=lambda row: (parse_time(row["created_at"]), row["occurrence_id"]),
        )
        decision = max(
            (row for row in occurrences if row["decision_status"] is not None),
            key=lambda row: (row["decision_sequence"], row["occurrence_id"]),
            default=None,
        )
        status = decision["decision_status"] if decision is not None else "open"
        if (
            status == "closed"
            and decision["close_reason"] in {"already_fixed", "false_positive"}
            and (
                any(
                    row["admission_sequence"] is not None
                    and row["admission_sequence"] > decision["decision_admission_sequence"]
                    for row in occurrences
                )
                if decision["decision_admission_sequence"] is not None
                else (
                    any(
                        row["scan_sequence"] > decision["decision_scan_sequence"]
                        for row in occurrences
                    )
                    if decision["decision_scan_sequence"] is not None
                    else (
                        decision["close_reason"] == "already_fixed"
                        and parse_time(latest["created_at"])
                        > parse_time(decision["decision_updated_at"])
                    )
                )
            )
        ):
            status = "open"
        if status_only:
            # Keep timestamp validation even when the repository only needs a count.
            for row in occurrences:
                timestamp_key(row["scan_started_at"])
            if decision is not None:
                timestamp_key(latest["updated_at"])
            yield {"status": status}
            continue
        scans = sorted(
            {(row["scan_started_at"], row["scan_id"]) for row in occurrences},
            key=lambda scan: (parse_time(scan[0]), scan[1]),
        )
        latest_scan_id = selected_latest_scan_id
        if scan_scope is None:
            latest_rank = max(
                (
                    latest_scan_by_repository[repository]
                    for repository in {repository_group(row) for row in occurrences}
                    if repository in latest_scan_by_repository
                ),
                default=None,
            )
            latest_scan_id = completed_scans[latest_rank]["id"] if latest_rank is not None else None
        findings.append(
            {
                **dict(latest),
                "decision_occurrence_id": decision["occurrence_id"]
                if decision is not None
                else None,
                **{
                    key: decision[key] if decision is not None else None
                    for key in (
                        "decision_status",
                        "decision_scan_sequence",
                        "decision_admission_sequence",
                        "decision_updated_at",
                    )
                },
                "occurrences": occurrences,
                "query_match": bool(query)
                and any(
                    query in item["title"].casefold()
                    or query in item["summary"].casefold()
                    or item["secondary_location_match"]
                    for item in occurrences
                ),
                "close_reason": decision["close_reason"] if decision is not None else None,
                "confirmed_in_latest_scan": any(
                    row["scan_id"] == latest_scan_id for row in occurrences
                ),
                "known_since": scans[0][0],
                "known_scan_ids": [scan_id for _, scan_id in scans],
                "matched_finding_ids": sorted({row["finding_id"] for row in occurrences}),
                "occurrence_ids": {row["occurrence_id"] for row in occurrences},
                "occurrence_count": len(occurrences),
                "status": status,
                "updated_at": (
                    max(
                        latest["updated_at"],
                        decision["decision_updated_at"],
                        key=lambda value: (parse_time(value), value),
                    )
                    if decision is not None
                    else latest["updated_at"]
                ),
            }
        )

    findings.sort(key=lambda finding: finding["occurrence_id"])
    findings.sort(
        key=lambda finding: (
            finding["status"] == "open",
            -scan_history.SEVERITY_ORDER.get(finding["severity"], 5),
            parse_time(finding["created_at"]),
        ),
        reverse=True,
    )
    yield from findings


def indexed_scan_findings(
    connection: sqlite3.Connection,
    scan: sqlite3.Row,
    *,
    through_scan: sqlite3.Row | None = None,
) -> dict[str, dict[str, Any]]:
    if not connection.execute(
        "SELECT 1 FROM finding_occurrences WHERE scan_id = ? LIMIT 1", (scan["id"],)
    ).fetchone():
        return {}
    identities = RepositoryIdentityCache(connection)
    scope = identities.scope_for_scan(scan) if scan["target_id"] else None
    if scan["target_id"] and not identities.supports_generation:
        scope = RepositoryScanScope(target_id=scan["target_id"], exact_target=True)
    elif scope is not None and identities.for_row(scan).missing:
        generation = scan["repository_generation"] if identities.supports_generation else None
        scope = RepositoryScanScope(generation=generation, target_id=scan["target_id"])
    allowed = (
        None
        if scope is not None
        else {
            row[0]
            for row in connection.execute(
                "SELECT id FROM scans WHERE target_id IS NULL AND target_path = ?",
                (scan["target_path"],),
            )
        }
    )
    through = (
        None
        if through_scan is None
        else connection.execute(
            "SELECT MAX(sequence) FROM scan_admissions WHERE scan_id IN (?, ?)",
            (scan["id"], through_scan["id"]),
        ).fetchone()[0]
    )
    indexed = _indexed_findings(
        connection,
        identities=identities,
        scan_scope=scope,
        allowed_scan_ids=allowed,
        through_admission_sequence=through,
        require_current_owners=True,
    )
    return {occurrence: row for row in indexed for occurrence in row["occurrence_ids"]}


def verification_occurrence_ids(
    connection: sqlite3.Connection,
    finding_group: dict[str, Any],
    read_coverage: Callable[[sqlite3.Row], dict[str, Any]],
) -> set[str]:
    admitted = json.dumps(finding_group["known_scan_ids"])
    verification_scans = connection.execute(
        "SELECT scans.*, rowid AS scan_sequence, "
        "(SELECT sequence FROM scan_admissions WHERE scan_id = scans.id) AS admission_sequence, "
        "COALESCE(target_id, target_path) AS indexed_target_id "
        "FROM scans WHERE id IN (SELECT value FROM json_each(?)) ORDER BY rowid DESC",
        (admitted,),
    ).fetchall()

    @cache
    def has_uncertain_match():
        return any(
            match[f"{side}OccurrenceId"] in finding_group["occurrence_ids"]
            for comparison in connection.execute(
                "SELECT result_json FROM scan_comparisons "
                "WHERE before_scan_id IN (SELECT value FROM json_each(?)) "
                "OR after_scan_id IN (SELECT value FROM json_each(?))",
                (admitted, admitted),
            )
            for match in json.loads(comparison["result_json"]).get("uncertain", [])
            for side in ("before", "after")
        )

    @cache
    def verification_coverage(scan):
        if (
            scan["status"] != "complete"
            or scan["mode"] == "diff"
            or scan["seal_manifest_digest"] is None
        ):
            return None
        try:
            return read_coverage(scan)
        except SystemExit as error:
            cause: BaseException | None = error
            while cause is not None:
                if isinstance(cause, FileNotFoundError):
                    return None
                cause = cause.__cause__
            message = str(error)
            if message == "Scan directory must be an existing canonical non-symlink directory.":
                try:
                    Path(scan["scan_dir"]).lstat()
                except FileNotFoundError:
                    return None
            if message.startswith("missing required contract artifact: ") or message.endswith(
                ": expected a regular file inside the scan directory."
            ):
                return None
            raise

    def superseded(finding, later_scan):
        if (
            finding["scan_sequence"] >= later_scan["scan_sequence"]
            or finding["indexed_target_id"] != later_scan["indexed_target_id"]
        ):
            return False
        if finding_group["decision_status"] == "open" and (
            later_scan["admission_sequence"] <= finding_group["decision_admission_sequence"]
            if finding_group["decision_admission_sequence"] is not None
            else (
                later_scan["scan_sequence"] <= finding_group["decision_scan_sequence"]
                if finding_group["decision_scan_sequence"] is not None
                else timestamp_key(later_scan["started_at"])
                <= timestamp_key(finding_group["decision_updated_at"])
            )
        ):
            return False
        if has_uncertain_match():
            return False
        coverage = verification_coverage(later_scan)
        return (
            coverage is not None
            and coverage.get("completeness", "complete") == "complete"
            and not coverage.get("deferred")
            and not any(
                surface.get("disposition") == "needs_follow_up"
                for surface in coverage.get("surfaces", [])
            )
            and scan_history.scan_covers_path(
                {**dict(later_scan), "target_id": later_scan["indexed_target_id"]},
                target_id=finding["indexed_target_id"],
                path=finding["location_path"],
                coverage=coverage,
            )
        )

    return {
        item["occurrence_id"]
        for item in finding_group["occurrences"]
        if not any(superseded(item, later) for later in verification_scans)
    }


def list_repositories(
    connection: sqlite3.Connection,
    args: argparse.Namespace | None = None,
) -> dict[str, Any]:
    """Return tracked targets with scan summaries, finding counts, and current checkout availability."""
    # Keep scan summaries and all per-repository counts on the same snapshot.
    with scan_history.read_snapshot(connection):
        return _repository_page(connection, args)


def _repository_page(
    connection: sqlite3.Connection, args: argparse.Namespace | None
) -> dict[str, Any]:
    identities = RepositoryIdentityCache(connection)
    by_target: dict[str, dict[str, Any]] = {}
    scans_by_target: dict[str, list[sqlite3.Row]] = {}
    latest_rows: dict[str, sqlite3.Row] = {}
    sort = getattr(args, "sort", None)
    activity = {}
    connection.create_collation("repository_start", scan_history.scan_start_order())

    def include_scan(row: sqlite3.Row) -> None:
        target_id = row["repository_id"]
        repository = by_target[target_id]
        repository["scanCount"] += 1
        if sort in ("updated_asc", "updated_desc"):
            # A scan that started earlier can still have the newest progress.
            activity[target_id] = max(
                activity.get(target_id, (False, None)),
                scan_history.activity_timestamp_key(row["updated_at"])[:2],
                scan_history.activity_timestamp_key(row["progress_updated_at"])[:2],
            )
        latest = latest_rows.get(target_id)
        if latest is None or (
            latest["status"] == row["status"] == "complete"
            and scan_history._scan_completion_order(row)
            > scan_history._scan_completion_order(latest)
        ):
            latest_rows[target_id] = row
            repository["latestScan"] = scan_history.scan_summary(row)
        else:
            # Surface malformed metadata without projecting a discarded summary.
            scan_history.scan_summary_metadata(row)

    optional = ("completion_sequence", "repository_generation", "target_device", "target_inode")
    history_columns = "".join(
        f", scans.{name}" for name in optional if name in identities.scan_columns
    )
    for row in connection.execute(
        f"""
        SELECT targets.id AS repository_id, targets.display_name, targets.current_path,
               {scan_history.SCAN_SUMMARY_COLUMNS}, scans.rowid AS scan_sequence{history_columns}
        FROM security_targets AS targets
        LEFT JOIN scans ON scans.target_id = targets.id
            AND scans.id IN (SELECT scan_id FROM scan_progress)
        LEFT JOIN scan_progress AS progress ON progress.scan_id = scans.id
        LEFT JOIN scan_lifecycles AS lifecycle ON lifecycle.scan_id = scans.id
        ORDER BY scans.started_at COLLATE repository_start NULLS LAST, scans.id DESC, targets.id
        """
    ):
        target_id = row["repository_id"]
        if target_id not in by_target:
            by_target[target_id] = {
                "displayName": row["display_name"],
                "latestScan": None,
                "openFindingsCount": 0,
                "scanCount": 0,
                "targetId": target_id,
                "targetPath": row["current_path"],
            }
        if row["id"] is None:
            continue
        if args is not None:
            # Filtered and paged lists only need summaries for selected targets.
            scans_by_target.setdefault(target_id, []).append(row)
        elif scan_history.scan_has_current_owner(connection, row, identities):
            include_scan(row)

    @cache
    def owned_scans(target_id: str) -> list[sqlite3.Row]:
        return [
            row
            for row in scans_by_target.get(target_id, [])
            if scan_history.scan_has_current_owner(connection, row, identities)
        ]

    @cache
    def populate_scan_summary(target_id: str) -> None:
        for row in owned_scans(target_id):
            include_scan(row)

    legacy_generations = _legacy_generations(connection, identities)

    @cache
    def open_findings_count(target_id: str) -> int:
        populate_scan_summary(target_id)
        if not by_target[target_id]["scanCount"]:
            return 0
        scope = (
            identities.scope(target_id)
            if identities.supports_generation
            else RepositoryScanScope(target_id=target_id, exact_target=True)
        )
        if not scope.available:
            return 0
        return sum(
            row["status"] == "open"
            for row in _indexed_findings(
                connection,
                identities=identities,
                scan_scope=scope,
                legacy_generations=legacy_generations,
                status_only=True,
            )
        )

    repositories = list(by_target.values())
    pagination = {}
    if args is not None:
        query = args.query.strip().casefold() if args.query else ""
        repositories = [
            repository
            for repository in repositories
            if (args.target_id is None or repository["targetId"] == args.target_id)
            and (
                not query
                or query in repository["displayName"].casefold()
                or query in repository["targetPath"].casefold()
            )
            and (args.status != "scanned" or owned_scans(repository["targetId"]))
            and (args.status != "not_scanned" or not owned_scans(repository["targetId"]))
            and (args.status != "open_findings" or open_findings_count(repository["targetId"]) > 0)
        ]
        if sort:
            # Detect identical checkout labels across page boundaries and searches.
            names = Counter(os.path.basename(row["targetPath"]) for row in by_target.values())
            for row in repositories:
                if sort.startswith("updated_"):
                    populate_scan_summary(row["targetId"])
                row["duplicateName"] = names[os.path.basename(row["targetPath"])] > 1
            # Ignore timestamp spelling so equal instants keep the target ID tie-breaker.
            repositories.sort(key=lambda row: row["targetId"])
            repositories.sort(
                key=lambda row: (
                    os.path.basename(row["targetPath"]).casefold()
                    if sort.startswith("name_")
                    else activity.get(row["targetId"], (False, None))
                ),
                reverse=sort.endswith("_desc"),
            )
        if args.limit is not None or args.offset:
            limit = args.limit or DEFAULT_PAGE_SIZE
            end = args.offset + limit
            pagination = {
                "limit": limit,
                "total": len(repositories),
                "nextOffset": end if end < len(repositories) else None,
                "offset": args.offset,
            }
            repositories = repositories[args.offset : end]
    for repository in repositories:
        repository["openFindingsCount"] = open_findings_count(repository["targetId"])
        if getattr(args, "sort", None):
            repository["countsAvailable"] = identities.scope(repository["targetId"]).available
        path = os.path.expanduser(repository["targetPath"])
        try:
            repository["checkoutAvailable"] = Path(path).is_absolute() and os.path.isdir(
                os.path.realpath(path)
            )
        except (OSError, RecursionError):
            repository["checkoutAvailable"] = False
    return {"repositories": repositories, **pagination}


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
