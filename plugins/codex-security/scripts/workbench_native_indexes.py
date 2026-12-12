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
    FINDING_SUMMARY_BYTES,
    FINDING_TITLE_BYTES,
    FINDINGS_PAGE_MAX,
    PRIMARY_FINDING_LOCATION_SQL,
)
from workbench_target_state import RepositoryIdentityCache, RepositoryScanScope
from workbench_validation import bounded_output_text, timestamp_key


def list_global_findings(
    connection: sqlite3.Connection,
    args: argparse.Namespace,
) -> dict[str, Any]:
    """Return a page of indexed findings after applying the requested filters, with nextOffset for continuation."""
    limit = min(args.limit, FINDINGS_PAGE_MAX)
    query = args.query.strip().casefold() if args.query else ""
    identities = RepositoryIdentityCache(connection)
    repository = getattr(args, "repository", None)
    requested = None
    if repository is not None:
        repository = identities.history_path(str(Path(repository).expanduser().absolute()))
        requested = identities.for_path(repository)
        scan_scope = identities.scope_for_path(repository)
    else:
        scan_scope = None if args.target_id is None else identities.scope(args.target_id)
        target = identities.targets.get(args.target_id)
        if identities.supports_identity and target is not None:
            requested = identities.for_row(target)
    findings = (
        row
        for row in _indexed_findings(connection, identities=identities, scan_scope=scan_scope)
        if (args.severity is None or row["severity"] == args.severity)
        and (args.status is None or row["status"] == args.status)
        and (
            not query
            or any(
                query in value.casefold()
                for value in (
                    row["title"],
                    row["summary"],
                    row["target_path"],
                    row["location_path"],
                )
                if value is not None
            )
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


def _completed_scans(
    connection: sqlite3.Connection,
    identities: RepositoryIdentityCache,
    scan_scope: RepositoryScanScope | None,
) -> list[sqlite3.Row]:
    target_filter, target_values = (
        scan_scope.sql(supports_generation=identities.supports_generation)
        if scan_scope is not None
        else ("1", ())
    )
    optional = ("repository_generation", "launch_kind", "completed_at", "completion_sequence")
    optional_columns = ", ".join(
        f"scans.{column}" if column in identities.scan_columns else f"NULL AS {column}"
        for column in optional
    )
    return sorted(
        connection.execute(
            f"""
            SELECT scans.target_id, scans.id, scans.started_at, {optional_columns}
            FROM scans
            JOIN security_targets AS targets ON targets.id = scans.target_id
            WHERE scans.status = 'complete' AND {target_filter}
            """,
            target_values,
        ),
        key=scan_history._scan_completion_order,
    )


def scan_finding_summary(
    connection: sqlite3.Connection,
    scan: sqlite3.Row,
    read_coverage: Callable[[sqlite3.Row], dict[str, Any]],
) -> dict[str, Any]:
    """Summarize open identities observed in this scan and its immediate predecessor."""
    identities = RepositoryIdentityCache(connection)
    scope = identities.scope_for_scan(scan)
    scan_id = scan["id"]
    history = _completed_scans(connection, identities, scope)
    while history and history[-1]["id"] != scan_id:
        history.pop()
    if not history:
        raise SystemExit("The scan is not a completed scan in this repository.")
    previous_id = history[-2]["id"] if len(history) > 1 else None
    cached = connection.execute(
        "SELECT result_json " + scan_history.COMPARISON_PAIR_SQL, (previous_id, scan_id)
    ).fetchone()
    uncertain = scan_history.uncertainty_reasons(
        json.loads(cached["result_json"]) if cached else None
    )
    coverage = read_coverage(scan) if previous_id else {}
    diff_occurrences = (
        scan_history.covered_diff_occurrences(connection, previous_id, scan, coverage)
        if previous_id
        else None
    )
    before = scan_history._scan_findings(connection, previous_id) if previous_id else {}
    after = scan_history._scan_findings(connection, scan_id)
    severities: dict[str, int] = {}
    counts = {"new": 0, "persisting": 0, "unknown": 0, "notObserved": 0}
    unmatched_before = False
    unmatched_after = False
    for finding in _indexed_findings(
        connection, identities=identities, scan_scope=scope, history=history
    ):
        members = finding["matched_occurrence_ids"]
        previous = [before[key] for key in members if key in before]
        current = [after[key] for key in members if key in after]
        if previous and not current:
            unmatched_before = True
        if current and not previous:
            unmatched_after = True
        if finding["status"] != "open" or not (previous or current):
            continue
        status, _ = scan_history.comparison_status(
            previous, current, uncertain, scan, coverage, diff_occurrences
        )
        if current:
            severity = scan_history.most_severe_occurrence(current)["severity"]
            severities[severity] = severities.get(severity, 0) + 1
            counts["persisting" if status == "reopened" else status] += 1
        elif status == "not_observed":
            counts["notObserved"] += 1

    # Matching saves a comparison even when it finds no links. Without one,
    # unmatched identities on both sides could be the same finding renamed.
    # Two mock scans use deterministic identities and skip semantic matching.
    mock_pair = (
        len(history) > 1 and history[-2]["launch_kind"] == history[-1]["launch_kind"] == "mock"
    )
    if cached is None and unmatched_before and unmatched_after and not mock_pair:
        previous_id = None
        counts.update(unknown=counts["new"], new=0, notObserved=0)
    return {"previousScanId": previous_id, "severities": severities, **counts}


def _indexed_findings(
    connection: sqlite3.Connection,
    *,
    identities: RepositoryIdentityCache | None = None,
    scan_scope: RepositoryScanScope | None = None,
    legacy_generations: dict[str, str] | None = None,
    history: list[sqlite3.Row] | None = None,
    status_only: bool = False,
) -> Iterator[dict[str, Any]]:
    identities = identities or RepositoryIdentityCache(connection)

    selected = json.dumps([row["id"] for row in history]) if history is not None else None

    def scope_sql(alias: str) -> tuple[str, tuple[str, ...]]:
        if selected is not None:
            return f"{alias}.id IN (SELECT value FROM json_each(?))", (selected,)
        return (
            scan_scope.sql(alias, supports_generation=identities.supports_generation)
            if scan_scope is not None
            else ("1", ())
        )

    def generation_sql(alias: str) -> str:
        return f"{alias}.repository_generation" if identities.supports_generation else "NULL"

    if legacy_generations is None:
        legacy_generations = _legacy_generations(connection, identities)

    def repository_group(
        row: sqlite3.Row, prefix: str = "", *, infer_legacy: bool = True
    ) -> tuple[str, str]:
        target_id = row[prefix + "target_id"]
        generation = row[prefix + "repository_generation"]
        if generation is None and infer_legacy:
            generation = legacy_generations.get(target_id)
        return ("repository", generation) if generation is not None else ("target", target_id)

    target_filter, target_values = scope_sql("scans")
    before_filter, before_values = scope_sql("before_scans")
    after_filter, after_values = scope_sql("after_scans")
    before_generation = generation_sql("before_scans")
    after_generation = generation_sql("after_scans")
    # Check the saved generations before inferring groups for legacy scans.
    # If either generation is missing, only the same target can share a match.
    matches = connection.execute(
        f"""
        SELECT before_scans.target_id AS before_target_id,
            after_scans.target_id AS after_target_id,
            {before_generation} AS before_repository_generation,
            {after_generation} AS after_repository_generation,
            before.finding_id AS before_finding_id,
            after.finding_id AS after_finding_id
        FROM scan_comparison_matches AS matches
        JOIN finding_occurrences AS before ON before.id = matches.before_occurrence_id
        JOIN scans AS before_scans ON before_scans.id = before.scan_id
        JOIN security_targets AS before_targets ON before_targets.id = before_scans.target_id
        JOIN finding_occurrences AS after ON after.id = matches.after_occurrence_id
        JOIN scans AS after_scans ON after_scans.id = after.scan_id
        JOIN security_targets AS after_targets ON after_targets.id = after_scans.target_id
        WHERE {before_filter} AND {after_filter}
            AND COALESCE({before_generation} = {after_generation},
                         before_scans.target_id = after_scans.target_id)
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
    completed_scans = history
    if completed_scans is None:
        completed_scans = (
            [] if status_only else _completed_scans(connection, identities, scan_scope)
        )
    # Keep the sorted position so linked findings can compare repositories
    # without parsing the same completion timestamps for each finding.
    latest_scan_by_repository = {
        repository_group(row): rank for rank, row in enumerate(completed_scans)
    }
    selected_latest_scan_id = completed_scans[-1]["id"] if completed_scans else None

    details = (
        ""
        if status_only
        else f"""
            occurrences.title,
            occurrences.summary,
            occurrences.severity,
            targets.current_path AS target_path,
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
            scans.updated_at,
            triage.status AS decision_status,
            triage.close_reason,
            triage.updated_at AS decision_updated_at
        FROM finding_occurrences AS occurrences
        JOIN scans ON scans.id = occurrences.scan_id
        JOIN security_targets AS targets ON targets.id = scans.target_id
        LEFT JOIN finding_triage AS triage ON triage.occurrence_id = occurrences.id
        WHERE {target_filter}
        """,
        target_values,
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
            key=lambda row: (parse_time(row["decision_updated_at"]), row["occurrence_id"]),
            default=None,
        )
        status = decision["decision_status"] if decision is not None else "open"
        if (
            status == "closed"
            and decision["close_reason"] == "already_fixed"
            and parse_time(latest["created_at"]) > parse_time(decision["decision_updated_at"])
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
                "close_reason": decision["close_reason"] if decision is not None else None,
                "confirmed_in_latest_scan": any(
                    row["scan_id"] == latest_scan_id for row in occurrences
                ),
                "known_since": scans[0][0],
                "known_scan_ids": [scan_id for _, scan_id in scans],
                "matched_finding_ids": sorted({row["finding_id"] for row in occurrences}),
                "matched_occurrence_ids": sorted({row["occurrence_id"] for row in occurrences}),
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
    by_target: dict[str, dict[str, Any]] = {}
    latest_rows: dict[str, sqlite3.Row] = {}
    sort = getattr(args, "sort", None)
    activity = {}
    connection.create_collation("repository_start", scan_history.scan_start_order())
    for row in connection.execute(
        f"""
        SELECT targets.id AS repository_id, targets.display_name, targets.current_path,
               {_completion_column(connection)} AS completion_sequence,
               {scan_history.SCAN_SUMMARY_COLUMNS}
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
        repository = by_target[target_id]
        repository["scanCount"] += 1
        if sort in ("updated_asc", "updated_desc"):
            # A scan that started earlier can still have the newest progress.
            activity[target_id] = max(
                activity.get(target_id, (False, None)),
                scan_history.activity_timestamp_key(row["updated_at"])[:2],
                scan_history.activity_timestamp_key(row["progress_updated_at"])[:2],
            )
        previous = latest_rows.get(target_id)
        if previous is None or (
            previous["status"] == row["status"] == "complete"
            and scan_history._scan_completion_order(row)
            > scan_history._scan_completion_order(previous)
        ):
            latest_rows[target_id] = row
            repository["latestScan"] = scan_history.scan_summary(row)
        else:
            # Surface invalid stored data even when a newer scan supplies the summary.
            scan_history.scan_summary_metadata(row)

    identities = RepositoryIdentityCache(connection)
    legacy_generations = _legacy_generations(connection, identities)

    @cache
    def open_findings_count(target_id: str) -> int:
        if not by_target[target_id]["scanCount"]:
            return 0
        scope = identities.scope(target_id)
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
            and (args.status != "scanned" or repository["scanCount"] > 0)
            and (args.status != "not_scanned" or repository["scanCount"] == 0)
            and (
                not query
                or query in repository["displayName"].casefold()
                or query in repository["targetPath"].casefold()
            )
            and (args.status != "open_findings" or open_findings_count(repository["targetId"]) > 0)
        ]
        if sort:
            # Detect identical checkout labels across page boundaries and searches.
            names = Counter(os.path.basename(row["targetPath"]) for row in by_target.values())
            for row in repositories:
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
            limit = args.limit or FINDINGS_PAGE_MAX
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


def _completion_column(connection: sqlite3.Connection) -> str:
    # Older histories use completion timestamps. Inspect the schema without fetching any rows.
    columns = connection.execute("SELECT * FROM scans LIMIT 0").description
    return (
        "scans.completion_sequence"
        if any(col[0] == "completion_sequence" for col in columns)
        else "NULL"
    )


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
