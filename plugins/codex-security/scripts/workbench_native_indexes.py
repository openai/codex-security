"""Read-only native findings and repository indexes for the Security workbench."""

import argparse
import os
import sqlite3
import sys
from collections import Counter
from collections.abc import Iterator
from functools import cache, wraps
from pathlib import Path
from typing import Any, NamedTuple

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


def history_snapshot(query):
    """Use one read snapshot for all queries that make up a finding history response."""

    @wraps(query)
    def read(connection, *args, **kwargs):
        with scan_history.read_snapshot(connection):
            return query(connection, *args, **kwargs)

    return read


@history_snapshot
def list_global_findings(
    connection: sqlite3.Connection,
    args: argparse.Namespace,
) -> dict[str, Any]:
    """Return a page of indexed findings after applying the requested filters, with nextOffset for continuation."""
    limit = min(args.limit, FINDINGS_PAGE_MAX)
    query = args.query.strip().casefold() if args.query else ""
    identities = RepositoryIdentityCache(connection)
    repository = getattr(args, "repository", None)
    scan_scope = None
    projection_available = True
    if repository is not None:
        repository = identities.history_path(str(Path(repository).expanduser().absolute()))
        scan_scope = identities.scope_for_path(repository)
        projection_available = scan_scope.available
    elif args.target_id is not None:
        scan_scope = identities.scope(args.target_id)
        projection_available = scan_scope.available or not identities.supports_identity

    findings = [
        group
        for group in finding_states(identities, scan_scope, details=True)
        if (args.severity is None or group.latest["severity"] == args.severity)
        and (args.status is None or group.status == args.status)
        and (
            not query
            or any(
                query in value.casefold()
                for field in ("title", "summary", "target_path", "location_path")
                if (value := group.latest[field]) is not None
            )
        )
    ]
    findings.sort(key=lambda group: group.latest["occurrence_id"])
    findings.sort(
        key=lambda group: (
            group.status == "open",
            -scan_history.SEVERITY_ORDER.get(group.latest["severity"], 5),
            timestamp_key(group.latest["created_at"]),
        ),
        reverse=True,
    )
    end = args.offset + limit
    page = findings[args.offset : end]
    return {
        "findings": _finding_previews(identities, scan_scope, page),
        "limit": limit,
        "nextOffset": end if end < len(findings) else None,
        "offset": args.offset,
        "projectionAvailable": projection_available,
    }


class _FindingState(NamedTuple):
    occurrences: list[sqlite3.Row]
    latest: sqlite3.Row
    decision: sqlite3.Row | None
    status: str


_PREVIEW_COLUMNS = f"""
    occurrences.severity,
    scans.id AS scan_id,
    targets.current_path AS target_path,
    scans.scope,
    occurrences.title,
    occurrences.summary,
    (SELECT relative_path {PRIMARY_FINDING_LOCATION_SQL}) AS location_path,
"""


def _matched_finding_aliases(identities, scan_scope):
    before_filter, before_values = identities.scope_sql(scan_scope, "before_scans")
    after_filter, after_values = identities.scope_sql(scan_scope, "after_scans")
    before_generation = identities.generation_sql("before_scans")
    after_generation = identities.generation_sql("after_scans")
    # Check the saved generations before inferring groups for legacy scans.
    # If either generation is missing, only the same target can share a match.
    matches = identities.connection.execute(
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

    return scan_history._finding_aliases(
        (
            (identities.repository_group(match, "before_"), match["before_finding_id"]),
            (identities.repository_group(match, "after_"), match["after_finding_id"]),
        )
        for match in matches
    )


def finding_states(
    identities: RepositoryIdentityCache,
    scan_scope: RepositoryScanScope | None,
    *,
    details: bool = False,
    triaged_only: bool = False,
) -> Iterator[_FindingState]:
    """Group matched occurrences and select their effective state after triage and rediscovery."""
    target_filter, target_values = identities.scope_sql(scan_scope, "scans")
    aliases = _matched_finding_aliases(identities, scan_scope)
    grouped: dict[tuple[tuple[str, str], str], list[sqlite3.Row]] = {}
    for row in identities.connection.execute(
        f"""
        SELECT
            {_PREVIEW_COLUMNS if details else ""}
            occurrences.id AS occurrence_id,
            occurrences.finding_id,
            occurrences.created_at,
            scans.started_at AS scan_started_at,
            scans.updated_at,
            scans.target_id,
            {identities.generation_sql("scans")} AS repository_generation,
            triage.status AS decision_status,
            triage.close_reason,
            triage.updated_at AS decision_updated_at
        FROM finding_occurrences AS occurrences
        JOIN scans ON scans.id = occurrences.scan_id
        JOIN security_targets AS targets ON targets.id = scans.target_id
        {"JOIN" if triaged_only else "LEFT JOIN"} finding_triage AS triage ON triage.occurrence_id = occurrences.id
        WHERE {target_filter}
        """,
        target_values,
    ):
        key = (identities.repository_group(row), row["finding_id"])
        grouped.setdefault(aliases.get(key, key), []).append(row)

    parse_time = cache(timestamp_key)
    groups = grouped.values()
    if scan_scope is None:
        groups = _global_groups(identities, groups)
    for occurrences in groups:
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
        if not triaged_only:
            # Keep timestamp validation even for counts and off-page findings.
            for row in occurrences:
                parse_time(row["scan_started_at"])
            if decision is not None:
                parse_time(latest["updated_at"])
        yield _FindingState(occurrences, latest, decision, status)


def _global_groups(identities, groups):
    """Keep decisions within their verified generation when a group spans current targets."""
    for occurrences in groups:
        targets = {
            row["target_id"] for row in occurrences if row["repository_generation"] is not None
        }
        if len(targets) <= 1:
            yield occurrences
            continue
        partitions = {}
        for row in occurrences:
            key = identities.repository_group(row, infer_legacy=False)
            partitions.setdefault(key, []).append(row)
        yield from partitions.values()


def _finding_previews(identities, scan_scope, page):
    if not page:
        return []

    # Scoped pages have one latest scan. Global pages track it per repository.
    def repository_key(row):
        return identities.repository_group(row) if scan_scope is None else None

    target_filter, target_values = identities.scope_sql(scan_scope, "scans")
    completion_columns = "".join(
        f", scans.{column}"
        for column in ("completed_at", "completion_sequence")
        if column in identities.scan_columns
    )
    latest_by_repository = {}
    for row in identities.connection.execute(
        f"""
        SELECT scans.target_id, scans.id, scans.started_at,
            {identities.generation_sql("scans")} AS repository_generation{completion_columns}
        FROM scans
        JOIN security_targets AS targets ON targets.id = scans.target_id
        WHERE scans.status = 'complete' AND {target_filter}
        """,
        target_values,
    ):
        repository = repository_key(row)
        order = scan_history._scan_completion_order(row)
        latest_by_repository[repository] = max(order, latest_by_repository.get(repository, order))
    previews = []
    for group in page:
        keys = {repository_key(row) for row in group.occurrences}
        latest = max(
            (latest_by_repository[k] for k in keys if k in latest_by_repository), default=None
        )
        previews.append(_finding_preview(group, latest[-1] if latest else None))
    return previews


def _finding_preview(group, latest_scan_id):
    occurrences, latest, decision, status = group
    starts = sorted(
        {(row["scan_started_at"], row["scan_id"]) for row in occurrences},
        key=lambda scan: (timestamp_key(scan[0]), scan[1]),
    )
    scan_ids = [scan_id for _, scan_id in starts]
    updated = latest["updated_at"]
    if decision is not None:
        updated = max(
            updated,
            decision["decision_updated_at"],
            key=lambda value: (timestamp_key(value), value),
        )
    return {
        "confirmedInLatestScan": latest_scan_id in scan_ids,
        "createdAt": latest["created_at"],
        "findingId": latest["finding_id"],
        "knownSince": starts[0][0],
        "knownScanIds": scan_ids,
        "locationPath": latest["location_path"],
        "matchedFindingIds": sorted({row["finding_id"] for row in occurrences}),
        "occurrenceCount": len(occurrences),
        "occurrenceId": latest["occurrence_id"],
        "scanId": latest["scan_id"],
        "scope": latest["scope"],
        "severity": {"level": latest["severity"]},
        "status": status,
        "summary": bounded_output_text(latest["summary"], FINDING_SUMMARY_BYTES),
        "targetId": latest["target_id"],
        "targetPath": latest["target_path"],
        "title": bounded_output_text(latest["title"], FINDING_TITLE_BYTES),
        "updatedAt": updated,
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

    @cache
    def open_findings_count(target_id: str) -> int:
        if not by_target[target_id]["scanCount"]:
            return 0
        scope = identities.scope(target_id)
        if not scope.available:
            return 0
        return sum(state.status == "open" for state in finding_states(identities, scope))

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
