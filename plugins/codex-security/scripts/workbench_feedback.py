"""Load reviewed false-positive feedback for a security scan."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

# Some plugin hosts launch Python with safe-path isolation enabled.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from workbench_constants import (
    FINDING_LOCATION_PATH_BYTES,
    FINDING_SUMMARY_BYTES,
    FINDING_TITLE_BYTES,
    PRIMARY_FINDING_LOCATION_SQL,
)
from workbench_native_indexes import finding_states, history_snapshot
from workbench_scan_history import scan_start_order
from workbench_target_state import RepositoryIdentityCache
from workbench_validation import bounded_output_text

FALSE_POSITIVE_FEEDBACK_PATH = "artifacts/01_context/false_positive_feedback.json"


@history_snapshot
def get_scan_feedback(connection: sqlite3.Connection, scan: sqlite3.Row) -> dict[str, Any]:
    """Return reviewed false-positive decisions from other completed scans of the same target.

    For each finding, include the latest decision only if it closes the finding as a
    false positive with a nonblank reason. Prefer the root-control location in its preview.
    """
    result = {"scanId": scan["id"], "targetId": scan["target_id"], "falsePositives": []}
    identities = RepositoryIdentityCache(connection)
    scope = identities.scope_for_scan(scan)
    if not scope.available:
        return result

    # Only triaged occurrences can supply feedback. Include *all* occurrences
    # of each candidate finding in the later ranking so rediscovery can reopen it.
    reviewed = {}
    finding_ids = set()
    for group in finding_states(identities, scope, triaged_only=True):
        if group.status == "closed" and group.decision["close_reason"] == "false_positive":
            for row in group.occurrences:
                reviewed[row["occurrence_id"]] = group.latest["occurrence_id"]
                finding_ids.add(row["finding_id"])
    if not reviewed:
        return result
    source_filter, source_values = identities.scope_sql(scope, "source_scans")
    generation = identities.generation_sql("source_scans")
    # A scan scope admits legacy rows from only its own target.
    legacy = identities.legacy_generations.get(scope.target_id)
    connection.create_collation("latest_first", scan_start_order())
    rows = connection.execute(
        f"""
        WITH ranked_decisions AS (
            SELECT occurrences.id AS occurrence_id, findings.id AS finding_id, findings.fingerprint, findings.rule_id,
                findings.identity_anchor, findings.identity_instance, occurrences.title,
                occurrences.summary, COALESCE(triage.status, 'open') AS triage_status,
                triage.close_reason, triage.note,
                COALESCE(triage.updated_at, source_scans.completed_at) AS updated_at,
                source_scans.id AS source_scan_id,
                source_scans.completed_at AS source_completed_at,
                locations.relative_path, locations.start_line, locations.end_line, locations.role,
                ROW_NUMBER() OVER (
                    PARTITION BY findings.id, COALESCE({generation}, ?)
                    ORDER BY
                        COALESCE(triage.updated_at, source_scans.completed_at, '') COLLATE latest_first,
                        COALESCE(source_scans.completed_at, '') COLLATE latest_first,
                        source_scans.id DESC, occurrences.id DESC
                ) AS decision_rank
            FROM finding_occurrences AS occurrences
            JOIN findings ON findings.id = occurrences.finding_id
            JOIN scans AS source_scans ON source_scans.id = occurrences.scan_id
            LEFT JOIN finding_triage AS triage ON triage.occurrence_id = occurrences.id
            JOIN finding_locations AS locations ON locations.id = (
                SELECT id {PRIMARY_FINDING_LOCATION_SQL}
            )
            WHERE {source_filter}
                AND occurrences.finding_id IN (SELECT value FROM json_each(?))
                AND source_scans.id != ?
                AND source_scans.status = 'complete'
        )
        SELECT *
        FROM ranked_decisions
        WHERE decision_rank = 1
            AND triage_status = 'closed'
            AND close_reason = 'false_positive'
            AND note IS NOT NULL
            AND trim(note) != ''
        ORDER BY COALESCE(updated_at, '') COLLATE latest_first,
            COALESCE(source_completed_at, '') COLLATE latest_first,
            source_scan_id DESC, finding_id DESC
        """,
        (legacy, *source_values, json.dumps(list(finding_ids)), scan["id"]),
    )
    included: set[str] = set()
    for row in rows:
        component = reviewed.get(row["occurrence_id"])
        if component is None or component in included:
            continue
        included.add(component)

        identity = {"anchor": row["identity_anchor"]}
        if row["identity_instance"] is not None:
            identity["instance"] = row["identity_instance"]
        location = {
            "path": bounded_output_text(row["relative_path"], FINDING_LOCATION_PATH_BYTES),
            "startLine": row["start_line"],
            "endLine": row["end_line"],
        }
        if row["role"] is not None:
            location["role"] = row["role"]
        result["falsePositives"].append(
            {
                "findingId": row["finding_id"],
                "fingerprint": row["fingerprint"],
                "ruleId": row["rule_id"],
                "identity": identity,
                "title": bounded_output_text(row["title"], FINDING_TITLE_BYTES),
                "summary": bounded_output_text(row["summary"], FINDING_SUMMARY_BYTES),
                "reason": row["note"],
                "locations": [location],
                "sourceScanId": row["source_scan_id"],
                "updatedAt": row["updated_at"],
            }
        )
    return result


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
