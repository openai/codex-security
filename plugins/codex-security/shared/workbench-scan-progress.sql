SELECT p.scan_id, p.scope_file_count, p.updated_at AS progress_updated_at,
       coalesce(run.updated_at, '') AS review_updated_at,
       json_patch(
           json_object(
               'candidates', json_object('reportable', p.reportable_findings_count),
               'coverage', json_object('closedRows', p.review_items_completed,
                                       'filesTotal', p.scope_file_count,
                                       'worklistRows', p.review_items_total),
               'phase', scans.phase,
               'phaseProgress', json_object('completed', p.phase_items_completed,
                                            'total', p.phase_items_total, 'unit', p.phase_progress_unit),
               'preflightProgress', json_object('completed', p.preflight_checks_completed,
                                                'total', p.preflight_checks_total),
               'preflightIssues', json(p.preflight_issues_json),
               'reviewPass', p.deep_review_pass,
               'status', CASE WHEN scans.canceled_at <> '' THEN 'canceled' ELSE scans.status END,
               'updatedAt', p.updated_at
           ),
           CASE WHEN run.scan_id IS NULL THEN '{}' ELSE
               json_object('independentReviews', json_object(
                   'active', count(*) FILTER (WHERE worker.status IN ('queued', 'running')),
                   'completed', run.completion_sequence,
                   'maximum', run.max_discovery_runs,
                   'consolidating', json(CASE WHEN scans.status = 'running' AND (
                       run.phase IN ('reducing', 'terminal') OR (
                           count(*) FILTER (WHERE worker.status IN ('queued', 'running')) = 0
                           AND count(*) FILTER (WHERE worker.status = 'succeeded' AND worker.merge_state = 'buffered') > 0
                       )
                   ) THEN 'true' ELSE 'false' END)
               ))
           END
       ) AS progress_json
FROM scans JOIN scan_progress AS p ON p.scan_id = scans.id
LEFT JOIN deep_scan_runs AS run ON scans.mode = 'deep' AND run.scan_id = scans.id
LEFT JOIN deep_scan_workers AS worker ON worker.scan_id = run.scan_id AND worker.kind = 'discovery'
WHERE scans.id = ?
GROUP BY scans.id
