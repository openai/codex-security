# Inputs for a scoped activity check

Supply trusted JSON from the analyst or deployment owner. The helper does not read native CSV, guess field names or detect exploits. A tenant rule must already identify candidate requests. Use a single-tenant dataset. Unsupported scope or profile selectors, including tenant, are rejected. One inventory covers one CVE, route, service and target deployment.

- Inventory fields are `cve`, `rule` (`detector`, `package`), `scope`, `sources`, `targetDigest` and `deployments`.
- Scope fields are `service`, `environment`, `route` such as POST /settings, `earliest` and `latestExclusive`. Use ISO UTC timestamps. List only sources with verified coverage across the window in `sources` (waf and/or handler). Verify retention, ingestion, field extraction, sampling and role filters.
- For complete coverage, include inventory `expectedRows`, such as `{"waf":3,"handler":2}`. Ask the source owner for independent counts of distinct record references in the same scope. Count WAF rows matching the detector and **all** handler rows across builds. Never derive these from the searcher's job or fill unknowns with zero. Omit unavailable counts and expect Partial. Matching counts cannot prove that every event was collected.
- Each deployment has `asset`, `digest` (sha256), `revision` (40 hex digits), `version`, `from` and `until` (exclusive). Supply all overlapping builds. Inventory attests the artifact and dependency identity. Validation must establish applicability. For CVE-2019-10744 in Lodash, the target requires a numeric `major.minor.patch` below 4.17.12. Assess vendor or prerelease versions on other builds separately.
- An export has matching `scope` and `detector`, a `job` ID, boolean `complete`, arrays `warnings`, `results` and optional `deniedSources`. Each result has `service`, `environment`, `route`, `_time`, unique `ref`, trusted edge-issued `request_id` unique to one request across all builds and `source`. WAF records include `rule` and `action` (allowed or blocked). Handler records include `asset` and `digest`.
- Preserve any `rejectedRows` with their opaque `ref` and `request_id` (null if unavailable). A malformed record can dispute a valid one. Never filter it out before correlation. Use exact UTC event times up to nanosecond precision. Recheck adjacent windows when the edge and handler may straddle a boundary.
- A live profile outside worktrees has `origin` (trusted HTTPS REST origin), `index`, `sourcetype` and `detector`. Live events use `signal_source` instead of `source`. The operator supplies SPLUNK_TOKEN locally. The approved host gets this credential. Restrict the Splunk role on the server. Never copy credentials into the profile, prompt or case.

Only use opaque event references approved for model access. The private case contains the full list of matching references. Large tool responses sample matches and retain counts. Store or remove case files according to local retention policy. A saved search ID can expire.

## Attaching a reviewed preview

Use a full, clean checkout at the inventory commit. Git index entries marked `skip-worktree` or `assume-unchanged` can conceal differences and are rejected.

For a hosted session, `preview.json` is a local record supplied by the operator. It identifies the selected finding and ties two decisions to the exact files. Use SHA-256 on the saved bytes, including newlines. Have the reviewer check the actual hunt and report before patching. Have the verifier check that exact diff against the same base. Record who did each step and what they found. Keep the original receipts.

```json
{
  "revision": "<deployed Git commit>",
  "evidenceSha256": "<digest of evidence.json>",
  "reportSha256": "<digest of report.json>",
  "diffSha256": "<digest of proposal.diff>",
  "finding": 0,
  "investigator": "<identity>",
  "author": "<identity>",
  "review": {"by":"<reviewer>","status":"approved","evidence":"<finding and basis>"},
  "verification": {"by":"<verifier>","status":"fixed","evidence":"<checks, results and limits>"}
}
```

Use the finding's actual index. The reviewer must be independent of the investigator and patch author. The verifier must be independent of the author. Names and evidence are **unsigned statements**. The checker verifies file digests, citations and applicability to a clean, pinned checkout. It cannot authenticate participants or test results. Recheck the digest before using the diff. Restrict write access to case files.
