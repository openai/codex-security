# Inputs for a scoped activity check

Supply trusted JSON from the analyst or deployment owner. The helper does not read native CSV, guess field names or detect exploits. A tenant rule must already identify candidate requests. One inventory covers one CVE, route, service and target deployment.

- Inventory fields are `cve`, `rule` (`detector`, `package`), `scope`, `sources`, `targetDigest` and `deployments`.
- Scope fields are `service`, `environment`, `route` such as POST /settings, `earliest` and `latestExclusive`. Use ISO UTC timestamps. List only sources with verified coverage across the window in `sources` (waf and/or handler). Verify retention, ingestion, field extraction, sampling and role filters.
- For complete coverage, include inventory `expectedRows`, such as `{"waf":3,"handler":2}`. Ask the source owner for independent counts of distinct record references in the same scope. Count WAF rows matching the detector and **all** handler rows across builds. Never derive these from the searcher's job or fill unknowns with zero. Omit unavailable counts and expect Partial. Matching counts cannot prove that every event was collected.
- Each deployment has `asset`, `digest` (sha256), `revision` (40 hex digits), `version`, `from` and `until` (exclusive). Supply all overlapping builds. Inventory attests the artifact and dependency identity. Validation must establish applicability.
- An export has matching `scope` and `detector`, a `job` ID, boolean `complete`, arrays `warnings`, `results` and optional `deniedSources`. Each result has `service`, `environment`, `route`, `_time`, unique `ref`, trusted edge-issued `request_id` and `source`. WAF records include `rule` and `action` (allowed or blocked). Handler records include `asset` and `digest`.
- A live profile outside worktrees has `origin` (trusted HTTPS REST origin), `index`, `sourcetype` and `detector`. Live events use `signal_source` instead of `source`. The operator supplies SPLUNK_TOKEN locally. The approved host gets this credential. Restrict the Splunk role on the server. Never copy credentials into the profile, prompt or case.

Only use opaque event references approved for model access. The private case contains the full list of matching references. Large tool responses sample matches and retain counts. Store or remove case files according to local retention policy. A saved search ID can expire.
