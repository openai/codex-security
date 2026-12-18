# Query a Splunk search head

The [activity skill](../../plugins/codex-security/skills/check-for-activity/SKILL.md)
runs a bounded search for one approved detector. This example investigates
[CVE-2019-10744 in npm lodash](https://github.com/advisories/GHSA-jf85-cpcp-j695).
It requires an operator-maintained dataset. The detector name is an example
convention. Splunk does not supply this example's WAF or handler records.

## Configure access

Use a trusted local profile such as the following for `--profile`.

```json
{
  "origin": "https://search.example.org:8089",
  "index": "activity",
  "sourcetype": "activity:events",
  "detector": "json-constructor-prototype-v1"
}
```

Match the profile's literal `detector` to the inventory's `rule.detector`.
The example defaults to `json-constructor-prototype-v1`. A different CVE
requires a reviewed mapping of its trigger to a WAF rule, an inventory entry
naming the detector and package, and a separate version assessment. Searching
for a CVE number in log text cannot establish that the trigger occurred.

Use the tenant's HTTPS REST origin. Confirm the hostname and port with the
administrator before dispatch. **The selected host receives your bearer token.**
Never use a profile from the repository under investigation. Supply a short-lived
Splunk REST token through `SPLUNK_TOKEN` in the local process environment. A
Splunk MCP token cannot authenticate REST calls. Keep credentials out of case
files and shell history. Use a trusted certificate chain and, where required,
allowlist the client's IP for REST access. The client refuses redirects.

Use a dedicated Splunk role that can search only the approved index and read
its own jobs. Check inherited permissions, search filters, quotas and time
restrictions. Enforce access and search limits in Splunk. This client creates
a job but never changes indexed data, alerts, investigations or saved searches.

## Prepare the records

Put both signals in one dedicated index and sourcetype, with single-valued,
searchable fields. Use opaque, non-sensitive identifiers. Keep payloads out of
the dataset. Establish the following contract with the telemetry owners.

| Records     | Required fields and meaning                                                                                                                                                            |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| All         | Event time in Splunk `_time`, `service`, `environment`, `route`, unique `ref`, and `request_id` assigned at the trusted edge and propagated to the application.                        |
| WAF         | `signal_source=waf`, `rule=json-constructor-prototype-v1`, and final `action` of `allowed` or `blocked`. The example rule signals nested constructor/prototype keys in a JSON request. |
| Application | `signal_source=handler` on actual route-handler entry, `asset`, and immutable image `digest` in lowercase SHA-256 format.                                                              |

Use a tenant-scoped dataset and an edge-issued request ID unique throughout
the search, including across replicas. Unknown profile and scope fields
are rejected. A window can split an edge and handler pair. Search a
wider interval near either boundary. Preserve `rejectedRows` in normalized
exports so a malformed record cannot disappear and hide a conflict.
Rerun older searches if a transformation discarded records.

Use synchronized clocks. The adapter preserves decimal event times up to nanoseconds.
Record and request IDs start with a letter, digit or underscore and may also
contain dots, colons and hyphens. These same rules apply to assets, index,
sourcetype, detector, service and environment. Routes have an uppercase method and a
literal path. The adapter maps `signal_source` to the investigation's `source`
field and discards Splunk's native `source` and unrequested fields.

Independently verify ingestion, sampling, retention, detector configuration
and access for the entire window. Attest only sources with verified coverage
in the inventory. Set `expectedRows` from a separate, trusted source, such
as an ingestion manifest, for the exact scope of the query below. Example
counts are `{"waf":3,"handler":2}`. Use distinct record references, across
all builds. Count WAF records for the detector and all handler entries.
Keep these counts in the trusted inventory, independent of the search
role, job and export. Share them only with readers authorized to know the
totals. Missing or mismatched counts yield Partial, including on older
inventories. In high-volume or uninstrumented services, an independent
count may be unavailable. Positive hits still inform priority.
Matching counts cannot detect substituted records or upstream logging
failures. Never generate counts from the restricted search itself.

Include every relevant deployment and verify the mapping
from asset and image digest to source revision and installed lodash version.
An allowed request plus handler entry can establish delivery to that handler.
Neither record measures successful prototype pollution or compromise.

## Review the search

For the example profile and service, `prepareSearch` generates this SPL.

```spl
search index="activity" sourcetype="activity:events"
  service="orders-api" environment="prod" route="POST /settings"
  ((signal_source="waf" rule="json-constructor-prototype-v1") OR signal_source="handler")
| eval event_epoch=_time
| fields event_epoch service environment route signal_source ref request_id rule action asset digest
| fields - _*
```

The approved window uses absolute UTC timestamps, inclusive start and exclusive
end, at most 24 hours apart. The adapter sends epoch seconds as separate REST
parameters. It accepts no free-form SPL. All handler entries in scope count
toward the result cap.

The [Splunk REST search endpoints](https://help.splunk.com/en/splunk-enterprise/leverage-rest-apis/rest-api-reference/10.2/search-endpoints/search-endpoint-descriptions)
support job creation, status polling and v2 final results. The adapter disables
partial peer results, requests a 30-second execution limit and sets a 60-second
inactivity timeout. It waits up to 45 seconds locally and fetches pages of
100 records, at most 1,000 total. A response over 2 MiB fails.

A denied REST call (HTTP 401 or 403) marks both sources denied because
they share one search. Failure to run a job or retrieve any page is
`not_checked`. Do not infer a denial from an empty result. Splunk role
filters can silently exclude events even on a completed job.

Reaching the cap, an early stop, diagnostics, inconsistent counts, missing
pages or invalid records mark the search incomplete. Valid observations may
survive an incomplete search. If a page has the wrong offset, is a preview
or exceeds the requested size, its records can dispute earlier matches
but cannot establish new ones. If they exceed the remaining record cap,
all matches stay unresolved. An empty incomplete search cannot support a
negative conclusion. Inspect warnings and the job in Splunk promptly because
job IDs expire. For a busy route, rerun with narrower overlapping windows so
that a request and its handler entry can occur together in at least one window.

The [adapter tests](search.test.mjs) use Node 24, OpenSSL and a loopback HTTPS
server. On Unix they also use Python 3 to test terminal approval and failure
reporting. They exercise the REST protocol without executing SPL. Validate the
query and fields against known events in a test tenant before operational use.

## Inventory and offline results

Run the demo first to generate both JSON templates. Replace the synthetic
values with approved inputs and remove the `synthetic` flag for real data.
Use a trusted, clean repository root at the historical commit.

- **inventory.json** supplies the CVE, approved rule (detector and package), target digest, scope, source
  attestations and deployments. Each deployment has an asset, image digest,
  40-character Git revision, dependency version and UTC interval
  (`from` inclusive, `until` exclusive). Exactly one deployment may have
  the target digest. The built-in Lodash case requires a version below 4.17.12. For other CVEs, supply the mapped package and detector and validate the affected range independently. Verify
  backports and loaded copies separately.
- **export.json** wraps normalized results with the identical scope, detector,
  job ID, boolean `complete` and a `warnings` array. List inaccessible sources in `deniedSources`. Use the example's
  `source` and ISO UTC `_time` fields. A native CSV or arbitrary REST
  response needs this mapping. A partial export can still support individual
  positive observations.

Inventory connects a digest to a commit. This prototype cannot verify that
assertion independently. A shared IP or temporal proximity alone is
insufficient. Overlapping asset assignments, conflicting records and
missing IDs must be investigated.

## Evidence and model access

Case files live in a new private temporary directory outside Git worktrees.
Inspect `index.html` and the complete local `evidence.json`. A native
`report.json` appears when validation completes. Keep these files within
your data retention policy. They include service identifiers and event
references. The search job ID can expire.

Codex and the validation agent receive the same read-only snapshot. When
more than 12 requests match, MCP returns up to three examples per outcome,
the original counts, omitted count and full case hash. No raw log field is
needed. Supply only records approved for your model provider.

The generated `project.json` uses this branch's
[`validation.evidence_sources`](../../sdk/typescript/docs/validation.md#connect-evidence-sources).
Use the built CLI from this branch. Older releases used different project
keys and session commands.

The validator may skip an evidence source. A patch requires an approved
repository finding with a matching tool receipt, source citation, deployment
and dependency copy. A rejected review or missing citation stops the handoff.
The separate checkout contains committed files and receives a code-only
finding. This is not a security sandbox. Use trusted repositories only.
The unattended wrapper runs standard patching followed by a separate
`cs verify-fix` on the exact candidate. Inspect the verifier's reasoning in
`verification.json`. A model verdict alone cannot establish that a test ran.
For hosted sessions, follow the [preview checks](../../plugins/codex-security/skills/check-for-activity/inputs.md#attaching-a-reviewed-preview).
