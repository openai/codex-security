# Review CEF audit events

Run these synthetic examples from this directory with the Codex Security CLI.

```sh
codex-security review-events --json < events.cef
codex-security review-events --json < batch.json
codex-security review-events --screen-with-decisions --json < events.cef
```

`events.cef` contains native CEF records, one per line. `batch.json` demonstrates the
optional grouping/history envelope: `events` and `contextEvents` contain the same
unchanged CEF strings. No collector or conversion to a proprietary event schema is
needed. Collection, durable history, checkpoints, and paging belong to the caller.

Use UTF-8 with one CEF 0 or 1 record per line. The CLI ignores an optional byte
order mark at the start of stdin and rejects invalid UTF-8. It checks framing,
header escapes and severity while preserving the optional syslog prefix, spaces,
pipes, escaped equals signs, backslashes, and escaped newlines.

The header's event class ID names an event type. Citation IDs use
`sha256:` followed by the SHA-256 of each complete UTF-8 record, including its optional
syslog prefix and original escaping, excluding the transport line terminator. The
model receives parallel `eventReferences` arrays; the records are not modified.
Identical records share an ID; changing content, spacing, or prefixes changes it.
Reuse the exact earlier record for historical citations. Each group must have unique
IDs across its new and historical records.

Raw records use source `cef` and group `events`. Use the optional JSON envelope to
name a feed, group related events, describe service behavior, and supply prior evidence.
The SDK accepts one CEF string, an array of CEF strings, or an envelope through
`reviewSecurityEvents()`; `securityEventInputSchema` validates those inputs.

Direct review uses the configured Codex authentication. Decisions screening is opt-in
and needs `OPENAI_API_KEY`; its confidence cutoff defaults to 0.95. A `page` result is
a recommendation, not a delivered page. These examples do not measure detection quality.

JSONL is a transport format, separate from CEF. The one-shot command expects one
JSON value; native CEF files use one record per line.
Existing CloudTrail, OCSF, and legacy custom JSON inputs remain compatible.

Reference: [ArcSight CEF implementation standard](https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-8.3/cef-implementation-standard/Content/CEF/Chapter%201%20What%20is%20CEF.htm).
