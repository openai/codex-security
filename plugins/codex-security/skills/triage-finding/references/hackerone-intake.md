# HackerOne report intake

## Retrieval

Use the connected [HackerOne MCP server](https://docs.hackerone.com/en/articles/16069077-hackerone-mcp-server-setup-tool-reference). For a report URL or ID, call `get_report` directly. Check the returned ID and any requested program before using the body.

For a collection, use `search_reports` with the requested program, filters, and time window. Ask if the program is ambiguous. Follow available pages within scope and fetch each selected report with `get_report`.

HackerOne excludes reports less than ten minutes old from these tools. Flag any uncovered interval for a later check rather than reporting it as empty. A title, AI summary, or metadata-only `codex-security hackerone export` is not a substitute for the report body.

## Normalization

Use `source_type: "bug_bounty"` and the report ID as `input_id`. Preserve the report URL, program, affected asset, state, timestamps, and search filters when available in `normalized_input.references`. Extract the claimed impact, preconditions, and reproduction steps without executing them.

Keep researcher claims distinct from internal comments and automated assessments. Record missing evidence as proof gaps. Do not comment, change report state, or take bounty actions during triage.
