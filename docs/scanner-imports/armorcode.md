# Import ArmorCode findings

Import a saved response from ArmorCode's `POST /api/findings` endpoint into the
local workbench. The response can use the API's `data.findings` envelope or an
exported report's top-level `findings` array. Each finding needs a stable string
or safe-integer ID (`source_finding_id`, `findingId`, `id`, or `finding_id`) and a
title (`title`, `name`, or `findingName`). Reuse the source key for repeat imports from the
same organization and finding selection. Cloud publication is unverified.

Choose SAST findings for one repository in ArmorCode. Set `ARMORCODE_QUERY` to
the path of the JSON request body for that selection. Severity and status
filters alone can return findings from multiple repositories. From the checkout
root, save the response in a private temporary directory outside the checkout.

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/armorcode.XXXXXX")
curl --fail-with-body -X POST "https://$HOST_URL/api/findings" \
  -H 'accept: application/json' \
  -H "authorization: Bearer $ARMORCODE_API_KEY" \
  -H 'content-type: application/json' \
  --data-binary "@$ARMORCODE_QUERY" > "$report_dir/armorcode-findings.json"
```

Preview the same file against the selected checkout.

```sh
codex-security publish findings "$report_dir/armorcode-findings.json" \
  --to local --repository . --provider armorcode \
  --source-key ORG_ID/APP_ID --dry-run --format json
```

If any SAST row omits its repository URL, verify the report's repository in
ArmorCode and add `--source-repository-url URL` to the command. The import
checks declared repository URLs against the checkout's configured remotes.
A conflicting repository in the report causes the import to fail.

The import preserves the complete source record as evidence. It maps severity,
description, mitigation, finding URLs, CVE identifiers, file path and line
number, and the last-updated timestamp when present. The evidence URL uses the
source scanner's `url`, or ArmorCode's `findingUrl` when `url` is absent or null; the original
record retains whichever fields ArmorCode supplied. Findings whose `scanType` array includes `SAST`
(case-insensitive) also expose
their source status, scanner origin and verdict, rule IDs, CWE IDs, and
mitigation as typed SAST details. A record's `sourceRepositoryUrl`,
`repositoryUrl`, or repository URL is projected when present. Unknown severities
are retained as `unknown`. The local assessment starts as `not_assessed`.
Repeated IDs in a single input are excluded as ambiguous. Repeat imports with
the same provider, source key and finding ID update the existing observation.

Review the preview's findings, exclusions, repository and source key. Remove
`--dry-run` to save the findings, then run
`codex-security findings imported . --format json` to read them back.
Records omitted from a later import remain stored. For an export with other
field names, use a parser and the normalized import API; the native reader does
not infer arbitrary mappings.
