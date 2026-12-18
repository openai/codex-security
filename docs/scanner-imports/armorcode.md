# Import ArmorCode findings

Import a saved response from ArmorCode's `POST /api/findings` endpoint into the
local workbench or a Cloud destination that supports ArmorCode.
The response can use the API's `data.findings` envelope or an
exported report's top-level `findings` array. Each finding needs a stable string
or safe-integer ID (`source_finding_id`, `findingId`, `id`, or `finding_id`) and a
title (`title`, `name`, or `findingName`). Reuse the source key for repeat imports
from the same organization and finding selection.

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
checks every nonblank repository URL against the checkout's configured remotes.
If one finding supplies several repository fields, they must all identify the
same repository. A conflict causes the import to fail.

The import preserves the complete source record as evidence. It maps severity,
description, mitigation, finding URLs, CVE identifiers, file path and line
number, and the last-updated timestamp when present. The evidence URL uses the
source scanner's `url` when present. If it is missing or null, the import
uses ArmorCode's `findingUrl` as the primary link. A malformed primary link
excludes the row. If `url` is blank, the import uses a valid `findingUrl` or
keeps the finding without a link. If the `scanType` array includes `SAST` in
any case, typed SAST details include the source status, scanner origin and
verdict, rule IDs, CWE IDs, and mitigation. A record's `sourceRepositoryUrl`,
`repositoryUrl`, or repository URL is projected when present. Unknown severities
are retained as `unknown`. The local assessment starts as `not_assessed`.
Repeated IDs in a single input are excluded as ambiguous. Repeat imports with
the same provider, source key and finding ID update the existing observation.

The importer uses the first usable paths from `locations`, `location`, or
`filePath` and normalizes Windows separators. Absolute paths and URLs stay in
the original record. The `cve` field accepts one ID or a list. Blank and
duplicate IDs are omitted. If locations or IDs exceed Cloud limits, the
importer keeps the original record when it fits.

Review the preview's findings, exclusions, repository and source key. Remove
`--dry-run` to save the findings, then run
`codex-security findings imported . --format json` to read them back.
Records omitted from a later import remain stored. For an export with other
field names, map the fields in a parser and use the normalized import API.

## Publish to Cloud

The command below previews the upload without publishing any findings.

Set `repository_url` to the connected repository’s verified HTTPS clone URL and
use the same source key you reviewed locally.

```sh
repository_url=https://github.com/example/project
codex-security publish findings "$report_dir/armorcode-findings.json" \
  --to cloud --repository "$repository_url" --provider armorcode \
  --source-repository-url "$repository_url" --source-key ORG_ID/APP_ID \
  --dry-run --format json
```

Review the destination, findings and exclusions. [Publish and verify the reviewed selection](README.md#save-or-publish-and-verify).
