# Import Black Duck SCA findings

Use a BOM-6 JSON report of vulnerable components from **one project version**.
Check the Git repository in Black Duck's scan configuration. A project name or
component download URL alone can't identify the scanned repository.

## Try it in Codex

> Preview the Black Duck report at `../reports/blackduck.json` for
> `https://github.com/example/project`. Show me the project version, affected
> packages, advisories, and skipped rows. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the repository root, preview a [complete export](#export-the-bom-6-collection)
or an array of original rows for the same version. Replace the path, Git URL,
and source key. The URL must match a comparable local remote when available
or the selected Cloud repository. Reuse the same key for this deployment,
project, and version.

```sh
codex-security publish findings ../reports/blackduck.json --to local --repository . \
  --provider blackduck --source-repository-url https://github.com/example/project \
  --source-key blackduck/deployment-alias/project-id/version-id \
  --dry-run --format json
```

Check `evidence.source_data.projectVersionUrl`, packages, advisory IDs, and
exclusions. Then [save locally or publish to Cloud](README.md#save-or-publish-and-verify).

## Identity and evidence

- Black Duck identifies each occurrence by project version, component version,
  origin, advisory source, and advisory name. Package URLs identify dependencies.
  For example, `pkg:github/owner/repo@tag` names a dependency and its installed
  tag or commit. The Git URL in the command identifies your project.
- `evidence.advisory_ids` starts with `vulnerabilityName`. A second entry can
  name a related vulnerability or link to a Black Duck resource.
- Check the original row for CWEs, matched files, and remediation status. The
  import leaves the Git revision, source location, and fix verification unknown.
- For SDK replay, use provider `blackduck` and keep the reader's repository
  reference. It must match the local findings' repository.

## Export the BOM-6 collection

Use the project version's `vulnerable-components` relation. The
[Black Duck SCA MCP](https://github.com/blackducksoftware/sca-mcp#capabilities)
can locate the version with `search_projects_versions`.
`fetch_project_vulnerabilities` returns a summary and CSV, and `scan` starts a
new scan. Neither supplies the required BOM-6 rows.

Unsupported inputs include aggregate product BOMs, image-only scans, license
violations, global advisory catalogs, BOM-8, Coverity, and Polaris reports.

<details>
<summary>Export all pages with the Black Duck Python client</summary>

Install the vendor's `blackduck` client in a trusted virtual environment outside
the checkout. Set `BLACKDUCK_URL` to your deployment's HTTPS URL,
`BLACKDUCK_TOKEN` to a read-only token, and `BLACKDUCK_PROJECT_ID` and
`BLACKDUCK_VERSION_ID` to the project and version UUIDs. Disable redirects,
including during token exchange. Save this script outside the checkout as
`export.py`.

```python
import json
import os
from hashlib import sha256
from urllib.parse import parse_qs, urlsplit
from uuid import UUID
from blackduck import Client

base = os.environ["BLACKDUCK_URL"].rstrip("/")
parts = urlsplit(base)
if (parts.scheme != "https" or not parts.hostname or parts.username is not None
        or parts.password is not None or parts.query or parts.fragment):
    raise ValueError("Use your trusted HTTPS Black Duck URL")
project = UUID(os.environ["BLACKDUCK_PROJECT_ID"])
version = UUID(os.environ["BLACKDUCK_VERSION_ID"])
collection = f"{project}/versions/{version}/vulnerable-bom-components"
url = f"{base}/api/projects/{collection}"
paths = {f"{parts.path}/api/{relation}/{collection}" for relation in ("projects", "project")}

def authority(url):
    return url.netloc.lower().removesuffix(":443")

client = Client(base_url=base + "/", token=os.environ["BLACKDUCK_TOKEN"])
client.session.max_redirects = 0
media_type = "application/vnd.blackducksoftware.bill-of-materials-6+json"
items = []
seen = set()
total = None
while True:
    offset = len(items)
    response = client.session.get(url, params={"offset": offset, "limit": 250},
                                  headers={"Accept": media_type}, allow_redirects=False)
    if response.status_code != 200:
        raise ValueError(f"Black Duck returned HTTP {response.status_code}; refusing partial export")
    received_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if received_type != media_type:
        raise ValueError("Expected a BOM-6 response")
    page = response.json()
    href = urlsplit(page["_meta"]["href"])
    if (href.scheme != "https" or authority(href) != authority(parts)
            or href.fragment or href.path not in paths):
        raise ValueError("Page identifies a different Black Duck collection")
    query = parse_qs(href.query, keep_blank_values=True)
    if "offset" in query and query["offset"] != [str(offset)]:
        raise ValueError("Page identifies a different or ambiguous offset")
    batch, declared = page["items"], page["totalCount"]
    if not isinstance(batch, list) or type(declared) is not int or declared < 0:
        raise ValueError("Invalid Black Duck collection")
    if total is not None and declared != total:
        raise ValueError("Collection changed; retry the export")
    total = declared
    for row in batch:
        digest = sha256(json.dumps(row, sort_keys=True).encode()).digest()
        if digest in seen:
            raise ValueError("Repeated row; retry the export")
        seen.add(digest)
    items.extend(batch)
    if len(items) == total:
        if any(link.get("rel") == "next" for link in page["_meta"].get("links", [])):
            raise ValueError("Final page has a next link; retry the export")
        break
    if not batch or len(items) > total:
        raise ValueError("Incomplete or inconsistent Black Duck collection")
print(json.dumps({"_meta": {"href": url}, "totalCount": total, "items": items}))
```

Run in isolated mode with a private temporary directory outside the checkout.
Copy the printed path into the preview command.

```sh
out=$(mktemp -d "${TMPDIR:-/tmp}/blackduck.XXXXXX") &&
  /path/to/venv/bin/python -I /private/path/export.py > "$out/blackduck.tmp" &&
  mv "$out/blackduck.tmp" "$out/blackduck.json" &&
  printf '%s\n' "$out/blackduck.json"
```

Keep the original rows and total. If the collection changes during the
export, retry after the scan finishes.

[Black Duck Python client](https://github.com/blackducksoftware/hub-rest-api-python) · [Example BOM rows from a partial collection](https://github.com/blackducksoftware/hub-client-go/blob/5f78f7257c00fe9cebabf1bf89a6fc36a4d1f095/hubapi/testdata/vulnerableBomComponents.json)

</details>
