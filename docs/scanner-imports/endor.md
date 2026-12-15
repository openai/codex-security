# Import Endor Labs findings

Use Endor's native Finding JSON to keep the scanned commit, severity, packages,
advisories, and primary SAST or AI SAST locations. Self-contained `endorctl`
SARIF 2.1.0 with finding UUIDs also works, but [switching formats can replace
saved details](#sarif-and-repeat-imports).

## Try it in Codex

> Preview the Endor Labs findings in `../reports/endor-findings.json` for this
> repository. Show me the finding UUIDs, affected packages or files, and any
> exclusions. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

Verify the repository and scan context in Endor. A project UUID alone can't
confirm the repository. Use one Finding, an array of complete Findings, or an
[export](#export-from-endor) with `list.objects`.

From the repository root, replace the path, namespace, and project UUID.
This example uses the default branch. Reuse the same key for later imports.

```sh
codex-security publish findings ../reports/endor-findings.json \
  --to local --repository . --provider endor \
  --source-key YOUR_NAMESPACE/PROJECT_UUID/main --dry-run --format json
```

Check the repository, source key, and exclusions. If you selected specific
UUIDs, each should appear once in `findings[].source_finding_id`, with no
extras or exclusions. Then [save locally or publish to Cloud](README.md#save-or-publish-and-verify).

## Export from Endor

Sign in with `endorctl` and use a private temporary directory outside the
repository. Set your namespace and project UUID. For a different scan context,
change the filter and the preview's source key. Keep `--list-all` and omit
`--field-mask` to collect all pages and fields.

```sh
namespace=YOUR_NAMESPACE
project=PROJECT_UUID
filter="context.type==CONTEXT_TYPE_MAIN and spec.project_uuid==\"$project\""
# For selected UUIDs, uncomment and replace the example IDs.
# filter="$filter"' and uuid in ["UUID_A","UUID_B"]'
out=$(mktemp -d) &&
  endorctl api list --resource Finding --namespace "$namespace" \
    --filter "$filter" --list-all --output-type json > "$out/endor-findings.tmp" &&
  mv "$out/endor-findings.tmp" "$out/endor-findings.json" &&
  printf '%s\n' "$out/endor-findings.json"
```

Use the printed report path in the preview. The Agent Kit can find UUIDs.
[CLI reference](https://docs.endorlabs.com/developers-api/cli/commands/api) · [Agent Kit](https://github.com/endorlabs/ai-plugins/tree/main/plugins/codex/endor-labs-agent-kit) · [Filter syntax](https://docs.endorlabs.com/developers-api/rest-api/using-the-rest-api/filters#values)

## SARIF and repeat imports

Reuse the same source key to update matching findings. A SARIF import with
the same UUID, destination, and key can replace commit, package, and advisory
details and leave severity `unknown`. Use separate keys to keep both formats.
Findings omitted from later reports stay in the [local workbench](schema-guide.md).

<details>
<summary>Compare the evidence and check Cloud requirements</summary>

- **Native JSON** keeps vulnerability and malware advisory IDs and aliases.
  If Endor supplies only a full dependency name, it keeps the ecosystem and
  version in that name. Branch scans use the REF context ID. The
  source version's ref may identify a tag or commit.
- **SARIF** uses the finding UUID as `source_finding_id` and the supplied
  `finding-url` as `evidence.url`. A missing link is fine. An invalid one
  excludes the result. Check `locations` for direct paths and SAST or Secrets
  lines. The original evidence holds diagnostic levels, CVSS, and
  indexed or base-relative paths. Repository URLs must match a comparable local
  remote when available or the selected repository for a new Cloud submission.
- **Cloud** can exclude unscored findings if the repository requires severity.
  Local imports and the private inbox can keep them. For oversized optional
  package or advisory fields, the private inbox must support
  `security.findings.v1` to receive the reviewed fields and original record
  together. Retries reuse the original upload.

Endor supplies upgrade recommendations, reachability, and dismissals. New
findings start as `not_assessed`.

</details>
