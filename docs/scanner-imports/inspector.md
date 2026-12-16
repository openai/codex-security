# Import Amazon Inspector findings

Use Inspector2 `ListFindings` JSON from one Code Security repository. The import
includes package and code vulnerabilities and excludes EC2, ECR, Lambda, and
network findings.

## Try it in Codex

> Preview the Amazon Inspector report at `../reports/inspector.json` for this
> repository. Show me the finding ARNs, affected files or packages, and anything
> you’d skip. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

Verify the Git URL in your source control integration. If the report identifies
the repository only by a project ARN, match the full ARN to that URL in the
integration and add `--inspector-project-arn FULL_PROJECT_ARN` to each preview.

<a id="import-and-verify"></a>

From the repository root, preview a [complete export](#export-repository-findings)
or keep just the original rows for selected ARNs in the `findings` array.
Replace the report path, Git URL, and source key.

```sh
report=../reports/inspector.json
codex-security publish findings "$report" --to local --repository . \
  --provider inspector --source-repository-url https://github.com/example/project \
  --source-key inspector/account-alias/us-east-1/example/project \
  --dry-run --format json
```

Check the repository and finding ARNs. For a selection, expect each ARN once,
without extras or exclusions. Re-export incomplete rows if they lack repository
details. Then [save locally or publish to Cloud](README.md#save-or-publish-and-verify).

## Export repository findings

You need `inspector2:ListFindings` permission. Replace the account, Region, and
full repository resource ID with the values from Inspector coverage. A project
name can match several integrations. Use a private temporary directory outside
the repository and copy the printed path into the preview command.

```sh
umask 077
out=$(mktemp -d) &&
  aws inspector2 list-findings --region us-east-1 --output json \
    --filter-criteria '{
      "awsAccountId":[{"comparison":"EQUALS","value":"ACCOUNT_ID"}],
      "resourceType":[{"comparison":"EQUALS","value":"CODE_REPOSITORY"}],
      "resourceId":[{"comparison":"EQUALS","value":"REPOSITORY_RESOURCE_ID"}]
    }' > "$out/inspector.json.tmp" &&
  mv "$out/inspector.json.tmp" "$out/inspector.json" &&
  printf '%s\n' "$out/inspector.json"
```

Let the [AWS CLI](https://docs.aws.amazon.com/cli/latest/reference/inspector2/list-findings.html)
fetch all pages from the start. Omit `--starting-token`, `--no-paginate`,
`--max-items`, and `--query`. The importer rejects continuation tokens, but a
final page alone can look complete.

- **Specific findings.** Keep the same filters and add `findingArn` with one
  `{"comparison":"EQUALS","value":"FINDING_ARN"}` per ARN,
  [up to 10 per request](https://docs.aws.amazon.com/inspector/v2/APIReference/API_FilterCriteria.html#inspector2-Type-FilterCriteria-findingArn).
  Combine each batch's complete `findings` array into one `{"findings":[...]}` report.
- **Empty export.** Check the [scan triggers](https://docs.aws.amazon.com/inspector/latest/user/code-security-assessments-create-configuration.html).
  Pull-request-only or merge-request-only results appear in the source
  control platform.

[AWS Codex plugin](https://github.com/aws/agent-toolkit-for-aws#codex) · [Inspector repository fields](https://docs.aws.amazon.com/inspector/v2/APIReference/API_CodeRepositoryDetails.html)

<a id="publish-to-your-cloud-inbox"></a>

## Publish to Cloud

In the same shell, preview the report with the connected repository URL and
the same source key. If you used `--inspector-project-arn`, include it again.

```sh
repo=https://github.com/example/project
codex-security publish findings "$report" --to cloud --repository "$repo" \
  --provider inspector --source-repository-url "$repo" \
  --source-key inspector/account-alias/us-east-1/example/project \
  --dry-run --format json
```

Check the account, destination, and finding ARNs before confirming. Match the
[receipt](README.md#verify-the-import) to those ARNs. If the private inbox
reports [`source_order_unknown`](schema-guide.md#verify-local-and-cloud-imports),
pause retries until you resolve the evidence conflict for that ARN.

## Identity and repository mapping

The same source key and ARN update a local finding. Omitted findings remain
saved. Even closed or suppressed findings start as `not_assessed`.

<details>
<summary>Inspect evidence or map a custom Git host</summary>

- Code findings include the detector, CWEs, and line range. Check
  `evidence.source_data.finding` if these fields exceed Cloud limits.
- Package findings retain dependency versions and the primary vulnerability
  ID. An invalid `sourceUrl` excludes the finding. A missing link is allowed.
  See related IDs in
  `evidence.source_data.finding.packageVulnerabilityDetails.relatedVulnerabilities`.
- For Cloud, custom GitHub hosts need a native GitHub provider hint. For
  self-managed GitLab, use the verified HTTPS clone URL locally if SSH omits
  a web path prefix. Preserve path casing and verify the account for
  home-relative SSH paths without a login.
- For raw or normalized SDK imports, pass verified ARN-to-URL pairs in
  `inspectorProjectMap`.

[AWS code findings](https://docs.aws.amazon.com/inspector/v2/APIReference/API_CodeVulnerabilityDetails.html) · [AWS package findings](https://docs.aws.amazon.com/inspector/v2/APIReference/API_PackageVulnerabilityDetails.html)

</details>
