# Import Trivy dependency findings

Use schema-v2 JSON from a Trivy repository or filesystem scan, optionally
compressed with gzip. The import includes language-package vulnerabilities
and lists skipped sections such as OS packages, secrets, and misconfigurations.
You can import a saved report without installing Trivy.

## Try it in Codex

> Preview `../reports/trivy.json` from a Trivy filesystem scan of this whole
> repository. Show me the affected packages, versions, and lockfiles, plus
> anything you’d skip. Stop before saving or publishing.

<a id="preview-the-report"></a>

## Preview in the terminal

From the repository root, set `--trivy-scan-root` to the directory Trivy
scanned. Use `.` for the whole repository or a path like `apps/web` for a
subdirectory. Replace the report path and reuse the same source key for a
given project and branch.

```sh
codex-security publish findings ../reports/trivy.json --to local --repository . \
  --provider trivy --trivy-scan-root . --source-key acme/payments/main \
  --dry-run --format json
```

Check the repository, manifest paths, installed versions, and exclusions.
[Save locally or publish to Cloud](README.md#save-or-publish-and-verify).
Publishing requires a Cloud deployment that supports Trivy.

**Need a report?** From the project root, save the report in a private
temporary directory outside the project. Use the printed path in the preview.

```sh
reports=$(mktemp -d) &&
  trivy fs --scanners vuln --format json --output "$reports/trivy.json" . &&
  printf '%s\n' "$reports/trivy.json"
```

## Match the report to its checkout

Filesystem scans always need `--trivy-scan-root`. A repository scan can omit it
if the remote target and Git metadata confirm a whole-repository scan.

- Compare `Metadata.RepoURL` with your Git remotes. The artifact name is a
  display label. Verify the source independently if there’s no comparable remote.
- For conflicting URLs, regenerate the report with a credential-free HTTPS
  URL or an unambiguous SSH remote. Preserve account, host, port, and path.
  Unrecognized hosts may need the exact remote spelling.
- For Windows paths containing backslashes, regenerate with Trivy v0.36.0 or
  later to get `/` separators.

## Read the evidence and repeat an import

Changes to severity, installed version, or declaration line update the same
finding. A different manifest or package path creates a separate finding.
Duplicate IDs are excluded together. Omitted findings stay open.

<details>
<summary>Review advisory links, locations, and SDK inputs</summary>

- `evidence.url` opens the primary advisory. A missing link is fine. An
  invalid one excludes the vulnerability. For other links and the exact
  `FixedVersion`, see `source_data.vulnerability`.
- `locations` points to package declarations when available. Cloud shows the
  first 100 locations per finding. See `source_data.package.Locations` for all
  ranges. Ambiguous archive paths stay in the original evidence.
- Trivy can scan uncommitted files. Check `source_data.report.Metadata.Commit`
  for the reported commit. A reported fix still needs assessment.
- Use `readTrivyFindings` for files or `normalizeTrivyFindings` for parsed JSON.
  For provider `trivy`, keep the native header even for empty or fully excluded
  reports. For selections tied to a repository, keep each row's
  `source_data.report` or `details.repository.url`.

</details>

If a repository was renamed during a private inbox upload, check the existing
job before [retrying with the original CLI version](schema-guide.md#retry-a-cloud-submission).
The new URL may fail the report's source check.
