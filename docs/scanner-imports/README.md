<a id="import-external-scanner-findings"></a>

# Import findings from another scanner

Investigate alerts from tools like Trivy, Semgrep and GitHub Dependabot
without running another scan.

[Find your scanner](#choose-your-scanner) · [Use the terminal](#preview-a-report) · [Publish saved findings to Cloud](workbench.md#publish-in-a-later-session)

<a id="choose-your-input"></a>

## Try it in Codex

[Install the CLI](../../README.md#quick-start) where Codex runs. Open your
project, [enable Codex Security](../agent-workflows.md#get-started) and start
a new chat. Keep reports and previews in a private folder outside the project.

**Have a report?** Replace the scanner and path.

> Preview the Trivy report at `../reports/trivy.json` from a scan of this
> whole project. Show me which findings you’d import or skip and why.
> Stop before saving or publishing.

**Connected to GitHub?** Replace the alert number and repository.

> Preview Dependabot alert #17 from `acme/payments`. Show me the affected
> package and the file GitHub flagged. Don’t save or publish anything.

<a id="work-with-imported-findings"></a>

**Ready to save?** Check the preview, then ask Codex to save the findings
and [investigate one](../agent-workflows.md#choose-a-task).

> Save the previewed findings locally. For the first one, check which version
> we actually use and whether our code calls the affected feature.

[More Codex examples](workbench.md) · [Import a Codex Security CSV or JSON export](../../sdk/typescript/docs/cli.md#import-findings-as-a-saved-scan)

## Choose your scanner

Each guide covers supported reports, setup and terminal commands.

**Local and Cloud**

[Amazon Inspector](inspector.md) ·
[AWS Continuum](continuum.md) ·
[Black Duck SCA](blackduck.md) ·
[Checkmarx SAST](checkmarx.md) ·
[Endor Labs](endor.md) ·
[GitHub code scanning](github-code-scanning.md) ·
[GitHub Dependabot](github-dependabot.md) ·
[GitHub Security Advisories](github-security-advisories.md) ·
[OpenGrep](opengrep.md) ·
[Semgrep](semgrep.md) ·
[Snyk](snyk.md) ·
[SonarQube Cloud](sonar.md) ·
[Trivy](trivy.md) ·
[Veracode Static Analysis](veracode.md) ·
[Wiz](wiz.md)

**Local only**

[CrowdStrike](crowdstrike.md) ·
[ModelScan](modelscan.md) ·
[Tenable One](tenable.md) ·
[Tenzai](tenzai.md)

[ArmorCode](armorcode.md) supports local imports. Cloud support is unverified.

<a id="preview-a-report"></a>

## Preview a report in the terminal

[Install the CLI](../../README.md#quick-start) and run the preview command in
your [scanner’s guide](#choose-your-scanner). A local preview of a saved file
works offline without a Cloud login or model call. In CI, redirect output
and errors to private files.

<details>
<summary>Example — preview a Trivy report</summary>

If Trivy scanned the whole project, run this from the project root. Replace
the report path and `acme/payments/main` with your own values.

```sh
codex-security publish findings ../reports/trivy.json --provider trivy \
  --repository . --trivy-scan-root . --source-key acme/payments/main \
  --to local --dry-run --format json
```

</details>

Check the repository, findings and exclusions against your selection. For
OpenGrep and ModelScan, check `report.errors` even if there are no findings.
Reuse the same project path and [source key](schema-guide.md#record-identity-and-source-keys)
to update matching findings on later imports.

<a id="save-or-publish-and-verify"></a>

## Save locally or publish to Cloud

Use the **same file** you previewed. Repeat only the `publish findings`
command. For `import sonar`, [use the saved capture](sonar.md#import-and-verify).

- **Local** — Remove `--dry-run` and confirm. In scripts, use `--yes` after review.
- **Cloud** — [Check that your scanner supports Cloud](#choose-your-scanner),
  then [set up Cloud](../../sdk/typescript/docs/cli.md#preview-and-publish).
  Keep the scanner options, change `--to local` to `--to cloud` and set
  `--repository` to the connected repository URL or Cloud ID. Preview again
  with `--dry-run --format json`. Check the account, destination and findings
  before removing `--dry-run` and confirming.

### Verify the import

**Local** — Run `codex-security findings imported .` from the same project
directory. An import can save some findings and exit with code 1. Check
what was saved before retrying.

**Cloud** — [Check the receipt](schema-guide.md#verify-local-and-cloud-imports)
for your private inbox or repository. If the upload stopped,
[resume from the checkpoint](schema-guide.md#retry-a-cloud-submission).

<a id="troubleshoot-semgrep-and-snyk-collection"></a>

<details>
<summary>Semgrep or Snyk returned HTTP 429</summary>

Wait for the interval in the scanner’s `Retry-After` header. Collect the
report again and preview the complete export before importing.

</details>
