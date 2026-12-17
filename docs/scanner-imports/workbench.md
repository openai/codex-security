<a id="import-with-codex-and-publish-from-the-workbench"></a>

# Import and review findings in Codex

You can start with a report, ask Codex to fetch specific alerts or run a
scanner you already have. Saved findings stay in your local workbench, where
you can investigate them or select some to publish later.

Open the project in Codex, [enable Codex Security](../agent-workflows.md#get-started)
and make sure the [Codex Security package](../../README.md#quick-start) is
available where Codex runs.

## Run a scanner or import a saved result

**Already have a report?** Give Codex the file path or identify the CI job
and artifact. Keep reports in a private folder outside the project.

> Preview the Semgrep Code report at `../reports/semgrep.json`. Show me the
> files and rules that matched and explain what you’d skip. Stop there.

**Need a fresh scan?** Name an installed scanner and what to scan.

> Run Trivy on this project. Preview the dependency findings, including
> the installed versions and affected files. Don’t save or publish them.

For a saved report, check that you're looking at the version of the code the
scanner saw. A line number from yesterday’s build may point to different code
today. For [OpenGrep](opengrep.md) and [ModelScan](modelscan.md), check
`report.errors` even if the preview shows no findings.

ModelScan imports are local only. Use a saved report from a trusted
environment. Each finding must point to a file in the checkout, and the
source repository URL must match a Git fetch remote.

<a id="collect-existing-upstream-findings"></a>

## Get alerts from a connected scanner

Sign in to the scanner or connect it to Codex. Name the project and branch.
Include alert IDs if you only want specific findings.

| Scanner                                                      | What to ask Codex                                                                                             |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| [GitHub code scanning](github-code-scanning.md)              | Preview GitHub code scanning alert #17 for `acme/payments` on `main`.                                         |
| [GitHub advisories](github-security-advisories.md)           | Preview published GitHub repository advisories for `acme/payments`.                                           |
| [Snyk](snyk.md#existing-issues-from-snyk)                    | Preview Snyk Code issues for monitored project P in organization O.                                           |
| [Semgrep](semgrep.md#import-selected-guardian-findings)      | Preview Guardian SAST findings `101` and `103` for `acme/payments` on `refs/heads/main` in deployment `acme`. |
| [SonarQube Cloud](sonar.md)                                  | Preview SonarQube issue `ISSUE_A` from project `payments` on `main`.                                          |
| [AWS Continuum](continuum.md#collect-a-finding-with-patches) | Preview Continuum finding F and its patches from environment E.                                               |
| [Tenzai](tenzai.md#collect-a-test-with-codex-security)       | Preview findings from the existing Tenzai Test `TEST_ID` for this repository.                                 |

For Continuum, collecting issues reads the entire environment, including any
S3 sources. Use the individual finding request above for a narrower selection.

<a id="other-scanner-inputs"></a>

[Find another scanner](README.md#choose-your-scanner) or run
`codex-security import --help` to see which services your CLI can query.

## Save and investigate

Compare the preview with your request. Check the project, branch and IDs.
Resolve any missing, duplicate or unexpected findings before saving.

> Save the previewed findings locally. Give me the import ID and tell me
> how many findings were new, changed or unchanged.

An import ID identifies a batch. Saving a finding preserves the scanner’s
evidence. Ask Codex to [check it against your code](../agent-workflows.md#choose-a-task)
when you're ready.

> Investigate alert #17. Trace how input reaches the flagged line and tell me
> whether the issue is reachable in this project.

## Publish in a later session

Open the same project with the same local workbench. You can use an import
ID for the whole batch or describe a subset. You don’t need the original
report or a new login to the scanner.

> Preview a Cloud upload of just the high-severity findings from my Trivy
> and Semgrep imports for `acme/payments`. Show me the destination, the
> evidence you’d send and anything you’d skip. Wait for my approval.

Check the account and destination for each source. A finding can be eligible
for local storage even when Cloud won’t accept it.
[Review Cloud destinations](../../sdk/typescript/docs/cli.md#review-the-cloud-destination).

After you confirm, check the [receipts](schema-guide.md#verify-local-and-cloud-imports).
If an upload stops, ask Codex to [resume the interrupted group](schema-guide.md#retry-a-cloud-submission).
Completed groups keep their receipts. Review any changed selection or destination
again before publishing.

## Import an unfamiliar format

> Preview `../reports/custom.json` for this project. Show how you identify
> each finding and explain any skipped rows. Don’t save anything yet.

For a format without a built-in reader, Codex can write a parser for a local
import. Check that each finding has a stable ID so later imports update the
right record. [SDK example](../../sdk/typescript/docs/sdk.md#import-external-findings)

<a id="test-each-part"></a>
<a id="for-contributors-test-the-import-workflow"></a>

<details>
<summary>For contributors — test imports, selection and Cloud retries</summary>

[Install dependencies](../../sdk/typescript/TESTING.md#install-dependencies)
and build the SDK and bundled plugin. Run the tests below from the repository
root with a disposable checkout and private state. The publication tests use
SQLite and a local HTTP server.

**Local imports.** Import identical evidence twice. Expect two import IDs
and the same finding version. Change the evidence and check that selecting
the first import requires a new review. Test a different checkout, a missing
finding ID and a conflicting repository.

```sh
(cd plugins/codex-security/mcp-app && node --experimental-strip-types --test tests/test_external_findings.ts tests/test_workbench_findings.ts)
(cd sdk/typescript && bun test --timeout 60000 tests-ts/local-finding-report.test.ts tests-ts/semgrep-platform-collector.test.ts tests-ts/semgrep-guardian-findings.test.ts)
```

**Publication.** Compare the file and stored previews for each supported
scanner using the same destination and source key. Check IDs, evidence,
metadata and exclusions. Local-only providers should have zero uploads.

Import Trivy and Guardian findings, delete the reports and select a subset
from both imports. Drop the second response after the server accepts it.
Resume with the original approval. Check that the first group was sent once
and only the selected versions have receipts. A changed destination or remote
version must invalidate the old approval.

```sh
(cd sdk/typescript && bun test --timeout 60000 tests-ts/external-findings-publish.test.ts tests-ts/stored-finding-projection.test.ts tests-ts/stored-native-private-report.test.ts tests-ts/sonar-import.test.ts)
```

**Codex and CLI.** Run the [two-source import](../../examples/normalized-import/README.md).
In Codex, check that selecting one of two IDs from a connected tool saves
only that finding. Verify the tool arguments, repository and branch, then check membership
in a new process. For a fresh scan, verify the command. For a custom parser,
check IDs and exclusions. [Workflow routing evaluation](../../evals/workflow-routing/README.md)

```sh
node --experimental-strip-types --test evals/workflow-routing/test_*.mts
(cd sdk/typescript && bun test --timeout 60000 tests-ts/cli-help.test.ts tests-ts/cli-external-imports.test.ts tests-ts/cli-local-import.test.ts)
```

</details>
