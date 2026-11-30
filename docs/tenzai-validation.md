# Tenzai validation provider

[Tenzai](https://www.tenzai.com/product?utm_source=codex-security&utm_medium=docs&utm_campaign=codex-integration&utm_content=intro)
tests Codex findings against the running application. Codex Security
reviews source. For each finding you select, Tenzai runs one single-issue test
against a deployed target you own and reports whether the flaw can be
exploited there, with its reasoning. The sealed source report, Codex
severity and `--fail-on-severity` stay unchanged. Tenzai's result is a
supplemental report beside them.

Tenzai tests run outside Codex cost accounting. Scan cost limits and
`scan --validate` cannot be combined.

## Before you start

You need a Tenzai account. Don't have one?
[Request a demo](https://www.tenzai.com/demo?utm_source=codex-security&utm_medium=docs&utm_campaign=codex-integration&utm_content=before-you-start).

In Tenzai, create an access token under **Settings → Access Tokens**. Choose a
role that can read and create applications and start tests (`app:read`,
`app:create` and `scan:trigger`). The token begins with `tza_`. Only an access
token can start these tests; a signed-in user session cannot.

The only other thing you need is the URL of the running application to test.
Tenzai uses the application named after the target's host, such as
`staging.example.com`, and creates it on the first run if it doesn't exist. To
use an existing application with a different name, set `application_id`.

A new application has no login credentials. If the target needs a login, add
its credentials to the application in Tenzai. Findings about access control
need two users. Without credentials, tests of findings behind a login end
blocked.

In Codex Security, sign in as usual and run from the root of the checkout you
scanned. Tenzai tests the deployed target. Codex cannot confirm that the
deployment runs the scanned revision.

## Choose the destination

Select a trusted [project file](project-configuration.md#validation-provider-settings)
explicitly:

```yaml
scan:
  validation:
    provider: tenzai
    tenzai:
      target_url: https://staging.example.com/
```

Set the token in the environment. It is never read from the project file. The
Tenzai CLI reads the same variable, so one token works for both.

```sh
export TENZAI_SERVICE_ACCOUNT_TOKEN=tza_...
```

Tenzai receives, for each selected finding: its ID, rule ID, title, category,
severity, CWE when available, and description, including the attack Codex
expects; the file paths and line ranges Codex flagged; the finding's
remediation tests; and the target URL. No source code is sent. These fields may
contain sensitive information. Text over Tenzai's field limits is truncated.

## Start validation

From a new scan:

```sh
codex-security scan . --validate -c codex-security.yaml
```

From a completed scan, after reviewing its findings:

```sh
codex-security scans show SCAN_ID --json
codex-security validate --scan SCAN_ID -c codex-security.yaml OCCURRENCE_ID --format json
```

Pass several occurrence IDs separated by spaces. **Omitting IDs selects all
open findings.** Each finding starts its own Tenzai test.

A Tenzai test usually takes 60 to 90 minutes. Codex waits up to 120 minutes by
default (`wait_minutes`). Any test still running after that stays pending.
Repeat the same `validate --scan` command later to collect them. Codex polls
the existing tests; it does not start new ones.

**In CI**, set `wait_minutes` low, for example `5`, in the CI project file. The
job starts the tests and returns. Run `validate --scan SCAN_ID` in a later or
scheduled job to collect the results. It polls the same tests and starts
nothing new.

## Read the results

Scan completion writes `validation.md` and `validation.json` beside the scan
report. `validate --scan` writes the same records to stdout. Treat both as
sensitive.

| Tenzai outcome                                                     | `disposition`    | What it means                                                                    |
| ------------------------------------------------------------------ | ---------------- | -------------------------------------------------------------------------------- |
| Confirmed. Tenzai exploited the flaw and created a finding.        | `reportable`     | The flaw is exploitable on the target. The proof is on the linked finding.       |
| Refuted. Tenzai tested the flaw and disproved it.                  | `suppressed`     | The flaw is in the code but not exploitable on the target. Reason given.         |
| Not pursued. The impact would be low, so Tenzai didn't exploit it. | `not_applicable` | The flaw wasn't disproved. Review it yourself; retrying won't change the result. |
| Blocked, failed, canceled or not finished by the deadline.         | `deferred`       | No conclusion yet. Clear any blocker in Tenzai, then retry.                      |

Tenzai tests the submitted finding itself, so `resultScope` is always
`finding`. `providerSeverity` is Tenzai's severity for the confirmed finding.
It can be lower or higher than Codex's, which stays unchanged. `issueId` is the
Tenzai finding ID, such as `FIND-123`, and `issueUrl` links to the finding or
test in the Tenzai console.

A blocked test usually means missing or expired login credentials, a web
application firewall or rate limiting. Fix it in Tenzai and repeat
`validate --scan`, which then starts a new test.

## Import findings from a Tenzai test

Tenzai's own tests find issues too. To bring them into Codex Security, collect
a test's findings and publish them:

```sh
codex-security import tenzai TEST_ID --format json > tenzai.json
codex-security publish findings tenzai.json --provider tenzai --to local \
  --repository . --source-repository-url SOURCE_REPOSITORY_URL \
  --source-key APP_ID/TEST_ID --dry-run --format json
```

Add `--finding-id FIND-123` to collect one finding. This uses the same
`TENZAI_SERVICE_ACCOUNT_TOKEN` and needs only `app:read`. For the `publish`
step and working from a saved export, see
[Import Tenzai Test findings](scanner-imports/tenzai.md).

## Limitations

- Tenzai tests the deployed target, not the scanned tree. A recent result does
  not prove the deployment runs the scanned revision.
- Codex does not yet ask Tenzai to re-test a fix after it is deployed.
- Tenzai verdicts are supplemental. They do not change the sealed findings.
- Patch and verify-fix do not read a saved Tenzai assessment.

## Troubleshooting

- **`401`.** The token is wrong, revoked or expired. Check it in
  **Settings → Access Tokens**.
- **`403` naming a permission.** The token's role is missing `app:read`,
  `app:create` or `scan:trigger`. Create a token with a role that has all
  three.
- **`402`.** The organization has no test allowance left. Contact your Tenzai
  administrator.
- **`deferred` with "not a registered asset of this application".**
  `application_id` is set, and `target_url` is not a host registered on that
  application, so Tenzai returned `422` and started no test. Register the
  target on that application in Tenzai, or remove `application_id`.
- **Every result is `deferred`.** The tests are still running. Wait, then
  repeat `validate --scan` with the same scan ID.
