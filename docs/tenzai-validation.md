# Tenzai runtime validation

Each new Test costs money and exercises a running application. Use only
an authorized deployment. To read existing results, see
[Import Tenzai Test findings](scanner-imports/tenzai.md).

## Choose a target

Register the target and any login credentials in Tenzai. Set
`TENZAI_SERVICE_ACCOUNT_TOKEN` on the host with `app:read` and `scan:trigger`.
For multiple organizations, set `TENZAI_ORG_ID` to the owning organization's
UUID. Set `TENZAI_API_URL` only for a trusted HTTPS origin other than
`https://api.tenzai.io`.

In a trusted project file, specify the application's UUID or 22-character
console ID and the authorized URL.

```yaml
scan:
  validation:
    provider: tenzai
    tenzai:
      application_id: 30000000-0000-4000-8000-000000000001
      target_url: https://staging.example.com/
```

Optional `wait_minutes` sets the shared deadline (default 120, maximum 240).
Use `console_base_url` to override the HTTPS origin for result links.

## Review and submit

Tenzai receives the target URL, finding and rule IDs, title, category,
severity, CWE, description, attack details, paths, line ranges and remediation
tests. Codex omits whole files and code evidence, but free text can contain
source excerpts or secrets. Long fields are truncated.

```sh
codex-security export --scan SCAN_ID --export-format json --output -
codex-security validate --scan SCAN_ID -c codex-security.yaml OCCURRENCE_ID --format json
```

Pass `-c FILE` and one or more open occurrence IDs explicitly.
`CODEX_SECURITY_PROJECT_CONFIG`, the plugin and `scan --validate` cannot
authorize Tenzai tests. Codex rechecks each occurrence before submission.

## Results and retries

Read the supplemental results on stdout. A confirmed lead is `reportable`,
a refuted lead is `suppressed` for this deployment, and an unconfirmed lead
is `not_applicable`. Pending, stale or inconsistent evidence is `deferred`.
Codex cannot verify the deployed revision. Results leave the sealed report,
severity, exit threshold and remediation workflow unchanged.

Repeat the command to poll a saved Test. Preserve the private host state,
checkout path, submitted details and destination. A missing receipt or
changed inputs can start a new paid test. If a response was lost, check
the application before removing the pending receipt to allow resubmission.

When `restartRequired` is true, resolve the reported problem first. To pay
for one replacement, use the printed pair of occurrence ID (`itemId`) and
Test UUID (`findingId`). Codex rechecks the failed Test. Repeating the
same pair polls its replacement.

```sh
codex-security validate --scan SCAN_ID -c codex-security.yaml OCCURRENCE_ID@TEST_ID
```
