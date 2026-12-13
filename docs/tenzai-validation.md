# Tenzai runtime validation

**Each new Test costs money and exercises a running deployment.** To read
existing results, [import the Test findings](scanner-imports/tenzai.md).

## Choose a target

Register the authorized target and login credentials in Tenzai. Set
`TENZAI_SERVICE_ACCOUNT_TOKEN` on the host with `app:read` and `scan:trigger`.
For multiple organizations, set `TENZAI_ORG_ID` to the owner's organization UUID.
Override `TENZAI_API_URL` only for a trusted HTTPS alternative to `https://api.tenzai.io`.

Under [`scan.validation.tenzai`](validation-providers.md#choose-the-destination),
set `application_id` to the application UUID or 22-character console ID and
`target_url` to the authorized URL. Optional `wait_minutes` sets the batch
deadline (default 120, maximum 240 minutes). `console_base_url` sets the HTTPS origin
for result links.

## Review and submit

Review the full finding before sending it. Tenzai receives the target URL,
finding and rule IDs, title, category, severity, CWE, description, attack
details, paths, line ranges and remediation tests. Codex omits whole files
and code evidence. Long fields are truncated. Text can contain code or secrets.

```sh
codex-security export --scan SCAN_ID --export-format json --output -
codex-security validate --scan SCAN_ID -c codex-security.yaml --provider tenzai OCCURRENCE_ID --format json
```

Even with Tenzai as the default, pass `-c FILE` and open occurrence IDs explicitly.
Codex rechecks each ID before submission. The plugin, `scan --validate`
and `CODEX_SECURITY_PROJECT_CONFIG` cannot start Tests.

## Results and retries

Read stdout or [saved history](validation-providers.md#compare-saved-assessments).
A confirmed lead is `reportable`, a refuted lead `suppressed` for that
deployment, and an unconfirmed lead `not_applicable`. Pending, stale or
inconsistent evidence is `deferred`. [Patch and verify](validation-providers.md#patch-and-verify-a-saved-occurrence)
use a verdict only if the latest assessment confirms or refutes the lead on
one unambiguous deployment. Codex cannot verify the deployed revision.

- **Resume** an interrupted Test before patching. Repeat the command with the same
  checkout path, private state, payload and destination. Missing receipts or
  changed inputs can start a paid Test. After a lost response, check the
  application before removing a pending receipt.
- **Replace** only after resolving a `restartRequired` blocker. Pass the
  printed `itemId` and Test UUID (`findingId`) as a pair. Codex rechecks
  the failed Test. Repeating the pair polls its replacement.

```sh
codex-security validate --scan SCAN_ID -c codex-security.yaml --provider tenzai OCCURRENCE_ID@TEST_ID
```
