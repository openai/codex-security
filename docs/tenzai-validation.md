# Tenzai runtime validation

For each selected finding, Tenzai can start a paid, active test against a
running application. Use only a target you are authorized to test. The
result is supplemental. Codex cannot tell whether the deployment runs the
scanned revision. The sealed report, severity, and `--fail-on-severity`
remain unchanged. Patch and verify-fix do not use these assessments.

## Select the application

Register the target and any required login credentials in an existing
Tenzai application. Set `TENZAI_SERVICE_ACCOUNT_TOKEN` to an access token
with `app:read` and `scan:trigger` permissions. The default API origin is
`https://api.tenzai.io`. For another deployment, set `TENZAI_API_URL`
in the same trusted environment. Project files cannot set either value.

For a tenant with multiple organizations, set `TENZAI_ORG_ID` in the host
environment to the UUID of the organization that owns the application. Run
`tenzai auth org` in the [Tenzai CLI](https://github.com/TenzaiLabs/tenzai-cli)
to list organization IDs. Codex sends the selected ID with each submission
and poll. A tenant with one organization can omit this setting.

Replace the example ID and URL in a trusted project file. `application_id`
is the application's UUID, or the 22-character ID in its Tenzai console link
(`/apps/APPLICATION_ID`).

```yaml
scan:
  validation:
    provider: tenzai
    tenzai:
      application_id: 30000000-0000-4000-8000-000000000001
      target_url: https://staging.example.com/
```

Optional `wait_minutes` sets the shared deadline (default 120, maximum 240).
Set `console_base_url` to an HTTPS origin if links need a custom console.

## Review what you send

Tenzai receives the target URL, finding and rule IDs, title, category,
severity, CWE, description, attack details, paths, line ranges and
remediation tests. Code evidence and whole files are omitted. Free-text
fields can contain source excerpts and secrets. Long text is truncated.

Review the full findings before selecting occurrence IDs.

```sh
codex-security export --scan SCAN_ID --export-format json --output -
codex-security validate --scan SCAN_ID -c codex-security.yaml OCCURRENCE_ID --format json
```

**Omitting IDs selects all open findings.** To validate automatically after
sealing, run `codex-security scan . --validate -c codex-security.yaml`.
Plugin scans with this project file also submit automatically. If you rejoin
with a project file that no longer confirms this application and target,
automatic validation is disabled for the scan. Earlier submissions cannot be
recalled. Scan cost limits cannot be combined with `scan --validate`.

## Results and retries

Scan completion writes `validation.md` and `validation.json`.
`validate --scan` writes to stdout. Treat the output and host state as private.

| Result           | Meaning                                                           |
| ---------------- | ----------------------------------------------------------------- |
| `reportable`     | Tenzai confirmed the single lead and recorded a matching finding. |
| `suppressed`     | Tenzai refuted the lead for this deployment.                      |
| `not_applicable` | Tenzai did not confirm or refute the lead.                        |
| `deferred`       | The test is pending, failed, or lacks consistent evidence.        |

- A pending test can be polled with the same command. Preserve private host
  state, checkout path, occurrence, submitted details and destination across
  CI jobs. Losing state or changing those inputs can start a new paid test.
- When `restartRequired` is true, inspect the test in Tenzai and resolve the
  blocker. Automatic validation, plugin rejoins and commands without finding
  IDs reuse the saved test. To authorize a **new paid test** for that finding,
  include its occurrence ID in the `validate --scan` command above. Codex
  checks the original test again before submitting its replacement. If the
  current result is definitive, Codex reports it. If the result is unknown
  or conflicting, Codex keeps the original receipt for another poll.
- If a submission loses its response, the service may still have accepted it.
  Codex blocks automatic resubmission. Check the application before removing
  the indicated pending receipt. Remove it only to authorize a new test.

To collect findings without starting tests, see
[Import Tenzai Test findings](scanner-imports/tenzai.md).
