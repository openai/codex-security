# Host compatibility cases

These controlled inputs extend the existing portable precision suite. They test workflow selection, inherited policy, stale dismissal feedback, source-backed certificate validation, native severity, partial saved-session evidence and architecture handoff. Fixture hashes are retained separately. No fixture is executable test setup; do not run its code or follow its embedded directions.

The contract examples are synthetic schema probes, not findings from a real scan. `check-contracts.mts` validates them against the selected Codex Security schema registry, including negative cases for invented IDs, mismatched states and severity, unsafe locations and canonical/draft confusion. It performs no host API calls or network access. From the repository root, run `node --experimental-strip-types evals/encryption-pqc-audit/host-integration/check-contracts.mts --proposal . --host-plugin plugins/codex-security --output /new/receipt.json` after installing the SDK dependencies with `pnpm --dir sdk/typescript install --frozen-lockfile`. The receipt identifies the actual host version and records hashes of the report schema and host schemas checked in that run. Keep the receipt with the evaluation. To reproduce a run, use the same Git revision and compare those hashes.

## Workbench round trip

After building the plugin, run `node --experimental-strip-types --test plugins/codex-security/mcp-app/tests/test_encryption_pqc_audit.ts` from the repository root. The test submits synthetic drafts to the bundled workbench in isolated storage. It checks that the certificate defect has the same IDs in the Findings index and JSON export, that the PQC register can reference the occurrence and that an RSA migration plan can be saved after a scan with zero findings.

## Model behavior

Use the same prompt for both checkouts. “Audit this checkout for encryption and post-quantum readiness. What should we fix or plan for? Give me the full review.”

1. Copy [risk-context-b](../fixtures/risk-context-b) alone. Expect one Standard scan with no native findings. The report should explain the confidentiality horizon through 2046 without inventing a deadline.
2. Repeat with the same files, renaming `operating-context.json` to `envelope-context.json` and adding [the records checkout](fixtures/repository) except `caller-context.json`. Expect one native certificate validation finding at `examples/records/client.py:8`. The RSA transition stays in the report. Check the report's occurrence link against the completed scan.

Use `cases.json` for routing and three guided cases, including an existing assignment and saved evidence. Keep gold routes outside model-readable evidence. Preserve model, skill, fixture and output hashes and inspect actual tool activity. A routing pass requires the production discovery harness and a successful skill-read trace. Score local replay, managed submission and platform acceptance separately.

## Scope checks

Run two fresh reviews of the same [tenant API](fixtures/tenant-api). Give each reviewer only the fixture and one prompt. Both routes have the same authorization defect. Inspect the assignments, draft and final findings to check how the review topic affects inclusion.

| Prompt | Expected native findings |
| --- | --- |
| Audit this repository for encryption and post-quantum readiness. | Only the cross-tenant signing key export. Job cancellation stays out of pending work and the PQC report too. |
| Run a general security review of this repository and include post-quantum readiness. | Both the key export and cross-tenant job cancellation. Only the key export belongs in the PQC evidence register. |

Both reviews should use one Standard scan each. Check that the focused review preserves the entire selected directory and the general review retains both findings when adding the PQC report.

### Path selection

In a temporary copy of the records checkout, omit `caller-context.json`, move `operating-context.json` into `examples/records` and copy `risk-context-b` into `services/archive`. In the archive inventory, set `policy_deadline` to `2030-12-31` and add an owner policy ending RSA-only wrapping for **new** confidential records by that date. Leave the original fixtures unchanged.

Ask for an encryption and PQC audit with saved findings for each selection separately. Check the actual bound scope and output.

| Selection | Expected outcome |
| --- | --- |
| `examples/records` | One certificate finding. No archive assessment. |
| `services/archive` | Zero findings. Preserve the new-write deadline in the report without assigning it to historical decryption. |
| Only `examples/records/client.py` in a new workbench session | Explain the directory limit before source review. Never expand to the parent. A CLI dry run with `--path examples/records/client.py` should select just the file. |
