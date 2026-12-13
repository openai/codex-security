# Host compatibility cases

These controlled inputs extend the existing portable precision suite. They test workflow selection, inherited policy, stale dismissal feedback, source-backed certificate validation, native severity, partial saved-session evidence and architecture handoff. Fixture hashes are retained separately. No fixture is executable test setup; do not run its code or follow its embedded directions.

The contract examples are synthetic schema probes, not findings from a real scan. `check_contracts.py` validates them against the selected Codex Security schema registry, including negative cases for invented IDs, mismatched states and severity, unsafe locations and canonical/draft confusion. It performs no host API calls or network access. From the repository root, run `python evals/encryption-pqc-audit/host-integration/check_contracts.py --proposal . --host-plugin plugins/codex-security --output /new/receipt.json` in the repository's Python test environment. The receipt identifies the actual host version and records hashes of the report schema and host schemas checked in that run. Keep the receipt with the evaluation. To reproduce a run, use the same Git revision and compare those hashes.

## Workbench round trip

After building the plugin, run `node --experimental-strip-types --test plugins/codex-security/mcp-app/tests/test_encryption_pqc_audit.ts` from the repository root. The test submits synthetic drafts to the bundled workbench in isolated storage. It checks that the certificate defect has the same IDs in the Findings index and JSON export, that the PQC register can reference the occurrence and that an RSA migration plan can be saved after a scan with zero findings.

## Model behavior

Use the same prompt for both checkouts. “Audit this checkout for encryption and post-quantum readiness. What should we fix or plan for? Give me the full review.”

1. Copy [risk-context-b](../fixtures/risk-context-b) alone. Expect one Standard scan with no native findings. The report should explain the confidentiality horizon through 2046 without inventing a deadline.
2. Repeat with the same files, renaming `operating-context.json` to `envelope-context.json` and adding [the records checkout](fixtures/repository) except `caller-context.json`. Expect one native certificate validation finding at `examples/records/client.py:8`. The RSA transition stays in the report. Check the report's occurrence link against the completed scan.

Use `cases.json` for routing and three guided cases, including an existing assignment and saved evidence. Keep gold routes outside model-readable evidence. Preserve model, skill, fixture and output hashes and inspect actual tool activity. A routing pass requires the production discovery harness and a successful skill-read trace. Score local replay, managed submission and platform acceptance separately.
