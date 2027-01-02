# Custom validation demo

This example uses an HTTP test to validate a deliberate authorization flaw in a
synthetic invoice API. You can run the test locally or use it to validate
findings during a scan. Run it only on loopback with the supplied test data.

## Run the HTTP test

From the repository root, install the SDK dependencies, compile the example
with the SDK's TypeScript compiler, and run the test in both modes:

```bash
pnpm --dir sdk/typescript install --frozen-lockfile
pnpm --dir sdk/typescript run build:examples
node examples/custom-validation/validate.mjs --output reports/http-proof.json
node examples/custom-validation/validate.mjs --mode repaired --output reports/repaired-proof.json
```

Both proof files record the mode, a 401 for an anonymous request, a 200 for each
owner reading their own invoice, and `server_stopped: true`. Alice's request for
Bob's invoice returns 200 in vulnerable mode (`cross_account_read: true`) and
403 in repaired mode (`cross_account_read: false`). The first result supports
reporting the finding; the second supports suppressing it. Neither test needs
model access or sign-in.

## Run the scan with custom validation

Use a [supported Node.js version](../../sdk/typescript/package.json) and your
configured Codex Security sign-in or API key.

From the repository root, with the SDK dependencies installed, run:

```bash
pnpm --dir plugins/codex-security/mcp-app install --frozen-lockfile
pnpm --dir sdk/typescript run build:plugin
pnpm --dir sdk/typescript run build
node examples/custom-validation/run.mjs
```

The runner stages the two regular source files in a temporary directory and
uses Node.js to strip types from those same bytes for validation. To type-check
the example, use `build:examples` above. The runner starts a model-backed scan
in vulnerable mode. Open `report.md` in the output directory
it prints. The `artifacts/custom-validation/` directory holds the candidate
findings (`candidates.json`), HTTP observations (`http-proof.json`), and
decisions (`results.json`). A confirmed cross-account read is reportable. The
scan fails if custom validation cannot complete.

## Adapt it to another app

The runner uses [scan.md](scan.md) for discovery and [validation.md](validation.md)
for validation. Update the scan path, instructions, validation command, authorized
test target, and expected responses for your app. Retain the decision for each
candidate, the evidence path within the scan, and the cleanup checks so readers
can verify the result.
