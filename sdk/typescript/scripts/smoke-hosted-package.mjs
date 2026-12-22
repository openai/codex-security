import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { runHostCli } from "../tests-ts/support/host-cli.mjs";
import { packageSmokeTimeouts } from "./package-smoke-timeouts.mjs";

const { commandTimeoutMs } = packageSmokeTimeouts();
const packageRoot = resolve(process.argv[2] ?? ".");
const publicSdk = await import(
  pathToFileURL(join(packageRoot, "dist/index.js")).href
);
const fixture = JSON.parse(
  await readFile(
    createRequire(join(packageRoot, "package.json")).resolve(
      "@openai/codex-security/schemas/hosted-scan-v2.fixture.json",
    ),
    "utf8",
  ),
);
const input = publicSdk.HostedScanInputSchema.parse(fixture.run.params);
assert.equal(input.version, 2);
await assert.rejects(
  publicSdk.runHostedScan(
    { ...input, scope: { paths: [] } },
    { executor: { run: () => assert.fail("Invalid input must not execute") } },
  ),
  { name: "ZodError" },
);

// Check the packaged entrypoint and protocol without repository preparation.
// Real scans and executor receipts are covered by hosted-scan.test.ts.
const entrypoint = join(packageRoot, "bin/codex-security.mjs");
const result = spawnSync(process.execPath, [entrypoint, "scan", "--host"], {
  input: "invalid JSON\n",
  encoding: "utf8",
  windowsHide: true,
});
assert.equal(result.error, undefined);
assert.equal(result.status, 2, result.stderr);
const response = JSON.parse(result.stdout);
assert.equal(response.jsonrpc, "2.0");
assert.equal(response.id, null);
assert.equal(response.error.code, -32700);
// A late failed review exercises the installed classifier's observer and frame writer.
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const records = Array.from({ length: 9 }, (_, index) => {
  const id = `fixture-${index}`;
  const findingJson = JSON.stringify({
    findingId: id,
    title: "Synthetic finding",
    summary: "Synthetic evidence",
    severity: { level: "low" },
  });
  return { id, revision: 1, inputSha256: sha256(findingJson), findingJson };
});
const rubric = "High";
const request = {
  jsonrpc: "2.0",
  id: "run",
  method: "run",
  params: {
    version: 1,
    model: "fixture",
    effort: "high",
    records,
    rubric: { revision: 1, markdown: rubric, sha256: sha256(rubric) },
  },
};
for (const enabled of [false, true]) {
  const args = enabled ? ["--conditions=codex-security-records-logs-v1"] : [];
  let reviews = 0;
  const { messages, code, stderr } = await runHostCli(
    process.execPath,
    [...args, entrypoint, "classify-severity", "--records"],
    request,
    (frame, send) => {
      if (frame.method !== "review.run") return;
      reviews++;
      if (reviews === 27) {
        send({
          id: frame.id,
          error: { code: -32001, message: "Synthetic review failure" },
        });
        return;
      }
      send({
        id: frame.id,
        result: {
          findingId: JSON.parse(frame.params.prompt).finding.findingId,
          decision: "assessed",
          level: "high",
          rubricLabel: "High",
          rationale: "Synthetic rationale",
          confidence: "high",
          reviewTrigger: null,
        },
      });
    },
    {
      env: { ...process.env, NODE_OPTIONS: "" },
      timeout: commandTimeoutMs,
      killSignal: "SIGKILL",
      windowsHide: true,
    },
  );
  assert.equal(code, 1, stderr);
  assert.equal(reviews, 27);
  assert.equal(messages.length, 28);
  const terminal = messages.at(-1);
  assert.equal(terminal.id, request.id);
  assert.equal(terminal.result.error.code, "review_failed");
  if (!enabled) {
    for (const frame of messages) assert.equal(frame.cliDiagnostics, undefined);
    continue;
  }
  const batches = messages.map(({ cliDiagnostics }) => {
    assert.equal(cliDiagnostics.dropped, 0);
    return cliDiagnostics.records.map(JSON.parse);
  });
  const codes = (batch) => batch.map((record) => record.code);
  assert.deepEqual(codes(batches[0]), [
    "invocation_started",
    "input_validated",
    "review_requested",
  ]);
  assert.equal(
    codes(batches.flat()).filter((code) => code === "review_requested").length,
    27,
  );
  assert.deepEqual(codes(batches.at(-1)), ["review_failed", "exit_unresolved"]);
  assert.equal(batches.at(-1)[0].ordinal, 3);
}
console.log(
  "Validated hosted scans and classifier diagnostics through the installed CLI.",
);
