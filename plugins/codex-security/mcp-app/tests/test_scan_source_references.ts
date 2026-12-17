import assert from "node:assert/strict";
import { mkdir, symlink, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { artifactFixture, type ScanClaim } from "./artifact-server-fixture.ts";
import { importSource } from "./import-module.ts";
import { finding, scanId, workerDraft } from "./scan-draft-fixture.ts";
import { readJson } from "./support/json.ts";

const { sourceReferenceWarnings } = (await importSource(
  "src/finding-source.ts",
)) as typeof import("../src/finding-source.ts");

const record = "record_codex_security_scan_draft";
const source = "src/fixture.py";
const evidence = {
  id: "call",
  label: "Call site",
  code: "run()",
  explanation: "The handler invokes the operation.",
  path: "src/missing.py",
  startLine: 1,
};

test("source checks count actual lines across chunks and ignore unreadable source", async (t) => {
  const { repo, root } = await artifactFixture(t);
  await writeFile(
    join(repo, "chunked"),
    "a".repeat(65535) + "\r\nsecond\rthird\n",
  );
  await writeFile(join(repo, "wide"), "\ufefffirst\r\nsecond", "utf16le");
  await writeFile(join(repo, "empty"), "");
  await writeFile(join(repo, "binary"), Buffer.from([0, 1, 2]));
  const outside = join(root, "unrelated");
  await mkdir(outside);
  await writeFile(join(outside, "other"), "one line");
  await symlink(outside, join(repo, "linked"), "junction");
  const locations = [
    { path: "chunked", startLine: 3 },
    { path: "./chunked", startLine: 4 },
    { path: "wide", startLine: 1, endLine: 2 },
    { path: "wide", startLine: 3 },
    { path: "empty", startLine: 1 },
    { path: "binary", startLine: 5 },
    { path: "linked/other", startLine: 2 },
    { path: "../unrelated/other", startLine: 5 },
    { path: ".git/missing", startLine: 2 },
  ];
  const warnings = await sourceReferenceWarnings(repo, [{ locations }]);
  assert.equal(warnings.length, 3);
  assert.match(warnings[0], /locations\[1\].*3 lines/);
  assert.match(warnings[1], /locations\[3\].*2 lines/);
  assert.match(warnings[2], /locations\[4\].*0 lines/);
  assert.deepEqual(
    await sourceReferenceWarnings(join(root, "removed"), [{ locations }]),
    [],
  );
  const discarded = {
    locations: [{ path: "outside.ts", startLine: 1 }],
    codeEvidence: [evidence],
  };
  assert.deepEqual(
    await sourceReferenceWarnings(repo, [discarded], (path) =>
      path.startsWith("src/"),
    ),
    [],
  );
});

async function startStandard(t: TestContext) {
  const { repo, connect } = await artifactFixture(t);
  const client = await connect();
  const { scanDir, scanId, handoffClaimToken } = await client.call<ScanClaim>(
    "start_codex_security_standard_scan",
    { targetPath: repo },
  );
  const claim = { scanId, handoffClaimToken };
  return { repo, client, scanDir, claim };
}

test("completion reports checkout drift without blaming the original citations", async (t) => {
  const { repo, client, scanDir, claim } = await startStandard(t);
  const row = {
    ...finding("handler", source),
    locations: [{ path: source, startLine: 1 }],
  };
  const receipt = await client.call(record, workerDraft([row], claim));
  assert.equal(receipt.warnings, undefined);
  await unlink(join(repo, source));
  await client.call("complete_codex_security_scan", claim);
  const { scan } = await readJson(scanDir, "scan-manifest.json");
  assert.match(scan.warnings.join(" "), /Directory contents changed/);
  assert.doesNotMatch(scan.warnings.join(" "), /locations\[/);
});

test("a corrected Standard citation leaves no stale warning at completion", async (t) => {
  const { client, scanDir, claim } = await startStandard(t);
  const row = {
    ...finding("handler", source),
    locations: [{ path: source, startLine: 1 }],
    codeEvidence: [evidence],
  };
  const receipt = await client.call<{ warnings: string[] }>(
    record,
    workerDraft([row], { ...claim, complete: false }),
  );
  assert.match(receipt.warnings[0], /missing\.py/);
  const corrected = { ...row, codeEvidence: [{ ...evidence, path: source }] };
  const next = await client.call(record, workerDraft([corrected], claim));
  assert.equal(next.warnings, undefined);
  await client.call("complete_codex_security_scan", claim);
  const { scan } = await readJson(scanDir, "scan-manifest.json");
  assert.deepEqual(scan.warnings ?? [], []);
  assert.deepEqual(
    (await readJson(scanDir, "findings.json")).findings.map(
      (row: typeof corrected) => row.codeEvidence,
    ),
    [corrected.codeEvidence],
  );
});

test("Standard exposes incorrect citations in the draft receipt and the sealed scan", async (t) => {
  const { client, scanDir, claim } = await startStandard(t);
  const draft = workerDraft(
    [{ ...finding("handler", source), codeEvidence: [evidence] }],
    claim,
  );
  const receipt = await client.call<{ warnings: string[] }>(record, draft);
  assert.equal(receipt.warnings?.length, 2);
  assert.match(
    receipt.warnings[0],
    /findings\[0\]\.locations\[0\].*fixture\.py.*2.*1 line/,
  );
  assert.match(
    receipt.warnings[1],
    /findings\[0\]\.codeEvidence\[0\].*missing\.py.*not found/,
  );
  await client.call("complete_codex_security_scan", claim);
  const { scan } = await readJson(scanDir, "scan-manifest.json");
  assert.deepEqual(scan.warnings, receipt.warnings);
  const { runs } = await readJson(scanDir, "exports", "results.sarif");
  const [invocation] = runs[0].invocations;
  assert.equal(invocation.executionSuccessful, true);
  assert.deepEqual(
    invocation.toolExecutionNotifications.map(
      (notification: { message: { text: string } }) =>
        notification.message.text,
    ),
    receipt.warnings,
  );
  const { findings } = await readJson(scanDir, "findings.json");
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].codeEvidence, [evidence]);
});

test("Deep worker checks only in-scope citations and keeps the checkpoint available for correction", async (t) => {
  const { repo, root, connect } = await artifactFixture(t);
  const output = join(root, "output");
  await mkdir(output);
  const selection = join(root, "selection.json");
  await writeFile(
    selection,
    JSON.stringify({ paths: ["src"], excludePaths: ["src/skip"] }),
  );
  const client = await connect({
    CODEX_SECURITY_ARTIFACT_ROOT: output,
    CODEX_SECURITY_REPO_ROOT: repo,
    CODEX_SECURITY_ARTIFACT_LAYOUT: "worker",
    CODEX_SECURITY_SCAN_ID: scanId,
    CODEX_SECURITY_INCLUDE_PATHS_FILE: selection,
  });
  const item = {
    ...finding("handler", source),
    locations: [
      { path: "./" + source, startLine: 1 },
      { path: "outside.ts", startLine: 1 },
      { path: "src/skip/absent.ts", startLine: 1 },
    ],
    codeEvidence: [evidence],
  };
  const receipt = await client.call<{ warnings: string[] }>(
    record,
    workerDraft([item], { complete: false }),
  );
  assert.equal(receipt.warnings?.length, 1);
  assert.match(receipt.warnings[0], /codeEvidence\[0\].*missing\.py/);
  assert.equal((await readJson(output, "result.json")).complete, false);
  const corrected = { ...item, codeEvidence: [{ ...evidence, path: source }] };
  const next = await client.call(
    record,
    workerDraft([corrected], { complete: true }),
  );
  assert.equal(next.warnings, undefined);
  assert.equal(next.findingCount, 1);
  assert.deepEqual(
    (await readJson(output, "result.json")).findings[0].codeEvidence,
    corrected.codeEvidence,
  );
});
