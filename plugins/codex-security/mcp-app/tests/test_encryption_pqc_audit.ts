import { Ajv2020 } from "ajv/dist/2020.js";
import assert from "node:assert/strict";
import { cp, readFile } from "node:fs/promises";
import path from "node:path";
import { test, type TestContext } from "node:test";
import {
  artifactFixture,
  pluginRoot,
  type ScanClaim,
} from "./artifact-server-fixture.ts";

const cases = new URL(
  "../../../../evals/encryption-pqc-audit/",
  import.meta.url,
);
const json = async (file: string | URL) =>
  JSON.parse(await readFile(file, "utf8"));

async function audit(
  t: TestContext,
  fixture: string,
  scope: string,
  draft: object,
) {
  const { repo, connect } = await artifactFixture(t);
  await cp(new URL(fixture, cases), repo, { recursive: true });
  const tools = await connect();
  const { scanId, scanDir, handoffClaimToken } = await tools.call<ScanClaim>(
    "start_codex_security_standard_scan",
    { targetPath: repo, scope },
  );
  const claim = { scanId, handoffClaimToken };
  await tools.call("record_codex_security_scan_draft", {
    ...draft,
    ...claim,
    complete: true,
  });
  await tools.call("complete_codex_security_scan", claim);
  const { findingsPage } = await tools.call<{
    findingsPage: {
      total: number;
      findings: { findingId: string; occurrenceId: string }[];
    };
  }>("list_codex_security_findings", { scanId });
  const { export: receipt } = await tools.call<{
    export: { path: string; deferredCount: number };
  }>("export_codex_security_findings", { scanId, format: "json" });
  const doc = await json(path.join(scanDir, "findings.json"));
  assert.equal(doc.documentType, "codex-security.findings");
  assert.equal(doc.scanId, scanId);
  assert.deepEqual(await json(receipt.path), doc);
  assert.equal(findingsPage.total, doc.findings.length);
  return { tools, repo, scanDir, doc, findingsPage, receipt };
}

test("the records vulnerability has one identity in Findings, exports and the PQC report", async (t) => {
  const draft = await json(
    new URL("host-integration/contract-examples/scan-draft.json", cases),
  );
  const { repo, doc, findingsPage, receipt } = await audit(
    t,
    "host-integration/fixtures/repository/",
    "examples/records",
    draft,
  );
  assert.equal(findingsPage.total, 1);
  assert.equal(receipt.deferredCount, 1);
  const [finding] = doc.findings;
  assert.equal(finding.severity.level, "high");
  assert.deepEqual(finding.taxonomy.cwe, ["CWE-295"]);
  const [snippet] = finding.codeEvidence;
  const source = await readFile(path.join(repo, snippet.path), "utf8");
  assert.equal(source.split(/\r?\n/)[snippet.startLine - 1], snippet.code);
  const { findingId, occurrenceId } = findingsPage.findings[0];
  assert.equal(findingId, finding.findingId);
  assert.equal(occurrenceId, finding.occurrenceId);
  const schema = await json(
    path.join(
      pluginRoot,
      "skills/encryption-pqc-audit/assets/report.schema.json",
    ),
  );
  const accepts = new Ajv2020().compile(schema.$defs.native_finding);
  assert.ok(accepts({ scanId: doc.scanId, findingId, occurrenceId }));
});

test("a migration plan can be saved separately after a zero-finding audit", async (t) => {
  const { repo, tools, scanDir, doc, findingsPage } = await audit(
    t,
    "fixtures/risk-context-b/",
    ".",
    {
      scope: { summary: "RSA-OAEP envelope review", runtimeStatus: "not run" },
      findings: [],
      reviewState: {
        surfaces: [{ label: "Key wrapping", disposition: "no_issue_found" }],
        explicitExclusions: [],
        deferred: [],
      },
    },
  );
  assert.equal(findingsPage.total, 0);
  const content =
    "<p>Plan migration of RSA-OAEP for records that need privacy through 2046.</p>";
  const saved = await tools.call<{ path: string; directory: string }>(
    "save_codex_security_artifact",
    {
      targetPath: repo,
      storage: "persistent",
      path: `artifacts/encryption-pqc-audit/${doc.scanId}/report.html`,
      content,
    },
  );
  assert.notEqual(saved.directory, scanDir);
  assert.equal(await readFile(saved.path, "utf8"), content);
  assert.deepEqual(await json(path.join(scanDir, "findings.json")), doc);
});
