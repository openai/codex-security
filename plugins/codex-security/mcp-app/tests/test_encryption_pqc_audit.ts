import { Ajv2020 } from "ajv/dist/2020.js";
import assert from "node:assert/strict";
import { cp, readFile } from "node:fs/promises";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { artifactFixture, type ScanClaim } from "./artifact-server-fixture.ts";
import { installedPlugin as pluginRoot } from "./support/commands.ts";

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

test("PQC report requires domain coverage, evidence for ratings and traceable guidance", async () => {
  const schema = await json(
    path.join(
      pluginRoot,
      "skills/encryption-pqc-audit/assets/report.schema.json",
    ),
  );
  const ajv = new Ajv2020({
    strict: false,
    formats: {
      "date-time": (value: string) => Number.isFinite(Date.parse(value)),
    },
  });
  assert.ok(ajv.validateSchema(schema));
  const field = (name: string) =>
    ajv.compile({ $defs: schema.$defs, ...schema.properties[name] });

  const coverage = field("key_management");
  const rows = schema.$defs.key_coverage.properties.domain.enum
    .map((domain: string) => ({
      domain,
      evidence_refs: [],
      status: "unknown",
      scope: "app",
      statement: "",
      limit: "",
      next_check: "",
    }))
    .reverse();
  assert.equal(coverage(rows), true);
  rows[0] = { ...rows[1], statement: "Another observation" };
  assert.ok(!coverage(rows));

  const observations = field("observations");
  const ref = {
    source_id: "edge",
    locator: "edge.conf:3",
    sha256: null,
    evidence_role: "configured",
  };
  const control = {
    id: "one",
    category: "configuration",
    status: "observed",
    title: "No peer check",
    assertion: "Verification disabled",
    limit: "Saved config",
    evidence_refs: [ref],
    risk: { status: "not-assessed", basis: "No likelihood assessment" },
    recommended_action: "Verify peers",
    owner: null,
    next_check: "Confirm deployment",
  };
  const valid = (change: object) => observations([{ ...control, ...change }]);
  const native_finding = {
    scanId: "example",
    findingId: "csf_" + "a".repeat(24),
    occurrenceId: "occ_" + "b".repeat(24),
  };
  assert.ok(valid({}));
  assert.ok(valid({ native_finding }));
  assert.ok(!valid({ native_finding, status: "review-candidate" }));
  assert.ok(
    !valid({ native_finding: { ...native_finding, severity: "high" } }),
  );
  for (const category of ["pqc-migration", "policy", "coverage-gap"]) {
    assert.ok(valid({ category }));
    assert.ok(!valid({ category, native_finding }));
  }

  const factor = {
    level: "High",
    rationale: "Test scenario",
    evidence_refs: [ref],
  };
  const risk = {
    status: "rated",
    basis: "Known path",
    nist_result: "High",
    scenario: { asset: "edge" },
    confidence: { level: "high" },
    impact: factor,
    likelihood: { initiation: factor, adverse_impact: factor, overall: "High" },
    what_would_change_rating: "An override",
  };
  assert.ok(valid({ risk }));
  for (const status of [
    "unknown",
    "review-candidate",
    "conflicting-evidence",
    "human-review-required",
  ])
    assert.ok(!valid({ risk, status }));
  assert.ok(!valid({ risk, category: "coverage-gap" }));
  for (const evidence_refs of [
    [],
    [{ ...ref, locator: " " }],
    [{ ...ref, source_id: " " }],
  ])
    assert.ok(!valid({ risk, evidence_refs }));
  for (const change of [
    { severity: "High" },
    { scenario: {} },
    { confidence: null },
    { confidence: {} },
    { basis: " " },
    { what_would_change_rating: "" },
    { impact: { ...factor, rationale: " " } },
  ])
    assert.ok(!valid({ risk: { ...risk, ...change } }));
  const unrated = { status: "inconclusive", basis: "No deployment evidence" };
  assert.ok(valid({ risk: unrated, status: "unknown", evidence_refs: [] }));
  for (const key of ["nist_result", "severity"])
    assert.ok(!valid({ risk: { ...unrated, [key]: "High" } }));

  const guidance = field("guidance");
  const record = {
    catalog_id: "FIPS 203",
    url: "https://csrc.nist.gov/pubs/fips/203/final",
    revision: "2024",
    published_at: "2024-08-13",
    retrieved_at: null,
    publication_status: "final",
    authority_type: "standard",
    scope: "ML-KEM",
    applicability: "Key establishment",
    currency_status: "Offline, confirm errata",
  };
  assert.ok(guidance([record]));
  for (const key of ["catalog_id", "url", "currency_status", "retrieved_at"])
    assert.ok(!guidance([{ ...record, [key]: " " }]));
});
