import { modelEvidence } from "./case.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";
import { dependencyRecordHash } from "../../sdk/typescript/dist/validation/attempt-store.js";
import { fixtureInputs, investigate, plan } from "./evidence.mjs";
import { combine, patchFinding } from "./hunt.mjs";

const options = { revision: "a".repeat(40), scenario: "reached" };
const e = investigate(options);

test("an export for a different scope cannot assert coverage", () => {
  const { inventory, response } = fixtureInputs(options);
  const file = { ...response, detector: plan.detector, scope: inventory.scope };
  assert.equal(combine(inventory, file).activity, "reached");
  assert.throws(() =>
    combine(inventory, {
      ...file,
      scope: { ...file.scope, environment: "other" },
    }),
  );
  assert.throws(() => combine(inventory, { ...file, detector: "other" }));
});

// Minimal approved report shape. A test double is never written as a review.
function approved(evidence = e) {
  const t = evidence.target;
  const r = {
    server: "splunk_case",
    tool: "check_activity",
    arguments: { cve: evidence.cve },
    result: { structuredContent: { hunt: evidence } },
  };
  const id = dependencyRecordHash(r);
  const f = {
    component: t.package,
    version: t.version,
    analyzer: "repository",
    verdict: "potentially_exploitable",
    place: {
      workload: t.service,
      artifact: t.digest,
      environment: t.environment,
      revision: t.revision,
    },
    proof: {
      sink: {
        function: "defaultsDeep",
        callSite: { path: "app.cjs", line: 4 },
      },
    },
    decidingEvidence: [
      {
        kind: "receipt",
        receiptId: id,
        originalPayloadSha256: dependencyRecordHash(r.result),
      },
      {
        kind: "source",
        commit: t.revision,
        path: "app.cjs",
        startLine: 3,
        endLine: 4,
      },
    ],
  };
  return {
    status: "complete",
    subject: { id: evidence.cve },
    target: { sha: t.revision },
    vulnerabilities: [
      {
        id: evidence.cve,
        status: "complete",
        findings: [f],
        result: {
          findingRefs: [0],
          review: { status: "approved" },
          verdict: f.verdict,
        },
        analyses: [
          {
            analyzer: "repository",
            evidence: { receipts: { [id]: { ...r, sha256: id } } },
          },
        ],
      },
    ],
  };
}

test("patch input requires approved citations for the call and exact case", () => {
  const issue = patchFinding(approved(), e);
  assert.match(issue, /app.cjs/);
  assert.doesNotMatch(issue, /edge-2|orders-a/);
  for (const change of [
    (v) => (v.result.review.status = "not_reviewed"),
    (v) => (v.result.findingRefs = []),
    (v) => (v.findings[0].place.artifact = "different build"),
    (v) => (v.findings[0].verdict = "ruled_out"),
    (v) => (v.findings[0].decidingEvidence[1].commit = "another commit"),
    (v) =>
      (v.findings[0].decidingEvidence[0].originalPayloadSha256 = "incorrect"),
    (v) => (v.analyses[0].evidence.receipts = {}),
  ]) {
    const report = approved();
    change(report.vulnerabilities[0]);
    assert.equal(patchFinding(report, e), undefined);
  }
  assert.equal(
    patchFinding(approved(), investigate({ ...options, scenario: "quiet" })),
    undefined,
  );
});

test("a compact snapshot preserves counts and each outcome", () => {
  const full = {
    ...e,
    matches: [...Array(14).fill(e.matches[0]), e.matches[1]],
  };
  const snapshot = modelEvidence(full);
  assert.equal(snapshot.sample.omitted, 11);
  assert.deepEqual(snapshot.counts, full.counts);
  assert.ok(snapshot.matches.some((m) => m.status === "reached"));
});

test("other mapped CVEs require a reviewed finding for their package", () => {
  const custom = {
    ...e,
    cve: "CVE-2099-1234",
    target: { ...e.target, package: "test-lib", affectedVersion: null },
  };
  const report = approved(custom);
  const finding = report.vulnerabilities[0].findings[0];
  finding.proof.sink.function = "parse";
  assert.match(patchFinding(report, custom), /CVE-2099-1234 in test-lib/);
  finding.component = "lodash";
  assert.equal(patchFinding(report, custom), undefined);
});
