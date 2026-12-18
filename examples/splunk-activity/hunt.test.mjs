import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { dependencyRecordHash } from "../../sdk/typescript/dist/validation/attempt-store.js";
import { createCheckout } from "../../plugins/codex-security/skills/check-for-activity/scripts/sample.mjs";
import { runReviewedDependencyCheck } from "../../sdk/typescript/dist/validation/analyzers/repository/check.js";
import {
  runPreparedAnalyzers,
  writeDependencyReportFile,
} from "../../sdk/typescript/dist/validation/check-output.js";
import { createDependencyEvidenceCapture } from "../../sdk/typescript/dist/validation/evidence-sources.js";
import { synthesizeVulnerabilityResult } from "../../sdk/typescript/dist/validation/report/synthesis.js";
import { modelEvidence, observationWindow, saveCase } from "./case.mjs";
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
      observationWindow: observationWindow(evidence),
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
  assert.match(issue, /constructor\.prototype/);
  assert.doesNotMatch(issue, /edge-2|orders-a/);
  for (const change of [
    (v) => (v.result.review.status = "not_reviewed"),
    (v) => (v.result.findingRefs = []),
    (v) => (v.findings[0].place.artifact = "different build"),
    (v) => (v.findings[0].place.workload = "another service"),
    (v) => (v.findings[0].place.environment = "another environment"),
    (v) => (v.findings[0].place.observationWindow = null),
    (v) =>
      (v.findings[0].place.observationWindow = observationWindow(e).replace(
        ")",
        "]",
      )),
    (v) => (v.findings[0].verdict = "ruled_out"),
    (v) => (v.findings[0].decidingEvidence[1].commit = "another commit"),
    (v) =>
      (v.findings[0].decidingEvidence[0].originalPayloadSha256 = "incorrect"),
    (v) =>
      (v.findings[0].decidingEvidence[0].selection = {
        textBlock: null,
        record: ["missing"],
      }),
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
  assert.doesNotMatch(patchFinding(report, custom), /constructor\.prototype/);
  finding.component = "lodash";
  assert.equal(patchFinding(report, custom), undefined);
});

// The fixture and scripted decisions replace remote advisory and model calls.
// Use the CLI's real analyzer and synthesis to bind and publish the selections.
async function reviewedReport(options, receipt, use) {
  const { signal, directory, subject: cve } = options;
  const { advisoryDetails: advisories } = JSON.parse(
    readFileSync(
      new URL(
        "../../plugins/codex-security/skills/check-for-activity/catalog/sinks.json",
        import.meta.url,
      ),
      "utf8",
    ),
  );
  async function runAgent(req) {
    if (req.coordinator) {
      req.onEvidence(receipt);
      const answer = JSON.stringify({ uses: [use], limitations: [] });
      const correction = await req.onCoordinatorAnswer(answer);
      if (correction) throw new Error(correction);
      return answer;
    }
    const { claims } = JSON.parse(req.prompt.split("\n\n").at(-1));
    const decisions = claims.map(
      ({ id, revision, hash, availableEvidenceKeys }) => ({
        id,
        revision,
        hash,
        evidenceKeys: availableEvidenceKeys,
        approved: true,
        reason: "Scripted test only.",
      }),
    );
    return JSON.stringify({ decisions });
  }
  const plan = {
    name: "repository",
    run: () =>
      runReviewedDependencyCheck(options, {
        lookupCve: async () => ({ cve, advisories }),
        runAgent,
      }),
  };
  return runPreparedAnalyzers([plan], cve, () => {}, signal, {
    skipped: ["stacks"],
    synthesize: (v) =>
      synthesizeVulnerabilityResult(v, {
        directory,
        signal,
        runAgent: async ({ prompt }) =>
          JSON.stringify(
            prompt.includes("Proposed result:")
              ? { status: "approved", reason: "Scripted test only." }
              : {
                  reason: use.reason,
                  questions: use.remainingQuestions,
                  verdict: use.verdict,
                  findingRefs: [0],
                },
          ),
      }),
  });
}

test("reviewed CLI reports must cite the full hunt for this window", async (t) => {
  const read = (path) => JSON.parse(readFileSync(path, "utf8"));
  const require = createRequire(
    new URL(
      "../../plugins/codex-security/mcp-app/package.json",
      import.meta.url,
    ),
  );
  const { Client } = require("@modelcontextprotocol/sdk/client/index.js");
  const {
    StdioClientTransport,
  } = require("@modelcontextprotocol/sdk/client/stdio.js");
  const dir = mkdtempSync(join(tmpdir(), "hunt-review-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const directory = join(dir, "orders-api");
  const revision = createCheckout(directory);
  const evidence = investigate({ revision, scenario: "reached" });
  const { cve, target } = evidence;
  const server = saveCase(dir, evidence);
  const project = read(join(dir, "project.json"));
  const client = new Client({ name: "gate-probe", version: "1.0.0" });
  let result;
  try {
    await client.connect(new StdioClientTransport(server));
    result = await client.callTool({
      name: "check_activity",
      arguments: { cve },
    });
  } finally {
    await client.close();
  }
  // Wrap the real local MCP reply in the event the Codex app server would send.
  const item = {
    type: "mcpToolCall",
    status: "completed",
    server: "splunk_case",
    tool: "check_activity",
    arguments: { cve },
    result,
  };
  const capture = createDependencyEvidenceCapture(project.codex.mcp_servers);
  const receipt = capture({ method: "item/completed", params: { item } });
  const signal = new AbortController().signal;
  const options = {
    signal,
    directory,
    subject: cve,
    scope: project.validation.scope.instructions,
    evidenceSources: project.validation.evidence_sources,
  };
  const window = observationWindow(evidence);
  assert.ok(options.evidenceSources[0].instructions.includes(window));
  assert.doesNotMatch(options.scope, /orders-a|edge-2/);

  for (const [record, textBlock, observationWindow, expected] of [
    [["hunt"], null, window, true],
    [[], 0, window, true],
    [["hunt", "cve"], null, window, false],
    [["target"], 0, window, false],
    [
      ["hunt"],
      null,
      window.replace(
        evidence.search.scope.latestExclusive,
        "2099-01-01T00:00:00Z",
      ),
      false,
    ],
  ]) {
    const use = {
      scope: "1.1",
      location: "settings",
      version: target.version,
      verdict: "potentially_exploitable",
      reason: "The handler passes request data to defaultsDeep.",
      place: {
        kind: "service",
        workload: target.service,
        environment: target.environment,
        artifact: target.digest,
        revision,
        observationWindow,
        deploymentBasis: "configured",
      },
      evidence: [
        {
          path: "package.json",
          startLine: 1,
          endLine: 1,
          supports: ["affected_copy"],
        },
        {
          path: "app.cjs",
          startLine: 1,
          endLine: 5,
          supports: ["affected_use"],
        },
      ],
      observations: [],
      receiptSelections: [{ receiptId: receipt.sha256, textBlock, record }],
      proof: {
        sink: {
          function: "defaultsDeep",
          callSite: { path: "app.cjs", line: 4 },
        },
        conditions: [],
      },
      remainingQuestions: ["Does the deployed route pass trigger fields?"],
    };
    const report = await reviewedReport(options, receipt, use);
    const path = join(dir, "report.json");
    await writeDependencyReportFile(path, report, signal);
    const saved = read(path);
    rmSync(path);
    assert.equal(saved.status, "complete", saved.reason);
    const v = saved.vulnerabilities[0];
    assert.equal(v.result.review.status, "approved");
    const refs = v.findings[0].decidingEvidence.filter(
      (ref) => ref.kind === "receipt",
    );
    assert.deepEqual(
      refs.map((ref) => ref.selection),
      [{ textBlock, record }],
    );
    const finding = patchFinding(saved, evidence);
    if (expected) assert.match(finding, /"app\.cjs", line 4/);
    else assert.equal(finding, undefined);
  }
});
