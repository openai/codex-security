import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  createCheckout,
  git,
  manifest,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/sample.mjs";
import {
  attachSession,
  observationWindow,
  sha256,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";
import { investigate } from "./evidence.mjs";
import { render } from "../../plugins/codex-security/skills/check-for-activity/scripts/render.mjs";

const caseData = (scenario) => ({
  evidence: investigate({ revision: "a".repeat(40), scenario }),
  action: "Investigate impact",
  verdict: "Potentially exploitable",
  review: "Pending",
  patch: "Preview ready for review",
  report: true,
});

test("the brief distinguishes handler entry from outcome and links available case files", () => {
  const page = render(caseData("reached"));
  for (const text of [
    "Simulated evidence",
    "Reached target",
    "Exploit outcome unknown",
    "Blocked at edge",
    "Other build",
    "app-2",
    "Investigate impact",
    'href="evidence.json"',
    'href="report.json"',
  ]) {
    assert.ok(page.includes(text), text);
  }
  assert.doesNotMatch(page, /proposal\.diff/);
});

test("a gap stays visible and imported fields cannot inject markup or links", () => {
  const data = caseData("gap");
  data.evidence.synthetic = false;
  const unsafe = '<script>"a&b"</script>';
  data.evidence.matches[0].request = unsafe;
  data.evidence.search.warnings = [unsafe];
  const page = render({
    ...data,
    review: unsafe,
    report: false,
    patch: "Skipped",
  });
  assert.equal(
    page.split("&lt;script&gt;&quot;a&amp;b&quot;&lt;/script&gt;").length - 1,
    3,
  );
  assert.doesNotMatch(page, /<script|report\.json|proposal\.diff/);
  assert.match(page, /User-supplied evidence/);
  assert.match(page, /Target activity is unresolved/);
  assert.match(page, /Missing coverage for handler/);
});

test("a denied read has no clean-search headline", () => {
  const page = render(caseData("denied"));
  assert.match(page, /Activity was not checked/);
  assert.match(page, /Insufficient evidence/);
  assert.doesNotMatch(page, /No matches|No flagged requests/);
});

test("hosted handoff displays only a session for this exact snapshot", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "activity-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { evidence: e } = caseData("reached");
  const receipt = {
    server: "splunk_case",
    selection: { record: ["hunt"] },
    result: e,
  };
  const report = {
    subject: { id: e.cve },
    target: { sha: e.target.revision },
    status: "complete",
    vulnerabilities: [
      {
        id: e.cve,
        result: {
          review: { status: "not_reviewed" },
          verdict: "potentially_exploitable",
        },
        analyses: [{ evidence: { receipts: { example: receipt } } }],
      },
    ],
  };
  const save = (file, data) =>
    writeFileSync(join(dir, file), JSON.stringify(data));
  save("report.json", report);
  save("evidence.json", caseData("quiet").evidence);
  assert.throws(() => attachSession(dir), /exact hunt/);
  save("evidence.json", e);
  writeFileSync(join(dir, "handoff.txt"), "Agent reviewed separately <script>");
  attachSession(dir);
  const page = readFileSync(join(dir, "index.html"), "utf8");
  assert.match(page, /not_reviewed/);
  assert.match(page, /reviewed separately &lt;script&gt;/);
  assert.match(page, /href="report.json"/);
  assert.doesNotMatch(page, /proposal.diff/);
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "report.json"))), report);
});

test("a successful search with hidden handlers shows the discrepancy", () => {
  const data = caseData("filtered");
  assert.equal(data.evidence.search.status, "completed");
  assert.deepEqual(data.evidence.search.missing, ["handler"]);
  const page = render(data);
  assert.match(page, /Partial/);
  assert.match(page, /Handler 0 \/ 2/);
  assert.match(page, /Blocked at edge/);
  assert.doesNotMatch(page, /No matches|Reached target|Complete for scope/);
});

function previewCase(t) {
  const dir = mkdtempSync(join(tmpdir(), "activity-preview-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const repo = join(dir, "orders-api");
  const revision = createCheckout(repo);
  const e = investigate({ revision, scenario: "reached" });
  const target = e.target;
  const source = {
    kind: "source",
    commit: revision,
    path: "app.cjs",
    startLine: 3,
    endLine: 4,
  };
  const selected = {
    receiptId: sha256("receipt"),
    originalPayloadSha256: sha256("original"),
    selection: { textBlock: null, record: ["hunt"] },
  };
  const receipt = {
    ...selected,
    server: "splunk_case",
    tool: "check_activity",
    result: e,
  };
  const f = {
    verdict: "potentially_exploitable",
    component: target.package,
    version: target.version,
    place: {
      artifact: target.digest,
      workload: target.service,
      environment: target.environment,
      revision,
      observationWindow: observationWindow(e),
    },
    proof: {
      sink: {
        function: "defaultsDeep",
        callSite: { path: "app.cjs", line: 4, commit: revision },
      },
    },
    decidingEvidence: [source, { kind: "receipt", ...selected }],
  };
  const report = {
    status: "complete",
    subject: { id: e.cve },
    target: { sha: revision },
    vulnerabilities: [
      {
        id: e.cve,
        status: "complete",
        findings: [f],
        result: {
          review: { status: "not_reviewed" },
          verdict: f.verdict,
          findingRefs: [0],
        },
        analyses: [{ evidence: { receipts: { example: receipt } } }],
      },
    ],
  };
  const diff = `diff --git a/package.json b/package.json
--- a/package.json
+++ b/package.json
@@ -1 +1 @@
-${manifest("4.17.11")}
+${manifest("4.18.1")}
`;
  const write = (name, data) => {
    const bytes = typeof data === "string" ? data : JSON.stringify(data);
    writeFileSync(join(dir, name), bytes);
    return sha256(bytes);
  };
  const record = {
    revision,
    finding: 0,
    evidenceSha256: write("evidence.json", e),
    reportSha256: write("report.json", report),
    diffSha256: write("proposal.diff", diff),
    investigator: "analyst",
    author: "patcher",
    review: {
      by: "reviewer",
      status: "approved",
      evidence: "Checked the call and target.",
    },
    verification: {
      by: "reviewer",
      status: "fixed",
      evidence: "Regression passed. <script>",
    },
  };
  write("preview.json", record);
  return {
    dir,
    repo,
    report,
    record,
    write,
    diff,
    page: () => readFileSync(join(dir, "index.html"), "utf8"),
    attach: () => attachSession(dir, repo),
  };
}

test("a byte-bound local attestation and operator-selected checkout link the exact preview", (t) => {
  const { dir, repo, record, page } = previewCase(t);
  const script = fileURLToPath(
    new URL(
      "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs",
      import.meta.url,
    ),
  );
  execFileSync(process.execPath, [
    script,
    "attach-session",
    dir,
    "--repo",
    repo,
  ]);
  assert.match(page(), /href="proposal.diff"/);
  assert.ok(page().includes(record.diffSha256));
  assert.match(page(), /unauthenticated/);
  assert.match(page(), /Regression passed\. &lt;script&gt;/);
  assert.match(page(), /not_reviewed/);
  assert.equal(git(repo, "status", "--porcelain"), "");
  attachSession(dir);
  assert.match(page(), /href="report.json"/);
  assert.doesNotMatch(page(), /proposal.diff/);
});

test("notes and a patch alone cannot authorize a preview", (t) => {
  const { dir, record, write, attach, page } = previewCase(t);
  write("handoff.txt", "Approved and verified.");
  rmSync(join(dir, "preview.json"));
  assert.throws(attach, /preview.json/);
  for (const change of [
    (r) => delete r.review,
    (r) => delete r.verification,
    (r) => (r.review.by = r.investigator),
    (r) => (r.review.by = r.author),
    (r) => (r.verification.by = r.author.toUpperCase()),
    (r) => (r.verification.status = "inconclusive"),
    (r) => (r.review.evidence = " "),
    (r) => (r.verification.evidence = ""),
  ]) {
    const r = structuredClone(record);
    change(r);
    write("preview.json", r);
    assert.throws(attach, /separate finding review and fix verification/);
    assert.match(page(), /href="report.json"/);
    assert.doesNotMatch(page(), /proposal.diff/);
  }
});

test("an applicable diff, intact bytes and a clean pinned tree are required at each attachment", (t) => {
  const { dir, repo, record, write, diff, page, attach } = previewCase(t);
  for (const name of ["proposal.diff", "report.json", "evidence.json"]) {
    attach();
    const saved = readFileSync(join(dir, name), "utf8");
    write(name, saved + "\n");
    assert.throws(attach, /does not match/);
    assert.doesNotMatch(page(), /proposal.diff/);
    write(name, saved);
  }
  attach();
  write("orders-api/local", "change");
  assert.throws(attach, /clean checkout/);
  assert.doesNotMatch(page(), /proposal.diff/);
  rmSync(join(repo, "local"));
  attach();
  record.diffSha256 = write(
    "proposal.diff",
    diff.replace("4.17.11", "4.17.10"),
  );
  write("preview.json", record);
  assert.throws(attach, /apply/);
  assert.doesNotMatch(page(), /proposal.diff/);
  assert.equal(git(repo, "status", "--porcelain"), "");
});

test("the chosen finding itself must cite the exact build, call and hunt", (t) => {
  const { report, record, write, page, attach } = previewCase(t);
  for (const change of [
    (v) => (v.result.findingRefs = []),
    (v) => (v.findings[0].version = "4.18.1"),
    (v) => (v.findings[0].place.artifact = "different image"),
    (v) => (v.findings[0].place.observationWindow = "yesterday"),
    (v) => (v.findings[0].proof.sink.callSite.line = 1),
    (v) => (v.findings[0].verdict = "ruled_out"),
    (v) => (v.findings[0].decidingEvidence[0].commit = "b".repeat(40)),
    (v) => (v.findings[0].decidingEvidence[1].receiptId = sha256("other")),
    (v) => (v.analyses[0].evidence.receipts.example.tool = "preview_hunt"),
    (v) =>
      (v.findings[0].decidingEvidence[1].selection = {
        record: ["hunt", "target"],
      }),
  ]) {
    const r = structuredClone(report);
    change(r.vulnerabilities[0]);
    record.reportSha256 = write("report.json", r);
    write("preview.json", record);
    assert.throws(attach, /actionable finding/);
    assert.doesNotMatch(page(), /proposal.diff/);
  }
});

test("invalidating the session also revokes previous links", (t) => {
  const { dir, write, page, attach } = previewCase(t);
  attach();
  write("report.json", "{");
  assert.throws(attach, /Invalid JSON/);
  assert.doesNotMatch(page(), /proposal.diff|href="report.json"/);
  rmSync(join(dir, "evidence.json"));
  assert.throws(attach, /evidence.json/);
  assert.doesNotMatch(page(), /proposal.diff|href="report.json"/);
});

test("attaching to the wrong directory preserves an unrelated page", (t) => {
  const { write, page, attach } = previewCase(t);
  write("index.html", "My own index");
  assert.throws(attach, /Unrecognized index.html/);
  assert.equal(page(), "My own index");
});

test("Git discovery errors cannot authorize writing a case", (t) => {
  const { dir, write, attach } = previewCase(t);
  write(".git", "invalid gitfile");
  assert.throws(attach, /outside a worktree/);
  assert.throws(() => readFileSync(join(dir, "index.html")), /ENOENT/);
});

test("Git status can hide modified caller source", (t) => {
  for (const flag of ["--assume-unchanged", "--skip-worktree"]) {
    const { repo, attach, page } = previewCase(t);
    attach();
    git(repo, "update-index", flag, "app.cjs");
    writeFileSync(join(repo, "app.cjs"), "module.exports = {};");
    assert.equal(git(repo, "status", "--porcelain"), "");
    assert.throws(attach, /full checkout/);
    assert.doesNotMatch(page(), /proposal.diff/);
  }
});
