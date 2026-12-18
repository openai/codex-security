import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attachSession } from "../../plugins/codex-security/skills/check-for-activity/scripts/check.mjs";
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
    'href="proposal.diff"',
  ]) {
    assert.ok(page.includes(text), text);
  }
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
