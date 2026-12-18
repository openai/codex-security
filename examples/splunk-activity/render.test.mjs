import assert from "node:assert/strict";
import { test } from "node:test";
import { investigate } from "./evidence.mjs";
import { render } from "./render.mjs";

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
