import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { finding } from "./scan-draft-fixture.ts";

const { parseCurrentFindings, preserveFindingDetails } = await importSource(
  "src/artifact-scan-draft.ts",
);

function parsedFinding(auditJson: string) {
  return parseCurrentFindings([
    {
      ...finding("saved-detail", "src/example.ts"),
      extensions: { audit: JSON.parse(auditJson) },
    },
  ])[0];
}

for (const lost of ['{"__proto__":{}}', '{"note":null}']) {
  test(`a missing own JSON member ${lost} preserves the previous finding once`, () => {
    const previous = parsedFinding(lost);
    const expected = structuredClone(previous);
    const current = parsedFinding("{}");
    preserveFindingDetails(current, previous);
    preserveFindingDetails(current, previous);
    assert.deepEqual(current.extensions.audit, {});
    assert.deepEqual(current.provenance.previousFindings, [expected]);
  });
}

test("extending objects and reordering evidence retains all detail without a previous finding", () => {
  const previous = parsedFinding(
    '{"__proto__":{"__proto__":null},"items":[{"kind":"source"},{"kind":"source"},"reviewed"],"metadata":{}}',
  );
  const current = parsedFinding(
    '{"__proto__":{"__proto__":null},"items":["extra","reviewed",{"kind":"source","line":7}],"metadata":{"revision":2}}',
  );
  const expected = structuredClone(current);
  preserveFindingDetails(current, previous);
  assert.deepEqual(current, expected);
});

test("a validation revision keeps the lead evidence without restoring its rating", () => {
  const previous = parsedFinding("{}");
  const rating = { level: "low" };
  const evidence = [{ ruleId: "external", severity: previous.severity }];
  previous.provenance.originalSeverity = rating;
  previous.provenance.corroboratingLeads = evidence;
  const current = parsedFinding("{}");
  current.severity = rating;
  current.validation = {
    ...current.validation,
    counterEvidence: ["An access check limits the impact."],
  };
  preserveFindingDetails(current, previous);
  preserveFindingDetails(current, previous);
  assert.deepEqual(current.severity, rating);
  assert.deepEqual(current.provenance.originalSeverity, rating);
  assert.deepEqual(current.provenance.corroboratingLeads, evidence);
});
