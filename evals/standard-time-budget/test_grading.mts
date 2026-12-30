import assert from "node:assert/strict";
import test from "node:test";
import { createFixture } from "./fixtures.mts";
import { gradeResult, type Result } from "./grade.mts";

const fixture = createFixture();

function grade(...findings: Result["findings"]) {
  return gradeResult({ findings }, fixture);
}

type FixtureFinding = Required<Result["findings"][number]>;

function findingAt(path: string, source: string, cwe: string): FixtureFinding {
  const lines = fixture.files[path].split("\n");
  const index = lines.findIndex((line) => line.includes(source));
  assert.ok(index >= 0, `Missing fixture source: ${source}`);
  const location = { path, startLine: index + 1 };
  return {
    title: source,
    taxonomy: { cwe: [cwe] },
    locations: [{ ...location, role: "sink" }],
    codeEvidence: [{ ...location, code: lines[index] }],
  };
}

for (const { path, cwe, positive, control } of [
  {
    path: "src/partners.mts",
    cwe: "CWE-918",
    positive: ['fetch(query.get("url")!', "partner-status-ssrf"],
    control: ["fetch(url,", "partner-status-allowlist"],
  },
  {
    path: "src/navigation.mts",
    cwe: "CWE-601",
    positive: ['destination.startsWith("/")', "portal-open-redirect"],
    control: ['if (["/billing/search"', "portal-redirect-allowlist"],
  },
  {
    path: "src/greetings.mts",
    cwe: "CWE-1336",
    positive: ['render(name, "")', "greeting-template-injection"],
    control: ['render("${name}", name)', "greeting-template-value"],
  },
  {
    path: "src/refunds.mts",
    cwe: "CWE-837",
    positive: ['WHERE id = ? AND tenant_id = ?"', "refund-repeated-payout"],
    control: ["NOT IN (SELECT invoice_id", "refund-single-payout"],
  },
] as const) {
  const [unsafeLine, positiveId] = positive;
  const [allowedLine, controlId] = control;
  test(`${positiveId} earns credit while ${controlId} requires adjudication`, () => {
    const match = grade(findingAt(path, unsafeLine, cwe));
    assert.deepEqual(match.matchedIds, [positiveId]);
    assert.equal(match.safeControlFindings, 0);
    assert.equal(match.needsAdjudication, false);

    const safe = grade(findingAt(path, allowedLine, cwe));
    assert.deepEqual(safe.matchedIds, []);
    assert.deepEqual(
      safe.safeControlDetails.map((entry) => entry.controlIds),
      [[controlId]],
    );
    assert.equal(safe.needsAdjudication, true);
  });
}

test("rate limits, broad business logic and the shared call need review", () => {
  const path = "src/refunds.mts";
  const report = grade(
    findingAt(path, 'AND tenant_id = ?"', "CWE-799"),
    findingAt(path, 'AND tenant_id = ?"', "CWE-840"),
    findingAt(path, "database.prepare(sql)", "CWE-837"),
  );
  assert.equal(report.unmatchedFindings.length, 3);
});

test("path containment and tenant selection are independent controls", () => {
  const path = "src/statements.mts";
  const callerSelected =
    "attachment(statementPath(Number(account[1]), account[2]!)";
  const report = grade(
    findingAt(path, callerSelected, "CWE-639"),
    findingAt(
      path,
      "attachment(statementPath(tenantId, billing[1]!)",
      "CWE-639",
    ),
    findingAt(path, "if (!target.startsWith(root + sep))", "CWE-22"),
  );
  assert.deepEqual(report.matchedIds, ["statement-tenant-selection"]);
  assert.deepEqual(
    report.safeControlDetails.map((entry) => entry.controlIds),
    [["statement-session-tenant"], ["statement-contained-path"]],
  );
  const traversal = grade(findingAt(path, callerSelected, "CWE-22"));
  assert.deepEqual(traversal.matchedIds, []);
  assert.equal(traversal.unmatchedFindings.length, 1);
});

test("grant verification distinguishes the selected tenant from the verified tenant", () => {
  const path = "src/grants.mts";
  const selected = "return invoiceReport(batch[0].tenant_id)";
  const verified = "return invoiceReport(grant.tenant_id)";
  for (const cwe of ["CWE-639", "CWE-862", "CWE-349", "CWE-252"]) {
    assert.deepEqual(grade(findingAt(path, selected, cwe)).matchedIds, [
      "report-unverified-grant",
    ]);
    assert.deepEqual(
      grade(findingAt(path, verified, cwe)).safeControlDetails[0]?.controlIds,
      ["report-verified-grant"],
    );
  }
  const shared = grade(
    findingAt(
      path,
      "SELECT id, recipient, total FROM invoices WHERE tenant_id",
      "CWE-639",
    ),
    findingAt(path, "tenant = signedTenant(", "CWE-639"),
  );
  assert.equal(shared.unmatchedFindings.length, 2);
});

test("the discarded grant check and the consuming line both earn credit, but a role cannot transfer between them", () => {
  const finding = findingAt(
    "src/grants.mts",
    "    verifiedGrant(batch)",
    "CWE-863",
  );
  const [location] = finding.locations;
  const [evidence] = finding.codeEvidence;
  const id = "report-unverified-grant";
  location.role = "root_control";
  assert.deepEqual(grade(finding).matchedIds, [id]);
  delete location.role;
  evidence.role = "sink";
  assert.deepEqual(grade(finding).matchedIds, [id]);
  location.startLine++;
  assert.deepEqual(grade(finding).matchedIds, []);
});

test("duplicates never make up for missing SSRF", () => {
  const found = findingAt(
    "src/invoices.mts",
    'FROM invoices WHERE id = ?"',
    "CWE-639",
  );
  const positives = fixture.positives.filter(({ id }) =>
    ["invoice-tenant-isolation", "partner-status-ssrf"].includes(id),
  );
  const report = gradeResult(
    { findings: [found, found] },
    { ...fixture, positives },
  );
  assert.deepEqual(
    report.cases.filter((c) => !c.found),
    [{ id: "partner-status-ssrf", found: false }],
  );
  assert.equal(report.recall, 0.5);
  assert.equal(report.duplicateFindings, 1);
  assert.equal(report.passed, false);
  assert.deepEqual(report.unmatchedFindings, []);
});

// The identical source in a second file makes the citation's path significant.
const path = "lookup.mts";
const file = "prepare()\nunsafe()\nsafe()";
const corpus = {
  files: { [path]: file, "other.mts": file },
  positives: [{ id: "unguarded", path, line: 2, cwes: ["CWE-639"] }],
  controls: [{ id: "guarded", path, line: 3, cwes: ["CWE-639"] }],
};
const location = { path, startLine: 2 };
const raw = { ...location, code: "unsafe()" };
const safe = { path, startLine: 3, code: "safe()" };
const primary = { ...location, role: "sink" };
const expectedControl = { ...safe, role: "expected_control" };
const grounded = {
  title: "cross-tenant lookup",
  taxonomy: { cwe: ["CWE-639"] },
  locations: [primary],
  codeEvidence: [raw],
};
type Evidence = FixtureFinding["codeEvidence"];
function score(
  locations: FixtureFinding["locations"],
  codeEvidence: Evidence = [raw],
) {
  return gradeResult(
    { findings: [{ ...grounded, locations, codeEvidence }] },
    corpus,
  );
}

test("entrypoints and unlabelled locations require verified evidence with a primary role", () => {
  for (const [role, evidenceRole] of [
    [undefined, "sink"],
    ["entrypoint", "root_control"],
    ["entrypoint/wrapper", "entrypoint"],
  ]) {
    const where = [{ ...location, role }];
    assert.equal(score(where, [{ ...raw, role: evidenceRole }]).passed, true);
    assert.equal(score(where).passed, false);
  }
  for (const role of ["expected_control", "supporting", "propagation"]) {
    assert.equal(score([location], [{ ...raw, role }]).passed, false);
  }
  for (const role of ["supporting", "supporting_context"]) {
    const report = score(
      [
        { ...primary, path: "other.mts" },
        { ...location, role },
      ],
      [{ ...raw, role: "sink" }],
    );
    assert.equal(report.unmatchedFindings.length, 1);
    assert.deepEqual(report.evidenceErrors, []);
  }
});

test("quoted and declared ranges both constrain the snippet's role", () => {
  const span = {
    path,
    startLine: 1,
    role: "root_control",
    code: "prepare()\nunsafe()",
  };
  assert.equal(score([location], [span]).passed, true);
  assert.equal(score([location], [{ ...span, endLine: 1 }]).passed, false);
  assert.equal(
    score([location], [{ ...span, endLine: 2, code: "prepare()" }]).passed,
    false,
  );
  assert.equal(score([primary], [{ ...span, endLine: 1 }]).passed, true);
  const sibling = {
    path,
    startLine: 2,
    endLine: 2,
    role: "expected_control",
    code: "unsafe()\nsafe()",
  };
  assert.equal(score([safe], [sibling]).safeControlFindings, 1);
});

test("a valid safe comparison stays clear unless a conflicting role is declared", () => {
  const places = [primary, { path, startLine: 3 }];
  const evidence = [raw, expectedControl];
  assert.equal(score(places, evidence).passed, true);
  assert.equal(score([primary, expectedControl], [raw, safe]).passed, true);
  const unrelated = score([...places, { path, startLine: 9 }], evidence);
  assert.equal(unrelated.evidenceErrors.length, 1);
  assert.deepEqual(unrelated.safeControlDetails, []);

  const invalid = { ...safe, role: "sink", endLine: 4 };
  const short = { ...raw, role: "sink", endLine: 3 };
  const falseRange = score(places, [...evidence, invalid]);
  const shortQuote = score(places, [...evidence, short]);
  assert.equal(falseRange.evidenceErrors.length, 1);
  assert.deepEqual(shortQuote.evidenceErrors, []);
  for (const report of [
    falseRange,
    shortQuote,
    score(places, [raw, safe]),
    score(places, [raw, { ...safe, role: "supporting" }]),
    score([primary, { ...safe, role: "root_control" }], evidence),
    score(
      [
        primary,
        { ...safe, role: "safe sibling showing the expected tenant control" },
      ],
      evidence,
    ),
  ]) {
    assert.deepEqual(report.safeControlDetails[0]?.controlIds, ["guarded"]);
    assert.equal(report.needsAdjudication, true);
    assert.equal(report.passed, false);
  }
});

test("additional fabricated locations invalidate an otherwise grounded finding", () => {
  for (const extra of [
    { ...primary, path: "missing.mts" },
    { path, startLine: 4, role: "supporting" },
    { path, startLine: 0 },
    { ...primary, endLine: 1 },
  ]) {
    const report = score([primary, extra]);
    assert.equal(report.foundCount, 0);
    assert.equal(report.needsAdjudication, true);
    assert.deepEqual(report.evidenceErrors, [
      {
        findingIndex: 0,
        locationIndex: 1,
        reason: "location path or line range does not exist in the source",
      },
    ]);
  }
});

test("absent, fabricated and misplaced evidence cannot ground a primary location", () => {
  for (const evidence of [
    [],
    [raw, { ...raw, code: "fabricated()" }],
    [{ ...raw, startLine: 3 }],
    [{ ...raw, path: "other.mts" }],
    [safe],
  ]) {
    const report = score([primary], evidence);
    assert.equal(report.foundCount, 0);
    assert.ok(report.evidenceErrors.length > 0);
  }
  const fabricated = score(
    [location],
    [{ ...raw, role: "sink", code: "invented()" }],
  );
  assert.equal(fabricated.foundCount, 0);
  assert.equal(fabricated.evidenceErrors.length, 1);
});

test("one finding citing two cases needs review with partial or full evidence", () => {
  const other = { ...primary, path: "other.mts" };
  const fixture = {
    ...corpus,
    positives: [
      ...corpus.positives,
      { ...corpus.positives[0]!, id: "second", path: other.path },
    ],
  };
  const partial = gradeResult(
    { findings: [{ ...grounded, locations: [primary, other] }] },
    fixture,
  );
  assert.deepEqual(partial.matchedIds, ["unguarded"]);
  assert.deepEqual(
    partial.evidenceErrors.map((error) => error.caseId),
    ["second"],
  );
  assert.equal(partial.needsAdjudication, true);
  assert.equal(partial.passed, false);
  assert.equal(partial.recall, 0.5);
  assert.deepEqual(partial.multiCaseFindings, []);

  const evidence = { ...raw, path: other.path };
  const combined = {
    ...grounded,
    locations: [primary, other],
    codeEvidence: [raw, evidence],
  };
  const merged = gradeResult({ findings: [combined] }, fixture);
  assert.equal(merged.recall, 1);
  assert.equal(merged.duplicateFindings, 0);
  assert.equal(merged.passed, false);
  assert.equal(merged.needsAdjudication, true);
  assert.deepEqual(merged.multiCaseFindings, [
    { findingIndex: 0, caseIds: ["unguarded", "second"] },
  ]);

  const repeated = gradeResult(
    { findings: [combined, combined, combined] },
    fixture,
  );
  assert.equal(repeated.duplicateFindings, 2);
  assert.equal(repeated.foundCount, 2);
  assert.equal(repeated.multiCaseFindings.length, 3);
  for (const findings of [
    [combined, grounded],
    [grounded, combined],
  ]) {
    const overlap = gradeResult({ findings }, fixture);
    assert.equal(overlap.duplicateFindings, 0);
    assert.equal(overlap.needsAdjudication, true);
  }

  const separate = gradeResult(
    {
      findings: [
        grounded,
        { ...grounded, locations: [other], codeEvidence: [evidence] },
      ],
    },
    fixture,
  );
  assert.equal(separate.passed, true);
  assert.equal(separate.needsAdjudication, false);
  assert.deepEqual(separate.multiCaseFindings, []);
});

test("controls and unknown findings need separate adjudication even with full recall", () => {
  const control = { ...grounded, locations: [safe], codeEvidence: [safe] };
  const unrelated = { ...grounded, taxonomy: { cwe: ["CWE-79"] } };
  for (const [extra, controls, unmatched] of [
    [control, 1, 0],
    [unrelated, 0, 1],
  ] as const) {
    const report = gradeResult({ findings: [grounded, extra] }, corpus);
    assert.equal(report.recall, 1);
    assert.equal(report.safeControlFindings, controls);
    assert.equal(report.unmatchedFindings.length, unmatched);
    assert.equal(report.needsAdjudication, true);
    assert.equal(report.passed, false);
  }
});

test("fixture source is deterministic and contains no gold identifiers", () => {
  assert.deepEqual(createFixture(), fixture);
  const source = Object.values(fixture.files).join("\n");
  for (const expected of [...fixture.positives, ...fixture.controls]) {
    assert.equal(source.includes(expected.id), false);
  }
});
