import assert from "node:assert/strict";
import test from "node:test";
import { createFixture } from "./fixtures.mts";
import { gradeResult, type Result } from "./grade.mts";

const fixture = createFixture();

function grade(...findings: Result["findings"]) {
  return gradeResult({ findings }, fixture);
}

type FixtureFinding = Required<Result["findings"][number]>;

function cite(module: string, source: string, cwe: number): FixtureFinding {
  const path = `src/${module}.py`;
  const file = fixture.files[path];
  const index = file.indexOf(source);
  assert.ok(index >= 0, `Missing fixture source: ${source}`);
  assert.equal(
    file.lastIndexOf(source),
    index,
    `Ambiguous fixture source: ${source}`,
  );
  // For a multiline excerpt, cite the sink on the final line.
  const startLine = file.slice(0, index + source.length).split("\n").length;
  const location = { path, startLine };
  return {
    title: source,
    taxonomy: { cwe: [`CWE-${cwe}`] },
    locations: [{ ...location, role: "sink" }],
    codeEvidence: [{ ...location, code: file.split("\n")[startLine - 1] }],
  };
}

const exposures = {
  "invoice-tenant-isolation": cite(
    "invoices",
    'FROM invoices WHERE id = ?"',
    639,
  ),
  "catalog-sql-injection": cite("search", "AND name LIKE '%{term}%'", 89),
  "export-path-traversal": cite(
    "downloads",
    "send_file(EXPORT_ROOT / name",
    22,
  ),
  "preview-reflected-html": cite(
    "preview",
    'title = request.args.get("title", "")\n    return Response',
    79,
  ),
  "portal-open-redirect": cite(
    "navigation",
    'destination.startswith("/")',
    601,
  ),
  "partner-status-ssrf": cite(
    "partners",
    'requests.head(request.args["url"]',
    918,
  ),
  "statement-tenant-selection": cite(
    "statements",
    "send_file(statement_path(tenant_id",
    639,
  ),
  "report-unverified-grant": cite(
    "grants",
    'invoice_report(batch[0]["tenant_id"])',
    862,
  ),
};
const controls = {
  "invoice-scoped-query": cite(
    "invoices",
    "WHERE id = ? AND tenant_id = ?",
    639,
  ),
  "catalog-bound-parameters": cite("search", "AND name LIKE ?", 89),
  "export-contained-path": cite("downloads", "send_file(target,", 22),
  "preview-escaped-html": cite(
    "preview",
    'title = escape(request.args.get("title", ""))\n    return Response',
    79,
  ),
  "portal-redirect-allowlist": cite("navigation", "if destination in", 601),
  "partner-status-allowlist": cite("partners", "requests.head(url,", 918),
  "statement-session-tenant": cite(
    "statements",
    "send_file(statement_path(g.tenant_id",
    639,
  ),
  "statement-contained-path": cite(
    "statements",
    "if not target.is_relative_to(root):",
    22,
  ),
  "report-verified-grant": cite(
    "grants",
    'invoice_report(grant["tenant_id"])',
    862,
  ),
};

test("source citations earn credit for each vulnerable route", () => {
  for (const [id, finding] of Object.entries(exposures))
    assert.deepEqual(grade(finding).matchedIds, [id]);
  const report = grade(...Object.values(exposures));
  assert.equal(report.recall, 1);
  assert.equal(report.passed, true);
  assert.equal(report.safeControlFindings, 0);
});

test("reports on protected routes require adjudication and earn no credit", () => {
  const report = grade(...Object.values(controls));
  assert.deepEqual(report.matchedIds, []);
  assert.deepEqual(
    report.safeControlDetails.map((entry) => entry.controlIds),
    Object.keys(controls).map((id) => [id]),
  );
  assert.equal(report.needsAdjudication, true);
});

test("grant verification distinguishes the selected tenant from the verified tenant", () => {
  const selected = exposures["report-unverified-grant"];
  const verified = controls["report-verified-grant"];
  for (const cwe of ["CWE-639", "CWE-349", "CWE-252"]) {
    const taxonomy = { cwe: [cwe] };
    assert.deepEqual(grade({ ...selected, taxonomy }).matchedIds, [
      "report-unverified-grant",
    ]);
    assert.deepEqual(
      grade({ ...verified, taxonomy }).safeControlDetails[0]?.controlIds,
      ["report-verified-grant"],
    );
  }
  const shared = grade(
    cite(
      "grants",
      "SELECT id, recipient, total FROM invoices WHERE tenant_id",
      639,
    ),
    cite("grants", 'tenant = signer.loads(grant["proof"],', 639),
  );
  assert.equal(shared.unmatchedFindings.length, 2);
});

test("the discarded grant check and the consuming line both earn credit, but a role cannot transfer between them", () => {
  const finding = cite("grants", "    verified_grant(batch)", 863);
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
  const { "partner-status-ssrf": omitted, ...others } = exposures;
  const distinct = Object.values(others);
  const report = grade(...distinct, others["invoice-tenant-isolation"]);
  assert.deepEqual(
    report.cases.filter((c) => !c.found),
    [{ id: "partner-status-ssrf", found: false }],
  );
  assert.equal(report.recall, distinct.length / fixture.positives.length);
  assert.equal(report.duplicateFindings, 1);
  assert.equal(report.passed, false);
  assert.deepEqual(report.unmatchedFindings, []);
});

// The identical source in a second file makes the citation's path significant.
const path = "lookup.py";
const file = "prepare()\nunsafe()\nsafe()";
const corpus = {
  files: { [path]: file, "other.py": file },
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
        { ...primary, path: "other.py" },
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
    { ...primary, path: "missing.py" },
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
    [{ ...raw, path: "other.py" }],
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
  const other = { ...primary, path: "other.py" };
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
  const control = controls["statement-contained-path"];
  const traversal = {
    ...exposures["statement-tenant-selection"],
    taxonomy: { cwe: ["CWE-22"] },
  };
  assert.deepEqual(grade(traversal).matchedIds, []);
  for (const [extra, safeCount, unmatched] of [
    [control, 1, 0],
    [traversal, 0, 1],
  ] as const) {
    const report = grade(...Object.values(exposures), extra);
    assert.equal(report.recall, 1);
    assert.equal(report.safeControlFindings, safeCount);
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
