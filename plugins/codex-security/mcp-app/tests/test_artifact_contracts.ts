import assert from "node:assert/strict";
import Ajv2020 from "ajv/dist/2020.js";
import { importSource } from "./import-module.ts";
import { readJson } from "./support/json.ts";
import { finding as fixtureFinding } from "./scan-draft-fixture.ts";

const { artifactSchemaDocuments } = await importSource(
  "src/artifact-contracts.ts",
);
const ajv = new Ajv2020({ strict: false, validateFormats: false });
for (const path of Object.keys(artifactSchemaDocuments)) {
  ajv.addSchema(
    await readJson(import.meta.dirname, `../../schemas/${path}.schema.json`),
  );
}
function jsonSchema(path: string, name: string) {
  return ajv.getSchema(
    `codex-security://schemas/${path}.schema.json#/$defs/${name}`,
  )!;
}

// Ledger readers expose only the first issue; preserve field precedence.
const attackPaths =
  artifactSchemaDocuments["tools/candidate-attack-paths"].$defs;
const attackPath = {
  dataflow: "Request reaches the operation.",
  reachability: "The public handler calls it.",
  counterevidence: "No intervening control.",
  impact: "high",
  likelihood: "high",
};
for (const [schema, input, field] of [
  [
    artifactSchemaDocuments["definitions/discovery-candidate"].$defs
      .discoveryCandidate,
    {},
    "candidate_id",
  ],
  [
    artifactSchemaDocuments["tools/discovery-candidates"].$defs
      .workbenchListCandidatesInput,
    { scanId: 42, cursor: "bad" },
    "scanId",
  ],
  ...[
    [attackPaths.reportableAttackPath, "reportable"],
    [attackPaths.ignoredAttackPath, "ignore"],
    [attackPaths.deferredAttackPath, "deferred"],
  ].map(([schema, decision]) => [
    schema,
    { ...attackPath, decision },
    "severity",
  ]),
] as const) {
  const result = schema.safeParse(input);
  assert.equal(result.success, false);
  assert.deepEqual(result.error?.issues[0]?.path, [field]);
}

const common = artifactSchemaDocuments["definitions/artifact-common"].$defs;
assert.ok(common.candidateId.safeParse("\u2028a").success);
assert.ok(!common.candidateId.safeParse("\u2028\u0085").success);
assert.ok(!common.candidateId.safeParse("a\u2028\u0001").success);

// Required text follows Python str.strip, including where it differs from JS \S.
const blank = "\u0085";
const text = " \ufeff ";
for (const [value, valid] of [
  ["", false],
  [" \t\r\n", false],
  [blank, false],
  ["\u001c\u001d\u001e\u001f", false],
  [
    "\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000",
    false,
  ],
  [text, true],
] as const) {
  assert.equal(common.nonEmptyText.safeParse(value).success, valid);
  assert.equal(
    jsonSchema("definitions/artifact-common", "nonEmptyText")(value),
    valid,
  );
}

const draft = artifactSchemaDocuments["tools/scan-draft"].$defs;
const validate = jsonSchema("tools/scan-draft", "finding");
const finding = {
  ...fixtureFinding("text", "src/file.ts"),
  title: text,
  summary: text,
  remediation: text,
  confidence: { level: "high", rationale: text },
  taxonomy: { category: text, cwe: ["CWE-79"] },
  severity: { level: "high", score: 5, scoringSystem: text },
  provenance: { source: text },
};
assert.deepEqual(draft.finding.parse(finding), finding);
assert.ok(validate(finding));
for (const fields of [
  { title: blank },
  { summary: blank },
  { remediation: blank },
  { confidence: { ...finding.confidence, rationale: blank } },
  { taxonomy: { ...finding.taxonomy, category: blank } },
  { severity: { ...finding.severity, scoringSystem: blank } },
  { provenance: { source: blank } },
  { provenance: { source: text, sourceFindingIds: ["id", "id"] } },
  { findingId: "invented" },
  { writeup: { reportPath: "findings/example/different.md" } },
  { severity: { level: null } },
]) {
  const input = { ...finding, ...fields };
  assert.equal(
    draft.finding.safeParse(input).success,
    false,
    JSON.stringify(fields),
  );
  assert.equal(validate(input), false, JSON.stringify(fields));
}
for (const field of ["disposition", "confidence"]) {
  assert.equal(
    jsonSchema(
      "tools/candidate-validations",
      `validationRecord/properties/${field}`,
    )(null),
    false,
  );
}

// SDK JSON consumers disable formats; native tools enforce UUIDs and safe integers.
const uuid = "61a20957-1be8-4ccf-8de8-eab4061e8cc3";
for (const [value, valid] of [
  [uuid, true],
  ["not-a-uuid", false],
] as const) {
  assert.equal(common.scanId.safeParse(value).success, valid);
  assert.equal(
    jsonSchema("definitions/artifact-common", "scanId")(value),
    true,
  );
  assert.equal(jsonSchema("tools/scan-draft", "scanId")(value), true);
}
const location = artifactSchemaDocuments["tools/scan-draft"].$defs.location;
for (const [startLine, runtime, json] of [
  [1, true, true],
  [0, false, false],
  [1.5, false, false],
  [Number.MAX_SAFE_INTEGER + 1, false, true],
] as const) {
  const value = { path: "src/file.ts", startLine, endLine: startLine };
  assert.equal(location.safeParse(value).success, runtime);
  assert.equal(jsonSchema("tools/scan-draft", "location")(value), json);
}
