import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import addFormats from "ajv-formats";
import type { ValidateFunction } from "ajv";
import Ajv2020 from "ajv/dist/2020.js";
import * as z from "zod/v4";
import { isRfc3339 } from "../src/contract-date-time.ts";
import { evidence, reviewSurface, workerDraft } from "./scan-draft-fixture.ts";
import { readJson, readText } from "./support/json.ts";

const ajv = addFormats(new Ajv2020({ strict: false, validateSchema: false }));
ajv.addFormat("date-time", isRfc3339);
ajv.addFormat("uuid", z.regexes.guid);
const examples = join(import.meta.dirname, "../../examples");
const current = join(examples, "completed-scan");
const legacy = join(examples, "legacy-completed-scan");
const schemas = join(import.meta.dirname, "../../schemas");

// Ajv's automatic schema check skips formats. Compile the bundled draft as
// an ordinary validator so URI references are checked even in unused $defs.
const draft2020 = "https://json-schema.org/draft/2020-12/schema";
const validateSchema = ajv.compile({ $ref: draft2020 });
rejects(validateSchema, { $ref: "invalid reference" }, "uri-reference");
for (const path of await readdir(schemas, { recursive: true })) {
  if (!path.endsWith(".schema.json")) continue;
  const schema = await readJson(schemas, path);
  assert.ok(schema && typeof schema === "object", path);
  accepts(validateSchema, schema, path);
  ajv.addSchema(schema, path);
  if (schema.$schema && schema.$schema !== draft2020)
    ajv.validateSchema(schema, true);
}

function accepts(validate: ValidateFunction, data: unknown, path?: string) {
  assert.ok(validate(data), ajv.errorsText(validate.errors, { dataVar: path }));
}

function rejects(validate: ValidateFunction, data: unknown, reason: string) {
  assert.equal(validate(data), false, reason);
  const { keyword, params } = validate.errors![0];
  assert.equal(params.missingProperty ?? params.format ?? keyword, reason);
}

async function contract(name: string, directory = current) {
  const path = `${name}.json`;
  const contents = await readText(directory, path);
  const example = JSON.parse(contents);
  const validate = ajv.getSchema(`${name}.schema.json`)!;
  const { schema } = validate;
  assert.ok(typeof schema === "object");
  accepts(validate, example, join(directory, path));
  return { schema, example, validate, path, sha256: hash("sha256", contents) };
}

const findings = await contract("findings");
const manifest = await contract("scan-manifest");
const coverage = await contract("coverage", legacy);
const legacyFindings = await contract("findings", legacy);
const { example: legacyManifest } = await contract("scan-manifest", legacy);

const findingSchema = findings.schema.properties.findings.items;
// Recovery and deduplication extract fragments with the document definitions.
function compileFragment(schema: object) {
  return ajv.compile({ ...schema, $defs: findings.schema.$defs });
}

test("extracted findings retain legacy values and validate nested fields", () => {
  const validateFinding = compileFragment(findingSchema);
  const finding = findings.example.findings[0];
  const refs = { evidence_refs: ["legacy evidence"] };
  accepts(validateFinding, {
    ...finding,
    title: " ",
    locations: [
      { path: "../legacy.ts", startLine: Number.MAX_SAFE_INTEGER + 1 },
    ],
    rootCause: "",
    root_cause: null,
    validation: { status: null, evidence: [" "], ...refs },
    code_evidence: [{ id: "legacy", code: "example()" }],
    attackPath: {
      dataFlow: refs,
      data_flow: refs,
      dataflow: { ...refs, extra: true },
      reachability: refs,
      impact: { why: " " },
      ...refs,
    },
    provenance: { source: " ", sourceFindingIds: [1, 1] },
  });
  accepts(validateFinding, { ...finding, code_evidence: null });

  // Reused nested union branches must keep their constraints and error paths.
  assert.equal(
    validateFinding({
      ...finding,
      attackPath: { likelihood: { rationale: 42 } },
    }),
    false,
  );
  assert.equal(
    validateFinding.errors?.[0].instancePath,
    "/attackPath/likelihood/rationale",
  );
  assert.equal(validateFinding({ ...finding, code_evidence: 42 }), false);

  for (const [field, valid, invalid] of [
    [
      "writeup",
      { reportPath: "findings/example/example.md" },
      { reportPath: "findings/example/different.md" },
    ],
    ["remediationTests", ["example"], [""]],
    ["preventiveControls", ["example"], [""]],
  ] as const) {
    const validate = compileFragment(findingSchema.properties[field]);
    accepts(validate, valid);
    assert.equal(validate(invalid), false);
  }
});

for (const [example, reports] of [
  [manifest.example, [findings]],
  [legacyManifest, [legacyFindings, coverage]],
] as const) {
  const digest = `codex-security-snapshot/v1:sha256:${"a".repeat(64)}`;
  for (const [kind, field, value] of [
    ["git_revision", "revision", ""],
    ["git_worktree", "snapshotDigest", digest],
    ["git_diff", "snapshotDigest", digest],
    ["directory_snapshot", "snapshotDigest", digest],
  ] as const) {
    const document = structuredClone(example);
    const target = document.scan.target;
    target.kind = kind;
    delete target[field];
    rejects(manifest.validate, document, field);
    delete target.revision;
    delete target.snapshotDigest;
    target[field] = value;
    accepts(manifest.validate, document);
  }

  assert.equal(example.scan.findingsRef, reports[0].path);
  assert.equal(example.scan.coverageRef, reports[1]?.path);
  for (const { path, sha256, example: report } of reports) {
    const document = structuredClone(example);
    const { artifacts } = document.scan;
    const index = artifacts.findIndex(
      (entry: { path: string }) => entry.path === path,
    );
    assert.notEqual(index, -1, path);
    const [artifact] = artifacts.splice(index, 1);
    assert.equal(report.scanId, document.scan.id);
    assert.equal(artifact.sha256, sha256);
    rejects(manifest.validate, document, "contains");
    artifacts.push(artifact, artifact);
    rejects(manifest.validate, document, "contains");
  }
}
for (const field of ["mode", "review"]) {
  const document = structuredClone(manifest.example);
  delete document.scan[field];
  assert.equal(manifest.validate(document), false);
}
const coverageInZod = z.fromJSONSchema(
  coverage.schema as z.core.JSONSchema.JSONSchema,
);
const deferred = [{ id: "task", reason: "Review remains." }];
const surfaces = [reviewSurface("surface", "Source", "needs_follow_up")];
for (const fields of [{ deferred }, { surfaces }, { deferred, surfaces }]) {
  accepts(coverage.validate, { ...coverage.example, ...fields });
}

for (const [path, valid] of [
  [".", true],
  ["./src//./name:part/", true],
  [" ", true],
  ["\u0085", true],
  ["\ufeff", true],
  ["src/\u007f", true],
  ["src/..\u2028", true],
  ["src/\u2029emoji-😀", true],
  ["", false],
  ["..", false],
  ["src/../outside", false],
  ["src/\u2028/..", false],
  ["/absolute", false],
  ["C:relative", false],
  ["src\\file", false],
  ["name\n", false],
  ["src/\u0000file", false],
  ["\ud800", false],
  ["\udfff", false],
] as const) {
  const deferred = [{ id: "task", reason: "Review remains.", paths: [path] }];
  const document = { ...coverage.example, deferred };
  assert.equal(coverage.validate(document), valid, JSON.stringify(path));
  assert.equal(
    coverageInZod.safeParse(document).success,
    valid,
    JSON.stringify(path),
  );
}

test("manifest checks the timestamp, snapshot version, remote and artifact paths", () => {
  const document = structuredClone(legacyManifest);
  for (const timestamp of ["2026-99-99T00:00:00Z", "2026-11-01T19:30:00+01"]) {
    document.scan.startedAt = timestamp;
    rejects(manifest.validate, document, "date-time");
  }

  for (const fields of [
    { snapshotDigest: "sha256:worktree-example" },
    { remote: "https://user@example.com/repo" },
    { remote: "https://example.com/repo?query" },
    { remote: "https://example.com/repo#fragment" },
  ]) {
    const document = structuredClone(legacyManifest);
    Object.assign(document.scan.target, fields);
    rejects(manifest.validate, document, "pattern");
  }
  for (const path of [
    "../../outside.json",
    "/tmp/outside.json",
    "exports\\results.sarif",
  ]) {
    const document = structuredClone(legacyManifest);
    document.scan.artifacts.push({ ...document.scan.artifacts[0], path });
    rejects(manifest.validate, document, "pattern");
  }
});

test("portfolio and writeup paths stay in the corresponding artifact folders", () => {
  const document = structuredClone(legacyManifest);
  document.scan.hardening = { portfolioPath: "hardening/hardening.md" };
  accepts(manifest.validate, document);
  document.scan.hardening.portfolioPath = "../hardening.md";
  rejects(manifest.validate, document, "const");

  const writeup = { reportPath: "findings/example/example.md" };
  const report = structuredClone(legacyFindings.example);
  report.findings[0].writeup = writeup;
  accepts(findings.validate, report);
  writeup.reportPath = "../outside.md";
  rejects(findings.validate, report, "pattern");
});

test("coverage rejects receipt references outside artifacts", () => {
  for (const ref of [
    "report.md",
    "artifacts/../report.md",
    "artifacts\\receipt.jsonl",
  ]) {
    const document = structuredClone(coverage.example);
    document.surfaces[0].receiptRefs = [ref];
    rejects(coverage.validate, document, "pattern");
  }
});

const validateDraft = ajv.getSchema(join("tools", "scan-draft.schema.json"))!;
const { findingId, occurrenceId, fingerprints, ...draftFinding } =
  legacyFindings.example.findings[0];

const draft = workerDraft([draftFinding], {
  reviewState: {
    surfaces: [{ label: "HTTP responses", disposition: "reported" }],
    explicitExclusions: [{ pattern: "docs/", reason: "Docs." }],
    deferred: [],
  },
});
test("drafts require the review state and all core finding fields", () => {
  accepts(validateDraft, draft);
  const { reviewState, ...withoutReview } = draft;
  rejects(validateDraft, withoutReview, "reviewState");
  for (const field of ["surfaces", "explicitExclusions", "deferred"] as const) {
    const { [field]: missing, ...incomplete } = reviewState;
    rejects(validateDraft, { ...draft, reviewState: incomplete }, field);
  }
  for (const field of [
    "ruleId",
    "title",
    "summary",
    "severity",
    "confidence",
    "taxonomy",
    "locations",
    "remediation",
    "provenance",
  ]) {
    const finding = { ...draftFinding };
    delete finding[field];
    rejects(validateDraft, { ...draft, findings: [finding] }, field);
  }
});

test("draft and persisted code evidence require code, explanation and a nonempty role", () => {
  const entry = { ...evidence, role: "user_input" };
  const { code, ...withoutCode } = entry;
  const { explanation, ...withoutExplanation } = entry;
  for (const [validate, original] of [
    [findings.validate, legacyFindings.example],
    [validateDraft, draft],
  ] as const) {
    const document = structuredClone(original);
    document.findings[0].codeEvidence = [entry];
    accepts(validate, document);
    document.findings[0].codeEvidence = [{ ...withoutCode, snippet: code }];
    rejects(validate, document, "code");
    document.findings[0].codeEvidence = [withoutExplanation];
    rejects(validate, document, "explanation");
    document.findings[0].codeEvidence = [{ ...entry, role: "" }];
    rejects(validate, document, "minLength");
  }
});

// Patch-risk JSON keywords remain authoritative even when they are export metadata.
for (const [pointer, value, keyword] of [
  ["/$defs/stringList", ["same", "same"], "uniqueItems"],
  [
    "/properties/autoMergeExclusions",
    ["migration", "migration"],
    "uniqueItems",
  ],
  [
    "/properties/evidencePlan/items/properties/outcomes",
    { confirmed: "merge" },
    "minProperties",
  ],
  [
    "/properties/evidencePlan/items/properties/outcomes",
    { confirmed: "merge", rejected: "unsupported" },
    "enum",
  ],
] as const) {
  const validate = ajv.getSchema(
    `patch-risk-assessment.schema.json#${pointer}`,
  )!;
  rejects(validate, value, keyword);
}
