import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import addFormats from "ajv-formats";
import type { ValidateFunction } from "ajv";
import Ajv2020 from "ajv/dist/2020.js";
import * as z from "zod/v4";
import { importSource } from "./import-module.ts";
import { reviewSurface, workerDraft } from "./scan-draft-fixture.ts";
import { readJson } from "./support/json.ts";

const { validRfc3339DateTime } = await importSource("src/sealed-contract.ts");
const ajv = addFormats(new Ajv2020({ strict: false }));
ajv.addFormat("date-time", validRfc3339DateTime);
ajv.addFormat("uuid", z.regexes.guid);
const examples = join(import.meta.dirname, "../../examples");
const current = join(examples, "completed-scan");
const legacy = join(examples, "legacy-completed-scan");
const schemas = join(import.meta.dirname, "../../schemas");

// Ajv skips format checks in its default meta-validator. Load the same
// Draft 2020-12 definitions as ordinary schemas to check URI references too.
const meta = addFormats(
  new Ajv2020({ meta: false, validateSchema: false, strict: false }),
);
for (const definition of Object.values(ajv.schemas)) {
  if (definition?.meta) meta.addSchema(definition.schema);
}
const validateSchema = meta.getSchema(
  "https://json-schema.org/draft/2020-12/schema",
)!;
rejects(validateSchema, { $ref: "invalid reference" }, "uri-reference");
for (const path of await readdir(schemas, { recursive: true })) {
  if (!path.endsWith(".schema.json")) continue;
  const schema = await readJson(schemas, path);
  assert.ok(schema && typeof schema === "object", path);
  assert.equal(
    validateSchema(schema),
    true,
    `${path}: ${meta.errorsText(validateSchema.errors)}`,
  );
  ajv.addSchema(schema, path);
}

function rejects(validate: ValidateFunction, data: unknown, reason: string) {
  assert.equal(validate(data), false, reason);
  const { keyword, params } = validate.errors![0];
  assert.equal(params.missingProperty ?? params.format ?? keyword, reason);
}

async function contract(name: string, directory = current) {
  const example = await readJson(directory, `${name}.json`);
  const validate = ajv.getSchema(`${name}.schema.json`)!;
  const { schema } = validate;
  assert.ok(typeof schema === "object");
  assert.equal(validate(example), true, JSON.stringify(validate.errors));
  return { schema, example, validate };
}

const findings = await contract("findings");
const manifest = await contract("scan-manifest");
const coverage = await contract("coverage", legacy);
const { example: legacyFindings } = await contract("findings", legacy);
const { example: legacyManifest } = await contract("scan-manifest", legacy);

// Persisted findings retain legacy values that semantic scan drafts reject.
// Compile the extracted Finding just as SDK deduplication does.
const findingSchema = {
  ...findings.schema.properties.findings.items,
  $defs: findings.schema.$defs,
};
const validateFinding = ajv.compile(findingSchema);
const finding = findings.example.findings[0];
const refs = { evidence_refs: ["legacy evidence"] };
assert.ok(
  validateFinding({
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
  }),
  JSON.stringify(validateFinding.errors),
);
assert.ok(validateFinding({ ...finding, code_evidence: null }));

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

// Recovery retains the document definitions when validating extracted fragments.
for (const [field, valid, invalid] of [
  [
    "writeup",
    { reportPath: "findings/example/example.md" },
    { reportPath: "findings/example/different.md" },
  ],
  ["remediationTests", ["example"], [""]],
  ["preventiveControls", ["example"], [""]],
] as const) {
  const validate = ajv.compile({
    ...findingSchema.properties[field],
    $defs: findingSchema.$defs,
  });
  assert.ok(validate(valid));
  assert.equal(validate(invalid), false);
}

for (const [root, example] of [
  [current, manifest.example],
  [legacy, legacyManifest],
] as const) {
  for (const kind of [
    "git_revision",
    "git_worktree",
    "git_diff",
    "directory_snapshot",
  ]) {
    const document = structuredClone(example);
    document.scan.target.kind = kind;
    const field = kind === "git_revision" ? "revision" : "snapshotDigest";
    delete document.scan.target[field];
    rejects(manifest.validate, document, field);
    delete document.scan.target.revision;
    delete document.scan.target.snapshotDigest;
    if (kind === "git_revision") document.scan.target.revision = "";
    else
      document.scan.target.snapshotDigest = `codex-security-snapshot/v1:sha256:${"a".repeat(64)}`;
    assert.equal(manifest.validate(document), true);
  }

  const paths = ["findings.json"];
  assert.equal(example.scan.findingsRef, "findings.json");
  if (example.scan.coverageRef) paths.push("coverage.json");
  for (const path of paths) {
    const document = structuredClone(example);
    const { artifacts } = document.scan;
    const index = artifacts.findIndex(
      (entry: { path: string }) => entry.path === path,
    );
    assert.notEqual(index, -1, path);
    const [artifact] = artifacts.splice(index, 1);
    const bytes = await readFile(join(root, path));
    assert.equal(JSON.parse(bytes.toString("utf8")).scanId, document.scan.id);
    assert.equal(
      createHash("sha256").update(bytes).digest("hex"),
      artifact.sha256,
    );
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
const validateCoverage = new Ajv2020().compile(coverage.schema);
const coverageInZod = z.fromJSONSchema(
  coverage.schema as z.core.JSONSchema.JSONSchema,
);
const deferred = [{ id: "task", reason: "Review remains." }];
const surfaces = [reviewSurface("surface", "Source", "needs_follow_up")];
for (const fields of [{ deferred }, { surfaces }, { deferred, surfaces }]) {
  assert.equal(coverage.validate({ ...coverage.example, ...fields }), true);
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
  assert.equal(validateCoverage(document), valid, JSON.stringify(path));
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
  assert.equal(manifest.validate(document), true);
  document.scan.hardening.portfolioPath = "../hardening.md";
  rejects(manifest.validate, document, "const");

  const writeup = { reportPath: "findings/example/example.md" };
  const report = structuredClone(legacyFindings);
  report.findings[0].writeup = writeup;
  assert.equal(findings.validate(report), true);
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
  legacyFindings.findings[0];

test("drafts require the review state and all core finding fields", () => {
  const draft = workerDraft([draftFinding], {
    reviewState: {
      surfaces: [{ label: "HTTP responses", disposition: "reported" }],
      explicitExclusions: [{ pattern: "docs/", reason: "Docs." }],
      deferred: [],
    },
  });
  assert.ok(validateDraft(draft), ajv.errorsText(validateDraft.errors));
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
  const evidence = {
    id: "request-input",
    label: "Read the request label",
    path: "src/handler.ts",
    startLine: 12,
    role: "user_input",
    code: "const label = input.label;",
    explanation: "The handler reads the requested label.",
  };
  const { code, ...withoutCode } = evidence;
  const { explanation, ...withoutExplanation } = evidence;
  for (const [validate, original] of [
    [findings.validate, legacyFindings],
    [validateDraft, workerDraft([draftFinding])],
  ] as const) {
    const document = structuredClone(original);
    document.findings[0].codeEvidence = [evidence];
    assert.equal(validate(document), true, ajv.errorsText(validate.errors));
    document.findings[0].codeEvidence = [{ ...withoutCode, snippet: code }];
    rejects(validate, document, "code");
    document.findings[0].codeEvidence = [withoutExplanation];
    rejects(validate, document, "explanation");
    document.findings[0].codeEvidence = [{ ...evidence, role: "" }];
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
