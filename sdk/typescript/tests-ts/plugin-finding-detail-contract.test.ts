import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import type { ValidateFunction } from "ajv";
import Ajv2020 from "ajv/dist/2020.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { readJson as readJsonFile } from "./support/json.js";
import { startMcpClient } from "../../../plugins/codex-security/mcp-app/tests/support/mcp-client.js";

type JsonObject = Record<string, unknown>;

const invalidFindingDetails = [
  { rootCause: { summary: "root", code: [] } },
  { rootCause: { summary: "root", language: 42 } },
  { root_cause: { summary: [] } },
  { root_cause: { code: [] } },
  { root_cause: { language: 42 } },
  { attackPath: { steps: "upload" } },
  { attackPath: { preconditions: "access" } },
  { attackPath: { reachability: { attacker: {} } } },
  { attackPath: { reachability: { entrypoint: [] } } },
  { attackPath: { reachability: { preconditions: "access" } } },
  { attackPath: { dataflow: { transformations: "decode" } } },
  { validation: { assertions: "sink reached" } },
  { validation: { counterEvidence: "none" } },
  { validation: { evidence: { kind: "trace" } } },
];

const scanDraftFinding = {
  ruleId: "path-traversal.archive-extraction",
  title: "Unsafe archive extraction",
  summary: "An untrusted archive entry reaches a filesystem write.",
  severity: { level: "high" },
  confidence: {
    level: "high",
    rationale: "Source evidence establishes reachability.",
  },
  taxonomy: { category: "path-traversal", cwe: ["CWE-22"] },
  locations: [{ path: "src/extract.py", startLine: 41 }],
  remediation: "Validate each output path before writing.",
  provenance: { source: "local_plugin" },
};

const scanDraftInput = {
  scanId: "7b95abf2-dc04-47a9-9950-53b5c2057f49",
  findings: [scanDraftFinding],
  reviewState: {
    completeness: "complete",
    surfaces: [],
    explicitExclusions: [],
    deferred: [],
  },
};

const attackPath = {
  impact: "high",
  likelihood: "medium",
  reachability: {
    summary: "A repository contributor can trigger archive extraction.",
    attacker: "repository contributor",
    entrypoint: "archive extraction",
    outcome: "a file is written outside the extraction root",
    preconditions: ["The service processes the uploaded archive."],
  },
};

const readJson = readJsonFile<JsonObject>;

function checkDetails(
  validate: ValidateFunction,
  document: { findings: JsonObject[] },
  persisted: boolean,
) {
  const accepts = (patch: JsonObject) =>
    validate({
      ...document,
      findings: [{ ...document.findings[0], ...patch }],
    });
  expect(validate(document), JSON.stringify(validate.errors)).toBe(true);
  expect(accepts({ attackPath }), JSON.stringify(validate.errors)).toBe(true);
  const evidence: JsonObject = {
    id: "request-input",
    label: "Request input",
    path: "src/handler.ts",
    startLine: 12,
    role: "user_input",
    code: "request.value",
    explanation: "An untrusted field enters the handler.",
  };
  expect(
    accepts({ codeEvidence: [evidence] }),
    JSON.stringify(validate.errors),
  ).toBe(true);
  for (const field of ["code", "explanation"]) {
    const invalid = { ...evidence };
    delete invalid[field];
    if (field === "code") invalid["snippet"] = evidence["code"];
    expect(accepts({ codeEvidence: [invalid] }), field).toBe(false);
  }
  expect(accepts({ codeEvidence: [{ ...evidence, role: "" }] })).toBe(false);
  expect(accepts({ writeup: { reportPath: "../outside.md" } })).toBe(false);
  expect(accepts({ code_evidence: null })).toBe(persisted);
  for (const patch of invalidFindingDetails) {
    expect(accepts(patch), JSON.stringify(patch)).toBe(false);
  }
}

async function checkMcpDraft() {
  const client = await startMcpClient(
    {
      command: process.execPath,
      args: [join(PLUGIN_ROOT, "mcp", "server.mjs"), "--stdio"],
      env: process.env as Record<string, string>,
    },
    "finding-detail-contract-test",
  );
  try {
    const { tools } = await client.listTools();
    const tool = tools.find(
      (candidate) => candidate.name === "record_codex_security_scan_draft",
    );
    expect(tool).toBeDefined();

    const validator = new Ajv2020({ strict: false });
    validator.addFormat("uuid", /^[0-9a-f-]{36}$/iu);
    const validate = validator.compile(tool!.inputSchema);

    checkDetails(validate, scanDraftInput, false);
  } finally {
    await client.close();
  }
}

describe("bundled plugin finding detail contracts", () => {
  test("publishes the strict draft input through MCP", checkMcpDraft);

  test("bundles the strict scan-draft schema", async () => {
    const root = join(PLUGIN_ROOT, "schemas");
    const validator = new Ajv2020({ strict: false });
    validator.addFormat("uuid", /^[0-9a-f-]{36}$/iu);
    validator.addSchema(
      await readJson(join(root, "definitions", "artifact-common.schema.json")),
    );
    const validate = validator.compile(
      await readJson(join(root, "tools", "scan-draft.schema.json")),
    );
    checkDetails(validate, scanDraftInput, false);
    const draft = structuredClone(scanDraftInput);
    expect(validate({ ...draft, reviewState: undefined })).toBe(false);
    for (const key of ["surfaces", "explicitExclusions", "deferred"])
      expect(
        validate({
          ...draft,
          reviewState: { ...draft.reviewState, [key]: undefined },
        }),
        key,
      ).toBe(false);
    for (const key of [
      "ruleId",
      "title",
      "summary",
      "severity",
      "confidence",
      "taxonomy",
      "locations",
      "remediation",
      "provenance",
    ])
      expect(
        validate({
          ...draft,
          findings: [{ ...scanDraftFinding, [key]: undefined }],
        }),
        key,
      ).toBe(false);
  });

  test("rejects malformed known fields in canonical findings", async () => {
    const [schema, example] = await Promise.all([
      readJson(join(PLUGIN_ROOT, "schemas", "findings.schema.json")),
      readJson(
        join(PLUGIN_ROOT, "examples", "legacy-completed-scan", "findings.json"),
      ),
    ]);
    const validate = new Ajv2020({ strict: false }).compile(schema);
    checkDetails(validate, example as { findings: JsonObject[] }, true);
  });
});

test("the shipped manifest and coverage schemas constrain artifact and receipt references", async () => {
  const ajv = new Ajv2020({ strict: false, validateFormats: false });
  async function fixture(name: string) {
    const validate = ajv.compile(
      await readJson(join(PLUGIN_ROOT, "schemas", name + ".schema.json")),
    );
    const example = await readJson(
      join(PLUGIN_ROOT, "examples", "legacy-completed-scan", name + ".json"),
    );
    expect(validate(example), JSON.stringify(validate.errors)).toBe(true);
    return { validate, example };
  }
  const manifest = await fixture("scan-manifest");
  const scan = manifest.example["scan"] as {
    target: JsonObject;
    artifacts: JsonObject[];
  };
  const accepts = (fields: JsonObject) =>
    manifest.validate({ ...manifest.example, scan: { ...scan, ...fields } });
  expect(
    accepts({ hardening: { portfolioPath: "hardening/hardening.md" } }),
  ).toBe(true);
  expect(accepts({ hardening: { portfolioPath: "../hardening.md" } })).toBe(
    false,
  );
  expect(
    accepts({ target: { ...scan.target, snapshotDigest: "sha256:example" } }),
  ).toBe(false);
  for (const remote of [
    "https://token@example.com/repo",
    "https://example.com/repo?token=secret",
    "https://example.com/repo#token",
  ])
    expect(accepts({ target: { ...scan.target, remote } }), remote).toBe(false);
  for (const path of [
    "../../secret.json",
    "/tmp/secret.json",
    "exports\\results.sarif",
  ]) {
    const artifact = {
      path,
      sha256: "0".repeat(64),
      mediaType: "application/json",
    };
    expect(accepts({ artifacts: [...scan.artifacts, artifact] }), path).toBe(
      false,
    );
  }
  const coverage = await fixture("coverage");
  const surfaces = coverage.example["surfaces"] as JsonObject[];
  for (const receipt of [
    "report.md",
    "artifacts/../report.md",
    "artifacts\\receipt.jsonl",
  ])
    expect(
      coverage.validate({
        ...coverage.example,
        surfaces: [{ ...surfaces[0], receiptRefs: [receipt] }],
      }),
      receipt,
    ).toBe(false);
});
