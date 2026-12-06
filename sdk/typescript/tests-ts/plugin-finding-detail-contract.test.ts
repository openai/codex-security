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
