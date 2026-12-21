import { cp, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { loadContract, readScanFile } from "../src/contract.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createContractTestFixtures } from "./support/contract-fixture.js";

const plugin = new URL(
  "../../../plugins/codex-security/mcp-app/src/",
  import.meta.url,
);
const { canonicalManifestBytes, parseContractJson } = await import(
  new URL("contract-json.ts", plugin).href
);
const { boundedFindingDetails } = await import(
  new URL("workbench/finding-preview.ts", plugin).href
);
const { sarifSourceHashes } = await import(
  new URL("sarif-source.ts", plugin).href
);
const { temporaryDirectory, copyExample, cleanup } =
  createContractTestFixtures();
afterEach(cleanup);

test("contract serialization accepts large reports and deeply nested values", () => {
  let nested: unknown = 0;
  for (let i = 0; i < 258; i++) nested = [nested];
  const document = { metadata: "x".repeat(16 * 1024 * 1024), nested };
  expect(parseContractJson(canonicalManifestBytes(document))).toEqual(document);
});

test("the bundled validator accepts large schemas and hashes late source lines", async () => {
  const root = await temporaryDirectory();
  const schemas = join(root, "schemas");
  await cp(join(PLUGIN_ROOT, "schemas"), schemas, { recursive: true });
  await writeFile(
    join(schemas, "scan-manifest.schema.json"),
    JSON.stringify({
      description: "x".repeat(4 * 1024 * 1024),
      allOf: Array(129).fill({ type: "object" }),
    }),
  );
  const scan = await copyExample();
  await loadContract(scan, { pluginRoot: root });

  const source = "y".repeat(1024 * 1024 + 1) + "\n" + "line\n".repeat(100000);
  const location = { path: "source.ts", startLine: 100001 };
  await writeFile(join(scan, location.path), source);
  expect(
    (await readScanFile(scan, location.path, "source")).toString() === source,
  ).toBe(true);
  const hashes = await sarifSourceHashes(Buffer.from(scan), [location]);
  expect(hashes.get(location)).toBeTruthy();
});

function project(details: object) {
  // Stored integral tokens are bigint. Reproduce the compact ASCII JSON budget.
  const preview = boundedFindingDetails(JSON.stringify(details));
  const serialized = JSON.stringify(preview, (_, v) =>
    typeof v === "bigint" ? Number(v) : v,
  ).replace(
    /[\u007f-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  expect(serialized.length).toBeLessThanOrEqual(16000);
  return JSON.parse(serialized);
}

test("previews normalize legacy assessments without modifying the saved finding", () => {
  const evidence = [{ id: "source", code: "synthetic_source()" }];
  const original = {
    attackPath: { likelihood: "medium", impact: "exposes secrets" },
    code_evidence: evidence,
  };
  const saved = JSON.stringify(original);
  expect(project(original)).toEqual({
    attackPath: {
      likelihood: { level: "medium" },
      impact: { rationale: "exposes secrets" },
    },
    code_evidence: evidence,
  });
  expect(JSON.stringify(original)).toBe(saved);
});

const diagnostics = {
  rootCause: { summary: "root" },
  validation: { summary: "validation" },
  attackPath: { narrative: "attack" },
  codeEvidence: [
    {
      id: "evidence",
      label: "evidence",
      path: "example.ts",
      startLine: 1,
      code: "x",
      explanation: "evidence",
    },
  ],
  evidence: "legacy",
  evidenceExcerpt: "excerpt",
};
const metadata = {
  writeup: { reportPath: "findings/example/example.md" },
  provenance: { source: "scan" },
  severity: { level: "high", rationale: "verified" },
  status: "open",
  taxonomy: { category: "injection", cwe: ["CWE-79"] },
};
const guidance = {
  remediationTests: ["verify"],
  preventiveControls: ["prevent"],
};

test("previews share the size budget between both kinds of guidance and diagnostics", () => {
  const small = {
    remediationTests: Array.from({ length: 40 }, (_, i) => "test-" + i),
    preventiveControls: Array.from({ length: 40 }, (_, i) => "control-" + i),
  };
  expect(project(small)).toEqual(small);
  for (const [remediationTests, preventiveControls] of [
    [["test"], Array(20).fill("x".repeat(900))],
    [Array(4000).fill("x"), ["preserve"]],
    [Array(2000).fill("😀"), Array(2000).fill("🛡")],
    [Array(4000).fill("x"), []],
    [[], Array(4000).fill("control")],
  ] as const) {
    const lists = { remediationTests, preventiveControls };
    const result = project({ ...diagnostics, ...metadata, ...lists });
    expect(result).toMatchObject({ ...diagnostics, ...metadata });
    for (const [key, items] of Object.entries(lists)) {
      if (!items.length) expect(result[key]).toEqual([]);
      else {
        expect(result[key][0]).toBe(items[0]);
        expect(result[key].every(Boolean)).toBe(true);
        if (!remediationTests.length || !preventiveControls.length)
          expect(result[key].length).toBeGreaterThan(20);
      }
    }
  }
});

test("large individual fields leave room for diagnostic and evidence previews", () => {
  // First entries alone fit the limit but reserving them in full would crowd out diagnostics.
  const crowded = project({
    ...diagnostics,
    remediationTests: ["x".repeat(7800)],
    preventiveControls: ["y".repeat(7930)],
  });
  expect(crowded).toMatchObject(diagnostics);
  expect(crowded.remediationTests[0]).toBeTruthy();
  expect(crowded.preventiveControls[0]).toBeTruthy();
  for (const key of ["severity", "confidence"]) {
    const result = project({
      ...diagnostics,
      ...metadata,
      ...guidance,
      [key]: { level: "high", rationale: "x".repeat(18850) },
    });
    expect(result[key].level).toBe("high");
    expect(result.writeup).toEqual(metadata.writeup);
    expect(result).toMatchObject(diagnostics);
  }
  const rich = project({
    rootCause: { summary: "r".repeat(2000) },
    validation: { summary: "v".repeat(3000) },
    attackPath: { narrative: "a".repeat(4000) },
    evidenceExcerpt: "e".repeat(8000),
    codeEvidence: Array.from({ length: 4 }, (_, i) => ({
      id: "e-" + i,
      path: "source.ts",
      code: "c".repeat(1500),
      explanation: "e".repeat(1500),
    })),
    identity: { anchor: "finding" },
    ...guidance,
  });
  expect(rich).toMatchObject({ ...guidance, identity: { anchor: "finding" } });
  expect(rich.rootCause.summary).toStartWith("r");
  expect(rich.validation.summary).toStartWith("v");
  expect(rich.attackPath.narrative).toStartWith("a");
  expect(rich.evidenceExcerpt).toStartWith("e");
  expect(rich.codeEvidence[0]).toMatchObject({ path: "source.ts", id: "e-0" });

  const nested = project({
    remediationTests: Array(3937).fill("x"),
    rootCause: { summary: "r".repeat(178), detail: { x: { y: "z" } } },
  });
  expect(nested.rootCause.summary).toBe("r".repeat(178));
});
