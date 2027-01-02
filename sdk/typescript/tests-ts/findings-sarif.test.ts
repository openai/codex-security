import { afterEach, expect, test } from "bun:test";
import { cp, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { runArtifactExport } from "../src/artifact-export.js";
import type {
  CoverageDocument,
  FindingsDocument,
  ScanManifest,
} from "../src/models.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { setFindingIdentity } from "./support/finding-identity.js";
import { readJson, writeJson } from "./support/json.js";
import { reseal } from "./support/sealed-scan.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach);

async function example(name: string) {
  const dir = await temporaryDirectory();
  await cp(join(PLUGIN_ROOT, "examples", name), dir, { recursive: true });
  return {
    dir,
    manifest: await readJson<ScanManifest>(join(dir, "scan-manifest.json")),
  };
}

async function project(dir: string, manifest: ScanManifest) {
  await reseal(dir, manifest);
  const output = (await runArtifactExport({
    scanDir: dir,
    output: "-",
    format: "sarif",
    savedDeferredCount: 3,
  }))!;
  return JSON.parse(output).runs[0];
}

test("SARIF exports the highest shared rule score and preserves historical evidence", async () => {
  const { dir, manifest } = await example("completed-scan");
  const path = join(dir, "findings.json");
  const doc = await readJson<FindingsDocument>(path);
  const first = doc.findings[0]!;
  const second = structuredClone(first);
  second.identity.anchor += "-second";
  second.severity.score = 7;
  second.remediation = "😀";
  second.extensions = { reportId: "only-in-csv" };
  setFindingIdentity(manifest.scan, second);
  doc.findings.push(second);
  first.severity.score = 8;
  first.remediation = "Ｆ";
  first.extensions = { candidateId: "selected" };
  first.locations.push({
    path: "src/a (😀)!.py",
    startLine: 999,
    role: "root_control",
  });
  first.codeEvidence = [
    {
      id: "canonical",
      label: "Example",
      code: "example()",
      explanation: "Invokes the example.",
      path: "src/canonical.py",
      startLine: 41,
      endLine: 44,
    },
  ];
  Object.assign(first, {
    code_evidence: [
      { id: "old", location: { path: "./src/old.py", startLine: 2 } },
      { id: "old", path: "duplicate.py", startLine: 3 },
      { id: "duplicate", path: "src/./a (😀)!.py", startLine: 999 },
      {
        id: "outer",
        path: "./module:file.py",
        startLine: 2,
        location: { path: [] },
      },
      { id: "sameSuffix", path: "./other:file.py", startLine: 2 },
      { id: "unsafe", path: "../outside", startLine: 1 },
      { id: "float", location: { path: "ignored.py", startLine: 123 } },
    ],
    root_cause: {
      codeEvidence: [{ code: "example()", path: "other.py", startLine: 4 }],
    },
  });
  // Canonical lines accept integral floats. Historical coordinates require integer tokens.
  await writeFile(
    path,
    JSON.stringify(doc)
      .replace('"score":8', '"score":8.0')
      .replaceAll('"startLine":41', '"startLine":41.0')
      .replaceAll('"endLine":44', '"endLine":4.4e1')
      .replace('"startLine":123', '"startLine":123.0'),
  );
  const run = await project(dir, manifest);
  expect(run.tool.driver.rules).toHaveLength(1);
  expect(run.tool.driver.rules[0].properties["security-severity"]).toBe("8");
  expect(run.tool.driver.rules[0].help.text).toMatch(/Ｆ.*😀/su);
  const selected = run.results.find(
    (result: { properties: { candidateId?: string } }) =>
      result.properties.candidateId === "selected",
  );
  const [root, ...others] = [...selected.locations].map(
    ({ message, physicalLocation: { artifactLocation, region } }) => [
      artifactLocation.uri,
      region.startLine,
      region.endLine,
      message.text,
    ],
  );
  expect(root).toEqual([
    "src/a%20%28%F0%9F%98%80%29%21.py",
    999,
    999,
    "root_control",
  ]);
  expect(others.sort()).toEqual([
    ["module%3Afile.py", 2, 2, "evidence:outer"],
    ["other%3Afile.py", 2, 2, "evidence:sameSuffix"],
    ["other.py", 4, 4, "evidence"],
    ["src/canonical.py", 41, 44, "evidence:canonical"],
    ["src/extract.py", 41, 44, "sink"],
    ["src/old.py", 2, 2, "evidence:old"],
  ]);
  expect(JSON.stringify(run.results)).not.toContain("only-in-csv");
  expect(run.invocations[0].toolExecutionNotifications[0].message.text).toBe(
    "Deferred review items: 3",
  );
});

test("SARIF preserves legacy deferred reasons and interrupted status without adding saved counts", async () => {
  const { dir, manifest } = await example("legacy-completed-scan");
  manifest.scan.status = "interrupted";
  manifest.scan.warnings = ["Pending review", "Partial scan", "Partial scan"];
  const path = join(dir, "coverage.json");
  const coverage = await readJson<CoverageDocument>(path);
  coverage.deferred = [
    { id: "pending", reason: "Pending review" },
    { id: "another", reason: "Pending review" },
  ];
  await writeJson(path, coverage);
  manifest.scan.scope.limitations = ["Partial scan", "Skipped directory"];
  const [invocation] = (await project(dir, manifest)).invocations;
  expect(invocation.executionSuccessful).toBe(false);
  expect(invocation.toolExecutionNotifications).toEqual(
    [
      "Pending review",
      "Pending review",
      "Partial scan",
      "Skipped directory",
    ].map((text) => ({ level: "warning", message: { text } })),
  );
});

test("SARIF gives tied scores a consistent spelling and omits zero severity", async () => {
  const { dir, manifest } = await example("completed-scan");
  manifest.scan.review!.deferredCount = 0;
  const path = join(dir, "findings.json");
  const doc = await readJson<FindingsDocument>(path);
  const sample = doc.findings[0]!;
  doc.findings = ["tie", "tie", "tiny", "info"].map((ruleId, index) => {
    const entry = structuredClone(sample);
    entry.ruleId = ruleId;
    entry.identity.anchor += "-" + index;
    entry.severity.level = ruleId === "info" ? "informational" : "high";
    delete entry.severity.score;
    if (ruleId === "tiny") entry.severity.score = 0.00001;
    setFindingIdentity(manifest.scan, entry);
    return entry;
  });
  doc.findings.sort((a, b) => (a.occurrenceId < b.occurrenceId ? 1 : -1));
  // Tie the default high severity score with an explicit score.
  doc.findings.find((f) => f.ruleId === "tie")!.severity.score = 8;
  await writeJson(path, doc);
  const run = await project(dir, manifest);
  const [info, tie, tiny] = run.tool.driver.rules;
  expect(info.properties["security-severity"]).toBeUndefined();
  expect(tie.properties["security-severity"]).toBe("8");
  expect(tiny.properties["security-severity"]).toBe("0.00001");
  expect(run.invocations).toBeUndefined();
});
