import { afterEach, expect, test } from "bun:test";
import { hash } from "node:crypto";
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
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures();
afterEach(fixtures.cleanup);

async function example(name: string) {
  const dir = await fixtures.temporaryDirectory();
  await cp(join(PLUGIN_ROOT, "examples", name), dir, { recursive: true });
  return {
    dir,
    manifest: await readJson<ScanManifest>(join(dir, "scan-manifest.json")),
  };
}

// Keep exported SARIF bytes deterministic, including the numeric score strings.
async function compareProjection(
  dir: string,
  manifest: ScanManifest,
  sha256: string,
) {
  await reseal(dir, manifest);
  const output = (await runArtifactExport({
    scanDir: dir,
    output: "-",
    format: "sarif",
    savedDeferredCount: 3,
  }))!;
  expect(hash("sha256", output)).toBe(sha256);
  return output;
}

test("SARIF exports the highest shared rule score and preserves historical evidence", async () => {
  const { dir, manifest } = await example("completed-scan");
  manifest.scan.mode = "commit";
  manifest.scan.target.kind = "git_diff";
  manifest.scan.target.headRevision = "1234abcd";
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
  first.taxonomy.cwe = ["CWE-00022", "CWE-0", "cwe-79"];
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
      { id: "one", path: "./a:file", startLine: 2 },
      { id: "two", path: "./b:file", startLine: 2 },
      {
        id: "outer",
        path: "src/outer.py",
        startLine: 2,
        location: { path: [] },
      },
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
  const output = await compareProjection(
    dir,
    manifest,
    "3fc42cd92eb16f4f5388700e9a5a0afaf55244b42638284385b553a223e6bf67",
  );
  expect(output).toContain('"security-severity": "8"');
  expect(output).toContain("src/canonical.py");
  expect(output).not.toContain("ignored.py");
  expect(output).toContain("Deferred review items: 3");
  expect(output).not.toContain("only-in-csv");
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
  const output = await compareProjection(
    dir,
    manifest,
    "bf8191696260bed93ce79b3b2c4d9c9911c8a8bc59bedd41a1599d63601ecfbb",
  );
  expect(output).toContain('"executionSuccessful": false');
  expect(output).not.toContain("Deferred review items:");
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
  const run = JSON.parse(
    await compareProjection(
      dir,
      manifest,
      "95e452be6069951831bd6fb016c688887c957b15e3b4bf4a63b7cbcbc34282fa",
    ),
  ).runs[0];
  const [info, tie, tiny] = run.tool.driver.rules;
  expect(info.properties["security-severity"]).toBeUndefined();
  expect(tie.properties["security-severity"]).toBe("8");
  expect(tiny.properties["security-severity"]).toBe("0.00001");
  expect(run.invocations).toBeUndefined();
});
