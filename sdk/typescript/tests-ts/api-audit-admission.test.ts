import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
import { copyCompletedScan } from "./plugin-root.js";
import { completedEvents, runEvents } from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);

const scanId = "811aef98-3709-4c2d-8b7a-742977521865";
const scan = {
  id: scanId,
  complete: true,
  scope: { summary: "Archive extraction." },
  threatModel: { summary: "An untrusted caller supplies archive entries." },
  coverageRef: "coverage.json",
};
const coverage = {
  completeness: "partial",
  surfaces: [
    { label: "Archive extraction", disposition: "reported", id: "HTTP API" },
  ],
  explicitExclusions: [],
  deferred: [{ reason: "Deployment controls remain unverified." }],
};

function report(fields: Record<string, unknown> = {}) {
  const finding = {
    ruleId: "path-traversal.archive",
    title: "Unsafe archive extraction",
    summary: "An archive entry reaches a filesystem write.",
    severity: { level: "high" },
    confidence: { level: "high", rationale: "Source review." },
    taxonomy: { category: "path-traversal", cwe: ["CWE-22"] },
    locations: [{ path: "extract.py", startLine: 4, endLine: 7 }],
    remediation: "Validate the resolved path before writing.",
    provenance: { source: "local_plugin", candidateId: "archive-entry" },
    ...fields,
  };
  return { scanId, findings: [finding] };
}

const reversed = { path: "extract.py", startLine: 48, endLine: 47 };
test.each([
  ["legacy partial coverage", scan, report(), undefined],
  [
    "unfinished checkpoint",
    { ...scan, complete: false },
    report(),
    /unfinished audit checkpoint/,
  ],
  [
    "mismatched scan ID",
    scan,
    { ...report(), scanId: "other" },
    /different scan/,
  ],
  ["missing findings", scan, { scanId }, /findings/],
  [
    "legacy details",
    scan,
    report({ validation: { method: null, limitations: "Legacy limitation." } }),
    /validation/,
  ],
  ["reversed lines", scan, report({ locations: [reversed] }), /endLine/],
  [
    "reversed typed evidence",
    scan,
    report({
      codeEvidence: [
        {
          id: "source",
          label: "Read",
          code: "read(input)",
          explanation: "Input reaches a read.",
          ...reversed,
        },
      ],
    }),
    /codeEvidence\[0\].endLine must not precede startLine/,
  ],
] as const)(
  "Standard admission before finalization with %s",
  async (_name, scan, findings, error) => {
    const scanDir = await temporaryDirectory();
    const path = join(scanDir, "scan-manifest.json");
    const manifest = JSON.stringify({ scan });
    await writeFile(path, manifest);
    await writeFile(join(scanDir, "findings.json"), JSON.stringify(findings));
    await writeFile(join(scanDir, "coverage.json"), JSON.stringify(coverage));

    const admitted = new Error("The enclosing finalizer owns the next step.");
    const onFinalize = mock(async () => {
      throw admitted;
    });
    const result = runEvents(scanDir, completedEvents(), {
      scanId,
      onFinalize,
    });
    if (error) {
      await expect(result).rejects.toThrow(error);
      expect(onFinalize).not.toHaveBeenCalled();
    } else {
      await expect(result).rejects.toBe(admitted);
    }
    expect(await readFile(path, "utf8")).toBe(manifest);
    expect(await Bun.file(join(scanDir, "report.md")).exists()).toBe(false);
  },
);

test("recovered admission does not repeat successful managed finalization", async () => {
  const scanDir = await copyCompletedScan(await temporaryDirectory());
  const file = join(scanDir, "findings.json");
  const saved = await readFile(file);
  await writeFile(file, "interrupted synthetic artifact");
  const finalizedUsage = { input_tokens: 13, output_tokens: 5 };
  let finalizations = 0;
  let recoveries = 0;
  const result = await runEvents(scanDir, completedEvents("standard-thread"), {
    workbenchValidated: true,
    onFinalize: async () => {
      finalizations++;
      return finalizedUsage;
    },
    recoverCompletion: async () => {
      recoveries++;
      await writeFile(file, saved);
      return {
        threadId: "standard-thread",
        status: "completed",
        finalResponse: "Recovered synthetic scan.",
        usage: null,
        lastStreamError: null,
      };
    },
  });
  expect(recoveries).toBe(1);
  expect(finalizations).toBe(1);
  expect(result.turnResult.usage).toEqual(finalizedUsage);
});

test("managed admission rechecks historical findings without accepted authority", async () => {
  const scanDir = await temporaryDirectory();
  const path = join(scanDir, "findings.json");
  const saved = JSON.stringify(
    report({ root_cause: { summary: "Unaccepted legacy detail." } }),
  );
  await writeFile(
    join(scanDir, "scan-manifest.json"),
    JSON.stringify({ scan }),
  );
  await writeFile(join(scanDir, "coverage.json"), JSON.stringify(coverage));
  await writeFile(path, saved);
  const onFinalize = mock(async () => null);
  await expect(
    runEvents(scanDir, completedEvents(), {
      scanId,
      workbenchValidated: true,
      acceptedFindings: () => false,
      onFinalize,
    }),
  ).rejects.toThrow("root_cause");
  expect(onFinalize).toHaveBeenCalledTimes(1);
  expect(await readFile(path, "utf8")).toBe(saved);
});
