import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
import { legacyFindings } from "./plugin-root.js";
import { completedEvents, runEvents } from "./support/api-events.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach);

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

const example = (await legacyFindings()).findings[0]!;
function report(fields: Record<string, unknown> = {}) {
  return { scanId, findings: [{ ...example, identity: undefined, ...fields }] };
}

const reversed = { path: "extract.py", startLine: 48, endLine: 47 };
const evidence = {
  id: "source",
  label: "Read",
  code: "read(input)",
  explanation: "Input reaches a read.",
  ...reversed,
};
test.each([
  ["legacy partial coverage", {}, undefined],
  [
    "unfinished checkpoint",
    { scan: { ...scan, complete: false } },
    /unfinished audit checkpoint/,
  ],
  [
    "mismatched scan ID",
    { findings: { ...report(), scanId: "other" } },
    /different scan/,
  ],
  [
    "mismatched legacy coverage ID",
    { coverage: { ...coverage, scanId: "other" } },
    /different scan/,
  ],
  ["missing findings", { findings: { scanId } }, /findings/],
  [
    "legacy details",
    {
      findings: report({
        validation: { method: null, limitations: "Legacy limitation." },
      }),
    },
    /validation/,
  ],
  [
    "reversed lines",
    { findings: report({ locations: [reversed] }) },
    /locations\[0\]\.endLine must not precede startLine/,
  ],
  [
    "reversed typed evidence",
    { findings: report({ codeEvidence: [evidence] }) },
    /codeEvidence\[0\]\.endLine must not precede startLine/,
  ],
] as const)(
  "Standard admission before finalization with %s",
  async (_name, changes, error) => {
    const input = { scan, findings: report(), coverage, ...changes };
    const scanDir = await temporaryDirectory();
    const path = join(scanDir, "scan-manifest.json");
    const manifest = JSON.stringify({ scan: input.scan });
    await writeFile(path, manifest);
    await writeFile(
      join(scanDir, "findings.json"),
      JSON.stringify(input.findings),
    );
    await writeFile(
      join(scanDir, "coverage.json"),
      JSON.stringify(input.coverage),
    );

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
