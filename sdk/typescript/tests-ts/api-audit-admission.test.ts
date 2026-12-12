import { strToU8, zipSync } from "fflate";
import { resolvePluginPath } from "../src/runtime.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { runScanEvents } from "../src/api.js";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, mock, test } from "bun:test";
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

test.each(["directory", "zip"])(
  "accepted older %s plugin does not supply the SDK admission reader",
  async (kind) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    await mkdir(repository);
    const manifest = JSON.stringify({
      name: "codex-security",
      version: "0.1.0",
    });
    const oldHelper =
      "throw new Error('The older CLI-only helper must not be imported.');";
    let selected: string;
    if (kind === "directory") {
      const plugin = join(root, "older-plugin");
      await mkdir(join(plugin, ".codex-plugin"), { recursive: true });
      await mkdir(join(plugin, "mcp"));
      await writeFile(join(plugin, ".codex-plugin/plugin.json"), manifest);
      await writeFile(join(plugin, "mcp/helpers.mjs"), oldHelper);
      selected = await resolvePluginPath(plugin, join(root, "bootstrap"));
    } else {
      const archive = join(root, "older-plugin.zip");
      await writeFile(
        archive,
        zipSync({
          "release/.codex-plugin/plugin.json": strToU8(manifest),
          "release/mcp/helpers.mjs": strToU8(oldHelper),
        }),
      );
      selected = await resolvePluginPath(archive, join(root, "bootstrap"));
    }
    const scanDir = await copyCompletedScan(root);
    const marker = new Error("The enclosing finalizer was reached.");
    let finalizations = 0;
    const error = await runScanEvents({
      thread: {
        id: "standard-thread",
        async runStreamed() {
          return { events: completedEvents("standard-thread") };
        },
      },
      events: completedEvents("standard-thread"),
      signal: new AbortController().signal,
      scanDir,
      pluginRoot: selected,
      expectation: {
        repository,
        repositoryRevision: null,
        target: { kind: "repository", paths: [] },
        mode: "standard",
        pluginVersion: "0.1.0",
      },
      onFinalize: async () => {
        finalizations++;
        throw marker;
      },
    }).catch((error: unknown) => error);
    expect(error).toBe(marker);
    expect(finalizations).toBe(1);
  },
);

test.each([false, true])(
  "recovered admission retries only unfinished managed finalization (initial failure: %s)",
  async (failFirstFinalization) => {
    const scanDir = await copyCompletedScan(await temporaryDirectory());
    const findingsPath = join(scanDir, "findings.json");
    const findings = await readFile(findingsPath);
    await writeFile(findingsPath, "synthetic incomplete JSON");
    let finalizations = 0;
    let recoveries = 0;
    const finalizedUsage = {
      input_tokens: 30,
      cached_input_tokens: 10,
      output_tokens: 5,
    };
    const result = await runScanEvents({
      thread: { id: "recovery-thread" },
      events: completedEvents("recovery-thread"),
      signal: new AbortController().signal,
      scanDir,
      pluginRoot: PLUGIN_ROOT,
      expectation: {
        repository: "/repository",
        repositoryRevision: "deadbeef",
        target: { kind: "repository", paths: [] },
        mode: "standard",
        pluginVersion: "0.1.0",
      },
      workbenchValidated: true,
      onFinalize: async () => {
        finalizations++;
        if (failFirstFinalization && finalizations === 1)
          throw new Error("Synthetic interrupted finalization.");
        return finalizedUsage;
      },
      recoverCompletion: async () => {
        recoveries++;
        await writeFile(findingsPath, findings);
        return {
          status: "completed",
          threadId: "recovery-thread",
          finalResponse: "Recovered synthetic completion.",
          usage: { input_tokens: 1, output_tokens: 1 },
          lastStreamError: null,
        };
      },
    });
    expect(recoveries).toBe(1);
    expect(finalizations).toBe(failFirstFinalization ? 2 : 1);
    expect(result.turnResult.usage).toEqual(finalizedUsage);
  },
);
