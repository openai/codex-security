import { rejecting } from "./support/errors.js";
import { resolve } from "node:path";
import { expect, test, mock } from "bun:test";
import { dependencies, FakeSignals } from "./cli-fixtures.js";

import { expectCliExit } from "./support/cli-expect.js";

const result = {
  schemaVersion: 1 as const,
  assessedAt: "2026-06-01T00:00:00Z",
  scanId: "scan-example",
  rubricSha256: null,
  knowledgeBaseSha256: null,
  assessments: [],
};

test("forwards review settings and selected finding IDs for a saved scan prefix", async () => {
  const deps = dependencies();
  deps.classifyScanSeverity = async (scanId, options, history, surface) => {
    expect(scanId).toBe("scan_prefix");
    expect(options!.classificationRuns).toBe(10);
    expect(options!.rubricPath).toBe(
      resolve(deps.currentDirectory(), "policy.md"),
    );
    expect(options!.knowledgeBasePaths).toEqual([
      resolve(deps.currentDirectory(), "context.md"),
    ]);
    expect(options!.findingIds).toEqual(["finding-one", "finding-two"]);
    expect(options!.reprocess).toBe(true);
    expect(options!.model).toBe("synthetic-model");
    expect(options!.reasoningEffort).toBe("high");
    expect(history?.runWorkbench).toBe(deps.runWorkbench);
    expect(surface).toBe("cli");
    return result;
  };
  const { stdout } = await expectCliExit(
    0,
    [
      "classify-severity",
      "--scan",
      "scan_prefix",
      "--runs",
      "10",
      "--rubric",
      "policy.md",
      "--knowledge-base",
      "context.md",
      "--findingId",
      "finding-one",
      "--findingId",
      "finding-two",
      "--model",
      "synthetic-model",
      "--effort",
      "high",
      "--reprocess",
      "--json",
    ],
    deps,
  );
  expect(JSON.parse(stdout)).toEqual(result);
});

test("classify-severity accepts external scan directories and uses the default rubric when none is supplied", async () => {
  const deps = dependencies();
  let called = false;
  deps.classifyScanDirectorySeverity = async (directory, options, surface) => {
    called = true;
    expect(directory).toBe(resolve(deps.currentDirectory(), "saved scan"));
    expect(options!.rubricPath).toBeUndefined();
    expect(options!.reprocess).toBe(false);
    expect(options!.classificationRuns).toBe(3);
    expect(options!.findingIds).toBeUndefined();
    expect(surface).toBe("cli");
    return result;
  };
  await expectCliExit(
    0,
    ["classify-severity", "--scan-dir", "saved scan", "--json"],
    deps,
  );
  expect(called).toBe(true);
});

test("classify-severity rejects missing or conflicting selectors and surfaces SDK errors", async () => {
  const deps = dependencies();
  const classifyScanSeverity = mock(rejecting("The scan is incomplete"));
  deps.classifyScanSeverity = classifyScanSeverity;
  for (const args of [[], ["--scan", "latest", "--scan-dir", "saved"]]) {
    await expectCliExit(2, ["classify-severity", ...args], deps);
  }
  expect(classifyScanSeverity).toHaveBeenCalledTimes(0);
  const { stderr } = await expectCliExit(
    2,
    ["classify-severity", "--scan", "latest"],
    deps,
  );
  expect(stderr).toBe("codex-security: The scan is incomplete\n");
});

test.each([
  ["SIGINT", 130],
  ["SIGTERM", 143],
] as const)(
  "classification forwards %s and removes listeners",
  async (signal, expectedCode) => {
    const signals = new FakeSignals();
    const deps = dependencies({ signals });
    let historySignal: AbortSignal | undefined;
    deps.runWorkbench = async (_args, _input, receivedSignal) => {
      historySignal = receivedSignal;
      signals.emit(signal);
      receivedSignal?.throwIfAborted();
      throw new Error("History lookup did not observe cancellation");
    };
    await expectCliExit(
      expectedCode,
      ["classify-severity", "--scan", "latest"],
      deps,
    );
    expect(historySignal!.reason).toBe(signal);
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  },
);

test("publication forwards selected finding IDs only to Linear", async () => {
  const deps = dependencies();
  deps.publishScan = async (_directory, options) => {
    expect(options!.findingIds).toEqual(["finding-one", "finding-two"]);
    return {
      scanId: "scan-example",
      uploadId: "scan-example",
      destination: { type: "linear", teamId: "team-example" },
      created: [],
      failed: [],
      counts: { findings: 0, created: 0, failed: 0 },
      dryRun: true,
      issues: [],
    };
  };
  await expectCliExit(
    0,
    [
      "publish",
      "scan",
      "--scan-dir",
      "saved",
      "--to",
      "linear",
      "--linear-team",
      "team-example",
      "--finding-id",
      "finding-one",
      "--finding-id",
      "finding-two",
      "--dry-run",
      "--json",
    ],
    deps,
  );
  const { stderr: err } = await expectCliExit(
    2,
    [
      "publish",
      "scan",
      "--scan-dir",
      "saved",
      "--to",
      "custom",
      "--findings-url",
      "http://localhost:3000",
      "--finding-id",
      "finding-one",
    ],
    deps,
  );
  expect(err).toContain("--finding-id is only supported with --to linear");
});

test("rejects invalid review counts before lookup or protocol startup", async () => {
  const deps = dependencies();
  const classify = mock(async () => result);
  deps.classifyScanSeverity = classify;
  for (const value of ["0", "11", "1.5", "invalid"]) {
    await expectCliExit(
      2,
      ["classify-severity", "--scan", "latest", "--runs", value],
      deps,
    );
    const { stderr: err } = await expectCliExit(
      2,
      ["classify-severity", "--records", "--runs", value],
      deps,
    );
    expect(err).toContain("an integer from 1 to 10");
  }
  await expectCliExit(
    2,
    ["classify-severity", "--records", "--runs=1", "--runs=10"],
    deps,
  );
  expect(classify).not.toHaveBeenCalled();
});
