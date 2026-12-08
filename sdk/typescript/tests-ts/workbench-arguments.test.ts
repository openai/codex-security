import { Database } from "bun:sqlite";
import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, symlink } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runWorkbench } from "../src/runtime.js";
import {
  measuredScanCost,
  measurementFromUsage,
} from "../src/scan-measurement.js";
import { workbenchArgs } from "../src/workbench-arguments.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { scanRegistrationArguments } from "./support/workbench-command.js";

// The source plugin serves the same Python protocol without the bundled Node helpers.
const externalPlugin = fileURLToPath(
  new URL("../../../plugins/codex-security/", import.meta.url),
);
const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "workbench-arguments-",
);
afterEach(cleanup);

function pollArgs(scanId: string) {
  return workbenchArgs("get-scan", { scanId, progressOnly: true });
}

async function register() {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const scanDirectory = join(root, "scan");
  const stateDirectory = join(root, "saved state λ");
  await mkdir(repository);
  await mkdir(scanDirectory, { mode: 0o700 });
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_SECURITY_STATE_DIR: stateDirectory,
    CODEX_HOME: join(root, "codex-home"),
    CODEX_SQLITE_HOME: join(root, "codex-sqlite"),
    CODEX_STATE_DB: "",
  };
  const options = { pluginRoot: PLUGIN_ROOT, environment };
  const workbench = (args: string[]) => runWorkbench(options, args);
  const python = join(root, "missing-python");
  const registration = await workbench(
    scanRegistrationArguments(repository, scanDirectory),
  );
  const scanId = registration["scanId"] as string;
  return {
    root,
    scanId,
    workbench,
    databasePath: join(stateDirectory, "workbench.sqlite3"),
    read: (
      args = pollArgs(scanId),
      overrides: { stateDirectory?: string; signal?: AbortSignal } = {},
    ) => runWorkbench({ ...options, python, ...overrides }, args),
    reference: () =>
      runWorkbench(
        { pluginRoot: externalPlugin, environment },
        pollArgs(scanId),
      ),
  };
}

test("workbench arguments preserve field order, values, and repeated flags", () => {
  expect(
    workbenchArgs("fixture-command", {
      scanId: "scan-example",
      registrationJsonStdin: true,
      archiveExisting: false,
      parentScanId: undefined,
      offset: 0,
      negative: -1e30,
      name: "",
      query: "--query\nUTF-8 λ\0",
      inputWorkerId: ["worker-2", "worker-1", "worker-2"],
      omittedWorkerId: [],
    }),
  ).toEqual([
    "fixture-command",
    "--scan-id",
    "scan-example",
    "--registration-json-stdin",
    "--offset",
    "0",
    "--negative=-1e+30",
    "--name",
    "",
    "--query=--query\nUTF-8 λ\0",
    "--input-worker-id",
    "worker-2",
    "--input-worker-id",
    "worker-1",
    "--input-worker-id",
    "worker-2",
  ]);
});

test.each(["fail-scan", "cancel-scan"])(
  "persists large worker coverage through %s at the process boundary",
  async (command) => {
    const { scanId, workbench } = await register();
    const coverageScope = Array.from({ length: 1600 }, (_, index) => {
      const suffix = String(index).padStart(12, "0");
      return [
        `thread:00000000-0000-4000-8000-${suffix}`,
        `worker-attempt:10000000-0000-4000-8000-${suffix}`,
      ];
    }).flat();
    const payload = JSON.stringify(
      measuredScanCost({
        ...measurementFromUsage(
          { input_tokens: 40, output_tokens: 5 },
          "unpriced",
        ),
        coverage: "partial",
        coverageScope,
        threadCount: 1600,
        missingThreadCount: 1,
      }),
    );
    // A realistic Deep Scan scope can exceed Linux's per-argument byte limit.
    expect(Buffer.byteLength(payload)).toBeGreaterThan(128 * 1024);
    await workbench(
      workbenchArgs(command, {
        scanId,
        message: command === "fail-scan" ? "--synthetic failure" : undefined,
        costJson: payload,
      }),
    );
    const stored = await workbench(["get-scan", "--scan-id", scanId]);
    expect(stored["scan"]).toMatchObject({
      progress: { status: command === "fail-scan" ? "failed" : "canceled" },
      usage: {
        source: "codex_runtime",
        coverage: "partial",
        coverageScope,
        threadCount: 1600,
        missingThreadCount: 1,
        cacheWriteInputTokensReported: false,
        inputTokens: 40,
        cachedInputTokens: 0,
        cacheWriteInputTokens: 0,
        outputTokens: 5,
        reasoningOutputTokens: 0,
        totalTokens: 45,
      },
    });
    expect(stored["scan"]).not.toHaveProperty("cost");
  },
);

test("standard polls without Python match the external plugin during a write", async () => {
  const { databasePath, read, reference } = await register();
  using writer = new Database(databasePath);
  writer.run("UPDATE scan_progress SET scope_file_count = NULL");
  const before = await reference();
  writer.run("BEGIN IMMEDIATE");
  writer.run("UPDATE scans SET phase = 'discovery'");
  writer.run(
    `UPDATE scan_progress
     SET scope_file_count = 5, review_items_completed = 2, review_items_total = 3,
         reportable_findings_count = 1, phase_items_completed = 4, phase_items_total = 6,
         phase_progress_unit = 'review_receipts', preflight_checks_completed = 7,
         preflight_checks_total = 8, preflight_issues_json = ?, deep_review_pass = 2,
         updated_at = '2026-01-02T03:04:05Z'`,
    [JSON.stringify([{ title: "synthetic\0issue λ", detail: "check" }])],
  );
  expect(await read()).toEqual(before);
  writer.run("COMMIT");
  const after = await reference();
  expect(after).not.toEqual(before);
  expect(await read()).toEqual(after);
});

test("progress polls do not initialize state or apply pending migrations", async () => {
  const { root, scanId, read, databasePath, reference } = await register();
  const missing = join(root, "missing");
  const args = pollArgs(scanId);
  await expect(read(args, { stateDirectory: missing })).rejects.toThrow();
  expect(existsSync(missing)).toBe(false);
  if (process.platform !== "win32") {
    // SQLite would collapse the missing component and open the existing database.
    const stateDirectory = `${dirname(databasePath)}/missing/..`;
    await expect(read(args, { stateDirectory })).rejects.toThrow();
  }
  await expect(read(pollArgs(randomUUID()))).rejects.toThrow("scan not found");
  await expect(
    read(args, { signal: AbortSignal.abort() }),
  ).rejects.toMatchObject({ name: "AbortError" });
  const expected = await reference();
  using writer = new Database(databasePath);
  writer.run("DELETE FROM schema_migrations");
  expect(await read()).toEqual(expected);
  expect(writer.query("SELECT * FROM schema_migrations").all()).toEqual([]);
});

test("prefix lookups and full scan requests keep their Python dispatch", async () => {
  const { scanId, read } = await register();
  for (const args of [
    pollArgs(scanId.slice(0, 8)),
    workbenchArgs("get-scan", { scanId }),
    [...pollArgs(scanId), "--model-thread-id", "synthetic-thread"],
  ]) {
    await expect(read(args)).rejects.toThrow();
  }
});

test.skipIf(process.platform === "win32")(
  "progress polls resolve a long symlink to the registered state directory",
  async () => {
    const { root, databasePath, read, reference } = await register();
    const parent = join(root, ...Array<string>(3).fill("a".repeat(180)));
    const stateDirectory = join(parent, "alias");
    await mkdir(parent, { recursive: true });
    await symlink(dirname(databasePath), stateDirectory);
    expect(await read(undefined, { stateDirectory })).toEqual(
      await reference(),
    );
  },
);
