import { Database } from "bun:sqlite";
import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { resolvePluginPython, runWorkbench } from "../src/runtime.js";
import { workbenchArgs } from "../src/workbench-arguments.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createTemporaryDirectories } from "./support/temporary-directories.js";
import {
  scanRegistrationArguments,
  workbenchCommand,
} from "./support/workbench-command.js";

const directories = createTemporaryDirectories(true);
afterEach(directories.cleanup);

function pollArgs(scanId: string) {
  return workbenchArgs("get-scan", { scanId, progressOnly: true });
}

async function register(mode: "standard" | "deep" = "standard") {
  const root = await directories.create("progress-poll-");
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
  };
  const command = workbenchCommand(
    await resolvePluginPython({ environment }),
    () => environment,
  );
  const withoutPython = {
    pluginRoot: PLUGIN_ROOT,
    environment,
    python: join(root, "missing-python"),
  };
  const registration = await command(
    scanRegistrationArguments(repository, scanDirectory, mode),
  );
  const scanId = registration["scanId"] as string;
  return {
    root,
    scanId,
    command,
    databasePath: join(stateDirectory, "workbench.sqlite3"),
    read: (
      args = pollArgs(scanId),
      overrides: { stateDirectory?: string; signal?: AbortSignal } = {},
    ) => runWorkbench({ ...withoutPython, ...overrides }, args),
    // A prefix exercises the Python protocol against the same registered scan.
    reference: () => command(pollArgs(scanId.slice(0, 8))),
  };
}

test("registered standard polls without Python read committed progress during a write", async () => {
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

test("registered Deep polls without Python follow the run through cancellation", async () => {
  const { root, scanId, command, read, reference } = await register("deep");
  expect(await read()).not.toHaveProperty("scan.progress.independentReviews");
  await command(
    workbenchArgs("begin-deep-scan", {
      scanId,
      threadId: "synthetic-thread",
      scanRoot: join(root, "scans"),
      workflowVersion: "deep-scan-mcp/v1",
    }),
  );
  const started = await read();
  expect(started).toEqual(await reference());
  expect(started).toHaveProperty("scan.progress.independentReviews", {
    active: 0,
    completed: 0,
    maximum: 40,
    consolidating: false,
  });
  await command(["cancel-scan", "--scan-id", scanId]);
  expect(await read()).toHaveProperty("scan.progress.status", "canceled");
});

test("progress polls do not initialize state or apply pending migrations", async () => {
  const { root, scanId, read, databasePath, reference } = await register();
  const missing = join(root, "missing");
  const args = pollArgs(scanId);
  await expect(read(args, { stateDirectory: missing })).rejects.toThrow();
  expect(existsSync(missing)).toBe(false);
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

test("an external plugin receives its own Python get-scan request", async () => {
  const pluginRoot = await directories.create("external-progress-");
  await mkdir(join(pluginRoot, "scripts"));
  await writeFile(
    join(pluginRoot, "scripts", "workbench_db.py"),
    'import json, sys\nprint(json.dumps({"arguments": sys.argv[1:]}))\n',
  );
  const args = pollArgs(randomUUID());
  expect(
    await runWorkbench({ pluginRoot, environment: process.env }, args),
  ).toEqual({ arguments: args });
});
