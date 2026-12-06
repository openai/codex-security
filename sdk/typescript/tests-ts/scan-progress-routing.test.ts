import { Database } from "bun:sqlite";
import { afterEach, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { resolvePluginPython, runWorkbench } from "../src/runtime.js";
import { workbenchArgs } from "../src/workbench-arguments.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { execNodePython } from "./support/python-probe.js";
import { createTemporaryDirectories } from "./support/temporary-directories.js";
import { scanRegistrationArguments } from "./support/workbench-command.js";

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
  const python = await resolvePluginPython({ environment });
  const options = { pluginRoot: PLUGIN_ROOT, environment, python };
  const { scanId } = await runWorkbench(
    options,
    scanRegistrationArguments(repository, scanDirectory, mode),
  );
  if (typeof scanId !== "string") throw new Error("Missing registered ID");
  const withoutPython = { ...options, python: join(root, "missing-python") };
  const args = pollArgs(scanId);
  const poll = () => runWorkbench(withoutPython, args);
  async function compare() {
    const expected = JSON.parse(
      execNodePython(
        python,
        [
          "-X",
          "utf8",
          join(PLUGIN_ROOT, "scripts", "workbench_db.py"),
          ...args,
        ],
        environment,
      ),
    );
    const actual = await poll();
    expect(actual).toEqual(expected);
    return actual;
  }
  return {
    root,
    scanId,
    options,
    withoutPython,
    poll,
    compare,
    databasePath: join(stateDirectory, "workbench.sqlite3"),
  };
}

test("registered standard polls without Python read committed progress during a write", async () => {
  const { scanId, options, databasePath, poll, compare } = await register();
  using writer = new Database(databasePath);
  writer.run("UPDATE scan_progress SET scope_file_count = NULL");
  const before = await compare();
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
  expect(await poll()).toEqual(before);
  writer.run("COMMIT");
  expect(await compare()).not.toEqual(before);
  await runWorkbench(options, ["cancel-scan", "--scan-id", scanId]);
  expect(await compare()).toMatchObject({
    scan: { progress: { status: "canceled" } },
  });
});

test("registered Deep polls without Python follow run, worker and parent transitions", async () => {
  const { root, scanId, options, databasePath, compare } =
    await register("deep");
  await compare();
  await runWorkbench(
    options,
    workbenchArgs("begin-deep-scan", {
      scanId,
      threadId: "synthetic-thread",
      scanRoot: join(root, "scans"),
      workflowVersion: "deep-scan-mcp/v1",
    }),
  );
  await compare();
  using writer = new Database(databasePath);
  for (const transition of [
    `UPDATE deep_scan_runs SET phase = 'discovery', max_discovery_runs = 10;
     WITH workers(id, kind, status) AS (
       VALUES ('first', 'discovery', 'running'), ('second', 'discovery', 'queued'),
              ('dedup', 'dedup', 'running')
     )
     INSERT INTO deep_scan_workers
       (id, scan_id, kind, status, prompt_path, artifact_dir, created_at, updated_at)
       SELECT workers.id, scan_id, kind, workers.status, 'prompt.md', 'artifacts',
              created_at, updated_at FROM workers CROSS JOIN deep_scan_runs;`,
    `UPDATE deep_scan_workers SET status = 'succeeded', merge_state = 'buffered' WHERE id = 'first';
     UPDATE deep_scan_runs SET completion_sequence = 1;`,
    "UPDATE deep_scan_workers SET status = 'canceled' WHERE id = 'second';",
    "UPDATE deep_scan_workers SET merge_state = 'merged' WHERE id = 'first';",
    "UPDATE deep_scan_runs SET phase = 'reducing';",
    "UPDATE deep_scan_runs SET phase = 'terminal';",
  ]) {
    writer.transaction(() => writer.run(transition))();
    await compare();
  }
  await runWorkbench(options, ["cancel-scan", "--scan-id", scanId]);
  expect(await compare()).toMatchObject({
    scan: {
      progress: {
        status: "canceled",
        independentReviews: { consolidating: false },
      },
    },
  });
});

test("progress polls do not initialize state or apply pending migrations", async () => {
  const { root, scanId, withoutPython, databasePath, compare, poll } =
    await register();
  const missing = join(root, "missing");
  await expect(
    runWorkbench(
      { ...withoutPython, stateDirectory: missing },
      pollArgs(scanId),
    ),
  ).rejects.toThrow();
  expect(existsSync(missing)).toBe(false);
  await expect(
    runWorkbench(withoutPython, pollArgs(randomUUID())),
  ).rejects.toThrow("scan not found");
  await expect(
    runWorkbench(
      { ...withoutPython, signal: AbortSignal.abort() },
      pollArgs(scanId),
    ),
  ).rejects.toMatchObject({ name: "AbortError" });
  const expected = await compare();
  using writer = new Database(databasePath);
  writer.run("DELETE FROM schema_migrations");
  expect(await poll()).toEqual(expected);
  expect(writer.query("SELECT * FROM schema_migrations").all()).toEqual([]);
});

test("prefix lookups and full scan requests keep their Python dispatch", async () => {
  const { scanId, options, withoutPython, compare } = await register();
  const expected = await compare();
  const prefix = pollArgs(scanId.slice(0, 8));
  expect(await runWorkbench(options, prefix)).toEqual(expected);
  for (const args of [
    prefix,
    workbenchArgs("get-scan", { scanId }),
    [...pollArgs(scanId), "--model-thread-id", "synthetic-thread"],
  ]) {
    await expect(runWorkbench(withoutPython, args)).rejects.toThrow();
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
