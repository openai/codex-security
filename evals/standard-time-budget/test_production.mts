import { hash } from "node:crypto";
import assert from "node:assert/strict";
import { existsSync, promises as fs } from "node:fs";
import { readFile, realpath, rm, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import test from "node:test";
import { temporaryDirectory } from "../../plugins/codex-security/mcp-app/tests/support/temporary-directories.ts";
import { runComparison } from "./experiment.mts";
import {
  createStandardRunner,
  preflightStandardEval,
  snapshotCodexExecutable,
} from "./production.mts";
import { prepareStandardEval } from "./fixtures.mts";

test("executable provenance follows the configured binary and its actual bytes", async (context) => {
  const root = await temporaryDirectory("time-budget-executable-");
  context.after(() => rm(root, { recursive: true, force: true }));
  const command = join(root, "codex.exe");
  for (const text of ["synthetic executable", "replaced executable"]) {
    await writeFile(command, text);
    assert.deepEqual(
      await snapshotCodexExecutable({ CODEX_CLI_PATH: command }),
      {
        command,
        files: [
          { path: await realpath(command), sha256: hash("sha256", text) },
        ],
      },
    );
  }
});

test("state cleanup failure saves the attempt and stops before the paired arm", async (context) => {
  const root = await temporaryDirectory("time-budget-cleanup-");
  const originalRm = fs.rm;
  context.after(async () => {
    context.mock.restoreAll();
    syncBuiltinESMExports();
    await originalRm(root, { recursive: true, force: true });
  });
  const prepared = await prepareStandardEval(root, "/synthetic/plugin");
  const outputRoot = join(root, "results");
  const states: string[] = [];
  const saved: Awaited<ReturnType<typeof runComparison>> = [];
  context.mock.method(fs, "rm", async (...args: Parameters<typeof fs.rm>) => {
    if (states.includes(String(args[0]))) {
      throw new Error("Synthetic state removal failure");
    }
    return originalRm(...args);
  });
  syncBuiltinESMExports();
  await assert.rejects(
    runComparison({
      prepared,
      config: { model: "eval-model", pairs: 2, budgetMinutes: 5 },
      run: createStandardRunner({
        stateRoot: join(root, "states"),
        outputRoot,
        createClient: (_config, dependencies) => {
          states.push(dependencies.environment["CODEX_SECURITY_STATE_DIR"]!);
          return {
            run: async (_target, options) => {
              await writeFile(join(options!.outputDir!, "partial.json"), "{}");
              throw new Error("Synthetic scan failure");
            },
            close: async () => {
              throw new Error("Synthetic client close failure");
            },
          };
        },
      }),
      onResult: async (record) => {
        saved.push(record);
      },
    }),
    /Synthetic state removal failure/,
  );
  assert.equal(states.length, 1);
  assert.equal(saved.length, 1);
  assert.equal(saved[0]!.status, "failed");
  assert.match(saved[0]!.error!, /Synthetic scan failure/);
  assert.match(saved[0]!.error!, /Synthetic client close failure/);
  assert.match(saved[0]!.error!, /Synthetic state removal failure/);
  assert.equal(existsSync(states[0]!), true);
  assert.equal(
    await readFile(
      join(outputRoot, "pair-1-baseline", "scan", "partial.json"),
      "utf8",
    ),
    "{}",
  );
});

test("the developer eval preflights API-key authentication and the production budget before staging", async () => {
  assert.throws(
    () => preflightStandardEval({}, 5),
    /requires OPENAI_API_KEY or CODEX_API_KEY/,
  );
  for (const name of ["OPENAI_API_KEY", "CODEX_API_KEY"]) {
    preflightStandardEval({ [name]: "synthetic-environment" }, 0.25);
  }
  assert.throws(
    () =>
      preflightStandardEval({ OPENAI_API_KEY: "synthetic-environment" }, 1e12),
    /deadline within the supported date range/,
  );
});

test("both arms use and record the requested effort even on failure", async (context) => {
  const root = await temporaryDirectory("time-budget-effort-");
  context.after(() => rm(root, { recursive: true, force: true }));
  const prepared = await prepareStandardEval(root, "/synthetic/plugin");
  for (const reasoningEffort of ["high", "provider-specific", undefined]) {
    const efforts: unknown[] = [];
    const records = await runComparison({
      prepared,
      config: {
        model: "eval-model",
        pairs: 1,
        budgetMinutes: 5,
        reasoningEffort,
      },
      run: createStandardRunner({
        stateRoot: join(root, "states"),
        outputRoot: join(root, String(reasoningEffort)),
        createClient: (config) => {
          efforts.push(config.codexOverrides?.model_reasoning_effort);
          return {
            run: async () => {
              throw new Error("Synthetic scan failure");
            },
            close: async () => {},
          };
        },
      }),
    });
    const expected = reasoningEffort ?? "xhigh";
    assert.deepEqual(efforts, [expected, expected]);
    assert.deepEqual(
      records.map((record) => record.reasoningEffort),
      efforts,
    );
    assert.ok(records.every((record) => record.status === "failed"));
  }
});
