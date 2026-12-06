import assert from "node:assert/strict";
import {
  copyFile,
  mkdir,
  readFile,
  realpath,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { afterEach, test } from "node:test";
import { setTimeout } from "node:timers/promises";
import {
  DIRECT_DEEP_SCAN_CONTROL_USAGE,
  DeepScanInterruptedError,
  type DirectDeepScanOptions,
  runDeepScan,
} from "../src/deep-scan.js";
import { ScanCostTracker } from "../src/cost.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { writeSession } from "./support/usage-rollout.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);

async function fixture() {
  const root = await temporaryDirectory();
  const pluginRoot = join(root, "plugin");
  await mkdir(join(pluginRoot, "mcp"), { recursive: true });
  await mkdir(join(pluginRoot, "scripts"));
  await mkdir(join(root, "codex-home"), { mode: 0o700 });
  await copyFile(
    join(PLUGIN_ROOT, "scripts", "codex_profile.mjs"),
    join(pluginRoot, "scripts", "codex_profile.mjs"),
  );
  await writeFile(
    join(pluginRoot, "mcp", "permission-profile-preflight.mjs"),
    `
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
let initializing = false;
export async function prepareCliDeepScanSession(options) {
  // Reproduce the native SQLite cold-start conflict while initialization does I/O.
  if (initializing) throw new Error('Concurrent native SQLite initialization');
  initializing = true;
  try {
    await writeFile(join(options.env.CODEX_HOME, 'initialized'), 'ready');
    return { threadId: options.env.SYNTHETIC_THREAD_ID,
    model: 'synthetic-model', reasoningEffort: 'high',
    permissionProfile: { configOverrides: options.configOverrides, commandArgs: options.commandArgs } };
  } finally { initializing = false; }
}
`,
  );
  await writeFile(
    join(pluginRoot, "mcp", "server.mjs"),
    `
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
const lines = createInterface({input: process.stdin});
const request = JSON.parse((await lines[Symbol.asyncIterator]().next()).value);
writeFileSync(process.env.SYNTHETIC_RECEIPT, JSON.stringify({
  request, ipc: !!process.send, argv: process.argv.slice(2), key: process.env.CODEX_API_KEY,
  execPath: process.execPath, bun: process.versions.bun,
  awsProfile: process.env.AWS_PROFILE, snapshot: process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH,
  skill: process.env.CODEX_SECURITY_PLUGIN_ROOT === undefined ? undefined
    : readFileSync(join(process.env.CODEX_SECURITY_PLUGIN_ROOT, 'skills', 'security-scan', 'SKILL.md'), 'utf8'),
}));
if (request.diagnosticsVersion === 1 && process.env.SYNTHETIC_OLD_ENGINE !== '1') {
  process.send({ event: 'discovery_worker_replaced', scanId: request.scanId, reason: 'tool error' });
}
if (process.env.SYNTHETIC_FAIL === '1') {
  process.stderr.write('first detail\\nlast detail');
  process.exitCode = 1;
  lines.close();
  process.stdin.destroy();
} else if (process.env.SYNTHETIC_PAUSED === '1') {
  process.stdout.write(JSON.stringify({ scanId: request.scanId, status: 'interrupted',
    error: 'Quota exceeded. Check your plan and billing details.' }) + '\\n');
  lines.close();
  process.stdin.destroy();
} else if (process.env.SYNTHETIC_WAIT === '1') {
  lines.once('close', () => { writeFileSync(process.env.SYNTHETIC_RECEIPT + '.stopped', 'stopped'); process.exit(0); });
  setInterval(() => {}, 1000);
} else {
  process.stdout.write(JSON.stringify({ scanId: request.scanId,
    manifestPath: join(process.env.CODEX_SECURITY_SCAN_DIR, 'scan-manifest.json') }) + '\\n');
  lines.close();
  process.stdin.destroy();
}
`,
  );

  const codexHome = join(root, "codex-home");
  const receipt = join(root, "engine.json");
  const env = {
    PATH: process.versions["bun"] ? process.env["PATH"]! : "",
    CODEX_HOME: codexHome,
    CODEX_SECURITY_SCAN_DIR: root,
    SYNTHETIC_THREAD_ID: "engine-session",
    SYNTHETIC_RECEIPT: receipt,
  };
  const run = (options: Partial<DirectDeepScanOptions> = {}) =>
    runDeepScan({
      preflightCommand: { command: "/synthetic/codex" },
      pluginRoot,
      repository: root,
      scanDir: root,
      scanId: "fixture",
      prompt: "Review fixture",
      signal: new AbortController().signal,
      codexOptions: { env },
      ...options,
    });
  return { root, pluginRoot, codexHome, receipt, env, run };
}

test("isolates direct engine credentials and runtime snapshots across concurrent scans", async () => {
  const { root, env, run } = await fixture();
  const events = await Promise.all(
    ["first", "second"].map(async (name) => {
      const scanDir = join(root, name);
      const receipt = join(root, `${name}.json`);
      await mkdir(scanDir);
      const staged = join(root, `staged plugin ${name}`);
      const skills = join(staged, "skills", "security-scan");
      await mkdir(skills, { recursive: true });
      await writeFile(join(skills, "SKILL.md"), `synthetic skill ${name}`);
      const environment = {
        ...env,
        SYNTHETIC_RECEIPT: receipt,
        SYNTHETIC_THREAD_ID: `thread-${name}`,
        CODEX_SECURITY_SCAN_DIR: scanDir,
        CODEX_SECURITY_PLUGIN_ROOT: staged,
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: join(
          scanDir,
          "private-snapshot.toml",
        ),
        AWS_PROFILE: `profile-${name}`,
      };
      const before = { ...environment };
      const collected = await Array.fromAsync(
        run({
          preflightCommand: {
            command: "/synthetic/codex",
            args: ["--config", `model_provider="provider_${name}"`],
          },
          scanDir,
          scanId: `scan-${name}`,
          codexOptions: {
            codexPathOverride: "/synthetic/codex",
            nativeProfile: `provider_${name}`,
            apiKey: `synthetic-key-${name}`,
            env: environment,
            config: { model: "synthetic-model" },
            configOverrides: ['permissions.scan.filesystem={":root"="read"}'],
          },
        }),
      );
      const saved = JSON.parse(await readFile(receipt, "utf8"));
      assert.partialDeepStrictEqual(saved, {
        key: `synthetic-key-${name}`,
        awsProfile: `profile-${name}`,
        skill: `synthetic skill ${name}`,
        snapshot: environment.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH,
        request: {
          scanId: `scan-${name}`,
          threadId: `thread-${name}`,
        },
      });
      assert.deepEqual(saved.argv, ["--deep-scan-engine"]);
      assert.equal(saved.ipc, false);
      assert.equal(saved.request.diagnosticsVersion, undefined);
      assert.deepEqual(saved.request.permissionProfile, {
        commandArgs: ["--config", `model_provider="provider_${name}"`],
        configOverrides: [
          'model="synthetic-model"',
          'permissions.scan.filesystem={":root"="read"}',
          "features.plugins=false",
        ],
      });
      assert.equal(saved.bun, undefined);
      if (!process.versions["bun"])
        assert.equal(
          await realpath(saved.execPath),
          await realpath(process.execPath),
        );
      assert.deepEqual(environment, before);
      return collected;
    }),
  );
  for (const run of events)
    assert.deepEqual(
      run.map((event) => event.type),
      ["thread.started", "turn.completed"],
    );
  const firstUsage = events[0]![1]!["usage"] as Record<string, number>;
  const secondUsage = events[1]![1]!["usage"] as Record<string, number>;
  firstUsage["input_tokens"] = 100;
  assert.equal(secondUsage["input_tokens"], 0);
  assert.equal(DIRECT_DEEP_SCAN_CONTROL_USAGE.input_tokens, 0);
});

test("a failing diagnostic sink cannot obscure coordinator completion or child errors", async () => {
  const { env, run } = await fixture();
  const observed: string[] = [];
  const collect = (flags: Record<string, string>) =>
    Array.fromAsync(
      run({
        codexOptions: { env: { ...env, ...flags } },
        async onDiagnostic(fields) {
          observed.push(String(fields["event"]));
          throw Error("unavailable sink");
        },
      }),
    );
  assert.equal(
    (await collect({ SYNTHETIC_OLD_ENGINE: "1" }))[1]?.type,
    "turn.completed",
  );
  assert.deepEqual(observed, []);
  assert.equal((await collect({}))[1]?.type, "turn.completed");
  await assert.rejects(collect({ SYNTHETIC_FAIL: "1" }), {
    message: "first detail\nlast detail",
  });
  assert.deepEqual(observed, [
    "discovery_worker_replaced",
    "discovery_worker_replaced",
  ]);
});

test("direct completion retains the discovery worker and reducer usage", async () => {
  const { root, run, codexHome, env } = await fixture();
  const scanDir = join(root, "scan");
  await mkdir(scanDir);
  const owner = "engine-session";
  const timestamp = "2026-07-26T12:00:00.000Z";
  await mkdir(join(codexHome, "sessions"));
  await writeFile(
    join(codexHome, "sessions", "owner.jsonl"),
    JSON.stringify({
      type: "session_meta",
      payload: { id: owner, cwd: scanDir, timestamp },
    }) + "\n",
  );
  const artifacts = join(scanDir, "artifacts");
  for (const [id, cwd, input, cache, write, output] of [
    [
      "discovery-session",
      join(artifacts, "deep_discovery", "workers", "1", "output"),
      1000,
      200,
      100,
      100,
    ],
    ["reducer-session", artifacts, 500, 50, 40, 60],
  ] as const)
    await writeSession(
      codexHome,
      id,
      {
        input_tokens: input,
        cached_input_tokens: cache,
        cache_write_input_tokens: write,
        output_tokens: output,
      },
      { cwd, timestamp: "2026-07-26T12:00:01.000Z" },
    );
  const events = run({
    scanDir,
    codexOptions: { env: { ...env, CODEX_SECURITY_SCAN_DIR: scanDir } },
  });
  const first = (await events.next()).value;
  assert.equal(first?.["thread_id"], owner);
  const tracker = new ScanCostTracker({
    codexHome,
    scanDirectory: scanDir,
    model: "gpt-6.1-sol",
  });
  tracker.recordUsage(DIRECT_DEEP_SCAN_CONTROL_USAGE, owner);
  tracker.start(owner);
  const running = await tracker.refresh();
  const completed = (await events.next()).value;
  assert.equal(completed?.type, "turn.completed");
  const final = await tracker.stop(completed?.["usage"]);
  assert.deepEqual(running.usage, {
    input_tokens: 1_500,
    cached_input_tokens: 250,
    cache_write_input_tokens: 140,
    output_tokens: 160,
    reasoning_output_tokens: 0,
    total_tokens: 1_660,
  });
  assert.notEqual(running.cost, null);
  assert.deepEqual(final.usage, running.usage);
  assert.deepEqual(final.cost, running.cost);
  assert.partialDeepStrictEqual(final.measurement, {
    usage: running.usage,
    cost: running.cost,
    coverage: "complete",
    threadCount: 3,
    missingThreadCount: 0,
  });
  assert.equal(final.cost?.cacheWriteInputTokensReported, undefined);
  assert.equal((await events.next()).done, true);
});

test("preserves engine diagnostics after a broken stdin pipe", async () => {
  const { pluginRoot, run, env } = await fixture();
  await writeFile(
    join(pluginRoot, "mcp", "server.mjs"),
    'process.stderr.write("synthetic engine startup failure"); process.exitCode = 23;',
  );
  // Exceed the control pipe capacity so the engine closes with a write pending.

  const events = run({
    codexOptions: {
      env,
      configOverrides: [`synthetic="${"x".repeat(2 * 1024 * 1024)}"`],
    },
  });
  await assert.rejects(
    Array.fromAsync(events),
    /synthetic engine startup failure/,
  );
});

test("cancellation waits for the engine to acknowledge EOF", async () => {
  const { receipt, run, env } = await fixture();
  const controller = new AbortController();
  const reason = new Error("Caller canceled");
  const events = run({
    signal: controller.signal,
    codexOptions: { env: { ...env, SYNTHETIC_WAIT: "1" } },
    onDiagnostic() {
      throw Error("closed sink");
    },
  });
  const done = Array.fromAsync(events).catch((error) => error);
  try {
    while (!(await readFile(receipt).catch(() => undefined))) {
      const early = await Promise.race([done, setTimeout(10)]);
      assert.equal(early, undefined);
    }
    controller.abort(reason);
    assert.equal(await done, reason);
    assert.equal(await readFile(receipt + ".stopped", "utf8"), "stopped");
  } finally {
    controller.abort(reason);
    await done;
  }
});

test("a quota-paused child reports interruption without a completed turn", async () => {
  const { root, run, env } = await fixture();
  const events = run({
    scanId: "paused-scan",
    codexOptions: { env: { ...env, SYNTHETIC_PAUSED: "1" } },
  });
  assert.equal((await events.next()).value?.type, "thread.started");
  await assert.rejects(events.next(), (error: unknown) => {
    assert.ok(error instanceof DeepScanInterruptedError);
    assert.equal(error.scanDir, root);
    assert.match(error.message, /Quota exceeded/);
    assert.match(error.message, /codex-security scans resume paused-scan/);
    return true;
  });
});
