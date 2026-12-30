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
import {
  runDeepScan,
  DIRECT_DEEP_SCAN_CONTROL_USAGE,
} from "../src/deep-scan.js";
import { ScanCostTracker } from "../src/cost.js";
import { writeSession } from "./support/usage-rollout.js";
import { CodexSecurityError } from "../src/errors.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach);

async function fixture() {
  const root = await temporaryDirectory();
  const repository = await temporaryDirectory();
  const pluginRoot = join(root, "plugin");
  const home = join(root, "home");
  await mkdir(home, { mode: 0o700 });
  await mkdir(join(pluginRoot, "mcp"), { recursive: true });
  await mkdir(join(pluginRoot, "scripts"), { recursive: true });
  const module = new URL(
    "../tests-ts/fixtures/direct-engine.mjs",
    import.meta.url,
  );
  for (const path of [
    "mcp/server.mjs",
    "mcp/permission-profile-preflight.mjs",
    "scripts/codex_profile.mjs",
  ])
    await copyFile(module, join(pluginRoot, path));
  return async function request(name = "scan", env: NodeJS.ProcessEnv = {}) {
    const scanDir = join(root, name);
    await mkdir(scanDir);
    return {
      preflightCommand: { command: "/synthetic/codex" },
      repository,
      pluginRoot,
      scanDir,
      scanId: name,
      prompt: "Review fixture.",
      signal: new AbortController().signal,
      codexOptions: {
        env: {
          // Node launches itself; Bun resolves a separate trusted Node.
          PATH: process.versions["bun"] ? process.env["PATH"]! : "",
          CODEX_HOME: home,
          CODEX_SECURITY_SCAN_DIR: scanDir,
          ...env,
        },
      },
    };
  };
}

test("concurrent scans isolate the engine credentials, request and worker snapshot", async () => {
  const request = await fixture();
  const prepared = await Promise.all(
    ["one", "two"].map(async (name) => {
      const options = await request(name);
      const staged = join(options.scanDir, "staged plugin");
      const skill = join(staged, "skills", "security-scan");
      await mkdir(skill, { recursive: true });
      await writeFile(join(skill, "SKILL.md"), name);
      const env = {
        ...options.codexOptions.env,
        CODEX_SECURITY_PLUGIN_ROOT: staged,
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: join(
          options.scanDir,
          "snapshot.toml",
        ),
        ENGINE_THREAD_ID: "thread-" + name,
        AWS_PROFILE: name,
        CODEX_API_KEY: "superseded",
      };
      return {
        ...options,
        preflightCommand: {
          ...options.preflightCommand,
          args: ["--profile", name],
        },
        codexOptions: {
          apiKey: name + "-key",
          env,
          config: { model: name },
          configOverrides: ['permissions.scan.filesystem={":root"="read"}'],
        },
      };
    }),
  );
  const turns = await Promise.all(
    prepared.map(async (options) => {
      const { scanId: name, scanDir, codexOptions } = options;
      const baseline = { ...codexOptions.env };
      const events = await Array.fromAsync(runDeepScan(options));
      const actual = JSON.parse(
        await readFile(join(scanDir, "received.json"), "utf8"),
      );
      assert.partialDeepStrictEqual(actual, {
        key: name + "-key",
        profile: name,
        skill: name,
        snapshot: join(scanDir, "snapshot.toml"),
        ipc: false,
        request: {
          scanId: name,
          threadId: "thread-" + name,
          model: "synthetic-model",
          reasoningEffort: "high",
        },
      });
      const permission = actual.request.permissionProfile;
      assert.equal(permission.cwd, scanDir);
      assert.ok(permission.prompt.startsWith(options.prompt));
      assert.deepEqual(permission.commandArgs, ["--profile", name]);
      assert.deepEqual(permission.configOverrides, [
        'selected_model="' + name + '"',
        'permissions.scan.filesystem={":root"="read"}',
        "features.plugins=false",
      ]);
      assert.deepEqual(actual.command, ["--deep-scan-engine"]);
      assert.equal(actual.request.diagnosticsVersion, undefined);
      assert.equal(actual.bun, undefined);
      if (!process.versions["bun"])
        assert.equal(
          await realpath(actual.node),
          await realpath(process.execPath),
        );
      assert.deepEqual(codexOptions.env, baseline);
      assert.deepEqual(
        events.map((event) => event.type),
        ["thread.started", "turn.completed"],
      );
      assert.equal(events[0]!["thread_id"], "thread-" + name);
      return events[1]!["usage"] as Record<string, number>;
    }),
  );
  turns[0]!["input_tokens"] = 123;
  assert.equal(turns[1]!["input_tokens"], 0);
  assert.equal(DIRECT_DEEP_SCAN_CONTROL_USAGE.input_tokens, 0);
});

test("a throwing diagnostic sink leaves both quiet and reporting engines' outcomes intact", async () => {
  const request = await fixture();
  for (const old of [false, true]) {
    for (const mode of ["success", "failure"]) {
      const id = String(old) + mode;
      const diagnostics: unknown[] = [];
      const options = await request(id, {
        ENGINE_OLD: old ? "yes" : "",
        ENGINE_MODE: mode,
      });
      const events = runDeepScan({
        ...options,
        async onDiagnostic(fields) {
          diagnostics.push(fields);
          throw new Error("sink closed");
        },
      });
      assert.equal((await events.next()).value.type, "thread.started");
      if (mode === "failure")
        await assert.rejects(events.next(), {
          message: "first detail\nlast detail",
        });
      else assert.equal((await events.next()).value.type, "turn.completed");
      assert.deepEqual(
        diagnostics,
        old
          ? []
          : [
              {
                event: "worker",
                scanId: id,
                attempt: 2,
                retry: true,
                resumed: false,
              },
            ],
      );
    }
  }
});

test("direct completion retains the discovery worker and reducer usage", async () => {
  const request = await fixture();
  const options = await request();
  const { scanDir } = options;
  const codexHome = options.codexOptions.env.CODEX_HOME;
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
  const events = runDeepScan(options);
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

test("rejects an incomplete session before reporting thread startup", async () => {
  const request = await fixture();
  const options = await request("scan", { ENGINE_MODE: "missing-profile" });
  await assert.rejects(runDeepScan(options).next(), /permissionProfile/);
});

test("rejects invalid engine output and identifies silent exit failures", async () => {
  const request = await fixture();
  const invalid = "Deep Scan engine returned an invalid completion.";
  const foreign = "Deep Scan engine returned results for a different scan.";
  for (const [mode, message] of [
    ["wrong-id", foreign],
    ["wrong-path", foreign],
    ["null-result", invalid],
    ["silent-failure", "Deep Scan engine exited with code 7."],
  ] as const) {
    const options = await request(mode, { ENGINE_MODE: mode });
    await assert.rejects(Array.fromAsync(runDeepScan(options)), { message });
  }
});

test("malformed engine output retains the parser diagnostic and cause", async () => {
  const request = await fixture();
  const output = '{"scanId":invalid}';
  const options = await request("scan", { ENGINE_OUTPUT: output });
  await assert.rejects(
    Array.fromAsync(runDeepScan(options)),
    (error: unknown) => {
      assert.ok(error instanceof CodexSecurityError);
      assert.throws(() => JSON.parse(output), { message: error.message });
      assert.ok(error.cause instanceof SyntaxError);
      assert.equal(error.message, error.cause.message);
      return true;
    },
  );
});

test("a child that rejects the pending request retains its startup diagnostic", async () => {
  const request = await fixture();
  const options = await request("scan", { ENGINE_MODE: "startup-failure" });
  // Exceed pipe capacity so the child closes while the request is still in flight.
  const configOverrides = ['synthetic="' + "x".repeat(2 * 1024 * 1024) + '"'];
  await assert.rejects(
    Array.fromAsync(
      runDeepScan({
        ...options,
        codexOptions: { ...options.codexOptions, configOverrides },
      }),
    ),
    { message: "engine startup failure" },
  );
});

test("cancellation delivers EOF and waits for the child to finish cleanup", async () => {
  const request = await fixture();
  const options = await request("scan", { ENGINE_MODE: "wait" });
  const controller = new AbortController();
  const cause = new Error("stopped by caller");
  const events = runDeepScan({
    ...options,
    signal: controller.signal,
    onDiagnostic() {
      controller.abort(cause);
      throw new Error("sink closed");
    },
  });
  await assert.rejects(Array.fromAsync(events), (e) => e === cause);
  assert.equal(
    await readFile(join(options.scanDir, "stopped"), "utf8"),
    "stopped",
  );
});
