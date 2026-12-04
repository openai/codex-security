import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { json } from "node:stream/consumers";
import { stringify } from "smol-toml";
import type { JsonObject } from "../../src/types.js";
import { nativeConfigOverrides } from "../assertions.ts";
import { mockWorkerSpawn } from "../deep_scan_cancellation_cases.ts";
import {
  CodexSdkWorkerExecutor,
  workerRequest,
} from "../deep_scan_executor_fixture.ts";
import { restoreEnv, saveEnv } from "./environment.ts";
import {
  emptyWorkerPermissionProfile,
  trustedParentSandbox,
} from "./fake-codex-fixture.ts";
import { fakeCodexSource } from "./fake-codex-source.ts";
import { readJson } from "./json.ts";

const launches = await replayWorker(
  process.argv[2]!,
  (await json(process.stdin)) as JsonObject,
);
process.stdout.write(JSON.stringify(launches));

async function replayWorker(root: string, config: JsonObject) {
  const home = join(root, "worker-home");
  await mkdir(home);
  await writeFile(join(home, "config.toml"), "");
  const workerConfig = join(root, "worker-runtime.toml");
  await writeFile(workerConfig, stringify({ worker_runtime: config }));
  const marker = join(root, "worker-invocation.json");
  const fake = join(root, "worker-codex.mjs");
  await writeFile(
    fake,
    fakeCodexSource(
      emptyWorkerPermissionProfile,
      true,
      { account: null, requiresOpenaiAuth: false },
      join(root, "worker-preflight.json"),
    ),
  );
  const prompt = join(root, "worker-prompt.md");
  await writeFile(prompt, "Synthetic replay settings check.");
  const environment = {
    CODEX_HOME: home,
    CODEX_SECURITY_CONFIG_PATH: join(home, "config.toml"),
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: workerConfig,
    CODEX_SECURITY_SCAN_DIR: join(root, "scan"),
    FAKE_CODEX_MARKER: marker,
    OPENAI_API_KEY: undefined,
    CODEX_API_KEY: undefined,
  };
  const restore = saveEnv(...Object.keys(environment));
  const restoreSpawn = mockWorkerSpawn(fake);
  try {
    for (const [name, value] of Object.entries(environment))
      restoreEnv(name, value);
    const executor = new CodexSdkWorkerExecutor({
      parentSandbox: trustedParentSandbox,
    });
    async function readLaunch() {
      const { argv }: { argv: string[] } = await readJson(marker);
      return {
        resumed: argv.includes("resume"),
        overrides: nativeConfigOverrides(argv),
      };
    }
    const launches = [];
    for (const resumeThreadId of [undefined, "replayed-thread"]) {
      const result = await executor.run(
        workerRequest(prompt, root, { resumeThreadId }),
      );
      assert.equal(result.threadId, resumeThreadId ?? "fixture-thread-id");
      launches.push(await readLaunch());
      // Later turns retain the settings from the first launch.
      await writeFile(
        workerConfig,
        "[worker_runtime.analytics]\nenabled=true\n",
      );
    }
    const comparison = await executor.compareFindings(
      "Compare synthetic findings.",
      root,
      new AbortController().signal,
      { type: "object", properties: { reviews: { type: "array" } } },
    );
    assert.deepEqual(JSON.parse(comparison), { reviews: [] });
    launches.push(await readLaunch());
    return launches;
  } finally {
    restoreSpawn();
    restore();
  }
}
