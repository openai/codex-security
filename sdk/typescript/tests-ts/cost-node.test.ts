import { execFile } from "node:child_process";
import { copyFile, mkdir, open, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { constants, zstdCompressSync } from "node:zlib";
import { afterEach, beforeAll, expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  writeSession,
  basicUsage,
  responseMessage,
} from "./support/usage-rollout.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-cost-node-",
);
afterEach(cleanup);

let moduleSource: string;
beforeAll(async () => {
  const built = await Bun.build({
    entrypoints: [fileURLToPath(new URL("../src/cost.ts", import.meta.url))],
    target: "node",
    format: "esm",
  });
  expect(built.success).toBe(true);
  moduleSource = await built.outputs[0]!.text();
});

async function runCostModule(
  root: string,
  script: string,
  flags: string[] = [],
) {
  const module = join(root, "dist", "cost.mjs");
  await mkdir(dirname(module), { recursive: true });
  await writeFile(module, moduleSource);
  const source = `const moduleUrl = ${JSON.stringify(pathToFileURL(module).href)};\n${script}`;
  const { stdout } = await promisify(execFile)(
    "node",
    [...flags, "--input-type=module", "--eval", source],
    { encoding: "utf8" },
  );
  return stdout.trim();
}

for (const capabilities of ["native", "without zstd"]) {
  test.each([
    ["complete", false],
    ["complete", true],
    ["truncated", false],
    ["truncated", true],
    ["bad checksum", false],
    ["bad checksum", true],
  ] as const)(
    `accounts for every compressed frame in Node with ${capabilities} capabilities (%s; session events=%p)`,
    async (tail, observeSessionEvents) => {
      const root = await temporaryDirectory();
      const home = join(root, "home");
      await writeSession(home, "parent", {
        input_tokens: 100,
        output_tokens: 10,
      });
      const frame = (records: unknown[]) =>
        zstdCompressSync(
          `${records.map((record) => JSON.stringify(record)).join("\n")}\n`,
          tail === "bad checksum"
            ? { params: { [constants.ZSTD_c_checksumFlag]: 1 } }
            : undefined,
        );
      const usage = (input: number, output: number) => ({
        type: "event_msg",
        payload: {
          type: "token_count",
          info: {
            total_token_usage: { input_tokens: input, output_tokens: output },
          },
        },
      });
      const firstFrame = frame([
        {
          type: "session_meta",
          payload: { id: "worker", parent_thread_id: "parent" },
        },
        usage(900, 90),
      ]);
      const lastFrame = frame([usage(1_900, 190)]);
      if (tail === "bad checksum") {
        const offset = lastFrame.length - 1;
        lastFrame[offset] = lastFrame[offset]! ^ 1;
      }
      await writeFile(
        join(home, "sessions", "rollout-worker.jsonl.zst"),
        Buffer.concat([
          firstFrame,
          tail === "truncated"
            ? lastFrame.subarray(0, lastFrame.length - 3)
            : lastFrame,
        ]),
      );

      for (const relativePath of [
        ".codex-plugin/plugin.json",
        "mcp/session-decompression.mjs",
      ]) {
        const destination = join(root, "_bundled_plugin", relativePath);
        await mkdir(dirname(destination), { recursive: true });
        await copyFile(join(PLUGIN_ROOT, relativePath), destination);
      }
      const stdout = await runCostModule(
        root,
        `
            import zlib from "node:zlib";
            if (${JSON.stringify(capabilities)} === "without zstd") {
              delete zlib.createZstdDecompress;
            }
            const { ScanCostTracker } = await import(moduleUrl);
            let measurement;
            const tracker = new ScanCostTracker({
              codexHome: ${JSON.stringify(home)},
              model: "gpt-5.6-sol",
              onMeasurement: (value) => { measurement = value; },
              onError: () => {},
              ${observeSessionEvents ? "onSessionEvent: () => {}," : ""}
            });
            tracker.start("parent");
            let error = null;
            try {
              await tracker.stop();
            } catch (caught) {
              error = String(caught);
            }
            console.log(JSON.stringify({ measurement, error }));
          `,
      );
      const result = JSON.parse(stdout);
      if (tail !== "complete") {
        expect(result.error).not.toBeNull();
        expect(result.measurement.coverage).toBe("partial");
        expect(result.measurement.missingThreadCount).toBeGreaterThan(0);
        expect(result.measurement.usage).toMatchObject({
          input_tokens: 1_000,
          output_tokens: 100,
        });
        expect(result.measurement.cost).toMatchObject({
          inputTokens: 1_000,
          outputTokens: 100,
        });
      } else {
        expect(result.error).toBeNull();
        expect(result.measurement).toMatchObject({
          coverage: "complete",
          threadCount: 2,
          missingThreadCount: 0,
          usage: { input_tokens: 2_000, output_tokens: 200 },
          cost: { inputTokens: 2_000, outputTokens: 200 },
        });
      }
    },
  );
}

test("cost-only tracking does not retain unrelated marker-free message history", async () => {
  const root = await temporaryDirectory();
  await writeSession(root, "scan-thread", basicUsage(100, 10));
  const history = await writeSession(root, "unrelated-history", {});
  const file = await open(history, "a");
  try {
    for (let batch = 0; batch < 200; batch++) {
      const lines = Array.from({ length: 1_000 }, (_, index) =>
        JSON.stringify(
          responseMessage(`Historical note ${batch * 1_000 + index}`),
        ),
      );
      await file.write(lines.join("\n") + "\n");
    }
  } finally {
    await file.close();
  }
  const stdout = await runCostModule(
    root,
    `
      const { ScanCostTracker } = await import(moduleUrl);
      const tracker = new ScanCostTracker({codexHome: ${JSON.stringify(root)}, model: "gpt-5.6-sol", onCost() {}});
      tracker.start("scan-thread");
      const result = await tracker.stop();
      console.log(result.usage.total_tokens);
    `,
    ["--max-old-space-size=64"],
  );
  expect(stdout).toBe("110");
});

test("does not retain completed command payloads when native logs are absent", async () => {
  const root = await temporaryDirectory();
  const stdout = await runCostModule(
    root,
    `
    const { ScanCostTracker } = await import(moduleUrl);
    const tracker = new ScanCostTracker({codexHome: ${JSON.stringify(root)}, model: "gpt-5.6-sol", onProgress() {}});
    for (let index = 0; index < 100; index++) {
      const output = "x".repeat(1024 * 1024) + index;
      output.charCodeAt(output.length - 1);
      tracker.recordParentItem({type: "item.completed", item: {type: "command_execution", id: "item-" + index, command: "inspect-source", aggregated_output: output}});
      global.gc();
    }
    console.log("processed 100 command outputs");
  `,
    ["--max-old-space-size=64", "--expose-gc"],
  );
  expect(stdout).toBe("processed 100 command outputs");
});
