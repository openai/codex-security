import { execFile } from "node:child_process";
import { open, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { constants, zstdCompressSync } from "node:zlib";
import { afterEach, expect, test } from "bun:test";
import { jsonLines, parseJsonLines } from "./support/json.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import {
  writeSession,
  basicUsage,
  legacyUsageRecord,
  responseMessage,
  progressMarker,
} from "./support/usage-rollout.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-cost-node-",
);

async function runCostModule(script: string, flags: string[] = []) {
  const module = await buildNodeModule("src/cost.ts");
  const source = `import {ScanCostTracker} from ${JSON.stringify(pathToFileURL(module).href)};\n${script}`;
  const { stdout } = await promisify(execFile)(
    "node",
    [...flags, "--input-type=module", "--eval", source],
    { encoding: "utf8" },
  );
  return stdout.trim();
}

test.each(["complete", "truncated", "bad checksum"] as const)(
  "Node reports only verified compressed frames with and without event replay (%s)",
  async (tail) => {
    const root = await temporaryDirectory();
    const home = join(root, "home");
    await writeSession(home, "parent", basicUsage(100, 10));
    const frame = (records: unknown[]) =>
      zstdCompressSync(
        jsonLines(records) + "\n",
        tail === "bad checksum"
          ? { params: { [constants.ZSTD_c_checksumFlag]: 1 } }
          : undefined,
      );
    const first = [
      {
        type: "session_meta",
        payload: { id: "worker", parent_thread_id: "parent" },
      },
      legacyUsageRecord(basicUsage(900, 90)),
    ];
    const last = legacyUsageRecord(basicUsage(1_900, 190));
    const lastFrame = frame([last]);
    if (tail === "bad checksum") {
      const offset = lastFrame.length - 1;
      lastFrame[offset] = lastFrame[offset]! ^ 1;
    }
    await writeFile(
      join(home, "sessions", "rollout-worker.jsonl.zst"),
      Buffer.concat([
        frame(first),
        tail === "truncated"
          ? lastFrame.subarray(0, lastFrame.length - 3)
          : lastFrame,
      ]),
    );

    const stdout = await runCostModule(
      `
      for (const events of [null, []]) {
        let measurement;
        const tracker = new ScanCostTracker({
          codexHome: ${JSON.stringify(home)},
          model: "gpt-5.6-sol",
          onMeasurement: (value) => { measurement = value; },
          onError: () => {},
          onSessionEvent: events ? ({threadId, event}) => {
            if (threadId === "worker") events.push(event);
          } : undefined,
        });
        tracker.start("parent");
        const failed = await tracker.stop().then(() => false, () => true);
        console.log(JSON.stringify({ events, failed, measurement }));
      }`,
    );
    const complete = tail === "complete";
    const inputTokens = complete ? 2_000 : 1_000;
    const outputTokens = complete ? 200 : 100;
    const measurement = {
      coverage: complete ? "complete" : "partial",
      threadCount: 2,
      missingThreadCount: complete ? 0 : 1,
      usage: { input_tokens: inputTokens, output_tokens: outputTokens },
      cost: { inputTokens, outputTokens },
    };
    const events = complete ? [...first, last] : first;
    expect(parseJsonLines(stdout)).toMatchObject([
      { events: null, failed: !complete, measurement },
      { events, failed: !complete, measurement },
    ]);
  },
);

test.each(["unrelated", "progress"])(
  "cost-only tracking does not retain %s message history",
  async (kind) => {
    const root = await temporaryDirectory();
    const session = await writeSession(
      root,
      "scan-thread",
      basicUsage(100, 10),
    );
    const history =
      kind === "progress"
        ? session
        : await writeSession(root, "unrelated-history", {});
    const file = await open(history, "a");
    try {
      for (let batch = 0; batch < 200; batch++) {
        const lines = Array.from({ length: 1_000 }, (_, index) => {
          const n = batch * 1_000 + index;
          return JSON.stringify(
            responseMessage(
              kind === "progress"
                ? progressMarker("validation", n, 200_000)
                : `Historical note ${n}`,
            ),
          );
        });
        await file.write(lines.join("\n") + "\n");
      }
    } finally {
      await file.close();
    }
    const stdout = await runCostModule(
      `
      const tracker = new ScanCostTracker({codexHome: ${JSON.stringify(root)}, model: "gpt-5.6-sol", onCost() {}});
      tracker.start("scan-thread");
      if (${kind === "progress"}) {
        for (let i = 0; i < 200_000; i++) {
          const event = { type: "item.completed", item: { type: "agent_message", id: "item-" + i, text: "batch " + i } };
          const progress = { phase: "validation", filesCompleted: i, filesTotal: 200_000 };
          if (tracker.recordParentProgress(progress, event)) tracker.acceptParentProgress(progress, event);
        }
      }
      const result = await tracker.stop();
      console.log(result.usage.total_tokens);
    `,
      ["--max-old-space-size=64"],
    );
    expect(stdout).toBe("110");
  },
);

test("does not retain completed command payloads when native logs are absent", async () => {
  const root = await temporaryDirectory();
  const stdout = await runCostModule(
    `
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
