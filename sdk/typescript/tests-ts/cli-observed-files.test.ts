import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, test } from "bun:test";
import { main } from "../src/cli.js";
import type { JsonObject } from "../src/config.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { writeJsonLines } from "./support/json.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-observed-files-",
);
afterEach(cleanup);

const scanId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const showScan = ["scans", "show", scanId, "--json"];

async function writeSession(
  home: string,
  repository: string,
  threadId: string,
  paths: string[],
  parent?: string,
  timestamp = "2026-10-22T12:01:00Z",
  outputTimestamp = timestamp,
) {
  const directory = join(home, "sessions", "2026", "10", "22");
  await mkdir(directory, { recursive: true });
  await writeJsonLines(join(directory, `${threadId}.jsonl`), [
    {
      type: "session_meta",
      timestamp,
      payload: {
        id: threadId,
        cwd: repository,
        timestamp,
        ...(parent === undefined
          ? {}
          : {
              source: {
                subagent: { thread_spawn: { parent_thread_id: parent } },
              },
            }),
      },
    },
    {
      type: "event_msg",
      timestamp,
      payload: {
        type: "task_started",
        turn_id: `${threadId}-turn`,
        started_at: Date.parse(timestamp) / 1000,
      },
    },
    ...paths.flatMap((path, index) => [
      {
        type: "response_item",
        timestamp: outputTimestamp,
        payload: {
          type: "function_call",
          name: "exec_command",
          call_id: `call-${index}`,
          arguments: JSON.stringify({
            cmd: `cat "${path.replaceAll("\\", "/")}"`,
            workdir: repository,
          }),
        },
      },
      {
        type: "response_item",
        timestamp: outputTimestamp,
        payload: {
          type: "function_call_output",
          call_id: `call-${index}`,
          output:
            "Wall time: 0.01 seconds\nExit code: 0\nOutput:\nexport const fixture = 1;\n",
        },
      },
    ]),
  ]);
}

describe("scans show observed files", () => {
  test("preserves the saved count when observation storage fails", async () => {
    const directory = await temporaryDirectory();
    const repository = join(directory, "repository");
    const home = join(directory, "home");
    await writeSession(home, repository, "parent", ["src/read.ts"]);
    const cli = createCliTest(main);
    const code = await cli.runCli(
      showScan,
      dependencies({
        environment: {
          CODEX_HOME: home,
          CODEX_SECURITY_STATE_DIR: join(directory, "state"),
        },
        onWorkbench: (args) => {
          if (args[0] === "record-observed-files")
            throw new Error("database is locked");
          return {
            scan: {
              scanId,
              targetPath: repository,
              lifecycle: { startedAt: "2026-10-22T12:00:00Z" },
              progress: { status: "running" },
              executionThreadIds: ["parent"],
              continuationThreadId: "parent",
              observedFilesRead: {
                count: 7,
                observedAt: "2026-10-22T12:01:00Z",
              },
            },
          };
        },
      }),
    );
    expect(code).toBe(0);
    expect(JSON.parse(cli.stdout.text()).observedFilesRead.count).toBe(7);
    expect(cli.stderr.text()).toContain(
      "Could not update observed files read: database is locked",
    );
  });

  test.each([true, false])(
    "persists a parent/worker union and keeps it when logs disappear (dedicated=%p)",
    async (dedicated) => {
      const directory = await temporaryDirectory();
      const home = join(directory, "home");
      const repository = join(directory, "repository");
      await writeSession(home, repository, "parent", [
        "src/parent.ts",
        "src/shared.ts",
      ]);
      if (!dedicated) {
        await writeSession(
          home,
          repository,
          "other-task",
          ["src/unrelated.ts"],
          "parent",
        );
      }
      await writeSession(
        home,
        repository,
        "worker",
        ["src/shared.ts", "src/worker.ts"],
        "parent",
        "2026-10-22T12:01:00Z",
        // The final owned turn can return tool output just after the scan was sealed.
        dedicated ? "2026-10-22T12:05:01Z" : "2026-10-22T12:01:00Z",
      );
      await writeSession(
        home,
        repository,
        "earlier-worker",
        ["src/unrelated.ts"],
        "parent",
        "2026-10-22T12:00:00.000009Z",
        "2026-10-22T12:02:00Z",
      );
      await writeSession(
        home,
        repository,
        "later-worker",
        ["src/unrelated.ts"],
        "parent",
        "2026-10-22T12:06:00Z",
      );
      const scanDir = join(directory, "scan");
      await writeSession(
        home,
        join(scanDir, "artifacts", "deep_discovery"),
        "unbound-comparison",
        [join(repository, "src", "comparison.ts")],
      );
      const scan: JsonObject = {
        scanId,
        mode: "deep",
        scanDir,
        targetPath: repository,
        lifecycle: {
          startedAt: "2026-10-22T12:00:00.000010Z",
          finishedAt: "2026-10-22T12:05:00Z",
        },
        continuationThreadId: "parent",
        executionThreadIds: dedicated ? ["parent"] : ["worker"],
        ...(dedicated
          ? { logCompletedAt: "2026-10-22T12:05:00Z" }
          : {
              rolloutSessions: [
                { threadId: "worker", parentThreadId: "parent" },
                { threadId: "other-task", parentThreadId: "parent" },
              ],
            }),
        progress: { status: "complete", updatedAt: "2026-10-22T12:05:00Z" },
        observedFilesRead: { count: null, observedAt: null },
      };
      const evidence = new Map<string, unknown>();
      let writes = 0;
      const deps = dependencies({
        environment: {
          CODEX_HOME: home,
          CODEX_SECURITY_STATE_DIR: join(directory, "state"),
        },
        onWorkbench: (args, input) => {
          if (args[0] === "get-scan") return { scan };
          expect(args).toEqual(["record-observed-files"]);
          const request = JSON.parse(input!);
          expect(request.scanId).toBe(scanId);
          writes += 1;
          for (const file of request.files) evidence.set(file.path, file);
          scan["observedFilesRead"] = {
            count: evidence.size,
            observedAt: "2026-10-22T12:06:00Z",
          };
          return scan["observedFilesRead"] as JsonObject;
        },
      });
      for (let iteration = 0; iteration < 2; iteration += 1) {
        const cli = createCliTest(main);
        expect(await cli.runCli(showScan, deps)).toBe(0);
        expect(JSON.parse(cli.stdout.text()).observedFilesRead.count).toBe(
          dedicated ? 3 : 2,
        );
      }
      expect([...evidence.keys()].sort()).toEqual([
        ...(dedicated ? ["src/parent.ts"] : []),
        "src/shared.ts",
        "src/worker.ts",
      ]);
      expect(writes).toBe(2);
      await rm(join(home, "sessions"), { recursive: true });
      const cli = createCliTest(main);
      expect(await cli.runCli(showScan, deps)).toBe(0);
      expect(JSON.parse(cli.stdout.text()).observedFilesRead.count).toBe(
        dedicated ? 3 : 2,
      );
      expect(writes).toBe(2);
    },
  );

  test.each([
    { executionThreads: [], logCompletedAt: null },
    { executionThreads: ["parent"], logCompletedAt: "invalid" },
    { executionThreads: ["missing-worker"], logCompletedAt: null },
  ])(
    "keeps observations unavailable without a valid execution window (registered=%p)",
    async ({ executionThreads, logCompletedAt }) => {
      const directory = await temporaryDirectory();
      const home = join(directory, "home");
      const repository = join(directory, "repository");
      await writeSession(home, repository, "parent", ["src/unrelated.ts"]);
      await writeSession(
        home,
        repository,
        "later-worker",
        ["src/later.ts"],
        "missing-worker",
        "2026-10-22T12:06:00Z",
      );
      const scanDir = join(directory, "scan");
      await writeSession(
        home,
        join(scanDir, "artifacts", "deep_discovery"),
        "comparison",
        [join(repository, "extra.ts")],
      );
      const cli = createCliTest(main);
      expect(
        await cli.runCli(
          showScan,
          dependencies({
            environment: {
              CODEX_HOME: home,
              CODEX_SECURITY_STATE_DIR: join(directory, "state"),
            },
            onWorkbench: (args) => {
              expect(args[0]).toBe("get-scan");
              return {
                scan: {
                  scanId,
                  targetPath: repository,
                  mode: "deep",
                  scanDir,
                  lifecycle: {
                    startedAt: "2026-10-22T12:00:00Z",
                    finishedAt: "2026-10-22T12:05:00Z",
                  },
                  progress: { status: "complete" },
                  executionThreadIds: [...executionThreads],
                  logCompletedAt,
                  continuationThreadId: "parent",
                  observedFilesRead: { count: null, observedAt: null },
                },
              };
            },
          }),
        ),
      ).toBe(0);
      expect(JSON.parse(cli.stdout.text()).observedFilesRead.count).toBeNull();
      expect(cli.stderr.text()).toBe("");
    },
  );
});
