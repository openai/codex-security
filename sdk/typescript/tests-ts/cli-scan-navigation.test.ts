import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Writable } from "node:stream";
import { stripVTControlCharacters } from "node:util";
import { describe, expect, test } from "bun:test";
import { main } from "../src/cli.js";
import {
  readRolloutSessionIndex,
  ROLLOUT_SESSION_INDEX_RELATIVE_PATH,
} from "../src/rollout-session-index.js";
import { ScanResult } from "../src/result.js";
import type { JsonObject } from "../src/config.js";
import {
  capture,
  dependencies,
  fakeResult,
  mustNotInitializeCodex,
} from "./cli-fixtures.js";
import { createCliTest, failingOutput } from "./support/cli-run.js";
import { throwing } from "./support/errors.js";
import { writeJsonLines } from "./support/json.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const completedId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const latestId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const startedAt = "2026-01-02T12:00:00Z";
const completed = {
  mode: "deep",
  targetPath: "repository",
  scanId: completedId,
  updatedAt: "2026-01-01T12:00:00Z",
  progress: { status: "complete" },
  findings: [],
};

async function history(root: string, status = "failed") {
  const home = join(root, "home");
  await mkdir(join(home, "sessions"), { recursive: true });
  const scanDir = join(root, "scan");
  for (const [id, timestamp, message] of [
    ["latest-thread", "2026-01-02T11:58:00Z", "Saved scan activity"],
    ["worker", "2026-01-02T11:59:00Z", "Bearer SYNTHETIC_TOKEN"],
    ["other", "2026-01-02T12:01:00Z", "PRIVATE LATER SESSION"],
  ]) {
    await writeJsonLines(join(home, "sessions", `rollout-${id}.jsonl`), [
      {
        type: "session_meta",
        payload: { id, timestamp, cwd: join(scanDir, "artifacts") },
      },
      { type: "event_msg", payload: { type: "agent_message", message } },
    ]);
  }
  const latest = {
    ...completed,
    scanId: latestId,
    continuationThreadId: "latest-thread",
    executionThreadIds: ["latest-thread"],
    threadIds: ["latest-thread"],
    scanDir,
    updatedAt: startedAt,
    progress: { status, updatedAt: startedAt },
  };
  const deps = dependencies({
    environment: { CODEX_HOME: home, CODEX_SECURITY_STATE_DIR: root },
    onWorkbench: (args): JsonObject => {
      if (args[0] === "list-scans") {
        expect(args[args.indexOf("--limit") + 1]).toBe("1");
        expect(args[args.indexOf("--repository") + 1]).toBe(
          "/current/repository",
        );
        if (!args.includes("--prefer-worktree"))
          return { scans: [{ scanId: "newer-sibling-scan" }] };
        return {
          scans: args.includes("complete") ? [completed] : [latest, completed],
        };
      }
      if (args[0] === "get-scan") {
        const scan = [completed, latest].find(({ scanId }) =>
          scanId.startsWith(args[2]!),
        );
        if (scan) return { scan };
      }
      throw Error(`Unknown scan request ${args}`);
    },
  });
  deps.createSecurity = mustNotInitializeCodex;
  return deps;
}

describe("scan navigation", () => {
  test.each(["sync", "async"] as const)(
    "returns the saved result or history error after a %s stderr failure",
    async (kind) => {
      const show = async (
        onWorkbench: () => JsonObject,
        ...flags: string[]
      ) => {
        const stderr = failingOutput(kind);
        const stdout = capture();
        const status = await main(
          ["scans", "show", completedId, ...flags],
          stdout.stream,
          stderr.stream,
          dependencies({ onWorkbench }),
        );
        await stderr.check();
        return { status, text: stdout.text() };
      };
      const saved = await show(() => ({ scan: completed }));
      expect(saved.status).toBe(0);
      expect(saved.text).toContain(completedId);
      const message = "Saved scan no longer exists.";
      const failed = await show(throwing(message), "--json", "--full-output");
      expect(failed.status).toBe(2);
      expect(JSON.parse(failed.text)).toMatchObject({
        ok: false,
        error: { message },
      });
    },
  );

  test.each(["EPIPE", "ENOSPC"])(
    "still returns saved activity when the navigation stream emits %s",
    async (code) => {
      await using temp = await scopedTemporaryDirectory("logs-navigation-");
      const deps = await history(temp.path);
      const error = Object.assign(Error("diagnostic failed"), { code });
      const stderr = new Writable({
        autoDestroy: false,
        write(_chunk, _encoding, callback) {
          setImmediate(() => callback(error));
        },
      });
      const stdout = capture();
      expect(
        await main(["scans", "logs", latestId], stdout.stream, stderr, deps),
      ).toBe(0);
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(stdout.text()).toContain("Saved scan activity");
      expect(stderr.errored).toBe(error);
      expect(stderr.listenerCount("error")).toBe(0);
    },
  );

  test.each([
    ["failed", false],
    ["running", true],
  ] as const)(
    "navigates the latest completed result and latest %s logs",
    async (status, tty) => {
      await using temp = await scopedTemporaryDirectory("scan-navigation-");
      const deps = await history(temp.path, status);
      const selector = tty ? ["latest"] : [];
      const show = createCliTest(main, { stdout: tty });
      expect(await show.runCli(["scans", "show", ...selector], deps)).toBe(0);
      expect(show.stderr.text()).toContain(`Scan ${completedId} · complete`);
      expect(show.stderr.text()).toContain("Selected latest completed scan");
      expect(show.stderr.text()).toContain(`updated ${completed.updatedAt}`);
      expect(show.stderr.text()).not.toContain("scans logs");
      const logs = createCliTest(main, { stdout: tty });
      expect(await logs.runCli(["scans", "logs", ...selector], deps)).toBe(0);
      expect(logs.stderr.text()).toContain(`Scan ${latestId} · ${status}`);
      expect(logs.stderr.text()).toContain("including failed and active runs");
      expect(logs.stderr.text()).toContain(`scans show ${latestId}`);
      const json = createCliTest(main);
      expect(await json.runCli(["scans", "logs", "--json"], deps)).toBe(0);
      const text = json.stdout.text();
      const { threadId, sessions } = JSON.parse(text);
      expect(threadId).toBe("latest-thread");
      const ids = sessions.map((s: { threadId: string }) => s.threadId);
      expect(ids.sort()).toEqual(
        status === "running"
          ? ["latest-thread", "other", "worker"]
          : ["latest-thread", "worker"],
      );
      expect(text).toContain("Bearer SYNTHETIC_TOKEN");
      expect(text.includes("PRIVATE LATER SESSION")).toBe(status === "running");
      expect(json.stderr.text()).toBe("");
    },
  );

  test("expands an explicit prefix for navigation and emits clean JSON", async () => {
    await using temp = await scopedTemporaryDirectory("scan-navigation-");
    const deps = await history(temp.path);
    for (const command of ["show", "logs"]) {
      const cli = createCliTest(main);
      expect(
        await cli.runCli(["scans", command, latestId.slice(0, 8)], deps),
      ).toBe(0);
      expect(cli.stderr.text()).toContain(`scans show ${latestId}`);
      expect(cli.stderr.text()).toContain(`scans logs ${latestId}`);
      expect(cli.stderr.text()).not.toContain("Selected latest");
    }
    const json = createCliTest(main);
    expect(await json.runCli(["scans", "show", "--json"], deps)).toBe(0);
    expect(JSON.parse(json.stdout.text())).toEqual(completed);
    expect(json.stderr.text()).toBe("");
  });

  test("uses the lifecycle start in navigation and interactive saved details", async () => {
    const startedAt = "2026-01-01T10:00:00Z";
    const scan = { ...completed, lifecycle: { startedAt } };
    const deps = dependencies({ onWorkbench: () => ({ scan }) });
    const cli = createCliTest(main, { stdout: true });
    expect(await cli.runCli(["scans", "show", completedId], deps)).toBe(0);
    expect(cli.stderr.text()).toContain(`started ${startedAt}`);
    expect(stripVTControlCharacters(cli.stdout.text())).toContain(
      `STARTED  ${startedAt}`,
    );

    const json = createCliTest(main);
    expect(
      await json.runCli(["scans", "show", completedId, "--json"], deps),
    ).toBe(0);
    expect(JSON.parse(json.stdout.text())).toEqual(scan);
  });

  test("points to saved history when there are no completed scans", async () => {
    const cli = createCliTest(main);
    expect(await cli.runCli(["scans", "show"], dependencies())).toBe(2);
    expect(cli.stderr.text()).toContain("No completed scans");
    expect(cli.stderr.text()).toContain("codex-security scans list");
    expect(cli.stderr.text()).toContain("failed or active scans");
  });

  test("locates the same private session index after success, early failure and history lookup", async () => {
    await using temp = await scopedTemporaryDirectory(
      "scan-rollout-navigation-",
    );
    const scanDir = temp.path;
    const scanId = completedId;
    const path = join(scanDir, ROLLOUT_SESSION_INDEX_RELATIVE_PATH);
    await mkdir(join(scanDir, "artifacts", "rollout-sessions"), {
      recursive: true,
      mode: 0o700,
    });
    const index = {
      schemaVersion: 1 as const,
      scanId,
      rootThreadIds: ["coordinator"],
      sessions: [{ threadId: "coordinator", parentThreadId: null }],
    };
    await writeFile(path, JSON.stringify(index), { mode: 0o600 });
    const result = new ScanResult({ ...fakeResult(), scanDir });
    result.manifest.scan.id = scanId;
    result.rolloutSessionIndexPath = path;
    expect(await result.readRolloutSessionIndex()).toEqual(index);
    expect(await readRolloutSessionIndex(scanDir, scanId)).toEqual(index);
    const success = createCliTest(main);
    expect(
      await success.runCli(
        ["scan", "--json"],
        dependencies({
          result,
          onTurn: (_repository, options) =>
            expect(options.retainRolloutSessions).toBeUndefined(),
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(success.stdout.text()).rolloutSessionIndexPath).toBe(
      path,
    );
    const failed = createCliTest(main);
    expect(
      await failed.runCli(
        ["scan", "--json", "--full-output", "--retain-rollout-sessions"],
        dependencies({
          onTurn: (_repository, options) => {
            expect(options.retainRolloutSessions).toBe(true);
            options.onScanRegistered?.({ scanId, scanDir, startedAt });
            throw new Error("fixture failed before producing a manifest");
          },
        }),
      ),
    ).toBe(2);
    expect(JSON.parse(failed.stdout.text())).toMatchObject({
      ok: false,
      data: { scanId, scanDir, rolloutSessionIndexPath: path },
    });
    const history = createCliTest(main);
    expect(
      await history.runCli(
        ["scans", "show", scanId, "--json"],
        dependencies({
          onWorkbench: () => ({
            scan: { scanId, scanDir, progress: { status: "failed" } },
          }),
        }),
      ),
    ).toBe(0);
    expect(JSON.parse(history.stdout.text()).rolloutSessionIndexPath).toBe(
      path,
    );
  });

  test("completion navigation uses the complete scan ID without changing JSON", async () => {
    const result = new ScanResult({ ...fakeResult(["high"]), threadId: "" });
    result.manifest.scan.id = completedId;
    const cli = createCliTest(main);
    expect(await cli.runCli(["scan", "--json"], dependencies({ result }))).toBe(
      0,
    );
    expect(JSON.parse(cli.stdout.text())).toEqual(result.toJSON());
    expect(cli.stderr.text()).toContain(`Scan ${completedId} · complete`);
    expect(cli.stderr.text()).toContain(
      `started ${result.manifest.scan.startedAt}`,
    );
    expect(cli.stderr.text()).toContain(`scans show ${completedId}`);
    expect(cli.stderr.text()).toContain(`scans logs ${completedId}`);
    expect(cli.stderr.text()).toContain(result.scanDir);
  });

  test("mock scan completion points to its saved result without offering session logs", async () => {
    const result = new ScanResult({ ...fakeResult(), threadId: "" });
    result.manifest.scan.scope.runtimeStatus = "mock";
    const cli = createCliTest(main);
    expect(await cli.runCli(["scan", "--mock"], dependencies({ result }))).toBe(
      0,
    );
    expect(cli.stderr.text()).toContain(
      `scans show ${result.manifest.scan.id}`,
    );
    expect(cli.stderr.text()).not.toContain("scans logs");
  });

  test("identifies the registered scan and required custom prompts without a history lookup", async () => {
    await using temp = await scopedTemporaryDirectory(
      "failed-scan-navigation-",
    );
    const root = temp.path;
    const scanDir = join(root, "results");
    await mkdir(scanDir);
    const repository = join(root, "repository");
    await mkdir(repository);
    const promptFile = join(root, "instructions.md");
    await writeFile(promptFile, "Review the authorized source.");
    const failure = "Reducer could not record its result";
    const cli = createCliTest(main);
    let lookups = 0;
    const deps = dependencies({
      currentDirectory: repository,
      onTurn: (_repository, options) => {
        options.onOutputDirReady?.(scanDir);
        options.onScanRegistered?.({
          scanId: latestId,
          scanDir,
          startedAt,
        });
        options.onProgress?.({
          phase: "discovery",
          filesCompleted: 1,
          filesTotal: 2,
        });
        throw new Error(failure);
      },
      onWorkbench: () => {
        lookups += 1;
        throw new Error("History unavailable");
      },
    });
    expect(
      await cli.runCli(
        [
          "scan",
          "--json",
          "--verbose",

          "--scan-prompt-file",
          promptFile,
          "--validation-prompt-file",
          promptFile,
        ],
        deps,
      ),
    ).toBe(2);
    expect(lookups).toBe(0);
    expect(cli.stderr.text()).toContain(failure);
    expect(cli.stderr.text()).toContain(`Scan ${latestId}`);
    expect(cli.stderr.text()).toContain(startedAt);
    expect(cli.stderr.text()).toContain("Last observed phase: reviewing files");
    expect(cli.stderr.text()).toContain(`Output directory: ${scanDir}`);
    expect(cli.stderr.text()).not.toContain("partial_output=");
    expect(cli.stderr.text()).not.toContain("Partial output was kept");
    expect(cli.stderr.text()).not.toContain("Retained results:");
    expect(cli.stderr.text()).toContain(`scans show ${latestId}`);
    expect(cli.stderr.text()).toContain(`scans logs ${latestId}`);
    expect(cli.stderr.text()).toContain("Inspect the saved scan status");
    expect(cli.stderr.text()).not.toContain("scans rerun");
    expect(cli.stderr.text()).not.toContain("scans resume");

    expect(cli.stderr.text()).toContain(
      "original instructions via --scan-prompt-file and --validation-prompt-file",
    );
  });

  test("does not adopt another scan in the same directory before registration", async () => {
    const scanDir = join("/tmp", "shared-output-directory");
    const cli = createCliTest(main);
    let lookups = 0;
    const deps = dependencies({
      onTurn: (_repository, options) => {
        options.onOutputDirReady?.(scanDir);
        throw new Error("Original scan registration failed");
      },
      onWorkbench: () => {
        lookups += 1;
        return { scans: [{ scanId: completedId, scanDir, startedAt }] };
      },
    });
    expect(await cli.runCli(["scan", "--json"], deps)).toBe(2);
    expect(cli.stderr.text()).toContain("Original scan registration failed");
    expect(cli.stderr.text()).not.toContain("scans show");
    expect(cli.stderr.text()).not.toContain(completedId);
    expect(lookups).toBe(0);
  });
});
