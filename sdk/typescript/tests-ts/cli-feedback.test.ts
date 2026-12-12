import type { ScanExecutionAttribution } from "../src/scan-sessions.js";
import { feedbackServer } from "./support/feedback-server.js";
import { writeSessionEvents } from "./support/usage-rollout.js";
import { Database } from "bun:sqlite";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import type { JsonObject } from "../src/config.js";
import { resolvePluginPython } from "../src/runtime.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  scanRegistrationArguments,
  workbenchCommand,
} from "./support/workbench-command.js";
import { dependencies, FakeSignals } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";

async function run(args: string[], deps = dependencies()) {
  const { stdout, stderr, runCli } = createCliTest(main);
  deps.sendFeedback ??= async ({ scan, includeLogs, reason }) => {
    expect(reason).toBe("Scan stopped");
    return {
      feedbackId: "report",
      scanId: scan?.scanId ?? null,
      includedLogs: includeLogs,
    };
  };
  const code = await runCli(["feedback", ...args, "--json"], deps);
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

const reason = ["--reason", "Scan stopped"];
test("selects the latest start in this repository to the microsecond, unless a prefix names an older scan", async () => {
  await using root = await scopedTemporaryDirectory("feedback-history-");
  const repository = join(root.path, "repository");
  const state = join(root.path, "state");
  const workbench = workbenchCommand(await resolvePluginPython(), state);
  async function register(
    name: string,
    target: string,
    startedAt: string,
    status: string,
  ) {
    const directory = join(root.path, name);
    await mkdir(target, { recursive: true });
    await mkdir(directory, { mode: 0o700 });
    const scan = await workbench(scanRegistrationArguments(target, directory));
    const id = scan["scanId"] as string;
    if (name === "latest")
      await workbench([
        "set-scan-thread",
        "--scan-id",
        id,
        "--thread-id",
        "worker",
      ]);
    using db = new Database(join(state, "workbench.sqlite3"));
    db.query("UPDATE scans SET started_at = ?, status = ? WHERE id = ?").run(
      startedAt,
      status,
      id,
    );
    return id;
  }
  const older = await register(
    "older",
    repository,
    "2026-01-01T00:00:00Z",
    "running",
  );
  const latest = await register(
    "latest",
    repository,
    "2026-01-01T00:00:00.000001Z",
    "failed",
  );
  await register(
    "unrelated",
    join(root.path, "other"),
    "2026-01-02T00:00:00Z",
    "running",
  );
  const server = feedbackServer(root.path);
  await writeSessionEvents(server.home, "worker");
  const deps = dependencies({
    currentDirectory: repository,
    environment: server.environment,
    onWorkbench: (args) => workbench(args),
  });
  deps.sendFeedback = server.send;
  const recent = await run(
    ["--reason", "  Scan stopped  ", "--include-logs"],
    deps,
  );
  expect(recent.code, recent.stderr).toBe(0);
  expect(JSON.parse(recent.stdout)).toEqual({
    feedbackId: "feedback-1",
    scanId: latest,
    includedLogs: true,
  });
  const { params, logs } = await server.receipt();
  expect(params).toMatchObject({
    reason: "Scan stopped",
    tags: { codex_security_scan_id: latest },
  });
  expect(logs).toMatchObject([
    { scanId: latest, sessions: [{ threadId: "worker" }] },
  ]);
  const named = await run([older.slice(0, -1), ...reason], deps);
  expect(named.code, named.stderr).toBe(0);
  expect(JSON.parse(named.stdout)).toEqual({
    feedbackId: "feedback-1",
    scanId: older,
    includedLogs: false,
  });
  expect((await server.receipt()).logs).toEqual([]);
});

test("preserves the first exact start-time tie across offsets and sub-microsecond precision", async () => {
  const scans = [
    { scanId: "old", startedAt: "1969-12-31T23:59:59Z" },
    {
      scanId: "first",
      startedAt: "1969-12-31T23:59:59.000000000000000000001Z",
    },
    {
      scanId: "tied",
      startedAt: "1970-01-01T01:59:59.0000000000000000000010+02:00",
    },
  ];
  const result = await run(
    reason,
    dependencies({
      onWorkbench: (args): JsonObject =>
        args[0] === "list-scans"
          ? { scans }
          : { scan: scans.find((s) => s.scanId === args[2])! },
    }),
  );
  expect(result.code, result.stderr).toBe(0);
  expect(JSON.parse(result.stdout).scanId).toBe("first");
});

test("sends general feedback with logs disabled when history is empty", async () => {
  const result = await run(reason);
  expect(result.code).toBe(0);
  expect(JSON.parse(result.stdout)).toEqual({
    feedbackId: "report",
    scanId: null,
    includedLogs: false,
  });
});

test("Ctrl-C aborts the upload and removes signal listeners", async () => {
  const signals = new FakeSignals();
  const deps = dependencies({ signals });
  let aborted = false;
  deps.sendFeedback = async ({ signal }) => {
    signals.emit("SIGINT");
    aborted = signal?.aborted === true;
    throw new Error("Upload aborted");
  };
  const result = await run(reason, deps);
  expect(result.code).toBe(130);
  expect(aborted).toBe(true);
  expect(result.stderr).toContain("Feedback upload canceled");
  expect(signals.listeners.get("SIGINT")?.size).toBe(0);
  expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
});

test("rejects malformed feedback before accessing history or uploading", async () => {
  const unexpected = mock(() => {
    throw new Error("unexpected call");
  });
  const deps = dependencies({ onWorkbench: unexpected });
  deps.sendFeedback = unexpected;
  for (const args of [[], ["--reason", " "], ["extra", "scan", ...reason]]) {
    const result = await run(args, deps);
    expect(result.code).toBe(2);
    expect(result.stdout).not.toContain("feedbackId");
  }
  expect(unexpected).not.toHaveBeenCalled();
});

test("reports lookup and upload errors without a receipt", async () => {
  const deps = dependencies({
    onWorkbench: (args) => {
      if (args[0] === "get-scan") throw new Error("Scan not found");
      return { scans: [] };
    },
  });
  const upload = mock(async () => {
    throw new Error("Upload failed");
  });
  deps.sendFeedback = upload;
  const missing = await run(["missing", ...reason], deps);
  expect(missing).toMatchObject({ code: 2, stdout: "" });
  expect(missing.stderr).toContain("Scan not found");
  expect(upload).not.toHaveBeenCalled();
  const failed = await run(reason, deps);
  expect(failed).toMatchObject({ code: 2, stdout: "" });
  expect(failed.stderr).toContain("Upload failed");
});

test.each([false, true])(
  "feedback requests private execution settings only with log opt-in (%s)",
  async (includeLogs) => {
    const executionAttribution = {
      formatVersion: 1,
      codexHome: "synthetic-recorded-worker-home",
      executionThreadIds: ["discovery-thread", "reducer-thread"],
      owner: {
        threadId: "owner-thread",
        turnId: "owned-turn",
        startedAt: "2026-09-10T10:00:00Z",
      },
      startedAt: "2026-09-10T10:00:00Z",
      completedAt: "2026-09-10T12:00:00Z",
    } satisfies ScanExecutionAttribution;
    const deps = dependencies();
    deps.runWorkbench = async (
      args,
      _input,
      _signal,
      _python,
      _protectedRoot,
      _gitProtectedRoots,
      _pluginPath,
      withExecutionSettings,
    ) => {
      expect(args).toEqual(["get-scan", "--scan-id", "scan-pre"]);
      expect(withExecutionSettings === true).toBe(includeLogs);
      return {
        scan: {
          scanId: "scan-pre",
          ...(withExecutionSettings ? { executionAttribution } : {}),
        },
      };
    };
    deps.sendFeedback = async ({ scan }) => {
      expect(scan?.executionAttribution).toEqual(
        includeLogs ? executionAttribution : undefined,
      );
      return {
        feedbackId: "feedback-1",
        scanId: "scan-pre",
        includedLogs: includeLogs,
      };
    };
    const result = await run(
      [
        "scan-pre",
        "--reason",
        "Synthetic scan stopped",
        ...(includeLogs ? ["--include-logs"] : []),
        "--json",
      ],
      deps,
    );
    expect(result.code).toBe(0);
    expect(result.stderr).toBe("");
  },
);

test("feedback respects an explicit cancellation of log uploads", async () => {
  for (const cancel of ["--no-include-logs", "--include-logs=false"]) {
    const result = await run([...reason, "--include-logs", cancel]);
    expect(result.code, result.stderr).toBe(0);
    expect(JSON.parse(result.stdout).includedLogs).toBe(false);
  }
});
