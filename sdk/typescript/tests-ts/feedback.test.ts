import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { EventEmitter } from "node:events";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";
import { afterEach, expect, test } from "bun:test";
import { sendFeedback } from "../src/feedback.js";
import {
  VERSION,
  BUNDLED_PLUGIN_VERSION,
  CODEX_EXECUTABLE_VERSION,
  CODEX_SDK_VERSION,
} from "../src/version.js";
import { throwing } from "./support/errors.js";
import { feedbackServer } from "./support/feedback-server.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { writeSessionEvents } from "./support/usage-rollout.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("feedback-");
afterEach(cleanup);

const cutoff = "2026-08-21T12:02:00Z";
const scan = {
  scanId: "scan-1",
  continuationThreadId: "owner",
  progress: { status: "complete" },
  lifecycle: { startedAt: "2026-08-21T12:01:59.500Z" },
  logCompletedAt: cutoff,
  executionThreadIds: ["owner"],
};
async function setup() {
  const workingDirectory = await temporaryDirectory();
  const server = feedbackServer(workingDirectory);
  const options = {
    reason: "Scan stopped",
    includeLogs: true,
    scan,
    workingDirectory,
    environment: server.environment,
  };
  return { ...server, options };
}

function event(time: string, payload: Record<string, string>) {
  return {
    type: "event_msg",
    timestamp: "2026-08-21T12:" + time + "Z",
    payload,
  };
}
const finishingTurn = [
  event("01:59", { type: "task_started", turn_id: "scan-turn" }),
  event("02:01", { type: "agent_message", message: "The scan is complete." }),
];
const active = [
  ...finishingTurn,
  event("03:00", { type: "task_started", turn_id: "followup" }),
  event("03:01", { type: "user_message", message: "Follow-up prompt." }),
];
const history = [
  event("00:10", { type: "task_started" }),
  event("00:11", { type: "user_message", message: "Earlier activity" }),
  ...active,
];

test("attaches bound discovery and reducer logs from the recorded worker home", async () => {
  const context = await setup();
  const recordedHome = join(
    context.options.workingDirectory,
    "original-worker-home",
  );
  await writeSessionEvents(context.home, "thread-1", active);
  await writeSessionEvents(recordedHome, "worker-1", [], {
    parent: "thread-1",
  });
  await writeSessionEvents(recordedHome, "reducer-1");
  await writeSessionEvents(recordedHome, "other-scan-worker");
  await sendFeedback(
    {
      ...context.options,
      scan: {
        ...context.options.scan,
        continuationThreadId: "thread-1",
        mode: "deep",
        executionThreadIds: ["worker-1", "reducer-1"],
        executionAttribution: {
          formatVersion: 1,
          codexHome: recordedHome,
          executionThreadIds: ["worker-1", "reducer-1"],
          owner: {
            threadId: "thread-1",
            turnId: "owned-turn",
            startedAt: "2026-09-10T10:00:00Z",
          },
          startedAt: "2026-09-10T10:00:00Z",
          completedAt: "2026-09-10T12:00:00Z",
        },
      },
    },
    context.start,
  );
  const { params, logs } = await context.receipt();
  expect(params["threadId"]).toBeUndefined();
  expect(logs).toHaveLength(1);
  expect(logs[0]!.sessions.map((session) => session.threadId)).toEqual([
    "worker-1",
    "reducer-1",
    "thread-1",
  ]);
});

test.each([
  ["complete", cutoff, undefined, finishingTurn],
  ["complete", null, "owner", history],
  ["running", cutoff, undefined, active],
  ["running", null, undefined, active],
] as const)(
  "scopes the uploaded conversation for a %s scan with completion time %s",
  async (status, logCompletedAt, threadId, expected) => {
    const { send, home, options, receipt } = await setup();
    await writeSessionEvents(home, "owner", history);
    await writeSessionEvents(home, "worker", [], { parent: "owner" });
    await writeSessionEvents(home, "unrelated");
    expect(
      await send({
        ...options,
        scan: { ...scan, progress: { status }, logCompletedAt },
      }),
    ).toEqual({
      feedbackId: "feedback-1",
      scanId: "scan-1",
      includedLogs: true,
    });
    const { params, logs } = await receipt();
    expect(params).toMatchObject({
      classification: "bug",
      reason: "Scan stopped",
      includeLogs: true,
      tags: {
        codex_security_version: VERSION,
        codex_security_plugin_version: BUNDLED_PLUGIN_VERSION,
        codex_security_codex_version: CODEX_EXECUTABLE_VERSION,
        codex_security_sdk_version: CODEX_SDK_VERSION,
        codex_security_scan_id: "scan-1",
      },
    });
    expect(params["threadId"]).toBe(threadId);
    expect(logs).toHaveLength(1);
    const attachment = logs[0]!;
    expect(attachment.sessions.map((row) => row.threadId)).toEqual([
      "owner",
      "worker",
    ]);
    const events = attachment.events
      .filter((row) => row["threadId"] === "owner")
      .slice(1)
      .map((row) => row["event"]);
    expect(events).toEqual(expected);
  },
);

test.each([
  ["deep", true, ["worker"], ["owner", "worker", "child"]],
  ["deep", false, ["worker"], ["worker", "child"]],
  ["standard", true, undefined, ["owner"]],
  ["standard", true, [], ["owner"]],
] as const)(
  "uploads only registered Desktop sessions for %s with owner available %s and roots %p",
  async (mode, hasOwner, roots, expected) => {
    const { send, home, environment, options, receipt } = await setup();
    const ambient = environment.CODEX_HOME;
    const archived = { archived: true };
    if (hasOwner) await writeSessionEvents(ambient, "owner", [], archived);
    await writeSessionEvents(ambient, "worker", [], archived);
    await writeSessionEvents(home, "child", [], {
      parent: "worker",
      parentField: "parent_thread_id",
    });
    await writeSessionEvents(ambient, "foreign", [], {
      ...archived,
      parent: "owner",
      timestamp: "2026-09-10T11:30:00Z",
      cwd: join(options.workingDirectory, "other-repo"),
    });
    await writeSessionEvents(home, "fork", [], {
      parent: "owner",
      parentField: "forked_from_id",
    });
    await writeSessionEvents(home, "grandchild", [], { parent: "fork" });
    await send({
      ...options,
      scan: {
        scanId: "desktop",
        mode,
        scanDir: join(options.workingDirectory, "scan"),
        progress: { status: "complete", updatedAt: "2026-09-10T12:00:00Z" },
        continuationThreadId: "owner",
        threadIds: ["owner", ...(roots ?? [])],
        ...(roots && { executionThreadIds: [...roots] }),
      },
    });
    const { params, logs } = await receipt();
    expect(params["threadId"]).toBeUndefined();
    expect(logs.map((log) => log.sessions.map((row) => row.threadId))).toEqual([
      [...expected],
    ]);
  },
);

test("keeps existing saved logs out of a report without opt-in", async () => {
  const { send, home, options, receipt } = await setup();
  await writeSessionEvents(home, "owner", finishingTurn);
  expect((await send({ ...options, includeLogs: false })).includedLogs).toBe(
    false,
  );
  const { params, logs } = await receipt();
  expect(params).toMatchObject({
    includeLogs: false,
    threadId: "owner",
    extraLogFiles: [],
  });
  expect(logs).toEqual([]);
});

test("uploads feedback when the selected session is unavailable", async () => {
  const { send, home, options, receipt } = await setup();
  await writeSessionEvents(home, "unrelated");
  expect(
    await send({
      ...options,
      scan: {
        scanId: scan.scanId,
        continuationThreadId: scan.continuationThreadId,
      },
    }),
  ).toEqual({
    feedbackId: "feedback-1",
    scanId: scan.scanId,
    includedLogs: true,
  });
  const { params, logs } = await receipt();
  expect(params).toMatchObject({ includeLogs: true, extraLogFiles: [] });
  expect(logs).toEqual([]);
});

const diagnostic = "  Synthetic configuration failure: café 日本語\n  ";
test.each([
  [
    "reported error",
    '{"id":2,"error":{"message":"Upload failed"}}',
    "Upload failed",
    diagnostic,
  ],
  ...[undefined, 42, " "].map(
    (threadId) =>
      [
        `invalid feedback ID ${JSON.stringify(threadId)}`,
        JSON.stringify({ id: 2, result: { threadId } }),
        "Codex did not return a feedback ID.",
        diagnostic,
      ] as const,
  ),
  ["malformed JSON", "not-json", expect.stringContaining("JSON"), diagnostic],
  ["early exit", "exit", "Codex exited before feedback was uploaded.", ""],
  ["exit with diagnostic", "exit", diagnostic, diagnostic],
  ["exit with whitespace", "exit", " \n\t", " \n\t"],
] as const)(
  "removes attached logs and exposes the %s",
  async (_, reply, message, stderr) => {
    const { environment, home, options, send, receipt } = await setup();
    await writeSessionEvents(home, "owner");
    environment.FEEDBACK_REPLY = reply;
    environment.FEEDBACK_STDERR = stderr;
    await expect(send(options)).rejects.toMatchObject({ message });
    expect((await receipt()).logs).toHaveLength(1);
  },
);

for (const [index, stderr] of [diagnostic, " \n\t", ""].entries()) {
  test(`stdin failure case ${index + 1} preserves ${stderr ? "stderr through cleanup" : "the transport error without stderr"}`, async () => {
    const context = await setup();
    const error = Object.assign(new Error("write EPIPE"), { code: "EPIPE" });
    const bytes = Buffer.from(stderr);
    const split = bytes.indexOf(0xc3) + 1;
    let closed = false;
    const child = Object.assign(new EventEmitter(), {
      stdin: new PassThrough(),
      stdout: new PassThrough(),
      stderr: new PassThrough(),
      kill: () => {
        queueMicrotask(() => {
          child.stderr.end(bytes.subarray(split));
          child.stdout.end();
          closed = true;
          child.emit("close", 1, null);
        });
        return true;
      },
    });
    const operation = sendFeedback(context.options, () => {
      queueMicrotask(() => {
        child.stderr.write(bytes.subarray(0, split));
        child.stdin.emit("error", error);
      });
      return child as unknown as ChildProcessWithoutNullStreams;
    });
    if (stderr) {
      await expect(operation).rejects.toMatchObject({
        name: "CodexSecurityError",
        message: stderr,
        cause: error,
      });
    } else {
      await expect(operation).rejects.toBe(error);
    }
    expect(closed).toBe(true);
  });
}

test("respects disabled feedback without starting Codex", async () => {
  const { environment, options } = await setup();
  await mkdir(environment.CODEX_HOME);
  await writeFile(
    join(environment.CODEX_HOME, "config.toml"),
    "[feedback]\nenabled = false\n",
  );
  await expect(
    sendFeedback(options, throwing("Must not start Codex")),
  ).rejects.toThrow("disabled by configuration");
});

test("reports failure to start Codex", async () => {
  const context = await setup();
  await expect(
    sendFeedback(
      { ...context.options, includeLogs: false },
      (_command, _args, options) =>
        spawn(
          join(context.options.workingDirectory, "missing-executable"),
          [],
          options,
        ),
    ),
  ).rejects.toThrow("ENOENT");
});

test("canceling an upload closes the active server and deletes its attached logs", async () => {
  const { environment, home, options, start, receipt } = await setup();
  await writeSessionEvents(home, "owner");
  const controller = new AbortController();
  const reason = new Error("Stopped while uploading");
  environment.FEEDBACK_REPLY = "";
  const pending = sendFeedback(
    { ...options, signal: controller.signal },
    (...args) => {
      const child = start(...args);
      createInterface({ input: child.stdout }).on("line", (line) => {
        if (JSON.parse(line).method === "uploading") controller.abort(reason);
      });
      return child;
    },
  );
  await expect(pending).rejects.toBe(reason);
  expect((await receipt()).logs).toHaveLength(1);
});

test("feedback checks the same mixed-case home as login and rejects invalid preferences", async () => {
  const { environment, options } = await setup();
  const { CODEX_HOME, ...rest } = environment;
  await mkdir(CODEX_HOME);
  const send = () =>
    sendFeedback(
      { ...options, environment: { ...rest, Codex_Home: CODEX_HOME } },
      throwing("Must not start Codex"),
    );
  await writeFile(join(CODEX_HOME, "config.toml"), "feedback.enabled=false");
  await expect(send()).rejects.toThrow("disabled by configuration");
  await writeFile(join(CODEX_HOME, "config.toml"), 'feedback.enabled="false"');
  await expect(send()).rejects.toThrow("must be a boolean");
  for (const config of ["feedback = false", "feedback = 2026-01-01"]) {
    await writeFile(join(CODEX_HOME, "config.toml"), config);
    await expect(send()).rejects.toThrow("feedback.enabled = false");
  }
});
