import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { EventEmitter } from "node:events";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { join, toNamespacedPath } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { afterEach, expect, test } from "bun:test";
import { sendFeedback } from "../src/feedback.js";
import { codexSecurityCredentialHome } from "../src/runtime.js";
import { VERSION, BUNDLED_PLUGIN_VERSION } from "../src/version.js";
import { throwing } from "./support/errors.js";
import { writeJsonLines } from "./support/json.js";

const fixture = fileURLToPath(
  new URL("fixtures/feedback.mjs", import.meta.url),
);
const { temporaryDirectory, cleanup } = createApiTestFixtures("feedback-");
const diagnostic = "Synthetic configuration failure: café 日本語";
afterEach(cleanup);

async function setup() {
  const directory = await temporaryDirectory();
  const environment = {
    CODEX_HOME: join(directory, "ambient"),
    CODEX_SECURITY_STATE_DIR: join(directory, "state"),
    CODEX_CLI_PATH: process.execPath,
    FEEDBACK_REQUEST_FILE: join(directory, "requests.json"),
    FEEDBACK_SCENARIO: "success",
    FEEDBACK_STDERR: `${diagnostic}\n`,
  };
  const home = codexSecurityCredentialHome(environment);
  await mkdir(join(home, "sessions"), { recursive: true });
  const root = { type: "session_meta", payload: { id: "thread-1" } };
  await writeJsonLines(join(home, "sessions", "rollout-root.jsonl"), [
    root,
    {
      type: "event_msg",
      timestamp: "2026-08-21T12:01:59Z",
      payload: { type: "task_started", turn_id: "scan-turn" },
    },
    {
      type: "event_msg",
      timestamp: "2026-08-21T12:02:01Z",
      payload: { type: "agent_message", message: "The scan is complete." },
    },
    {
      type: "event_msg",
      timestamp: "2026-08-21T12:03:00Z",
      payload: { type: "task_started", turn_id: "configured-followup" },
    },
    {
      type: "event_msg",
      timestamp: "2026-08-21T12:03:01Z",
      payload: {
        type: "user_message",
        message: "Configured follow-up prompt.",
      },
    },
  ]);
  await writeJsonLines(join(home, "sessions", "rollout-worker.jsonl"), [
    {
      type: "session_meta",
      payload: { id: "worker-1", parent_thread_id: "thread-1" },
    },
  ]);
  let child: ChildProcessWithoutNullStreams | undefined;
  const startCodex: NonNullable<Parameters<typeof sendFeedback>[1]> = (
    command,
    args,
    options,
  ) => {
    expect(command).toBe(toNamespacedPath(process.execPath));
    expect(args).toEqual(["app-server", "--stdio"]);
    expect(options.env?.["CODEX_HOME"]).toBe(home);
    child = spawn(process.execPath, [fixture], options);
    return child;
  };
  return {
    directory,
    environment,
    home,
    startCodex,
    options: {
      reason: "Scan stopped",
      includeLogs: true,
      scan: {
        scanId: "scan-1",
        progress: { status: "complete" },
        logCompletedAt: "2026-08-21T12:02:00Z",
        continuationThreadId: "thread-1",
        threadIds: ["thread-1"],
        executionThreadIds: ["thread-1"],
      },
      environment,
      workingDirectory: directory,
    },
    transcript: async () => {
      const { requests, attachments } = JSON.parse(
        await readFile(environment.FEEDBACK_REQUEST_FILE, "utf8"),
      );
      return { requests, params: requests[2].params, attachments };
    },
    expectClosed: () =>
      expect(child!.exitCode !== null || child!.signalCode !== null).toBe(true),
  };
}

function threads(attachment: { content: string }): string[] {
  return JSON.parse(attachment.content).sessions.map(
    (s: { threadId: string }) => s.threadId,
  );
}

test("uploads selected scan and worker logs through Codex and removes temporary files", async () => {
  const context = await setup();
  expect(await sendFeedback(context.options, context.startCodex)).toEqual({
    feedbackId: "feedback-1",
    scanId: "scan-1",
    includedLogs: true,
  });
  const { requests, attachments } = await context.transcript();
  expect(requests.map((request: { method: string }) => request.method)).toEqual(
    ["initialize", "initialized", "feedback/upload"],
  );
  expect(requests[2].params).toMatchObject({
    classification: "bug",
    reason: "Scan stopped",
    includeLogs: true,
    tags: {
      codex_security_version: VERSION,
      codex_security_plugin_version: BUNDLED_PLUGIN_VERSION,
      codex_security_scan_id: "scan-1",
    },
  });
  expect(requests[2].params).not.toHaveProperty("threadId");
  expect(attachments).toHaveLength(1);
  expect(threads(attachments[0])).toEqual(["thread-1", "worker-1"]);
  expect(attachments[0].content).toContain("The scan is complete.");
  expect(attachments[0].content).not.toContain("Configured follow-up prompt.");
  expect(existsSync(attachments[0].path)).toBe(false);
  context.expectClosed();
});

test("attaches bound discovery and reducer logs from the recorded worker home", async () => {
  const context = await setup();
  const recordedHome = join(context.directory, "original-worker-home");
  const sessions = join(recordedHome, "sessions");
  await mkdir(sessions, { recursive: true });
  await rm(join(context.home, "sessions", "rollout-worker.jsonl"));
  for (const [id, parent] of [
    ["worker-1", "thread-1"],
    ["reducer-1", null],
    ["other-scan-worker", null],
  ] as const) {
    await writeFile(
      join(sessions, `rollout-${id}.jsonl`),
      JSON.stringify({
        type: "session_meta",
        payload: { id, parent_thread_id: parent },
      }),
    );
  }
  await sendFeedback(
    {
      ...context.options,
      scan: {
        ...context.options.scan,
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
    context.startCodex,
  );
  const { requests, attachments } = await context.transcript();
  expect(requests[2].params.threadId).toBeUndefined();
  expect(attachments).toHaveLength(1);
  expect(
    JSON.parse(attachments[0].content).sessions.map(
      (session: { threadId: string }) => session.threadId,
    ),
  ).toEqual(["worker-1", "reducer-1", "thread-1"]);
  expect(existsSync(attachments[0].path)).toBe(false);
  context.expectClosed();
});

test.each([
  ["complete", null],
  ["running", "2026-08-21T12:02:00Z"],
] as const)(
  "uploads the full execution thread for a %s scan without an active log cutoff",
  async (status, logCompletedAt) => {
    const context = await setup();
    await sendFeedback(
      {
        ...context.options,
        scan: {
          ...context.options.scan,
          progress: { status },
          logCompletedAt,
        },
      },
      context.startCodex,
    );
    const { requests, attachments } = await context.transcript();
    expect(requests[2].params.threadId).toBe("thread-1");
    expect(attachments[0].content).toContain("Configured follow-up prompt.");
  },
);

test("feedback finds archived workers when the shared Desktop owner is missing", async () => {
  const context = await setup();
  const archived = join(context.environment.CODEX_HOME, "archived_sessions");
  await mkdir(archived, { recursive: true });
  await writeJsonLines(join(archived, "rollout-archived.jsonl"), [
    { type: "session_meta", payload: { id: "archived-worker" } },
  ]);
  await sendFeedback(
    {
      ...context.options,
      scan: {
        scanId: "desktop",
        continuationThreadId: "missing",
        threadIds: ["missing", "archived-worker"],
        executionThreadIds: ["archived-worker"],
      },
    },
    context.startCodex,
  );
  const { params, attachments } = await context.transcript();
  expect(params.threadId).toBeUndefined();
  expect(threads(attachments[0])).toEqual(["archived-worker"]);
});

test("feedback on legacy Desktop scans omits the full continuation thread and its unrelated descendants", async () => {
  const context = await setup();
  await sendFeedback(
    {
      ...context.options,
      scan: {
        scanId: "desktop-standard",
        mode: "standard",
        continuationThreadId: "thread-1",
        threadIds: ["thread-1"],
      },
    },
    context.startCodex,
  );
  const { params, attachments } = await context.transcript();
  expect(params.threadId).toBeUndefined();
  expect(threads(attachments[0])).toEqual(["thread-1"]);
});

test("without log opt-in, leaves available sessions out of the upload", async () => {
  const context = await setup();
  expect(
    (
      await sendFeedback(
        { ...context.options, includeLogs: false },
        context.startCodex,
      )
    ).includedLogs,
  ).toBe(false);
  const { requests, attachments } = await context.transcript();
  expect(requests[2].params.includeLogs).toBe(false);
  expect(requests[2].params.threadId).toBe("thread-1");
  expect(requests[2].params.extraLogFiles).toEqual([]);
  expect(attachments).toEqual([]);
});

for (const [index, [scenario, message, stderr]] of [
  ["error", "Upload failed"],
  ["exit", "Codex exited before feedback was uploaded", ""],
  ["exit-diagnostic", `  ${diagnostic}\n  `, `  ${diagnostic}\n  `],
  ["exit-diagnostic", " \n\t", " \n\t"],
  ["missing-id", "Codex did not return a feedback ID"],
  ["malformed", "JSON"],
].entries()) {
  test(`upload ${scenario} case ${index + 1} leaves no temporary logs or running child`, async () => {
    const context = await setup();
    context.environment.FEEDBACK_SCENARIO = scenario!;
    if (stderr !== undefined) context.environment.FEEDBACK_STDERR = stderr;
    await expect(
      sendFeedback(context.options, context.startCodex),
    ).rejects.toThrow(message);
    const { attachments } = await context.transcript();
    expect(existsSync(attachments[0].path)).toBe(false);
    context.expectClosed();
  });
}

for (const [index, stderr] of [`  ${diagnostic}\n  `, " \n\t", ""].entries()) {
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
  const context = await setup();
  await mkdir(context.environment.CODEX_HOME);
  await writeFile(
    join(context.environment.CODEX_HOME, "config.toml"),
    "[feedback]\nenabled = false\n",
  );
  await expect(
    sendFeedback(context.options, throwing("Must not start Codex")),
  ).rejects.toThrow("disabled by configuration");
});

test("sends feedback when saved session logs are unavailable", async () => {
  const context = await setup();
  await rm(join(context.home, "sessions"), { recursive: true });
  expect(await sendFeedback(context.options, context.startCodex)).toEqual({
    feedbackId: "feedback-1",
    scanId: "scan-1",
    includedLogs: true,
  });
  const { requests, attachments } = await context.transcript();
  expect(requests[2].params.includeLogs).toBe(true);
  expect(requests[2].params.extraLogFiles).toEqual([]);
  expect(attachments).toEqual([]);
  context.expectClosed();
});

test("reports failure to start Codex", async () => {
  const context = await setup();
  await expect(
    sendFeedback(
      { ...context.options, includeLogs: false },
      (_command, _args, options) =>
        spawn(join(context.directory, "missing-executable"), [], options),
    ),
  ).rejects.toThrow("ENOENT");
});

test("cancellation stops the Codex process", async () => {
  const context = await setup();
  const controller = new AbortController();
  await expect(
    sendFeedback(
      { ...context.options, signal: controller.signal },
      (...args) => {
        const child = context.startCodex(...args);
        child.stdout.once("data", () => controller.abort());
        return child;
      },
    ),
  ).rejects.toThrow("abort");
  context.expectClosed();
});
