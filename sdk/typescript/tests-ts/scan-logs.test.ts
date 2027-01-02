import * as activities from "../src/observed-activities.js";
import {
  observedEventKey,
  saveLiveActivityPaths,
  saveObservedActivity,
} from "../src/observed-activities.js";
import {
  appendFile,
  mkdir,
  readdir,
  readFile,
  rename,
  symlink,
  writeFile,
} from "node:fs/promises";
import { unlinkSync } from "node:fs";
import { join, relative, toNamespacedPath } from "node:path";
import { zstdCompressSync } from "node:zlib";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import {
  savedScanLogBoundaries,
  savedRollouts,
  type ScanLogSource,
  findScanSession,
  readSavedScanLogs,
  readScanLogs,
} from "../src/scan-logs.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import {
  legacyMessage,
  writeSessionEvents as writeSession,
} from "./support/usage-rollout.js";

const temporaryHome = useTestDirectory(afterEach, "codex-security-scan-logs-");

function parentScan() {
  return {
    scanId: "scan-1",
    continuationThreadId: "parent",
    executionThreadIds: ["parent"],
    rolloutSessions: [{ threadId: "parent", parentThreadId: null }],
  };
}

function readParentLogs(codexHome: string | readonly string[]) {
  return readScanLogs({ scanId: "scan-1", threadId: "parent", codexHome });
}

function commandEvent(command: string, id: string, timestamp?: string) {
  return {
    type: "response_item",
    ...(timestamp === undefined ? {} : { timestamp }),
    payload: {
      type: "function_call",
      call_id: id,
      name: "exec_command",
      arguments: JSON.stringify({ cmd: command }),
    },
  };
}

function taskEvent(
  type: string,
  turnId: string | undefined,
  timestamp?: string,
) {
  return {
    type: "event_msg",
    ...(timestamp === undefined ? {} : { timestamp }),
    payload: { type, turn_id: turnId },
  };
}

function legacyStart(turnId: string, timestamp: string) {
  const event = taskEvent("task_started", turnId, timestamp);
  return {
    ...event,
    payload: {
      ...event.payload,
      started_at: Math.floor(Date.parse(timestamp) / 1000),
    },
  };
}

function userMessage(turnId: string | undefined, timestamp?: string) {
  return {
    type: "response_item",
    timestamp,
    payload: {
      type: "message",
      role: "user",
      content: [{ type: "input_text", text: `Prompt for ${turnId}` }],
      internal_chat_message_metadata_passthrough: { turn_id: turnId },
    },
  };
}

type Logs = Awaited<ReturnType<typeof readScanLogs>>;
const ids = (logs: Logs) => logs.sessions.map((s) => s.threadId).sort();
const before = "2026-08-11T12:00:00.100Z";
const start = "2026-08-11T12:00:00.900Z";
const during = "2026-08-11T12:03:00.123Z";
const finish = "2026-08-11T12:03:00.123789Z";
const later = "2026-08-11T12:04:00Z";
const shortArchive =
  ".previous-c099142bc3186ded72786ba27e9ea6d2da240fb9fd3fe79b479ecf8e734b2850-a1b2c3d4";
const archived = "results.previous-20260811T120300-a1b2c3d4";
const completion = { status: "complete", updatedAt: later };
const desktop = {
  scanId: "scan-1",
  threadIds: ["owner", "worker"],
  executionThreadIds: ["worker"],
};
const allowMissingRoot = { allowMissingRoot: true };

async function parentRollout(
  homes: string[],
  overrides: Partial<ScanLogSource> = {},
) {
  const scan = {
    ...parentScan(),
    lifecycle: { startedAt: start, finishedAt: finish },
    progress: completion,
    ...overrides,
  };
  const logs = await Array.fromAsync(
    savedRollouts(scan, homes, new Set(["parent"])),
    ({ threadId, lines }) => {
      expect(threadId).toBe("parent");
      return Array.fromAsync(lines);
    },
  );
  expect(logs).toHaveLength(1);
  return logs[0]!;
}

async function exportedEvents(home: string, scan?: ScanLogSource) {
  const lines = await parentRollout([home], scan);
  return lines.slice(1).map((line) => JSON.parse(line));
}

describe("saved scan logs", () => {
  const call = commandEvent('type "c:/WORK/repo/Src/A.ts"', "call-1", during);
  const observation = (threadId: string, event = call) => ({
    eventKey: observedEventKey(threadId, event)!,
    paths: ["Src/A.ts"],
  });

  test("replays repeated SDK item IDs in capture order within each scan and thread", async () => {
    const home = await temporaryHome();
    await writeSession(home, "parent", [call]);
    await writeSession(home, "worker", [], { parent: "parent" });
    const activity = (path: string) => ({
      id: "item_0",
      kind: "tool" as const,
      status: "running" as const,
      paths: [path],
    });
    const save = (
      occurrence: string,
      path: string,
      scan = "scan-1",
      thread = "parent",
    ) => saveLiveActivityPaths(home, scan, thread, activity(path), occurrence);
    await Promise.all([
      save("run:4", "A.ts"),
      save("run:4", "A.ts"),
      save("run:4", "other.ts", "scan-2"),
      save("run:4", "worker.ts", "scan-1", "worker"),
    ]);
    await save("run:4", "retry.ts");
    await save("run:15", "B.ts");
    await save("resume:1", "C.ts");
    const logs = await readParentLogs(home);
    expect(
      logs.sessions.map((s) => [s.threadId, s.observedActivities]),
    ).toEqual([
      ["parent", [activity("A.ts"), activity("B.ts"), activity("C.ts")]],
      ["worker", [activity("worker.ts")]],
    ]);
    expect(logs.events).toContainEqual({ threadId: "parent", event: call });
    const second = await readScanLogs({
      codexHome: home,
      scanId: "scan-2",
      threadId: "parent",
    });
    expect(second.sessions[0]?.observedActivities).toEqual([
      activity("other.ts"),
    ]);
  });

  test("keeps a deeply nested native event readable when a path receipt exists", async () => {
    const home = await temporaryHome();
    const path = await writeSession(home, "parent", [call]);
    await saveObservedActivity(home, "scan-1", {
      // SQLite key saved by #2684 for the parent thread's call.
      eventKey:
        "be3bc56611e1a7dee9533d424d0fab88f6fb56eeb652f89fcbf1de639fb66e98",
      paths: ["Src/A.ts"],
    });
    const nested =
      '{"type":"response_item","payload":{"type":"function_call","arguments":' +
      "[".repeat(20_000) +
      "0" +
      "]".repeat(20_000) +
      "}}\n";
    await appendFile(path, nested);
    const result = await readParentLogs(home);
    expect(result.events).toHaveLength(3);
    expect(result.events[1]?.["paths"]).toEqual(["Src/A.ts"]);
    expect(result.events[2]?.["paths"]).toBeUndefined();
  });

  test.each(["directory", "journal"])(
    "ignores a linked activity-path %s and preserves the raw log",
    async (kind) => {
      const home = await temporaryHome();
      const redirected = await temporaryHome();
      const directory = join(home, "activity-paths");
      if (kind === "journal") await mkdir(directory);
      await symlink(
        redirected,
        kind === "directory"
          ? directory
          : join(directory, "observations.sqlite3-journal"),
        process.platform === "win32" ? "junction" : "dir",
      );
      await writeSession(home, "parent", [call]);
      await saveObservedActivity(home, "scan-1", observation("parent"));
      expect(await readdir(redirected)).toEqual([]);
      if (kind === "journal")
        expect(await readdir(directory)).toEqual([
          "observations.sqlite3-journal",
        ]);
      const logs = await readParentLogs(home);
      expect(logs.events.at(-1)).toEqual({ threadId: "parent", event: call });
    },
  );

  test("attaches worker paths only to the original scan, thread and in-scope call", async () => {
    const home = await temporaryHome();
    const other = await temporaryHome();
    const previous = { ...call, timestamp: before };
    const repeated = { ...call, timestamp: start };
    const changed = commandEvent(
      'type "c:/WORK/repo/Src/B.ts"',
      "call-1",
      during,
    );
    await writeSession(home, "parent", [call]);
    await writeSession(home, "worker", [previous, repeated, call, changed], {
      parent: "parent",
    });
    const record = observation("worker");
    await Promise.all([
      saveObservedActivity(other, "scan-1", record),
      saveObservedActivity(other, "scan-1", record),
      saveObservedActivity(home, "scan-1", observation("worker", previous)),
    ]);
    await saveObservedActivity(other, "scan-1", {
      ...record,
      paths: ["retry.ts"],
    });
    const read = (scanId: string) =>
      readSavedScanLogs(
        {
          ...parentScan(),
          scanId,
          lifecycle: { startedAt: start },
          progress: completion,
          logCompletedAt: finish,
        },
        [home, other],
      );
    const logs = await read("scan-1");
    expect(logs.events).toEqual([
      expect.objectContaining({ threadId: "parent" }),
      { threadId: "parent", event: call },
      expect.objectContaining({ threadId: "worker" }),
      { threadId: "worker", event: repeated },
      { threadId: "worker", event: call, paths: ["Src/A.ts"] },
      { threadId: "worker", event: changed },
    ]);
    expect((await read("scan-2")).events).toEqual(
      logs.events.map(({ paths: _, ...row }) => row),
    );
  });

  test("prefers a complete active copy, then an archived compressed extension preserving every event", async () => {
    const first = await temporaryHome();
    const second = await temporaryHome();
    const compressed = await temporaryHome();
    const a = commandEvent("first", "call-a", later);
    const b = commandEvent("duplicate", "call-b", start);
    const c = commandEvent("last", "call-c", during);
    await writeSession(first, "parent", [a]);
    const active = await writeSession(second, "parent", [a, b, b]);
    const path = await writeSession(compressed, "parent", [a, b, b, c]);
    // The final event has no trailing newline.
    const contents = (await readFile(path)).subarray(0, -1);
    await writeFile(
      path + ".zst",
      Buffer.concat([
        zstdCompressSync(contents.subarray(0, 1)),
        zstdCompressSync(contents.subarray(1)),
      ]),
    );
    unlinkSync(path);
    expect(await findScanSession(compressed, "parent")).toMatchObject({
      path: path + ".zst",
    });
    const live = await readParentLogs([first, second]);
    expect(live.sessions.map((s) => s.path)).toEqual([active]);
    const sessions = join(compressed, "sessions");
    const archive = join(compressed, "archived_sessions");
    await rename(sessions, archive);
    const result = await readParentLogs([compressed, first, second]);
    expect(result.sessions.map((s) => s.path)).toEqual([
      join(archive, relative(sessions, path + ".zst")),
    ]);
    expect(result.events.slice(1).map((e) => e["event"])).toEqual([a, b, b, c]);
    const lines = await parentRollout([compressed, first, second], {
      lifecycle: { startedAt: before, finishedAt: "2026-08-12T00:00:00Z" },
    });
    expect(lines.join("")).toBe(contents.toString() + "\n");
  });

  test("does not export a later turn from a replaced worker log", async () => {
    const home = await temporaryHome();
    const worker = "019f9e4d-b3ba-7000-8000-000000000002";
    const later = "019f9e4d-b3ba-7000-8000-000000000009";
    await writeSession(home, "parent");
    const path = await writeSession(home, worker, [], { parent: "parent" });
    const other = await writeSession(home, "foreign", [
      taskEvent("task_started", later),
      legacyMessage("Foreign message"),
    ]);
    // Replace the selected file after indexing, before replay reopens it.
    const read = activities.readActivityPaths;
    using _swap = spyOn(activities, "readActivityPaths").mockImplementationOnce(
      async (...args) => {
        await rename(other, path);
        return read(...args);
      },
    );
    await expect(readParentLogs(home)).rejects.toThrow(
      "Saved log ownership changed",
    );
  });

  test("a prefix, equal copy or longer divergence cannot displace the first complete rollout", async () => {
    const a = legacyMessage("one");
    const b = legacyMessage("two");
    const first = await temporaryHome();
    const original = await writeSession(first, "parent", [a, b]);
    const homes = [first];
    for (const copy of [[a], [a, b], [a, a, b]]) {
      const home = await temporaryHome();
      await writeSession(home, "parent", copy);
      homes.push(home);
    }
    expect((await readParentLogs(homes)).sessions.map((s) => s.path)).toEqual([
      original,
    ]);
  });

  test("a revert keeps the generation covering the scan in either discovery order", async () => {
    const original = await temporaryHome();
    const replacement = await temporaryHome();
    const prior = [
      taskEvent("task_started", "prior", before),
      userMessage("prior", before),
      taskEvent("task_complete", "prior", before),
    ];
    const scan = [
      taskEvent("task_started", "scan", start),
      userMessage("scan", during),
      taskEvent("task_complete", "scan", later),
    ];
    const oldPath = await writeSession(original, "parent", prior, {
      timestamp: before,
    });
    const newPath = await writeSession(replacement, "parent", scan, {
      timestamp: start,
    });
    for (const homes of [
      [original, replacement],
      [replacement, original],
    ]) {
      const current = await parentRollout(homes);
      expect(current.join("")).toBe(await readFile(newPath, "utf8"));
      const previous = await parentRollout(homes, {
        lifecycle: { startedAt: before, finishedAt: start },
      });
      expect(previous.join("")).toBe(await readFile(oldPath, "utf8"));
    }
  });

  test("a divergent copy cannot change worker ownership during export", async () => {
    const original = await temporaryHome();
    const other = await temporaryHome();
    await writeSession(original, "parent", [], { timestamp: before });
    await writeSession(
      other,
      "parent",
      [
        taskEvent("task_started", "foreign", during),
        userMessage("foreign", during),
      ],
      {
        timestamp: start,
        parent: "another-thread",
      },
    );
    const scan = {
      ...parentScan(),
      lifecycle: { startedAt: start, finishedAt: finish },
      progress: completion,
    };
    const logs = savedRollouts(scan, [original, other], new Set(["parent"]));
    expect(await Array.fromAsync(logs)).toEqual([]);
  });

  test("an expired parent does not hide a worker's in-scan generation", async () => {
    const old = await temporaryHome();
    const active = await temporaryHome();
    const parent = "expired";
    const owned = legacyStart("worker", during);
    await writeSession(
      old,
      "child",
      [taskEvent("task_started", "private", before)],
      { parent, timestamp: before },
    );
    const path = await writeSession(active, "child", [owned], {
      parent,
      timestamp: start,
    });
    const scan = {
      scanId: "scan-1",
      rolloutSessions: [{ threadId: "child", parentThreadId: parent }],
      lifecycle: { startedAt: start, finishedAt: finish },
      progress: completion,
    };
    const records = await Array.fromAsync(
      savedRollouts(scan, [old, active], new Set(["child"])),
      async ({ lines }) => (await Array.fromAsync(lines)).join(""),
    );
    expect(records).toEqual([await readFile(path, "utf8")]);
  });

  test("collects Desktop and worker logs across homes, traversing only execution threads", async () => {
    const old = await temporaryHome();
    const cli = await temporaryHome();
    const active = commandEvent(
      "OPENAI_API_KEY=sk-proj-SYNTHETIC_KEY_123 rg token /repo",
      "call",
    );
    const output = {
      type: "response_item",
      payload: {
        type: "function_call_output",
        call_id: "call",
        status: "failed",
        output: "private output",
      },
    };
    await writeSession(old, "owner", [legacyMessage("desktop")]);
    await writeSession(old, "worker", [legacyMessage("stale")]);
    await writeSession(old, "child", [output], { parent: "worker" });
    await rename(join(old, "sessions"), join(old, "archived_sessions"));
    await writeSession(cli, "worker", [active]);
    await writeSession(cli, "private-child", [legacyMessage("unrelated")], {
      parent: "owner",
    });
    const result = await readSavedScanLogs(
      desktop,
      [old, cli, old],
      allowMissingRoot,
    );
    expect(result.threadId).toBe("owner");
    expect(ids(result)).toEqual(["child", "owner", "worker"]);
    expect(result.events).toEqual([
      expect.objectContaining({ threadId: "owner" }),
      { threadId: "owner", event: legacyMessage("desktop") },
      expect.objectContaining({ threadId: "worker" }),
      { threadId: "worker", event: active },
      expect.objectContaining({ threadId: "child" }),
      { threadId: "child", event: output },
    ]);
  });

  test("missing-owner feedback includes known workers and descendants, while log inspection requires an owner", async () => {
    const home = await temporaryHome();
    await writeSession(home, "worker");
    await writeSession(home, "child", [], { parent: "worker" });
    await writeSession(home, "private", [], { parent: "owner" });
    const scan = { ...desktop, continuationThreadId: "owner" };
    expect(ids(await readSavedScanLogs(scan, home, allowMissingRoot))).toEqual([
      "child",
      "worker",
    ]);
    expect(() => readSavedScanLogs(desktop, home)).toThrow(
      "No session is associated with scan scan-1",
    );
    await expect(readSavedScanLogs(scan, home)).rejects.toThrow(
      "No saved session logs are available for scan scan-1",
    );
    expect(
      await readSavedScanLogs({ scanId: "empty" }, home, allowMissingRoot),
    ).toEqual({ scanId: "empty", threadId: null, sessions: [], events: [] });
  });

  test("uses the saved scan window to infer parentless comparisons bound by a Desktop worker", async () => {
    const home = await temporaryHome();
    const cwd = join(home, "results", "artifacts", "deep_discovery");
    const sibling = join(home, "other", "artifacts");
    const finishedAt = "2026-08-11T12:03:01Z";
    await writeSession(home, "owner", [], { timestamp: before });
    await writeSession(home, "other-task", [], { parent: "owner" });
    await writeSession(home, "worker", [], {
      cwd: join(cwd, "workers", "w", "output"),
    });
    await writeSession(home, "comparison", [], { timestamp: during, cwd });
    await writeSession(home, "replacement", [], { timestamp: finishedAt, cwd });
    await writeSession(home, "previous", [], { timestamp: before, cwd });
    await writeSession(home, "unbound", [], {
      timestamp: during,
      cwd: sibling,
    });
    const logs = (name: string) =>
      readSavedScanLogs(
        {
          ...desktop,
          continuationThreadId: "owner",
          mode: "deep",
          scanDir: join(home, name),
          lifecycle: { startedAt: start, finishedAt },
          progress: completion,
        },
        home,
      );
    for (const name of ["results", archived, shortArchive])
      expect(ids(await logs(name))).toEqual(["comparison", "owner", "worker"]);
    // This archive matches "other" by digest, but no registered worker binds that sibling.
    expect(
      ids(
        await logs(
          ".previous-d9298a10d1b0735837dc4bd85dac641b0f3cef27a47e5d53a54f2f3f5b2fcffa-suffix",
        ),
      ),
    ).toEqual(["owner", "worker"]);
  });

  test("infers Deep workers and reducers in the original or parent-bound archived output", async () => {
    const home = await temporaryHome();
    const original = join(home, "results");
    const artifacts = join(original, "artifacts");
    const deep = join(artifacts, "deep_discovery");
    const casing = (path: string) =>
      process.platform === "win32"
        ? toNamespacedPath(path.toUpperCase())
        : path;
    const completedAt = "2026-08-11T12:03:00.124Z";
    await writeSession(home, "parent", [], { cwd: original, timestamp: start });
    await writeSession(home, "worker", [], {
      cwd: casing(join(deep, "workers", "w", "output")),
      timestamp: start,
    });
    await writeSession(home, "child", [], { parent: "worker" });
    await writeSession(home, "reducer", [], {
      cwd: casing(artifacts),
      timestamp: during,
    });
    for (const [id, timestamp, cwd] of [
      ["old", before, artifacts],
      ["replacement", completedAt, artifacts],
      ["malformed", "invalid", artifacts],
      ["unknown", undefined, artifacts],
      ["sibling", during, join(deep, "output")],
      ["nested", during, join(original, "nested", "artifacts")],
      ["unbound", during, join(home, "unrelated", "artifacts")],
    ] as const)
      await writeSession(home, id, [], { timestamp, cwd });
    const logs = (name: string, cutoff: string | null = completedAt) =>
      readScanLogs({
        scanId: "scan",
        threadId: "parent",
        codexHome: home,
        scanDirectory: join(home, name),
        completedAt: cutoff,
      });
    for (const name of ["results", archived, shortArchive])
      expect(ids(await logs(name))).toEqual([
        "child",
        "parent",
        "reducer",
        "worker",
      ]);
    expect(ids(await logs("unrelated.previous-test"))).toEqual(["parent"]);
    expect(ids(await logs(archived, "invalid"))).toEqual(["parent"]);
    expect(ids(await logs(archived, null))).toEqual([
      "child",
      "parent",
      "reducer",
      "replacement",
      "worker",
    ]);
  });

  test("completion cutoffs apply to every terminal status and allow running scans to grow", () => {
    for (const status of ["complete", "failed", "canceled"])
      expect(
        savedScanLogBoundaries({
          scanId: "scan",
          progress: { status, updatedAt: start },
          logCompletedAt: finish,
        }),
      ).toEqual({ completedAt: start, logCompletedAt: finish });
    expect(
      savedScanLogBoundaries({
        scanId: "scan",
        progress: { status: "running", updatedAt: start },
        logCompletedAt: finish,
      }),
    ).toEqual({ completedAt: null, logCompletedAt: null });
  });

  test("omits messages outside the scan when turn starts are missing", async () => {
    const home = await temporaryHome();
    const scan = [
      commandEvent("orphan", "first", start),
      taskEvent("task_started", "scan", during),
      commandEvent("scan", "in-scope", during),
      { ...legacyMessage("final report"), timestamp: later },
      taskEvent("task_complete", "scan", later),
    ];
    await writeSession(home, "parent", [
      commandEvent("earlier", "previous", before),
      taskEvent("task_complete", "previous", before),
      taskEvent("task_started", "aborted", before),
      taskEvent("turn_aborted", "aborted", before),
      commandEvent("earlier", "after-abort", before),
      ...scan,
      { ...legacyMessage("follow-up"), timestamp: later },
      taskEvent("task_complete", "next", later),
    ]);
    const logs = await readSavedScanLogs(
      {
        ...parentScan(),
        lifecycle: { startedAt: start },
        progress: completion,
        logCompletedAt: finish,
      },
      home,
    );
    expect(logs.events.slice(1).map(({ event }) => event)).toEqual(scan);
  });

  test.each(["task_started", "turn_context"])(
    "an ID change ends an interrupted turn first identified by %s",
    async (source) => {
      const home = await temporaryHome();
      const context = (turn_id: string, timestamp = later) => ({
        type: "turn_context",
        timestamp,
        payload: { turn_id },
      });
      const expected = [
        taskEvent(
          "task_started",
          source === "task_started" ? "scan" : undefined,
          during,
        ),
        context("scan", during),
        context("scan"),
      ];
      await writeSession(home, "parent", [
        ...expected,
        context("other"),
        { ...legacyMessage("private"), timestamp: later },
      ]);
      expect(await exportedEvents(home)).toEqual(expected);
    },
  );

  const scanReply = legacyMessage("scan reply");
  const lateReply = { ...scanReply, timestamp: later };
  const followup = userMessage("other", later);
  test.each([
    { id: "scan", reply: userMessage("scan", later), next: followup },
    { reply: scanReply, next: userMessage("other", finish) },
    { reply: lateReply, next: userMessage("other") },
    { reply: lateReply, next: userMessage("other", "invalid") },
    { id: "scan", reply: lateReply, next: userMessage(undefined, later) },
    {
      id: "scan",
      reply: lateReply,
      next: taskEvent("user_message", undefined),
    },
  ])(
    "an interrupted turn excludes a later prompt %o",
    async ({ id, reply, next }) => {
      const home = await temporaryHome();
      const scan = [taskEvent("task_started", id, during), reply];
      await writeSession(home, "parent", [
        ...scan,
        next,
        { ...legacyMessage("private reply"), timestamp: later },
      ]);
      expect(await exportedEvents(home)).toEqual(scan);
    },
  );

  test("an in-scan compaction cannot re-export an earlier prompt", async () => {
    const home = await temporaryHome();
    const earlier = userMessage("earlier", before);
    const launch = taskEvent("task_started", "scan", before);
    const reply = legacyMessage("scan reply");
    const checkpoint = {
      type: "compacted",
      timestamp: during,
      payload: { message: "summary", replacement_history: [earlier.payload] },
    };
    await writeSession(home, "parent", [
      taskEvent("task_started", "earlier", before),
      earlier,
      taskEvent("task_complete", "earlier", before),
      launch,
      checkpoint,
      reply,
    ]);
    // The checkpoint dates the overlapping turn even though it isn't exported.
    expect(await exportedEvents(home)).toEqual([launch, reply]);
    const logs = await readParentLogs(home);
    expect(logs.events.map(({ event }) => event)).toContainEqual(checkpoint);
  });

  test("a delegated response can place a turn without exporting the sender's history", async () => {
    const home = await temporaryHome();
    const launch = taskEvent("task_started", "receiver", before);
    const delivery = {
      type: "response_item",
      timestamp: during,
      payload: {
        type: "function_call_output",
        namespace: "codex_app",
        name: "send_message_to_thread",
        output: "Review the fixture.",
        internal_chat_message_metadata_passthrough: { turn_id: "receiver" },
      },
      metadata: {
        sender_user_messages: {
          text: "user: earlier prompt\nassistant: earlier reply",
        },
      },
    };
    const reply = legacyMessage("scan reply");
    await writeSession(home, "parent", [launch, delivery, reply]);
    expect(await exportedEvents(home)).toEqual([launch, reply]);
    expect(
      (await readParentLogs(home)).events.map(({ event }) => event),
    ).toContainEqual(delivery);
  });

  test.each(["task_complete", "turn_aborted"])(
    "an orphan event cannot place a closed turn with undated %s",
    async (end) => {
      const home = await temporaryHome();
      const usage = taskEvent("token_count", undefined, during);
      const closed = (timestamp?: string) => [
        taskEvent("task_started", "old", timestamp),
        { ...legacyMessage("private"), timestamp },
        taskEvent(end, "old"),
        usage,
      ];
      const scan = [
        taskEvent("task_started", "scan", during),
        legacyMessage("scan"),
      ];
      await writeSession(home, "parent", [
        ...closed(before),
        ...closed(),
        ...scan,
      ]);
      expect(await exportedEvents(home)).toEqual([usage, usage, ...scan]);
    },
  );

  test("a persisted boundary keeps the launching and finishing turns and excludes other work", async () => {
    const home = await temporaryHome();
    const cwd = join(home, "artifacts");
    const earlier = [
      taskEvent("task_started", "undated"),
      legacyMessage("unrelated prompt"),
      taskEvent("task_started", "previous", before),
      taskEvent("task_complete", "previous", before),
      taskEvent("task_started", "earlier"),
      legacyMessage("finished before the scan"),
      taskEvent("task_complete", "earlier", before),
      taskEvent("task_started", "aborted", "invalid"),
      taskEvent("turn_aborted", "aborted", before),
      taskEvent("task_started", "interrupted", before),
      legacyMessage("previous prompt"),
      taskEvent("task_started", "another"),
      legacyMessage("undated interruption"),
    ];
    const finishing = [
      taskEvent("task_started", "launching"),
      { ...legacyMessage("scan prompt"), timestamp: before },
      taskEvent("task_complete", "launching", during),
      taskEvent("task_started", "missing"),
      taskEvent("task_started", "invalid", "invalid"),
      taskEvent("task_started", "resumed", during),
      { ...legacyMessage("report ready"), timestamp: later },
    ];
    const followup = [
      taskEvent("task_started", "followup", finish),
      legacyMessage("private followup"),
    ];
    const history = [...earlier, ...finishing, ...followup];
    await writeSession(home, "parent", history, { timestamp: before });
    await writeSession(home, "resumed", [], { timestamp: during, cwd });
    await writeSession(home, "replacement", [], { timestamp: finish, cwd });
    await writeSession(home, "recorded", [], { timestamp: later, cwd });
    await writeSession(home, "post-child", [], {
      timestamp: finish,
      parent: "parent",
    });
    await writeSession(home, "resume-child", [], {
      timestamp: during,
      parent: "parent",
    });
    const scan = {
      ...parentScan(),
      lifecycle: { startedAt: start },
      executionThreadIds: ["parent", "recorded"],
      mode: "deep",
      scanDir: home,
      progress: { status: "complete", updatedAt: start },
      updatedAt: later,
    };
    const parentEvents = (logs: Logs) =>
      logs.events
        .filter((e) => e["threadId"] === "parent")
        .slice(1)
        .map((e) => e["event"]);
    const sealed = await readSavedScanLogs(
      { ...scan, logCompletedAt: finish },
      home,
    );
    expect(ids(sealed)).toEqual([
      "parent",
      "recorded",
      "resume-child",
      "resumed",
    ]);
    expect(parentEvents(sealed)).toEqual(finishing);
    // Older records bound inferred workers to artifact completion prior to resume.
    // They have no reliable cutoff for the final parent turn or child threads.
    for (const source of [scan, { ...scan, logCompletedAt: null }]) {
      const legacy = await readSavedScanLogs(source, home);
      expect(ids(legacy)).toEqual([
        "parent",
        "post-child",
        "recorded",
        "resume-child",
      ]);
      expect(parentEvents(legacy)).toEqual(history);
    }
    // Raw export uses the legacy completion time when there is no final turn.
    const failed = {
      ...scan,
      lifecycle: { startedAt: start, finishedAt: finish },
      progress: { status: "failed", updatedAt: later },
    };
    expect(await exportedEvents(home, failed)).toEqual(finishing);
    const invalid = await readSavedScanLogs(
      { ...scan, logCompletedAt: "invalid" },
      home,
    );
    expect(parentEvents(invalid)).toEqual(history);
  });

  test.each([start, during])(
    "drops an interrupted prior turn when the scan turn starts at %s",
    async (launch) => {
      const home = await temporaryHome();
      const scanTurn = [
        taskEvent("task_started", "scan", launch),
        legacyMessage("scan prompt"),
      ];
      await writeSession(home, "parent", [
        taskEvent("task_started", "earlier", before),
        legacyMessage("earlier prompt"),
        ...scanTurn,
      ]);
      for (const status of ["running", "complete"]) {
        const logs = await readSavedScanLogs(
          {
            ...parentScan(),
            lifecycle: { startedAt: start },
            progress: { status },
            logCompletedAt: finish,
          },
          home,
        );
        expect(logs.events.slice(1).map((row) => row["event"])).toEqual(
          scanTurn,
        );
      }
    },
  );

  test("honors sub-millisecond scan boundaries for turns and inferred sessions", async () => {
    const home = await temporaryHome();
    const cwd = join(home, "artifacts");
    const startedAt = "2026-08-11T12:00:00.900500Z";
    const earlier = "2026-08-11T12:00:00.900400Z";
    const finalWorkerStart = "2026-08-11T12:03:00.123700Z";
    const scanTurn = [
      taskEvent("task_started", "scan", startedAt),
      taskEvent("task_complete", "scan", during),
    ];
    await writeSession(home, "parent", [
      taskEvent("task_started", "earlier", before),
      taskEvent("task_complete", "earlier", earlier),
      ...scanTurn,
    ]);
    await writeSession(home, "earlier", [], { cwd, timestamp: earlier });
    await writeSession(home, "first", [], { cwd, timestamp: startedAt });
    await writeSession(home, "last", [], { cwd, timestamp: finalWorkerStart });
    await writeSession(home, "later", [], { cwd, timestamp: finish });
    const scan = {
      ...parentScan(),
      lifecycle: { startedAt },
      mode: "deep",
      scanDir: home,
      progress: { status: "complete", updatedAt: finish },
    };
    const sealed = await readSavedScanLogs(
      { ...scan, logCompletedAt: finish },
      home,
    );
    expect(
      sealed.events
        .filter((item) => item["threadId"] === "parent")
        .slice(1)
        .map((item) => item["event"]),
    ).toEqual(scanTurn);
    expect(ids(sealed)).toEqual(["first", "last", "parent"]);
    expect(ids(await readSavedScanLogs(scan, home))).toEqual([
      "first",
      "last",
      "parent",
    ]);
  });

  test("excludes inherited turns until the worker reaches its own starting second", async () => {
    const home = await temporaryHome();
    const turn = (seconds: number) => ({
      type: "event_msg",
      payload: { type: "task_started", started_at: seconds },
    });
    const startedAt = "2026-08-11T12:02:00.900Z";
    const owned = [
      turn(Date.parse("2026-08-11T12:02:00Z") / 1_000),
      legacyMessage("worker"),
    ];
    await writeSession(home, "parent");
    await writeSession(
      home,
      "worker",
      [
        { type: "session_meta", payload: { id: "parent", timestamp: start } },
        turn(Date.parse(start) / 1_000),
        legacyMessage("private"),
        ...owned,
      ],
      { parent: "parent", timestamp: startedAt },
    );
    const logs = await readParentLogs(home);
    expect(
      logs.events
        .filter((e) => e["threadId"] === "worker")
        .slice(1)
        .map((e) => e["event"]),
    ).toEqual(owned);
  });

  const time = (digits: string) => `2026-08-11T12:02:00.${digits}Z`;
  test("a saved worker link requires each exported turn to belong to that worker", async () => {
    const home = await temporaryHome();
    const owned = [
      legacyStart("worker", during),
      legacyMessage("worker reply"),
      taskEvent("task_complete", "worker", during),
    ];
    const followup = legacyStart("follow-up", during);
    // A registered worker can lose the parent link in its native header.
    await writeSession(
      home,
      "parent",
      [
        taskEvent("task_started", "copied", during),
        legacyMessage("copied prompt"),
        ...owned,
        userMessage("unverified", during),
        taskEvent("task_started", "other", during),
        legacyMessage("other reply"),
        legacyStart("copied", during),
        legacyMessage("repeated prompt"),
        followup,
        userMessage("different-turn", during),
        legacyMessage("different reply"),
      ],
      { timestamp: time("200") },
    );
    const scan = {
      ...parentScan(),
      rolloutSessions: [{ threadId: "parent", parentThreadId: "original" }],
      lifecycle: { startedAt: start, finishedAt: finish },
      progress: completion,
    };
    expect(await exportedEvents(home, scan)).toEqual([...owned, followup]);
  });

  test("a later timestamp cannot transfer a copied legacy turn to the worker", async () => {
    const home = await temporaryHome();
    const owned = [legacyStart("worker", during), legacyMessage("worker")];
    const copied = (id: string) => [
      legacyStart(id, during),
      legacyMessage("private " + id),
      taskEvent("task_complete", id),
    ];
    await writeSession(
      home,
      "parent",
      [
        taskEvent("task_started", "first", time("100")),
        taskEvent("task_complete", "first"),
        taskEvent("task_started", "second", time("150")),
        taskEvent("turn_aborted", "second"),
        {
          type: "turn_context",
          timestamp: time("180"),
          payload: { turn_id: "third" },
        },
        taskEvent("task_started", undefined, time("190")),
        taskEvent("task_complete", "fourth"),
        taskEvent("task_started", undefined, time("195")),
        taskEvent("turn_aborted", "fifth"),
        userMessage("sixth", time("199")),
        ...copied("first"),
        ...copied("second"),
        ...copied("third"),
        ...copied("fourth"),
        ...copied("fifth"),
        ...copied("sixth"),
        ...owned,
      ],
      { parent: "original", timestamp: time("200") },
    );
    expect(await exportedEvents(home)).toEqual(owned);
  });

  test.each([
    [time("950"), time("960"), time("900")],
    [time("100"), time("200"), time("900")],
    [undefined, time("200"), time("900")],
    ["invalid", time("200"), time("900")],
    [time("900100"), time("900500"), time("900900")],
  ] as const)(
    "excludes same-second parent replay starting at %s",
    async (timestamp, prompt, created) => {
      const home = await temporaryHome();
      const turn = (timestamp?: string) => ({
        type: "event_msg",
        timestamp,
        payload: {
          type: "task_started",
          started_at: Date.parse(time("000")) / 1000,
        },
      });
      const copied = [
        turn(timestamp),
        { ...legacyMessage("private"), timestamp: prompt },
      ];
      const owned = [legacyStart("worker", during), legacyMessage("worker")];
      const metadata = { parent: "original", timestamp: created };
      await writeSession(
        home,
        "parent",
        [
          { type: "session_meta", payload: { id: "original" } },
          ...copied,
          ...owned,
        ],
        metadata,
      );
      expect(await exportedEvents(home)).toEqual(owned);

      // Legacy forks can omit the parent header entirely.
      await writeSession(
        home,
        "parent",
        [...copied, taskEvent("task_complete", undefined), ...owned],
        { ...metadata, parentField: "forked_from_id" },
      );
      expect(await exportedEvents(home)).toEqual(owned);
    },
  );

  test("malformed metadata does not admit a copied prompt", async () => {
    const home = await temporaryHome();
    await writeSession(home, "parent", [
      { type: "session_meta", payload: null, timestamp: during },
      { ...legacyMessage("private"), timestamp: during },
    ]);
    expect(await exportedEvents(home)).toEqual([]);
  });

  test("legacy links recover worker turns after a pause without shared or later private work", async () => {
    const home = await temporaryHome();
    const audit = taskEvent("task_started", "audit", during);
    const followup = taskEvent("task_started", "private", finish);
    const write = (parent = "expired", timestamp = during) =>
      writeSession(home, "child", [audit, followup], { parent, timestamp });
    await write();
    await writeSession(home, "owner", [legacyMessage("private")], {
      timestamp: start,
    });
    await writeSession(home, "unrelated", [], {
      parent: "owner",
      timestamp: during,
    });
    const scan = {
      ...desktop,
      continuationThreadId: "owner",
      quotaPausedAt: during,
      lifecycle: { startedAt: start, finishedAt: finish },
      progress: completion,
      rolloutSessions: [
        { threadId: "child", parentThreadId: "expired" },
        { threadId: "expired", parentThreadId: "worker" },
        { threadId: "owner", parentThreadId: null },
        { threadId: "unrelated", parentThreadId: "owner" },
      ],
    };
    // Feedback does not recover indexed sessions, even for a paused scan.
    expect(ids(await readSavedScanLogs(scan, home, allowMissingRoot))).toEqual(
      [],
    );
    const read = () =>
      readSavedScanLogs(scan, home, {
        ...allowMissingRoot,
        includeSavedSessions: true,
      });
    const logs = await read();
    expect(ids(logs)).toEqual(["child"]);
    expect(logs.events.slice(1)).toEqual([{ threadId: "child", event: audit }]);
    // Restoring a native parent must not expose work that was out of scope
    // when the child could only be found through the saved index.
    const restored = await writeSession(home, "expired", [], {
      parent: "worker",
      timestamp: during,
    });
    await writeSession(home, "post-scan", [], {
      parent: "child",
      timestamp: later,
    });
    const withParent = await read();
    expect(ids(withParent)).toEqual(["child", "expired"]);
    expect(withParent.events.map(({ event }) => event)).not.toContainEqual(
      followup,
    );
    unlinkSync(restored);
    await write("other");
    expect(ids(await read())).toEqual([]);
    await write("expired", before);
    expect(ids(await read())).toEqual([]);
  });

  test("keeps worker events if the parent disappears after discovery", async () => {
    const home = await temporaryHome();
    const parent = await writeSession(home, "parent");
    await writeSession(home, "worker", [legacyMessage("available")], {
      parent: "parent",
    });
    const parse = JSON.parse;
    using _spy = spyOn(JSON, "parse").mockImplementation((line, reviver) => {
      const event = parse(line, reviver);
      if (event?.payload?.id === "parent") unlinkSync(parent);
      return event;
    });
    const logs = await readSavedScanLogs(parentScan(), home, allowMissingRoot);
    expect(logs.events).toEqual([
      expect.objectContaining({ threadId: "worker" }),
      { threadId: "worker", event: legacyMessage("available") },
    ]);
  });

  test("treats a lone carriage return as a compressed metadata line boundary", async () => {
    const home = await temporaryHome();
    const directory = join(home, "sessions");
    await mkdir(directory);
    const contents =
      '{"type":"session_meta",\r"payload":{"id":"wrong"}}\n' +
      '{"type":"session_meta","payload":{"id":"actual"}}\n';
    await writeFile(
      join(directory, "rollout.jsonl.zst"),
      zstdCompressSync(Buffer.from(contents)),
    );
    expect(await findScanSession(home, "wrong")).toBeNull();
    expect(await findScanSession(home, "actual")).toMatchObject({
      threadId: "actual",
    });
  });

  test("skips damaged headers only when all requested logs are readable", async () => {
    const home = await temporaryHome();
    const owner = await writeSession(home, "owner");
    await writeSession(home, "worker");
    const read = () => readSavedScanLogs(desktop, home, allowMissingRoot);
    const complete = await read();
    const frame = zstdCompressSync(await readFile(owner));
    // The window descriptor makes the portable decoder throw an uncoded RangeError.
    await writeFile(owner + ".zst", Buffer.from("28b52ffd00a8", "hex"));
    expect(await read()).toEqual(complete);
    await expect(findScanSession(home, "missing")).rejects.toThrow(RangeError);
    await writeFile(owner + ".zst", frame.subarray(0, 6));
    expect(await read()).toEqual(complete);
    expect((await findScanSession(home, "worker"))?.threadId).toBe("worker");
    const truncated = /EOF|unexpected end|truncated/i;
    unlinkSync(owner);
    await expect(read()).rejects.toThrow(truncated);

    // A readable header still requires a complete body when its session is selected.
    const tail = zstdCompressSync(
      JSON.stringify(legacyMessage("reply")) + "\n",
    );
    await writeFile(
      owner + ".zst",
      Buffer.concat([frame, tail.subarray(0, -1)]),
    );
    await expect(read()).rejects.toThrow(truncated);
  });

  test("skips unrelated bodies even when a longer copy claims a worker belongs to this scan", async () => {
    const home = await temporaryHome();
    const copy = await temporaryHome();
    const privateEvent = legacyMessage("UNRELATED_PRIVATE_EVENT_BODY");
    await writeSession(home, "parent");
    await writeSession(home, "worker", [], { parent: "unrelated" });
    await writeSession(copy, "worker", [privateEvent], { parent: "parent" });
    await writeSession(home, "other", [privateEvent]);
    await writeSession(copy, "other", [privateEvent, privateEvent]);
    using parse = spyOn(JSON, "parse");
    const result = await readParentLogs([home, copy]);
    expect(ids(result)).toEqual(["parent"]);
    expect(
      parse.mock.calls.some(([line]) =>
        line.includes("UNRELATED_PRIVATE_EVENT_BODY"),
      ),
    ).toBe(false);
  });

  test("preserves large selected events past malformed metadata prefixes", async () => {
    const home = await temporaryHome();
    const event = {
      type: "response_item",
      payload: { output: "x".repeat(2 * 1024 * 1024 + 1) },
    };
    const path = await writeSession(home, "parent", [event]);
    const invalid = "not json\n \n42\nnull\n[]\n";
    const lines = await readFile(path, "utf8");
    await writeFile(
      path,
      invalid + lines.replaceAll("\n", "\n" + invalid) + "\n" + invalid,
    );
    const logs = await readParentLogs(home);
    expect(logs.events.map(({ event }) => event)).toEqual([
      { type: "session_meta", payload: { id: "parent" } },
      event,
    ]);
  });
});
