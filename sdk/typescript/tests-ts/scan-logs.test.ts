import { writeJsonLines } from "./support/json.js";
import { cp, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { unlinkSync } from "node:fs";
import { join } from "node:path";
import { zstdCompressSync } from "node:zlib";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import {
  savedScanLogBoundaries,
  findScanSession,
  readSavedScanLogs,
  readScanLogs,
} from "../src/scan-logs.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { legacyMessage, parentMetadata } from "./support/usage-rollout.js";

const { temporaryDirectory: temporaryHome, cleanup } = createApiTestFixtures(
  "codex-security-scan-logs-",
);

afterEach(cleanup);

function parentScan() {
  return {
    scanId: "scan-1",
    continuationThreadId: "parent",
    executionThreadIds: ["parent"],
  };
}

function readParentLogs(codexHome: string | readonly string[]) {
  return readScanLogs({ scanId: "scan-1", threadId: "parent", codexHome });
}

async function writeSession(
  home: string,
  threadId: string,
  events: Record<string, unknown>[] = [],
  {
    parent,
    timestamp,
    cwd,
  }: { parent?: string; timestamp?: string; cwd?: string } = {},
) {
  const directory = join(home, "sessions", "2026", "08", "11");
  await mkdir(directory, { recursive: true });
  const path = join(directory, `rollout-${threadId}.jsonl`);
  await writeJsonLines(path, [
    {
      type: "session_meta",
      payload: {
        id: threadId,
        ...(timestamp === undefined ? {} : { timestamp }),
        ...(cwd === undefined ? {} : { cwd }),
        ...(parent === undefined ? {} : parentMetadata(parent, "source")),
      },
    },
    ...events,
  ]);
  return path;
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

function taskEvent(type: string, turnId: string, timestamp?: string) {
  return {
    type: "event_msg",
    ...(timestamp === undefined ? {} : { timestamp }),
    payload: { type, turn_id: turnId },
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

describe("saved scan logs", () => {
  test("prefers a complete active copy, then an archived compressed extension preserving every event", async () => {
    const first = await temporaryHome();
    const second = await temporaryHome();
    const compressed = await temporaryHome();
    const archive = await temporaryHome();
    const a = commandEvent("first", "call-a", later);
    const b = commandEvent("duplicate", "call-b", start);
    const c = commandEvent("last", "call-c", during);
    await writeSession(first, "parent", [a]);
    const active = await writeSession(second, "parent", [a, b, b]);
    const path = await writeSession(compressed, "parent", [a, b, b, c]);
    const contents = await readFile(path);
    await writeFile(
      path + ".zst",
      Buffer.concat([
        zstdCompressSync(contents.subarray(0, 1)),
        zstdCompressSync(contents.subarray(1)),
      ]),
    );
    unlinkSync(path);
    await cp(join(compressed, "sessions"), join(archive, "archived_sessions"), {
      recursive: true,
    });
    expect(await findScanSession(compressed, "parent")).toMatchObject({
      path: path + ".zst",
    });
    const live = await readParentLogs([first, second]);
    expect(live.sessions.map((s) => s.path)).toEqual([active]);
    const result = await readParentLogs([archive, first, second]);
    expect(result.sessions.map((s) => s.path)).toEqual([
      join(
        archive,
        "archived_sessions",
        "2026",
        "08",
        "11",
        "rollout-parent.jsonl.zst",
      ),
    ]);
    expect(result.events.slice(1).map((e) => e["event"])).toEqual([a, b, b, c]);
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

  test("a longer divergent rollout cannot change worker ownership", async () => {
    const first = await temporaryHome();
    const second = await temporaryHome();
    await writeSession(first, "parent");
    await writeSession(first, "worker", [], { parent: "unrelated" });
    await writeSession(second, "worker", [legacyMessage("private")], {
      parent: "parent",
    });
    expect(ids(await readParentLogs([first, second]))).toEqual(["parent"]);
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
      process.platform === "win32" ? path.toUpperCase() : path;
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
      taskEvent("task_started", "scan", during),
      commandEvent("scan", "in-scope", during),
      { ...legacyMessage("final report"), timestamp: later },
      taskEvent("task_complete", "scan", later),
    ];
    await writeSession(home, "parent", [
      commandEvent("earlier", "previous", before),
      taskEvent("task_complete", "previous", before),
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

  test("keeps worker events if the parent disappears after discovery", async () => {
    const home = await temporaryHome();
    const parent = await writeSession(home, "parent");
    await writeSession(home, "worker", [legacyMessage("available")], {
      parent: "parent",
    });
    const parse = JSON.parse;
    const spy = spyOn(JSON, "parse").mockImplementation((line, reviver) => {
      const event = parse(line, reviver);
      if (event?.payload?.id === "parent") unlinkSync(parent);
      return event;
    });
    try {
      const logs = await readSavedScanLogs(
        parentScan(),
        home,
        allowMissingRoot,
      );
      expect(logs.events).toEqual([
        expect.objectContaining({ threadId: "worker" }),
        { threadId: "worker", event: legacyMessage("available") },
      ]);
    } finally {
      spy.mockRestore();
    }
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

  test("does not parse unrelated saved session bodies even when selecting between copies", async () => {
    const home = await temporaryHome();
    const copy = await temporaryHome();
    const privateEvent = legacyMessage("UNRELATED_PRIVATE_EVENT_BODY");
    await writeSession(home, "parent");
    await writeSession(home, "other", [privateEvent]);
    await writeSession(copy, "other", [privateEvent, privateEvent]);
    const parse = spyOn(JSON, "parse");
    try {
      const result = await readParentLogs([home, copy]);
      expect(ids(result)).toEqual(["parent"]);
      expect(
        parse.mock.calls.some(([line]) =>
          line.includes("UNRELATED_PRIVATE_EVENT_BODY"),
        ),
      ).toBe(false);
    } finally {
      parse.mockRestore();
    }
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

  test.each(["standard", "deep"])(
    "ignores model-owned log homes without host ownership for %s scans",
    async (mode) => {
      const configured = await temporaryHome();
      const foreign = await temporaryHome();
      const scanDir = await temporaryHome();
      const settings = join(scanDir, "artifacts", "deep_discovery");
      await mkdir(settings, { recursive: true });
      await writeFile(
        join(settings, "execution-settings.json"),
        JSON.stringify({ version: 1, settings: { codexHome: foreign } }),
      );
      const configuredEvent = commandEvent(
        "configured owner",
        "configured-call",
      );
      await writeSession(configured, "owner", [configuredEvent]);
      await writeSession(foreign, "owner", [
        configuredEvent,
        commandEvent("foreign suffix", "foreign-call"),
      ]);
      const result = await readSavedScanLogs(
        { scanId: "scan-1", mode, scanDir, continuationThreadId: "owner" },
        configured,
      );
      expect(result.events.map(({ event }) => event)).toEqual([
        { type: "session_meta", payload: { id: "owner" } },
        configuredEvent,
      ]);
      expect(result.sessions.map(({ path }) => path)).toEqual([
        join(configured, "sessions", "2026", "08", "11", "rollout-owner.jsonl"),
      ]);
    },
  );

  test.each(
    ["sessions", "archived_sessions"].flatMap((directory) =>
      ["prefix only", "unrelated owner turn"].map((tail) => [directory, tail]),
    ),
  )(
    "reads the complete same-thread recorded copy from %s after %s",
    async (directory, tail) => {
      const current = await temporaryHome();
      const original = await temporaryHome();
      const scanDir = await temporaryHome();
      const settings = join(scanDir, "artifacts", "deep_discovery");
      await mkdir(settings, { recursive: true });
      await writeFile(
        join(settings, "execution-settings.json"),
        JSON.stringify({ version: 1, settings: { codexHome: original } }),
      );
      const timestamp = "2026-08-11T12:01:00.000Z";
      const prefix = [
        { type: "turn_context", timestamp, payload: { turn_id: "scan-turn" } },
        commandEvent("prefix", "prefix-call", timestamp),
      ];
      const suffix = commandEvent("saved suffix", "suffix-call", timestamp);
      await writeSession(current, "owner", [
        ...prefix,
        ...(tail === "unrelated owner turn"
          ? [
              {
                type: "turn_context",
                timestamp,
                payload: { turn_id: "other-turn" },
              },
              commandEvent(
                "unrelated first copy",
                "other-first-call",
                timestamp,
              ),
            ]
          : []),
      ]);
      const currentPath = join(
        current,
        "sessions",
        "2026",
        "08",
        "11",
        "rollout-owner.jsonl",
      );
      await writeFile(
        currentPath,
        (await readFile(currentPath, "utf8")) + '\n\n42\n{"type":',
      );
      await writeSession(original, "owner", [
        ...prefix,
        suffix,
        suffix,
        { type: "turn_context", timestamp, payload: { turn_id: "other-turn" } },
        commandEvent("unrelated turn", "other-call", timestamp),
      ]);
      if (directory === "archived_sessions") {
        await rename(join(original, "sessions"), join(original, directory));
      }
      const result = await readSavedScanLogs(
        {
          scanId: "scan-1",
          mode: "deep",
          scanDir,
          continuationThreadId: "owner",
          executionAttribution: {
            formatVersion: 1,
            workerCodexHome: original,
            executionThreadIds: [],
            owner: {
              threadId: "owner",
              turnId: "scan-turn",
              startedAt: timestamp,
            },
            startedAt: timestamp,
            completedAt: timestamp,
          },
        },
        current,
      );
      expect(result.sessions.map(({ threadId }) => threadId)).toEqual([
        "owner",
      ]);
      expect(result.events.map(({ event }) => event)).toEqual([
        { type: "session_meta", payload: { id: "owner" } },
        ...prefix,
        suffix,
        suffix,
      ]);
      expect(result.sessions[0]?.path).toStartWith(join(original, directory!));
    },
  );

  test.each(["equal", "shorter", "divergent"])(
    "keeps the first rollout when attributed occurrences are %s",
    async (copy) => {
      const first = await temporaryHome();
      const second = await temporaryHome();
      const timestamp = "2026-08-11T12:01:00.000Z";
      const turn = {
        type: "turn_context",
        timestamp,
        payload: { turn_id: "scan-turn" },
      };
      const prefix = commandEvent("first", "first-call", timestamp);
      const suffix = commandEvent("complete", "complete-call", timestamp);
      const unrelated = {
        type: "turn_context",
        timestamp,
        payload: { turn_id: "other-turn" },
      };
      await writeSession(first, "owner", [turn, prefix, suffix, unrelated]);
      await writeSession(second, "owner", [
        turn,
        ...(copy === "equal"
          ? [prefix, suffix]
          : copy === "shorter"
            ? [prefix]
            : [
                prefix,
                commandEvent("different", "different-call", timestamp),
                suffix,
              ]),
        unrelated,
        commandEvent("more unrelated work", "other-call", timestamp),
      ]);
      const result = await readScanLogs({
        scanId: "scan-1",
        threadId: "owner",
        codexHome: [first, second],
        executionAttribution: {
          formatVersion: 1,
          executionThreadIds: [],
          owner: {
            threadId: "owner",
            turnId: "scan-turn",
            startedAt: timestamp,
          },
          startedAt: timestamp,
          completedAt: timestamp,
        },
      });
      expect(result.sessions[0]?.path).toStartWith(first);
      expect(result.events.map(({ event }) => event)).toEqual([
        { type: "session_meta", payload: { id: "owner" } },
        turn,
        prefix,
        suffix,
      ]);
    },
  );

  test.each(["equal", "shorter", "divergent"])(
    "keeps the first rollout when a later copy is %s",
    async (copy) => {
      const first = await temporaryHome();
      const second = await temporaryHome();
      const prefix = commandEvent("first", "first-call");
      const suffix = commandEvent("complete", "complete-call");
      await writeSession(first, "owner", [prefix, suffix]);
      await writeSession(
        second,
        "owner",
        copy === "equal"
          ? [prefix, suffix]
          : copy === "shorter"
            ? [prefix]
            : [prefix, commandEvent("different", "different-call"), suffix],
      );
      const result = await readScanLogs({
        scanId: "scan-1",
        threadId: "owner",
        codexHome: [first, second],
      });
      expect(result.sessions[0]?.path).toStartWith(first);
      expect(result.events.map(({ event }) => event)).toEqual([
        { type: "session_meta", payload: { id: "owner" } },
        prefix,
        suffix,
      ]);
    },
  );

  test.each([
    ["current", "original"],
    ["current", "substituted"],
    ["current", "deleted"],
    ["original", "original"],
    ["original", "substituted"],
    ["original", "deleted"],
  ] as const)(
    "reads recovered Deep workers with owner in %s home and %s artifact",
    async (ownerHome, artifact) => {
      const current = await temporaryHome();
      const original = await temporaryHome();
      const scanDir = await temporaryHome();
      const settingsDirectory = join(scanDir, "artifacts", "deep_discovery");
      await mkdir(settingsDirectory, { recursive: true });
      await writeFile(
        join(settingsDirectory, "execution-settings.json"),
        JSON.stringify({
          version: 1,
          settings: { codexHome: original, codexPath: join(original, "codex") },
        }),
      );
      const startedAt = "2026-08-11T12:00:00.000Z";
      const timestamp = "2026-08-11T12:01:00.000Z";
      await writeSession(
        ownerHome === "current" ? current : original,
        "owner",
        [
          {
            type: "turn_context",
            timestamp,
            payload: { turn_id: "scan-turn" },
          },
          commandEvent("scan owner", "owner-call", timestamp),
          {
            type: "turn_context",
            timestamp,
            payload: { turn_id: "later-turn" },
          },
          commandEvent("unrelated owner turn", "other-turn", timestamp),
        ],
      );
      for (const id of ["discovery", "resumed-discovery", "reducer"]) {
        await writeSession(original, id, [commandEvent(id, id, timestamp)]);
      }
      await writeSession(
        original,
        "worker-child",
        [commandEvent("worker child", "child-call", timestamp)],
        { parent: "discovery" },
      );
      // Keep the existing first-home preference for duplicate active rollouts.
      await writeSession(current, "reducer", [
        commandEvent("current reducer", "current-reducer-call", timestamp),
      ]);
      for (const home of [current, original]) {
        await writeSession(home, "unrelated", [
          commandEvent("unrelated scan", "unrelated-call", timestamp),
        ]);
      }
      const settingsPath = join(settingsDirectory, "execution-settings.json");
      if (artifact === "deleted") unlinkSync(settingsPath);
      if (artifact === "substituted")
        await writeFile(
          settingsPath,
          JSON.stringify({ version: 1, settings: { codexHome: current } }),
        );
      const result = await readSavedScanLogs(
        {
          scanId: "scan-1",
          mode: "deep",
          scanDir,
          continuationThreadId: "owner",
          executionAttribution: {
            formatVersion: 1,
            workerCodexHome: original,
            executionThreadIds: ["discovery", "resumed-discovery", "reducer"],
            owner: { threadId: "owner", turnId: "scan-turn", startedAt },
            startedAt,
            completedAt: "2026-08-11T12:02:00.000Z",
          },
        },
        current,
      );
      expect(result.sessions.map(({ threadId }) => threadId).sort()).toEqual([
        "discovery",
        "owner",
        "reducer",
        "resumed-discovery",
        "worker-child",
      ]);
      expect(
        result.events.filter(({ threadId }) => threadId === "reducer"),
      ).toHaveLength(2);
      expect(JSON.stringify(result)).toContain("current reducer");
      expect(JSON.stringify(result)).not.toContain("unrelated");
    },
  );

  test("reads the complete attributed worker copy despite differing inherited history", async () => {
    const home = await temporaryHome();
    const current = await temporaryHome();
    await writeSession(home, "parent", []);
    const startedAt = "2026-08-11T12:02:00.900Z";
    await writeSession(
      home,
      "worker",
      [
        {
          type: "session_meta",
          payload: { id: "parent", timestamp: "2026-08-11T12:00:00.000Z" },
        },
        {
          type: "event_msg",
          payload: {
            type: "task_started",
            started_at: Date.parse("2026-08-11T12:00:00.000Z") / 1_000,
          },
        },
        {
          type: "event_msg",
          payload: {
            type: "agent_message",
            message: "PRIVATE PRE-SCAN CONVERSATION",
          },
        },
        {
          type: "event_msg",
          timestamp: startedAt,
          payload: {
            type: "task_started",
            started_at: Math.floor(Date.parse(startedAt) / 1_000),
          },
        },
        {
          type: "event_msg",
          timestamp: startedAt,
          payload: {
            type: "agent_message",
            message: "Reviewing authorization",
          },
        },
      ],
      { parent: "parent", timestamp: startedAt },
    );

    const path = join(
      home,
      "sessions",
      "2026",
      "08",
      "11",
      "rollout-worker.jsonl",
    );
    const currentPath = join(current, "sessions", "rollout-worker.jsonl");
    await mkdir(join(current, "sessions"), { recursive: true });
    await writeFile(
      currentPath,
      (await readFile(path, "utf8"))
        .split("\n")
        .slice(0, 4)
        .join("\n")
        .replace(
          "PRIVATE PRE-SCAN CONVERSATION",
          "OTHER PRE-SCAN CONVERSATION",
        ),
    );
    const result = await readScanLogs({
      scanId: "scan-1",
      threadId: "parent",
      codexHome: [current, home],
      executionAttribution: {
        formatVersion: 1,
        executionThreadIds: ["worker"],
        owner: { threadId: "parent", turnId: "scan-turn", startedAt },
        startedAt,
        completedAt: null,
      },
    });
    expect(JSON.stringify(result)).toContain("Reviewing authorization");
    expect(JSON.stringify(result)).not.toContain("PRIVATE PRE-SCAN");
    expect(JSON.stringify(result)).not.toContain("OTHER PRE-SCAN");
    expect(
      result.sessions.find(({ threadId }) => threadId === "worker")?.path,
    ).toBe(path);
  });

  test("includes only worker events inside the exact attribution window", async () => {
    const home = await temporaryHome();
    const startedAt = "2026-08-11T12:00:00.000002Z";
    const completedAt = "2026-08-11T12:00:00.000003Z";
    const first = commandEvent("first", "first", startedAt);
    const last = commandEvent("last", "last", completedAt);
    await writeSession(home, "worker", [
      commandEvent("earlier", "earlier", "2026-08-11T12:00:00.000001Z"),
      first,
      last,
      commandEvent("later", "later", "2026-08-11T12:00:00.000004Z"),
    ]);
    const result = await readScanLogs({
      scanId: "scan",
      threadId: "worker",
      codexHome: home,
      executionAttribution: {
        formatVersion: 1,
        executionThreadIds: ["worker"],
        owner: { threadId: null, turnId: null, startedAt },
        startedAt,
        completedAt,
      },
    });
    expect(result.events.map(({ event }) => event)).toEqual([
      { type: "session_meta", payload: { id: "worker" } },
      first,
      last,
    ]);
  });

  test.each(["bound", "unbound", "late", "legacy"] as const)(
    "retains only the finishing bound owner turn after completion (%s)",
    async (binding) => {
      const home = await temporaryHome();
      const start = "2026-08-11T12:00:00.000Z";
      const end = "2026-08-11T12:00:05.000100Z";
      const later = "2026-08-11T12:00:05.000101Z";
      const reply = {
        type: "response_item",
        timestamp: later,
        payload: {
          type: "function_call_output",
          call_id: "complete",
          output: "{}",
        },
      };
      const final = {
        type: "event_msg",
        timestamp: later,
        payload: { type: "agent_message", message: "finished" },
      };
      const complete = {
        type: "event_msg",
        timestamp: later,
        payload: { type: "task_complete", turn_id: "original" },
      };
      const sameTurnContext = {
        type: "turn_context",
        timestamp: later,
        payload: { turn_id: "original" },
      };
      const orphan = commandEvent("after task_complete", "orphan", later);
      await writeSession(home, "parent", [
        taskEvent(
          "task_started",
          binding === "late" ? "different" : "original",
          start,
        ),
        sameTurnContext,
        reply,
        final,
        complete,
        orphan,
        taskEvent("task_started", "next", later),
        commandEvent("next owner turn", "other", later),
      ]);
      await writeSession(home, "worker", [
        taskEvent("task_started", "original", start),
        commandEvent("worker after completion", "worker", later),
      ]);

      const result = await readSavedScanLogs(
        {
          scanId: "scan",
          mode: "deep",
          continuationThreadId: "parent",
          progress: { status: "complete" },
          lifecycle: { startedAt: start, finishedAt: end },
          logCompletedAt: end,
          executionAttribution: {
            formatVersion: 1,
            ...(binding === "legacy" ? { legacy: true } : {}),
            startedAt: start,
            completedAt: end,
            executionThreadIds: ["worker"],
            owner: {
              threadId: "parent",
              turnId: binding === "unbound" ? null : "original",
              startedAt: start,
            },
          },
        },
        home,
      );

      expect(
        result.events
          .map(({ event }) => event)
          .filter(
            (event) => (event as { timestamp?: string }).timestamp === later,
          ),
      ).toEqual(
        binding === "bound" || binding === "legacy"
          ? [sameTurnContext, reply, final, complete]
          : [],
      );
    },
  );
});
