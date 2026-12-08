import { sha256 } from "./support/finding-identity.js";
import { writeJson } from "./support/json.js";
import { cp, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { unlinkSync } from "node:fs";
import { join, relative } from "node:path";
import { zstdCompressSync } from "node:zlib";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import {
  type ScanRolloutSession,
  scanRolloutSessions,
} from "../src/rollout-capture.js";
import {
  savedScanLogBoundaries,
  findScanSession,
  readSavedScanLogs,
  readScanLogs,
} from "../src/scan-logs.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  legacyMessage,
  responseMessage,
  writeSessionEvents as writeSession,
} from "./support/usage-rollout.js";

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

async function rolloutFixture(start = "001", end = "010") {
  const home = await temporaryHome();
  const directory = join(home, "worker-usage", "scan");
  await mkdir(directory, { recursive: true });
  return {
    home,
    directory,
    write(
      id: string,
      time: string,
      rows: readonly unknown[] = [],
      metadata?: Parameters<typeof writeSession>[3],
    ) {
      return writeSession(home, id, rows, { timestamp: at(time), ...metadata });
    },
    receipt(attemptId: string, time: string, fields: Record<string, unknown>) {
      return writeJson(join(directory, attemptId + ".json"), {
        schemaVersion: 1,
        source: "codex_sdk",
        usageScope: "thread_cumulative",
        kind: "discovery",
        scanId: "scan",
        threadId: "worker",
        attemptId,
        startedAt: at(time),
        ...fields,
      });
    },
    async read(
      options: Partial<Parameters<typeof scanRolloutSessions>[0]> = {},
    ) {
      const { sessions } = await scanRolloutSessions({
        rootThreadId: "root",
        startedAt: at(start),
        completedAt: at(end),
        workerReceipts: { directory, scanId: "scan" },
        codexHome: home,
        ...options,
      });
      return sessions;
    },
  };
}

async function retainedEvents(...sessions: ScanRolloutSession[]) {
  const events = await Promise.all(
    sessions.map((session) => Array.fromAsync(session.events())),
  );
  return events.flat();
}

function responses(events: Record<string, unknown>[]) {
  return events.flatMap(({ type, payload }) =>
    type === "response_item" ? [payload as Record<string, unknown>] : [],
  );
}

function callIds(events: Record<string, unknown>[]) {
  return responses(events).map((payload) => payload["call_id"]);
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

const at = (fraction: string) => "2026-08-11T12:00:00." + fraction + "Z";

const activity = (id: string, fraction?: string) =>
  commandEvent(id, id, fraction && at(fraction));

const task = (
  fraction: string,
  type: string,
  turnId?: string,
  parent?: string,
) => ({
  timestamp: at(fraction),
  type: "event_msg",
  payload: {
    type,
    started_at: Date.parse(at(fraction)) / 1000,
    ...(turnId && { turn_id: turnId }),
    ...(parent && { turn_attribution: { parent_turn_id: parent } }),
  },
});

const user = (message: string, fraction: string) => ({
  type: "event_msg",
  timestamp: at(fraction),
  payload: {
    type: "user_message",
    message,
    local_images: [],
    local_audio: [],
    text_elements: [],
  },
});
const nativeUser = (
  text: string,
  start: string,
  thread: string,
  turn: string,
  textElements: unknown[] = [],
) => ({
  type: "event_msg",
  timestamp: at(start),
  payload: {
    type: "item_completed",
    thread_id: thread,
    turn_id: turn,
    item: {
      type: "UserMessage",
      content: [{ type: "text", text, text_elements: textElements }],
    },
  },
});
const injected = (
  text: string,
  fraction: string,
  metadata?: Record<string, unknown>,
) => ({
  type: "response_item",
  timestamp: at(fraction),
  payload: {
    type: "message",
    role: "user",
    content: [{ type: "input_text", text }],
    ...(metadata && { internal_chat_message_metadata_passthrough: metadata }),
  },
});

function taskStarted(turnId: string, timestamp?: string) {
  return {
    type: "event_msg",
    ...(timestamp === undefined ? {} : { timestamp }),
    payload: { type: "task_started", turn_id: turnId },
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

describe("rollout capture", () => {
  test("retains a resumed turn without compaction history or host-only sender context", async () => {
    const { write, read } = await rolloutFixture("003", "008");
    const previous = injected("prior request", "001");
    const prompt = user("scan prompt", "004");
    const delivery = {
      type: "response_item",
      timestamp: at("005"),
      payload: { type: "function_call_output", output: "current delivery" },
      metadata: { history_sequence: 42 },
    };
    const command = activity("tail", "006");
    const complete = task("007", "task_complete");
    await write("root", "000", [
      task("000", "task_started"),
      previous,
      task("002", "task_complete"),
      task("003", "task_started"),
      prompt,
      {
        ...responseMessage("summary of prior request"),
        metadata: { compaction_output: true },
      },
      {
        type: "compacted",
        payload: { replacement_history: [previous.payload] },
      },
      { ...delivery, metadata: { inherited_user_message: true } },
      {
        ...delivery,
        metadata: {
          ...delivery.metadata,
          sender_user_messages: { text: "earlier sender request" },
          image_replay_sources: [{ original_data_url: "image" }],
          delivered_assistant_message: "host copy of a message",
        },
      },
      command,
      complete,
    ]);
    const sessions = await read({ rootPrompt: "scan prompt" });
    expect(await retainedEvents(...sessions)).toEqual([
      prompt,
      delivery,
      command,
      complete,
    ]);
  });

  test("captures the reply past skill instructions injected into the scan turn", async () => {
    const { write, read } = await rolloutFixture();
    const rootPrompt = "$synthetic-skill Scan the directory.";
    const prompt = nativeUser(rootPrompt, "002", "root", "scan");
    const skill = (turnId: string, time: string) =>
      injected("<skill>synthetic instructions</skill>", time, {
        turn_id: turnId,
        content_item_kinds: ["skills.selected_skill_instructions"],
      });
    const reply = activity("inside", "004");
    await write("root", "000", [
      task("001", "task_started", "scan"),
      prompt,
      skill("scan", "003"),
      reply,
      skill("other", "005"),
      activity("outside", "006"),
    ]);
    const sessions = await read({ rootPrompt });
    expect(await retainedEvents(...sessions)).toEqual([prompt, reply]);
  });

  const prompt = user("scan prompt", "002");
  const steer = user("scan prompt", "003");
  const late = user("scan prompt", "004");
  const annotated = nativeUser("scan prompt", "002", "root", "turn", [
    { byte_range: { start: 0, end: 4 }, placeholder: "context" },
  ]);
  const image = {
    ...prompt,
    payload: { ...prompt.payload, images: ["data:image/png;base64,AA=="] },
  };
  test.each([
    ["annotations", [annotated, steer], []],
    ["image", [image, steer], []],
    ["late input", [late], []],
    ["late input after interruption", [late], []],
    ["same-text steer", [prompt, steer], [prompt]],
    ["steer after another request", [user("other", "002"), steer], []],
    ["steer after a reply", [activity("head"), steer], []],
  ] as const)(
    "stops coordinator capture at %s",
    async (reason, inputs, expected) => {
      const { write, read } = await rolloutFixture("000", "004");
      await write("root", "000", [
        task("001", "task_started"),
        ...inputs,
        activity("tail", "005"),
      ]);
      const sessions = await read({
        rootPrompt: "scan prompt",
        cutoffUnfinishedTurns: reason === "late input after interruption",
      });
      expect(await retainedEvents(...sessions)).toEqual([...expected]);
    },
  );

  test("marks a worker from a later root turn as inferred without capturing its events", async () => {
    const { write, read } = await rolloutFixture();
    await write("root", "000", [
      task("001", "task_started"),
      user("scan request", "002"),
      task("003", "task_complete"),
      task("004", "task_started"),
      user("other work", "005"),
    ]);
    await write(
      "other-child",
      "006",
      [task("007", "task_started"), activity("call", "008")],
      { parent: "root" },
    );
    const [root, child] = await read({ rootPrompt: "scan request" });
    expect(root).toMatchObject({ threadId: "root", attribution: "recorded" });
    expect(child).toMatchObject({
      threadId: "other-child",
      attribution: "inferred",
    });
    expect(await retainedEvents(child!)).toEqual([]);
  });

  test("indexes execution threads and exports their finishing turns without unrelated history", async () => {
    const { home, write, read } = await rolloutFixture("001", "0035");
    await writeFile(join(home, "archived_sessions"), "unlistable");
    await write("desktop-owner", "000");
    await write("sibling", "002", [], { parent: "desktop-owner" });
    await write("early", "000", [], { parent: "root" });
    await write("late", "0035", [], { parent: "root" });
    await write("late-grandchild", "0038", [], { parent: "late" });
    await write("personal-fork", "002", [], {
      parent: "root",
      parentField: "forked_from_id",
    });
    await write(
      "root",
      "000",
      [
        task("000", "task_started"),
        activity("old", "0012"),
        task("0015", "task_started"),
        user(" SDK request ", "0015"),
        activity("main"),
        activity("final", "004"),
        task("0041", "task_complete"),
        activity("later", "0042"),
        task("005", "task_started"),
        activity("post"),
      ],
      { parent: "desktop-owner" },
    );
    await write(
      "worker",
      "002",
      [
        { type: "session_meta", payload: { id: "root" } },
        task("0018", "task_started"),
        activity("copied"),
        task("0022", "task_started"),
        injected("native setup", "0022"),
        user("own work", "0022"),
        activity("work"),
        injected("late steer", "0033"),
        activity("steer"),
      ],
      { parent: "root" },
    );
    await write(
      "grandchild",
      "003",
      [
        task("003", "task_started", "child-turn"),
        injected("worker input", "003"),
        nativeUser("worker input", "003", "grandchild", "child-turn"),
        injected("private steer", "0031"),
        nativeUser("private steer", "0031", "grandchild", "child-turn"),
        activity("steered", "0032"),
      ],
      { parent: "worker", parentField: "parent_thread_id" },
    );
    const sessions = await read({ rootPrompt: " SDK request " });
    expect(sessions.map((s) => [s.threadId, s.parentThreadId])).toEqual([
      ["root", null],
      ["worker", "root"],
      ["grandchild", "worker"],
    ]);
    const outputs = await Promise.all(
      sessions.map(async (session) => callIds(await retainedEvents(session))),
    );
    expect(outputs).toEqual([["main", "final"], ["work"], []]);
  });

  test("isolates the submitted turn on a reused coordinator when native clock ticks collide", async () => {
    const { write, read } = await rolloutFixture("001", "004");
    await write("root", "000", [
      task("001", "task_started"),
      user("concurrent", "001"),
      activity("outside"),
      task("001", "task_started", "scan-turn"),
      injected("scan", "001"),
      user("scan", "001"),
      activity("inside"),
      task("003", "item_started", "another-turn"),
      activity("mismatched"),
      task("003", "task_complete"),
      user("orphan", "003"),
      activity("orphan", "003"),
      task("003", "task_started"),
      user("unrelated", "003"),
      activity("late"),
    ]);
    for (const [id, created] of [
      ["at-start", "001"],
      ["good", "002"],
      ["at-finish", "003"],
    ] as const)
      await write(id, created, [task("003", "task_started"), activity(id)], {
        parent: "root",
      });
    const sessions = await read({ rootPrompt: "scan" });
    expect(responses(await retainedEvents(...sessions))).toEqual([
      injected("scan", "001").payload,
      activity("inside").payload,
      activity("good").payload,
    ]);
  });

  test("retains only the exact injected context without turn markers", async () => {
    const { write, read } = await rolloutFixture();
    const content = injected("scan", "002");
    await write("root", "000", [
      injected("private", "001"),
      content,
      activity("private", "003"),
      injected("post", "004"),
    ]);
    const sessions = await read({ rootPrompt: "scan" });
    expect(await retainedEvents(...sessions)).toEqual([content]);
  });

  test("captures spawned and follow-up worker turns attributed to the scan turn", async () => {
    const { write, read } = await rolloutFixture();
    await write("root", "000", [
      task("001", "task_started", "scan-turn"),
      user("scan", "002"),
      task("009", "task_complete"),
    ]);
    const rows = [];
    for (const [time, id, parent] of [
      ["003", "spawned", "scan-turn"],
      ["005", "other", "unrelated"],
      ["007", "follow-up", "scan-turn"],
    ] as const) {
      rows.push(
        task(time, "task_started", id, parent),
        activity(id, time),
        task(time, "task_complete", id),
      );
    }
    await write("child", "003", rows, { parent: "root" });
    await write(
      "mixed",
      "003",
      [
        task("004", "task_started", "first", "unrelated"),
        task("005", "task_started", "unbound"),
        activity("ambiguous", "006"),
      ],
      { parent: "root" },
    );
    const sessions = await read({ rootPrompt: "scan" });
    expect(callIds(await retainedEvents(...sessions))).toEqual([
      "spawned",
      "follow-up",
    ]);
  });

  test("withholds ambiguous inputs across turns", async () => {
    const { write, read } = await rolloutFixture();
    await write(
      "root",
      "000",
      ["001", "002"].flatMap((time) => [
        task(time, "task_started", time),
        user("scan", time),
        activity(time),
      ]),
    );
    const sessions = await read({ rootPrompt: "scan" });
    expect(await retainedEvents(...sessions)).toEqual([]);
  });

  test("retains standalone Deep comparisons only for receipts belonging to this invocation", async () => {
    const { home, directory, write, receipt, read } = await rolloutFixture(
      "001",
      "009",
    );
    const cwd = join(home, "scan", "artifacts", "deep_discovery");
    await writeFile(join(directory, "broken.json"), "{");
    for (const [id, scanId, start] of [
      ["comparison", "scan", "002"],
      ["wrong-scan", "other", "002"],
      ["previous", "scan", "000"],
      ["post-scan", "scan", "009"],
      ["unrelated", null, "002"],
    ] as const) {
      if (scanId)
        await receipt(id, start, { kind: "compare", scanId, threadId: id });
      await write(
        id,
        "002",
        [
          task("003", "task_started"),
          activity(id, "004"),
          task("005", "task_complete"),
          task("009", "task_started"),
          activity("later", "010"),
        ],
        { cwd },
      );
    }
    const sessions = await read();
    expect(sessions.map(({ threadId }) => threadId)).toEqual(["comparison"]);
    expect(callIds(await retainedEvents(...sessions))).toEqual(["comparison"]);
  });

  test.each([
    ["both", ["failed-attempt", "first-child", "retry", "retry-child"]],
    ["retry only", ["retry", "retry-child"]],
    ["neither", []],
    ["neither with only the manual turn retained", []],
  ] as const)(
    "exports only proven turns in a retried discovery session (receipt IDs for %s)",
    async (receiptIds, expected) => {
      const { write, receipt, read } = await rolloutFixture();
      const events = [];
      for (const [turnId, start, end] of [
        ["failed-attempt", "001", "003"],
        ["manual", "003", "005"],
        ["retry", "005", "009"],
      ] as const) {
        const failed = turnId === "failed-attempt";
        const hasId =
          receiptIds === "both" ||
          (receiptIds === "retry only" && turnId === "retry");
        await receipt(turnId, start, {
          scanId: turnId === "manual" ? "other-scan" : "scan",
          turnId: hasId ? turnId : undefined,
          outcome: failed ? "failed" : "succeeded",
        });
        if (
          receiptIds === "neither with only the manual turn retained" &&
          turnId !== "manual"
        )
          continue;
        events.push(
          task(start, "task_started", turnId),
          user("submitted " + turnId, start),
          activity(turnId, start),
          task(end, "item_completed", "unrelated"),
          activity("unrelated", end),
          task(end, failed ? "turn_aborted" : "task_complete"),
        );
      }
      await write("worker", "001", events);
      for (const [id, start] of [
        ["first-child", "002"],
        ["manual-child", "004"],
        ["retry-child", "006"],
      ] as const) {
        await write(
          id,
          start,
          [task(start, "task_started"), activity(id, start)],
          { parent: "worker" },
        );
      }
      const sessions = await read({ executionThreadIds: ["worker"] });
      expect(sessions.map(({ threadId }) => threadId)).toContain("worker");
      const retained = await retainedEvents(...sessions);
      expect(JSON.stringify(retained)).not.toMatch(/submitted |unrelated/u);
      expect(callIds(retained).sort()).toEqual([...expected]);
    },
  );

  test.each([
    ["distinct", ["first", "retry"]],
    ["mixed native and digest", ["first", "retry"]],
    ["replayed", []],
    ["late", ["retry"]],
    ["wrong thread", ["retry"]],
    ["outside receipt", ["retry"]],
  ] as const)(
    "binds failed discovery retries to their native submitted input (%s)",
    async (scenario, expected) => {
      const { write, receipt, read } = await rolloutFixture();
      const events = [];
      for (const [id, start, end] of [
        ["first", "001", "003"],
        ["manual", "004", "006"],
        ["retry", "007", "009"],
      ] as const) {
        const attempt =
          scenario === "replayed" && id === "manual" ? "first" : id;
        const text = `private input\n\nWorker attempt ID: ${attempt}`;
        if (id !== "manual")
          await receipt(id, start, {
            turnId:
              scenario === "mixed native and digest" && id === "first"
                ? id
                : undefined,
            resumed: id === "retry",
            outcome: "failed",
            observedAt: at(
              scenario === "outside receipt" && id === "first" ? start : end,
            ),
            inputSha256: sha256(text),
          });
        events.push(task(start, "task_started", id), injected(text, start));
        if (scenario === "late" && id === "first")
          events.push(activity("earlier", start));
        events.push(
          nativeUser(
            text,
            start,
            scenario === "wrong thread" && id === "first" ? "other" : "worker",
            id,
          ),
          {
            type: "compacted",
            timestamp: at(start),
            payload: { message: "private input from earlier history" },
          },
          activity(id, start),
        );
        if (id === "retry") events.push(activity("late", end));
        events.push(task(end, "task_complete"));
      }
      await write("worker", "001", events);
      const sessions = await read();
      expect(
        sessions.map(({ threadId, attribution }) => [threadId, attribution]),
      ).toEqual([["worker", "recorded"]]);
      const retained = await retainedEvents(...sessions);
      expect(callIds(retained)).toEqual([...expected]);
      expect(JSON.stringify(retained)).not.toContain("private input");
    },
  );

  test("rejects annotated worker input without a receipt", async () => {
    const { write, read } = await rolloutFixture();
    const tagged =
      "submitted\n\nWorker attempt ID: 00000000-0000-0000-0000-000000000000";
    await write("worker", "001", [
      task("001", "task_started", "attempt"),
      nativeUser(tagged, "002", "worker", "attempt", [
        { byte_range: { start: 0, end: 5 } },
      ]),
      activity("unproven", "003"),
      task("005", "task_complete"),
    ]);
    const sessions = await read({ executionThreadIds: ["worker"] });
    expect(callIds(await retainedEvents(...sessions))).toEqual([]);
  });

  test("keeps registered worker lineages when the execution root rollout is missing", async () => {
    const { home, write, read } = await rolloutFixture();
    await write("worker", "001");
    await write("child", "001", [], { parent: "worker" });
    await write("other", "001");
    await writeFile(
      join(home, "sessions", "rollout-corrupt.jsonl.zst"),
      "corrupt",
    );
    const sessions = await read({ executionThreadIds: ["worker"] });
    expect(sessions.map((s) => s.threadId)).toEqual(["worker", "child"]);
  });
});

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
        relative(join(compressed, "sessions"), path + ".zst"),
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

  test("a persisted boundary keeps the finishing turn through its reply, then excludes new turns and workers", async () => {
    const home = await temporaryHome();
    const cwd = join(home, "artifacts");
    const finishing = [
      taskStarted("missing"),
      taskStarted("invalid", "invalid"),
      taskStarted("resumed", during),
      { ...legacyMessage("report ready"), timestamp: later },
    ];
    const followup = [
      taskStarted("followup", finish),
      legacyMessage("private followup"),
    ];
    await writeSession(home, "parent", [...finishing, ...followup], {
      timestamp: before,
    });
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
      expect(parentEvents(legacy)).toEqual([...finishing, ...followup]);
    }
    const invalid = await readSavedScanLogs(
      { ...scan, logCompletedAt: "invalid" },
      home,
    );
    expect(parentEvents(invalid)).toEqual([...finishing, ...followup]);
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
    // A readable archive header with a truncated second frame cannot prove an extension.
    const archivedCopy = join(
      home,
      "archived_sessions",
      "rollout-owner.jsonl.zst",
    );
    await mkdir(join(home, "archived_sessions"));
    await writeFile(archivedCopy, Buffer.concat([frame, frame.subarray(0, 6)]));
    expect(await read()).toEqual(complete);
    unlinkSync(archivedCopy);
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
    await writeSession(home, "parent", [
      commandEvent("included", "parent-call"),
    ]);
    await writeSession(copy, "parent");
    await writeSession(home, "other", [privateEvent]);
    await writeSession(copy, "other", [privateEvent, privateEvent]);
    const parse = spyOn(JSON, "parse");
    try {
      const { sessions: index } = await scanRolloutSessions({
        rootThreadId: "parent",
        codexHome: [home, copy],
        startedAt: before,
        completedAt: later,
      });
      expect(index.map((session) => session.threadId)).toEqual(["parent"]);
      expect(
        parse.mock.calls.some(([line]) => line.includes("parent-call")),
      ).toBe(false);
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
});
