import { createHash } from "node:crypto";
import { writeJson, writeJsonLines } from "./support/json.js";
import { cp, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { unlinkSync } from "node:fs";
import { join } from "node:path";
import { zstdCompressSync } from "node:zlib";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import {
  type ScanRolloutSession,
  scanRolloutSessions,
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
    parentField = "source",
    timestamp,
    cwd,
  }: {
    parent?: string;
    parentField?: Parameters<typeof parentMetadata>[1];
    timestamp?: string;
    cwd?: string;
  } = {},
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
        ...(parent === undefined ? {} : parentMetadata(parent, parentField)),
      },
    },
    ...events,
  ]);
  return path;
}

function writeReceipt(
  directory: string,
  attemptId: string,
  fields: Record<string, unknown>,
) {
  return writeJson(join(directory, attemptId + ".json"), {
    schemaVersion: 1,
    source: "codex_sdk",
    usageScope: "thread_cumulative",
    kind: "discovery",
    scanId: "scan",
    threadId: "worker",
    attemptId,
    ...fields,
  });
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

function readRollouts(
  codexHome: string,
  start: string,
  end: string,
  options: Partial<Parameters<typeof scanRolloutSessions>[0]>,
) {
  return scanRolloutSessions({
    rootThreadId: "root",
    ...options,
    codexHome,
    startedAt: at(start),
    completedAt: at(end),
  });
}

const task = (fraction: string, type: string, turnId?: string) => ({
  timestamp: at(fraction),
  type: "event_msg",
  payload: {
    type,
    started_at: Date.parse(at(fraction)) / 1000,
    ...(turnId && { turn_id: turnId }),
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
const injected = (text: string, fraction: string) => ({
  type: "response_item",
  timestamp: at(fraction),
  payload: {
    type: "message",
    role: "user",
    content: [{ type: "input_text", text }],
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

describe("saved scan logs", () => {
  test("retains a resumed turn without compaction history or host-only sender context", async () => {
    const home = await temporaryHome();
    const previous = injected("prior request", "001");
    const prompt = user("scan prompt", "004");
    const delivery = {
      type: "response_item",
      timestamp: at("005"),
      payload: { type: "function_call_output", output: "current delivery" },
      metadata: { history_sequence: 42 },
    };
    const command = commandEvent("scan activity", "tail", at("006"));
    const complete = task("007", "task_complete");
    await writeSession(home, "root", [
      task("000", "task_started"),
      previous,
      task("002", "task_complete"),
      task("003", "task_started"),
      prompt,
      {
        type: "response_item",
        timestamp: at("005"),
        metadata: { compaction_output: true },
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "summary of prior request" }],
        },
      },
      {
        type: "compacted",
        timestamp: at("005"),
        payload: {
          message: "earlier summary",
          replacement_history: [previous.payload],
        },
      },
      {
        ...delivery,
        metadata: { inherited_user_message: true },
      },
      {
        ...delivery,
        metadata: {
          ...delivery.metadata,
          sender_user_messages: { text: "earlier sender request" },
          image_replay_sources: [
            { original_data_url: "original unsanitized image" },
          ],
          delivered_assistant_message: "host copy of a message",
        },
      },
      command,
      complete,
    ]);
    const [root] = await readRollouts(home, "003", "008", {
      rootPrompt: "scan prompt",
    });
    expect(await retainedEvents(root!)).toEqual([
      prompt,
      delivery,
      command,
      complete,
    ]);
  });

  const timelyInput = user("scan prompt", "002");
  const annotatedInput = nativeUser("scan prompt", "002", "root", "turn", [
    { byte_range: { start: 0, end: 4 }, placeholder: "private context" },
  ]);
  const attachedInput = {
    ...timelyInput,
    payload: { ...timelyInput.payload, images: ["data:image/png;base64,AA=="] },
  };
  test.each([
    [
      "matching native text with annotations",
      false,
      [annotatedInput],
      "003",
      [],
    ],
    ["matching legacy text with an image", false, [attachedInput], "003", []],
    ["late input", false, [], "004", []],
    ["late input after interruption", true, [], "004", []],
    ["same-text steer", false, [timelyInput], "003", [timelyInput]],
    [
      "steer after another request",
      false,
      [user("another request", "002")],
      "003",
      [],
    ],
    [
      "steer after a reply",
      false,
      [commandEvent("other work", "head", at("002"))],
      "003",
      [],
    ],
  ] as const)(
    "stops coordinator capture at %s",
    async (_case, cutoffUnfinishedTurns, prior, boundary, expected) => {
      const home = await temporaryHome();
      await writeSession(home, "root", [
        task("001", "task_started"),
        ...prior,
        user("scan prompt", boundary),
        commandEvent("later activity", "tail", at("005")),
      ]);
      const [root] = await readRollouts(home, "000", "004", {
        rootPrompt: "scan prompt",
        cutoffUnfinishedTurns,
      });
      expect(await retainedEvents(root!)).toEqual([...expected]);
    },
  );

  test("marks a worker from a later root turn as inferred without capturing its events", async () => {
    const home = await temporaryHome();
    await writeSession(
      home,
      "root",
      [
        task("001", "task_started"),
        user("scan request", "002"),
        task("003", "task_complete"),
        task("004", "task_started"),
        user("other work", "005"),
      ],
      { timestamp: at("000") },
    );
    await writeSession(
      home,
      "other-child",
      [
        task("007", "task_started"),
        commandEvent("other work", "call", at("008")),
      ],
      { parent: "root", timestamp: at("006") },
    );
    const sessions = await readRollouts(home, "001", "010", {
      rootPrompt: "scan request",
    });
    expect(
      sessions.map(({ threadId, attribution }) => [threadId, attribution]),
    ).toEqual([
      ["root", "recorded"],
      ["other-child", "inferred"],
    ]);
    expect(await Array.fromAsync(sessions[1]!.events())).toEqual([]);
  });

  test("indexes execution threads and exports their finishing turns without unrelated history", async () => {
    const home = await temporaryHome();
    await writeSession(home, "desktop-owner", [], { timestamp: at("000") });
    await writeSession(home, "sibling", [], {
      parent: "desktop-owner",
      timestamp: at("002"),
    });
    await writeSession(
      home,
      "personal-fork",
      [injected("unrelated user fork", "002")],
      {
        parent: "root",
        parentField: "forked_from_id",
        timestamp: at("002"),
      },
    );
    await writeSession(home, "early", [], {
      parent: "root",
      timestamp: at("000"),
    });
    await writeSession(home, "late", [], {
      parent: "root",
      timestamp: at("0035"),
    });
    await writeSession(home, "late-grandchild", [], {
      parent: "late",
      timestamp: at("0038"),
    });
    await writeSession(
      home,
      "root",
      [
        task("000", "task_started"),
        commandEvent("earlier run", "old", at("0012")),
        task("0015", "task_started"),
        user(" SDK request ", "0015"),
        commandEvent("primary", "main"),
        commandEvent("final response", "final", at("004")),
        task("0041", "task_complete"),
        commandEvent("later unmarked event", "later", at("0042")),
        task("005", "task_started"),
        commandEvent("follow-up", "post"),
      ],
      { parent: "desktop-owner", timestamp: at("000") },
    );
    await writeSession(
      home,
      "worker",
      [
        { type: "session_meta", payload: { id: "root" } },
        task("0018", "task_started"),
        commandEvent("inherited from root", "copied"),
        task("0022", "task_started"),
        injected("native setup", "0022"),
        user("own work", "0022"),
        commandEvent("worker event", "work"),
        injected("late steer", "0033"),
        commandEvent("private steer result", "steer"),
      ],
      { parent: "root", timestamp: at("002") },
    );
    // A steer can arrive after the submitted user item and before the first reply.
    await writeSession(
      home,
      "grandchild",
      [
        task("003", "task_started", "child-turn"),
        injected("worker input", "003"),
        nativeUser("worker input", "003", "grandchild", "child-turn"),
        injected("private steer", "0031"),
        nativeUser("private steer", "0031", "grandchild", "child-turn"),
        commandEvent("private result", "steered", at("0032")),
      ],
      {
        parent: "worker",
        parentField: "parent_thread_id",
        timestamp: at("003"),
      },
    );
    const sessions = await readRollouts(home, "001", "0035", {
      rootPrompt: " SDK request ",
    });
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
    const home = await temporaryHome();
    await writeSession(
      home,
      "root",
      [
        task("000", "task_started"),
        user("historical", "000"),
        commandEvent("old", "old"),
        task("001", "task_started"),
        user("concurrent", "001"),
        commandEvent("outside", "outside"),
        task("001", "task_started", "scan-turn"),
        injected("scan", "001"),
        user("scan", "001"),
        commandEvent("inside", "inside"),
        {
          type: "event_msg",
          timestamp: at("003"),
          payload: { type: "item_started", turn_id: "another-turn" },
        },
        commandEvent("outside", "mismatched"),
        task("003", "task_complete"),
        user("orphan", "003"),
        commandEvent("outside", "orphan", "2026-08-11T12:00:00.003Z"),
        task("003", "task_started"),
        user("unrelated", "003"),
        commandEvent("outside", "late"),
        task("004", "task_started"),
        user("follow-up", "004"),
        commandEvent("outside", "post"),
      ],
      { timestamp: at("000") },
    );
    for (const [id, created] of [
      ["at-start", "001"],
      ["good", "002"],
      ["at-finish", "003"],
    ] as const)
      await writeSession(
        home,
        id,
        [task("0025", "task_started"), commandEvent("child event", id)],
        { parent: "root", timestamp: at(created) },
      );
    const sessions = await readRollouts(home, "001", "004", {
      rootPrompt: "scan",
    });
    expect(responses(await retainedEvents(...sessions))).toEqual([
      injected("scan", "001").payload,
      commandEvent("inside", "inside").payload,
      commandEvent("child event", "good").payload,
    ]);
  });

  test("retains only the exact injected context without turn markers and withholds ambiguous inputs", async () => {
    const home = await temporaryHome();
    await writeSession(
      home,
      "injected",
      [
        injected("private", "001"),
        injected("scan", "002"),
        commandEvent("unmarked", "private", at("003")),
        injected("post", "004"),
      ],
      { timestamp: at("000") },
    );
    await writeSession(
      home,
      "ambiguous",
      [
        task("001", "task_started", "first"),
        user("scan", "001"),
        commandEvent("ambiguous", "private"),
        task("002", "task_started", "second"),
        user("scan", "002"),
        commandEvent("ambiguous", "private2"),
      ],
      { timestamp: at("000") },
    );
    for (const rootThreadId of ["injected", "ambiguous"]) {
      const [session] = await readRollouts(home, "001", "004", {
        rootThreadId,
        rootPrompt: "scan",
      });
      expect(await retainedEvents(session!)).toEqual(
        rootThreadId === "injected" ? [injected("scan", "002")] : [],
      );
    }
  });

  test("retains standalone Deep comparisons only for receipts belonging to this invocation", async () => {
    const home = await temporaryHome();
    const directory = join(home, "worker-usage", "scan");
    await mkdir(directory, { recursive: true });
    await writeFile(join(directory, "broken.json"), "{");
    for (const [id, scanId, startedAt] of [
      ["comparison", "scan", at("002")],
      ["wrong-scan", "other", at("002")],
      ["previous", "scan", at("000")],
      ["post-scan", "scan", at("009")],
    ] as const) {
      await writeReceipt(directory, id, {
        kind: "compare",
        scanId,
        threadId: id,
        startedAt,
      });
    }
    for (const id of [
      "comparison",
      "wrong-scan",
      "previous",
      "post-scan",
      "unrelated",
    ]) {
      await writeSession(
        home,
        id,
        [
          task("003", "task_started"),
          commandEvent("native result", id, at("004")),
          task("005", "task_complete"),
          task("009", "task_started"),
          commandEvent("later work", "later", at("010")),
        ],
        {
          timestamp: at("002"),
          cwd: join(home, "scan", "artifacts", "deep_discovery"),
        },
      );
    }
    const sessions = await readRollouts(home, "001", "009", {
      workerReceipts: { directory, scanId: "scan" },
    });
    expect(sessions.map(({ threadId }) => threadId)).toEqual(["comparison"]);
    expect(responses(await retainedEvents(...sessions))).toEqual([
      commandEvent("native result", "comparison")["payload"],
    ]);
  });

  test.each([
    ["both", ["failed-attempt", "first-child", "retry", "retry-child"]],
    ["retry only", ["retry", "retry-child"]],
    ["neither", []],
    ["neither with only the manual turn retained", []],
  ] as const)(
    "exports only proven turns in a retried discovery session (receipt IDs for %s)",
    async (receiptIds, expected) => {
      const home = await temporaryHome();
      const directory = join(home, "worker-usage", "scan");
      await mkdir(directory, { recursive: true });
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
        await writeReceipt(directory, turnId, {
          scanId: turnId === "manual" ? "other-scan" : "scan",
          turnId: hasId ? turnId : undefined,
          ...(hasId &&
            failed && {
              observedAt: at(end),
              inputSha256: createHash("sha256")
                .update("submitted " + turnId)
                .digest("hex"),
            }),
          outcome: failed ? "failed" : "succeeded",
          startedAt: at(start),
        });
        if (
          receiptIds === "neither with only the manual turn retained" &&
          turnId !== "manual"
        )
          continue;
        events.push(
          task(start, "task_started", turnId),
          user("submitted " + turnId, start),
          commandEvent("result", turnId, at(start)),
          {
            type: "event_msg",
            timestamp: at(end),
            payload: {
              type: "item_completed",
              thread_id: "worker",
              turn_id: "unrelated",
              item: { type: "AgentMessage" },
            },
          },
          commandEvent("unrelated response", "unrelated", at(end)),
          task(end, failed ? "turn_aborted" : "task_complete"),
        );
      }
      await writeSession(home, "worker", events, { timestamp: at("001") });
      for (const [id, start] of [
        ["first-child", "002"],
        ["manual-child", "004"],
        ["retry-child", "006"],
      ] as const) {
        await writeSession(
          home,
          id,
          [task(start, "task_started"), commandEvent("result", id, at(start))],
          { parent: "worker", timestamp: at(start) },
        );
      }
      const sessions = await readRollouts(home, "001", "010", {
        executionThreadIds: ["worker"],
        workerReceipts: { directory, scanId: "scan" },
      });
      expect(sessions.map(({ threadId }) => threadId)).toContain("worker");
      const retained = await retainedEvents(...sessions);
      expect(JSON.stringify(retained)).not.toMatch(/submitted |unrelated/u);
      expect(callIds(retained).sort()).toEqual([...expected]);
    },
  );

  test.each([
    "distinct",
    "mixed native and digest",
    "replayed",
    "late",
    "wrong thread",
    "outside receipt",
  ] as const)(
    "binds failed discovery retries to their native submitted input (%s)",
    async (scenario) => {
      const home = await temporaryHome();
      const directory = join(home, "worker-usage", "scan");
      await mkdir(directory, { recursive: true });
      const events = [];
      for (const [id, start, end] of [
        ["first", "001", "003"],
        ["manual", "004", "006"],
        ["retry", "007", "009"],
      ] as const) {
        const attempt =
          scenario === "replayed" && id === "manual" ? "first" : id;
        const text = `private input\n\nWorker attempt ID: ${attempt}`;
        const started = taskStarted(id, at(start));
        if (id !== "manual")
          await writeReceipt(directory, id, {
            ...(scenario === "mixed native and digest" &&
              id === "first" && { turnId: id }),
            resumed: id === "retry",
            outcome: "failed",
            startedAt: at(start),
            observedAt: at(
              scenario === "outside receipt" && id === "first" ? start : end,
            ),
            inputSha256: createHash("sha256").update(text).digest("hex"),
          });
        events.push(started, injected(text, start));
        if (scenario === "late" && id === "first")
          events.push(commandEvent("other work", "earlier", at(start)));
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
          commandEvent("result", id, at(start)),
          ...(id === "retry"
            ? [commandEvent("outside receipt", "late", at(end))]
            : []),
          task(end, "task_complete"),
        );
      }
      await writeSession(home, "worker", events, { timestamp: at("001") });
      const sessions = await readRollouts(home, "001", "011", {
        // Failed registration can leave the host receipts as the only thread binding.
        workerReceipts: { directory, scanId: "scan" },
      });
      expect(
        sessions.map(({ threadId, attribution }) => [threadId, attribution]),
      ).toEqual([["worker", "recorded"]]);
      const retained = await retainedEvents(...sessions);
      expect(callIds(retained)).toEqual(
        scenario === "distinct" || scenario === "mixed native and digest"
          ? ["first", "retry"]
          : scenario === "replayed"
            ? []
            : ["retry"],
      );
      expect(JSON.stringify(retained)).not.toContain("private input");
    },
  );

  test("rejects annotated worker input without a receipt", async () => {
    const home = await temporaryHome();
    const directory = join(home, "worker-usage", "scan");
    await mkdir(directory, { recursive: true });
    const tagged =
      "submitted\n\nWorker attempt ID: 00000000-0000-0000-0000-000000000000";
    await writeSession(
      home,
      "worker",
      [
        task("001", "task_started", "attempt"),
        nativeUser(tagged, "002", "worker", "attempt", [
          { byte_range: { start: 0, end: 5 } },
        ]),
        commandEvent("result", "unproven", at("003")),
        task("005", "task_complete"),
      ],
      { timestamp: at("001") },
    );
    const sessions = await readRollouts(home, "001", "010", {
      executionThreadIds: ["worker"],
      workerReceipts: { directory, scanId: "scan" },
    });
    expect(callIds(await retainedEvents(...sessions))).toEqual([]);
  });

  test("keeps registered worker lineages when the execution root rollout is missing", async () => {
    const home = await temporaryHome();
    const startedAt = "2026-08-11T12:00:00Z",
      completedAt = "2026-08-11T12:03:00Z";
    await writeSession(home, "worker", [], { timestamp: startedAt });
    await writeSession(home, "child", [], {
      parent: "worker",
      timestamp: startedAt,
    });
    await writeSession(home, "other", [], { timestamp: startedAt });
    await writeFile(
      join(home, "sessions", "rollout-corrupt.jsonl.zst"),
      "corrupt",
    );
    const sessions = await scanRolloutSessions({
      rootThreadId: "missing",
      executionThreadIds: ["worker"],
      codexHome: home,
      startedAt,
      completedAt,
    });
    expect(sessions.map((s) => s.threadId)).toEqual(["worker", "child"]);
  });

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
      const index = await scanRolloutSessions({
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
