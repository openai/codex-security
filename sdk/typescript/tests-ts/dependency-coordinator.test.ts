import { expect, test } from "bun:test";
import { PassThrough, Writable } from "node:stream";
import { addTokenUsage } from "../src/cost.js";
import { dependencyTokenUsageSchema } from "../src/validation/reachability.js";
import type { ScanTokenUsage } from "../src/cost-model.js";
import {
  createDependencyCoordinatorSession,
  DependencyCoordinatorRecovery,
  dependencyCoordinatorPermissionsMatch,
} from "../src/validation/analyzers/repository/coordinator.js";
import { readSkillCommandOutput } from "../src/cli.js";
import type { JsonObject } from "../src/config.js";
import {
  createDependencyEvidenceCapture,
  isCommandEvidence,
  type DependencyEvidenceRecord,
} from "../src/validation/evidence-sources.js";
import { createDependencyLinkedResourceCapture } from "../src/validation/linked-resources.js";
import {
  evidencePreviews,
  evidencePage,
} from "../src/validation/investigation-session.js";

const profile = {
  filesystem: { ":root": "read" },
  network: { enabled: false },
};
const config = {
  default_permissions: "dependency_investigation",
  permissions: { dependency_investigation: profile },
};

test("the coordinator collects commands and linked evidence only from its own threads", async () => {
  const stream = new PassThrough();
  const requests: Record<string, unknown>[] = [];
  const records: DependencyEvidenceRecord[] = [];
  const commandOutputs: unknown[] = [];
  const errors: string[] = [];
  const usage: unknown[] = [];
  let usageAtAnswer: number | undefined;
  const original = "frame\n".repeat(12_000) + "last witness";
  const link = {
    type: "resource_link",
    name: "samples",
    uri: "fixture://samples",
  };
  const servers = { sampled: { enabled_tools: ["find_samples"] } };
  const capture = createDependencyEvidenceCapture(servers);
  const linked = createDependencyLinkedResourceCapture({
    servers,
    onEvidence: (r) => records.push(r),
    onDiagnostic: (s) => errors.push(s),
  });
  const write = (v: unknown) => stream.write(JSON.stringify(v) + "\n");
  const notify = (method: string, params: unknown) => write({ method, params });
  const event = (threadId: string, server: string) =>
    notify("item/completed", {
      threadId,
      turnId: "turn",
      item: {
        id: "call-27",
        type: "mcpToolCall",
        status: "completed",
        server,
        tool: "find_samples",
        arguments: {},
        result: { content: [link] },
      },
    });
  const input = new Writable({
    write(chunk, _enc, cb) {
      const req = JSON.parse(chunk.toString());
      requests.push(req);
      if (req.method === "initialize") write({ id: req.id, result: {} });
      else if (req.method === "config/read")
        write({
          id: req.id,
          result: {
            config,
            layers: [{ name: { type: "sessionFlags" }, config }],
          },
        });
      else if (req.method === "thread/start") {
        expect(req.params).toMatchObject({
          permissions: "dependency_investigation",
          approvalPolicy: "never",
          ephemeral: false,
        });
        expect(req.params.sandbox).toBeUndefined();
        write({
          id: req.id,
          result: {
            thread: { id: "root", ephemeral: false },
            activePermissionProfile: { id: "dependency_investigation" },
            model: "fixture",
            modelProvider: "fixture",
          },
        });
      } else if (req.method === "turn/start") {
        expect(req.params.cyberAccessProgram).toBe("daybreakBlue");
        write({ id: req.id, result: { turn: { id: "turn" } } });
        notify("thread/started", {
          thread: { id: "child", parentThreadId: "root" },
        });
        for (const threadId of ["root", "child", "other"]) {
          notify("item/completed", {
            threadId,
            item: {
              type: "commandExecution",
              id: "pwd-" + threadId,
              status: "completed",
              command: "pwd",
              cwd: "/" + threadId,
              exitCode: 0,
              aggregatedOutput: "/" + threadId,
            },
          });
        }
        event("other", "sampled");
        event("child", "unselected");
        event("child", "sampled");
        // The final snapshot is stale and must not affect the completed report.
        for (const [inputTokens, outputTokens] of [
          [2, 1],
          [7, 4],
          [5, 3],
        ])
          notify("thread/tokenUsage/updated", {
            threadId: "child",
            tokenUsage: { total: { inputTokens, outputTokens } },
          });
        notify("item/completed", {
          threadId: "root",
          turnId: "turn",
          item: { type: "agentMessage", text: "Report ready." },
        });
        notify("turn/completed", {
          threadId: "root",
          turn: { id: "turn", status: "completed" },
        });
      } else if (req.method === "mcpServer/resource/read") {
        setImmediate(() =>
          write({
            id: req.id,
            result: { contents: [{ uri: link.uri, text: original }] },
          }),
        );
      }
      cb();
    },
    final(cb) {
      stream.end();
      cb();
    },
  });
  const result = await readSkillCommandOutput(stream, {
    input,
    directory: "/fixture",
    prompt: "Investigate",
    threadSource: "security_validation",
    cyberAccessProgram: "daybreak_blue",
    async onCoordinatorAnswer() {
      usageAtAnswer = usage.length;
      return undefined;
    },
    linkedEvidence: {
      async item(event, invocation) {
        const origin = capture(event);
        if (!origin) return;
        if (isCommandEvidence(origin))
          commandOutputs.push(origin.result.output);
        else records.push(origin);
        await linked(origin, invocation);
      },
      usage(v) {
        usage.push(v);
      },
    },
  });
  expect(result).toMatchObject({ completed: true, message: "Report ready." });
  expect(
    requests.filter((r) => r["method"] === "mcpServer/resource/read"),
  ).toMatchObject([
    {
      params: {
        threadId: "child",
        originCallId: "call-27",
        server: "sampled",
        uri: link.uri,
      },
    },
  ]);
  expect(records).toHaveLength(2);
  expect(commandOutputs).toEqual(["/root", "/child"]);
  expect(records[1]).toMatchObject({
    linkedFrom: records[0]!.sha256,
    result: { contents: [{ text: original }] },
  });
  expect(JSON.stringify(requests)).not.toContain("last witness");
  expect(
    JSON.stringify(evidencePreviews([records[1]!], () => true)).length,
  ).toBeLessThan(9000);
  expect(
    evidencePage(records[1]!, {
      id: records[1]!.sha256,
      path: ["contents", 0, "text"],
      offset: JSON.stringify(original).length - 20,
    }).text,
  ).toContain("last witness");
  expect(errors).toEqual([]);
  expect(usageAtAnswer).toBe(2);
  expect(usage).toMatchObject([
    { input_tokens: 2, output_tokens: 1 },
    { input_tokens: 5, output_tokens: 3 },
  ]);
});

test("evidence pages require exact, own JSON paths", () => {
  const receipt = { server: "mcp", tool: "list", sha256: "id", arguments: {} };
  type Path = (string | number)[];
  const page = (
    result: Record<string, unknown>,
    record: Path,
    path: Path = [],
    textBlock: number | null = 0,
  ) =>
    evidencePage(
      { ...receipt, result },
      { id: "id", selection: { textBlock, record }, path },
    ).text;
  const text = '{"rows":[{"__proto__":false}]}';
  const tool = { content: [{ type: "text", text }] };
  expect(page(tool, ["rows", 0], ["__proto__"])).toBe("false");
  const resource = { contents: [{ text }] };
  expect(page(resource, ["rows", 0, "__proto__"])).toBe("false");
  const dual = { structuredContent: null, structured_content: "other" };
  expect(page(dual, [], [], null)).toBe("null");
  expect(() => page(tool, ["rows"], ["0"])).toThrow(/Selector/);
  expect(() => page(tool, ["rows", "0"])).toThrow(/Selector/);
  expect(() => page(tool, ["rows", 0, "constructor"])).toThrow(/Selector/);
  const image = { content: [{ type: "image", text }] };
  expect(() => page(image, [])).toThrow(/JSON text block/);
});

test("native permission table merging cannot silently widen linked evidence sessions", () => {
  const layers = [{ name: { type: "sessionFlags" }, config }];
  const matches = (actual: JsonObject) =>
    dependencyCoordinatorPermissionsMatch(
      { ...config, permissions: { dependency_investigation: actual } },
      layers,
    );
  expect(matches({ ...profile, extends: null })).toBe(true);
  const filesystem = { ...profile.filesystem, "/tmp": "write" };
  expect(matches({ ...profile, filesystem })).toBe(false);
  expect(dependencyCoordinatorPermissionsMatch(config, [])).toBe(false);
});

function replayUsage() {
  const deltas: ScanTokenUsage[] = [];
  const recovery = new DependencyCoordinatorRecovery();
  recovery.sent = true;
  function connect() {
    const session = createDependencyCoordinatorSession(
      { async item() {}, usage: (value) => deltas.push(value) },
      () => {},
      recovery,
    );
    session.register("root");
    return session;
  }
  let session = connect();
  function update(
    inputTokens: number,
    outputTokens: number,
    cacheWriteInputTokens?: number,
    cachedInputTokens = 0,
  ) {
    session.receive({
      method: "thread/tokenUsage/updated",
      params: {
        threadId: "root",
        tokenUsage: {
          total: {
            inputTokens,
            outputTokens,
            cacheWriteInputTokens,
            cachedInputTokens,
          },
        },
      },
    });
  }

  function reconnect() {
    session.close();
    session = connect();
  }
  return { deltas, update, reconnect, close: () => session.close() };
}

test.each([0, 8])(
  "coordinator recovery preserves %i measured writes at unchanged totals",
  (writes) => {
    const { deltas, update, reconnect, close } = replayUsage();
    update(15, 4, writes);
    reconnect();
    update(15, 4);
    if (writes > 0) update(15, 4, 5);
    update(16, 5, writes === 0 ? 1 : writes);
    close();
    expect(deltas.map((delta) => delta.total_tokens)).toEqual([19, 2]);
    expect(deltas[1]?.cache_write_input_tokens).toBe(writes === 0 ? 1 : 0);
    expect(deltas[1]?.cache_write_input_tokens_reported).not.toBe(false);
  },
);

test.each([
  { reads: 0, stale: false, writes: 1 },
  { reads: 0, stale: true, writes: 0 },
  { reads: 2, stale: false, writes: 3 },
])(
  "coordinator bounds missing writes across reconnects %o",
  ({ reads, stale, writes }) => {
    const { deltas, update, reconnect, close } = replayUsage();
    update(10, 2, 5);
    update(12, 3, undefined, reads);
    reconnect();
    update(12, 3, undefined, reads);
    if (stale) {
      update(12, 3, 4, reads);
      update(13, 3, undefined, reads);
    }
    update(15, 4, 8, reads);
    reconnect();
    update(15, 4, undefined, reads);
    update(15, 4, 5, reads);
    update(16, 5, 8, reads);
    close();
    expect(deltas.map((delta) => delta.total_tokens)).toEqual(
      stale ? [12, 3, 1, 3, 2] : [12, 3, 4, 2],
    );
    expect(deltas.map((delta) => delta.cache_write_input_tokens)).toEqual(
      stale ? [5, 0, 0, 0, 0] : [5, 0, writes, 0],
    );
    const total = deltas.reduce(addTokenUsage, undefined);
    expect(dependencyTokenUsageSchema.parse(total)).toMatchObject({
      input_tokens: 16,
      output_tokens: 5,
      cached_input_tokens: reads,
      cache_write_input_tokens: 5 + writes,
      cache_write_input_tokens_reported: false,
    });
  },
);
