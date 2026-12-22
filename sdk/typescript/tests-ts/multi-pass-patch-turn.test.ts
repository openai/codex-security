import { expect, test } from "bun:test";
import { readFile } from "node:fs/promises";
import { PassThrough, Writable } from "node:stream";
import { parseJudgment } from "../src/multi-pass/workers.js";
import { readSkillCommandOutput } from "../src/cli.js";
import { MAX_CODEX_INPUT_CHARACTERS } from "../src/codex-prompt.js";
import { runPatchTurn, type RunPatchTurn } from "../src/multi-pass/turn.js";

const judge = {
  role: "judge",
  directory: process.cwd(),
  context: {},
  outputSchema: { type: "object" },
} as const;
const signal = new AbortController().signal;
const answer = String.raw`{"ratings":{"abcd":8,"ab\u0063d":6}}`;

// Drive the real app-server reader with synthetic replies to the requests it sends.
function appServer({
  fault,
  apiKeyConfig,
}: { fault?: "policy"; apiKeyConfig?: object } = {}) {
  const requests = new Map<string, unknown>();
  const replies: Record<string, object> = {
    initialize: {},
    "config/read": { config: apiKeyConfig ?? { daybreak: true }, layers: [] },
    "account/login/start": {},
    "thread/start": {
      thread: { id: "judge", ephemeral: true },
      model: "fixture",
      modelProvider: "openai",
    },
    "experimentalFeature/list": {
      data: [
        { name: "cli_daybreak", enabled: true },
        { name: "api_key_cyber_access_programs", enabled: true },
      ],
    },
    "account/read": { account: { type: "chatgpt" } },
    "model/list": {
      data: [
        {
          model: "fixture",
          availableAccessPrograms: { cyber: ["daybreakBlue"] },
        },
      ],
    },
    "turn/start": { turn: { id: "current" } },
  };
  const run: RunPatchTurn = async ({
    directory,
    prompt,
    outputSchema,
    onEvent,
    signal,
  }) => {
    const stream = new PassThrough();
    const send = (message: unknown) =>
      stream.write(JSON.stringify(message) + "\n");
    const event = (method: string, params: object) =>
      send({
        method,
        params: { threadId: "judge", turnId: "current", ...params },
      });
    const input = new Writable({
      write(chunk, _encoding, next) {
        const { id, method, params } = JSON.parse(chunk.toString());
        requests.set(method, params);
        if (replies[method]) send({ id, result: replies[method] });
        if (method === "turn/start") {
          const item = {
            type: "commandExecution",
            status: "completed",
            command: "git show",
            cwd: directory,
            exitCode: 0,
            aggregatedOutput: "verified tree",
          };
          event("item/completed", { item, threadId: "other" });
          event("item/completed", { item, turnId: "stale" });
          event("item/completed", { item: { ...item, exitCode: 1 } });
          event("item/completed", { item });
          event("item/completed", {
            item: { type: "agentMessage", text: answer },
          });
          send({
            method: "turn/completed",
            params: {
              threadId: "judge",
              turn: {
                id: "current",
                ...(fault === "policy"
                  ? {
                      status: "failed",
                      error: {
                        codexErrorInfo: "cyberPolicy",
                        message: "Policy stop",
                      },
                    }
                  : { status: "completed" }),
              },
            },
          });
        }
        next();
      },
      final(next) {
        stream.end();
        next();
      },
    });
    const result = await readSkillCommandOutput(stream, {
      directory,
      prompt,
      onEvent,
      input,
      patchSchema: outputSchema,
      sandbox: "read-only",
      threadSource: "security_validation",
      cyberAccessProgram: "auto",
      ...(apiKeyConfig && { apiKey: "SYNTHETIC_KEY" }),
    });
    if (fault === "policy") expect(signal.aborted).toBe(true);
    if (result.error) throw new Error(result.error);
    expect(result.completed).toBe(true);
    return result.message!;
  };
  return { run, requests };
}

test("an ephemeral judge selects Daybreak per turn and captures only its own successful commands", async () => {
  const { run, requests } = appServer();
  const outputs: string[] = [];
  const reply = await runPatchTurn(run, signal, {
    ...judge,
    onCommandOutput: (output) => outputs.push(output),
  });
  expect(requests.get("thread/start")).toEqual({
    threadSource: "security_validation",
    sandbox: "read-only",
    ephemeral: true,
    approvalPolicy: "on-request",
  });
  expect(requests.has("command/exec")).toBe(false);
  expect(requests.get("turn/start")).toMatchObject({
    outputSchema: judge.outputSchema,
    cyberAccessProgram: "daybreakBlue",
  });
  expect(reply.message).toBe(answer);
  expect(() => parseJudgment(reply.message)).toThrow(/Duplicate key/);
  expect(outputs).toEqual(["verified tree"]);
  expect(reply.verifiedCalls).toBe(1);
});

test("a read-only patch judge selects Blue after API-key login", async () => {
  const { run, requests } = appServer({ apiKeyConfig: { model: "fixture" } });
  await runPatchTurn(run, signal, judge);
  expect(requests.has("account/login/start")).toBe(true);
  expect(requests.get("thread/start")).toMatchObject({ sandbox: "read-only" });
  expect(requests.get("turn/start")).toMatchObject({
    cyberAccessProgram: "daybreakBlue",
  });
});

test("a read-only patch judge checks the catalog route before login", async () => {
  const { run, requests } = appServer({
    apiKeyConfig: { chatgpt_base_url: "https://workspace.example.test" },
  });
  await expect(runPatchTurn(run, signal, judge)).rejects.toThrow(
    "trusted patch catalog route",
  );
  expect(requests.has("account/login/start")).toBe(false);
});

test("a terminal policy block cancels the role", async () => {
  await expect(
    runPatchTurn(appServer({ fault: "policy" }).run, signal, judge),
  ).rejects.toThrow("Policy stop");
});

test("large context stays complete until the role exits, even on failure", async () => {
  const context = { finding: "x".repeat(MAX_CODEX_INPUT_CHARACTERS) };
  let path = "";
  await expect(
    runPatchTurn(
      async ({ prompt }) => {
        expect(prompt.length).toBeLessThan(MAX_CODEX_INPUT_CHARACTERS);
        path = JSON.parse(
          prompt.split("\n").find((line) => line.startsWith('"'))!,
        );
        expect(await readFile(path, "utf8")).toBe(JSON.stringify(context));
        throw new Error("worker failed");
      },
      signal,
      { ...judge, context },
    ),
  ).rejects.toThrow("worker failed");
  await expect(readFile(path)).rejects.toMatchObject({ code: "ENOENT" });
});
