import { expect, test } from "bun:test";
import { PassThrough, Writable } from "node:stream";
import { readSkillCommandOutput } from "../src/cli.js";
const answer = '{"status":"failed"}';
const outputSchema = { type: "object" };

// Drive the real app-server reader with synthetic replies to the requests it sends.
function appServer(fault?: "policy") {
  const requests = new Map<string, unknown>();
  const replies: Record<string, object> = {
    initialize: {},
    "config/read": { config: { daybreak: true }, layers: [] },
    "thread/start": {
      thread: { id: "parent", ephemeral: true },
      model: "fixture",
      modelProvider: "openai",
    },
    "experimentalFeature/list": {
      data: [{ name: "cli_daybreak", enabled: true }],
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
    "command/exec": { exitCode: 0, stdout: "", stderr: "" },
    "turn/start": { turn: { id: "current" } },
  };
  const run = async () => {
    const directory = process.cwd();
    const stream = new PassThrough();
    const send = (message: unknown) =>
      stream.write(JSON.stringify(message) + "\n");
    const event = (method: string, params: object) =>
      send({
        method,
        params: { threadId: "parent", turnId: "current", ...params },
      });
    const input = new Writable({
      write(chunk, _encoding, next) {
        const { id, method, params } = JSON.parse(chunk.toString());
        requests.set(method, params);
        if (replies[method]) send({ id, result: replies[method] });
        if (method === "turn/start") {
          event("item/completed", {
            threadId: "child",
            item: { type: "agentMessage", text: "child reply" },
          });
          event("item/completed", {
            item: { type: "agentMessage", text: answer },
          });
          send({
            method: "turn/completed",
            params: {
              threadId: "parent",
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
      prompt: "Run Patch-Multipass",
      input,
      patchSchema: outputSchema,
      threadSource: "security_remediation",
    });
    if (result.error) throw new Error(result.error);
    expect(result.completed).toBe(true);
    return result.message!;
  };
  return { run, requests };
}

test("the ephemeral skill selects Daybreak per turn and returns the parent response", async () => {
  const { run, requests } = appServer();
  expect(await run()).toBe(answer);
  expect(requests.get("thread/start")).toEqual({
    threadSource: "security_remediation",
    sandbox: "workspace-write",
    ephemeral: true,
    approvalPolicy: "never",
  });
  expect(requests.get("turn/start")).toMatchObject({
    outputSchema,
    cyberAccessProgram: "daybreakBlue",
  });
});

test("a terminal policy block invalidates the handoff", async () => {
  await expect(appServer("policy").run()).rejects.toThrow(/Policy stop/);
});
