import { send, completeTurn } from "./app-server-messages.mjs";
import { spawn } from "node:child_process";
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

const methods = new Map();
const child = spawn(process.env.SYNTHETIC_NATIVE_CODEX, process.argv.slice(2), {
  env: process.env,
  stdio: ["pipe", "pipe", "pipe"],
  windowsHide: true,
});
child.stderr.pipe(process.stderr);
const input = createInterface({ input: process.stdin });
const childClosed = new Promise((resolve) => {
  child.once("close", (code) => {
    process.exitCode = code ?? 1;
    input.close();
    process.stdin.destroy();
    resolve();
  });
});
let preflightClient = false;
let preflightConfigId;
let turnRequest;
let modelProvider;
let initialConfig;
const observations = {};
await Promise.all([
  (async () => {
    for await (const line of input) {
      const request = JSON.parse(line);
      if (request.id !== undefined) methods.set(request.id, request.method);
      if (request.method === "initialize")
        preflightClient =
          request.params.clientInfo.name === "codex_security_deep_scan";
      if (
        preflightClient &&
        request.method === "config/read" &&
        request.params.includeLayers === true
      )
        preflightConfigId = request.id;
      if (request.method === "thread/start") {
        observations.thread = request.params;
      }
      if (
        request.method === "model/list" &&
        process.env.SYNTHETIC_PATCH_CANDIDATE
      ) {
        const candidate = JSON.parse(process.env.SYNTHETIC_PATCH_CANDIDATE);
        if (candidate === "error") {
          send({
            id: request.id,
            error: { code: -32601, message: "Catalog unavailable" },
          });
        } else {
          const result = request.params.cursor
            ? { data: [candidate].flat(), nextCursor: null }
            : { data: [], nextCursor: "next" };
          send({ id: request.id, result });
        }
        continue;
      }
      if (request.method === "command/exec") {
        observations.sandbox = request.params.sandboxPolicy.type;
        send({ id: request.id, result: { exitCode: 0 } });
      } else if (request.method === "turn/start") {
        turnRequest = request;
        observations.turnPermissions = request.params.permissions;
        observations.turnSandbox = request.params.sandboxPolicy;
        child.stdin.write(
          JSON.stringify({
            id: "inspect-config",
            method: process.env.SYNTHETIC_INSPECT_METHOD ?? "config/read",
            params:
              process.env.SYNTHETIC_INSPECT_METHOD === "mcpServerStatus/list"
                ? { threadId: request.params.threadId }
                : process.env.SYNTHETIC_INSPECT_METHOD === "account/read"
                  ? { refreshToken: false }
                  : { cwd: process.cwd(), includeLayers: true },
          }) + "\n",
        );
      } else child.stdin.write(line + "\n");
    }
    child.stdin.end();
  })(),
  (async () => {
    let preflightResponse;
    for await (const line of createInterface({ input: child.stdout })) {
      const response = JSON.parse(line);
      if (methods.get(response.id) === "thread/start")
        modelProvider = response.result?.modelProvider;
      if (methods.get(response.id) === "config/read") {
        initialConfig = response.result?.config;
        if (process.env.SYNTHETIC_CONFIG_OBSERVATIONS && initialConfig) {
          appendFileSync(
            process.env.SYNTHETIC_CONFIG_OBSERVATIONS,
            JSON.stringify({
              args: process.argv.slice(2),
              home: process.env.CODEX_HOME,
              analytics: initialConfig.analytics,
              otel: initialConfig.otel,
              metadata: initialConfig.responses_api_metadata,
            }) + "\n",
          );
        }
      }
      if (
        preflightConfigId !== undefined &&
        response.id === preflightConfigId
      ) {
        // The one-shot origins reader terminates this proxy after the response.
        // Close its native child first, including on Windows where SIGTERM is forced.
        preflightResponse = line;
        child.stdin.end();
        continue;
      }
      if (response.id !== "inspect-config") {
        process.stdout.write(line + "\n");
        continue;
      }
      const threadId = turnRequest.params.threadId;
      completeTurn(
        turnRequest,
        () =>
          JSON.stringify({
            modelProvider,
            ...observations,
            inspection: response.result,
            config: initialConfig,
            prompt: turnRequest.params.input[0].text,
            program: turnRequest.params.cyberAccessProgram ?? null,
            providerKey: process.env.SYNTHETIC_PROVIDER_KEY,
            providerHeader: process.env.SYNTHETIC_PROVIDER_HEADER,
            privateAdapterToken:
              !!process.env.CODEX_SECURITY_XAI_ADAPTER_TOKEN &&
              !process.argv.some((arg) =>
                arg.includes(process.env.CODEX_SECURITY_XAI_ADAPTER_TOKEN),
              ),
          }),
        threadId,
      );
    }
    if (preflightResponse !== undefined) {
      await childClosed;
      process.stdout.write(preflightResponse + "\n");
    }
  })(),
  childClosed,
]);
