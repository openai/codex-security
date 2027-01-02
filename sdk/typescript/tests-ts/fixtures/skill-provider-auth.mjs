import { send, completeTurn } from "./app-server-messages.mjs";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";

const record = (value) =>
  appendFileSync(
    process.env.SYNTHETIC_PROVIDER_LOG,
    `${JSON.stringify(value)}\n`,
  );
const configPath = join(process.env.CODEX_HOME, "config.toml");
record({
  args: process.argv.slice(2),
  home: process.env.CODEX_HOME,
  searchPath: process.env.PATH,
  credentialNames: Object.keys(process.env).filter((name) =>
    /^(OPENAI|CODEX)_API_KEY$/iu.test(name),
  ),
  config: existsSync(configPath) ? readFileSync(configPath, "utf8") : "",
  environment: {
    GATEWAY_API_KEY: process.env.GATEWAY_API_KEY,
    OPENAI_API_KEY: process.env.OPENAI_API_KEY,
    CODEX_API_KEY: process.env.CODEX_API_KEY,
    OPENROUTER_API_KEY: process.env.OPENROUTER_API_KEY,
    FIREWORKS_API_KEY: process.env.FIREWORKS_API_KEY,
  },
});

if (process.env.SYNTHETIC_SKILL_COMMAND === "validate") {
  send({
    type: "item.completed",
    item: { type: "agent_message", text: "Synthetic validation complete" },
  });
} else {
  const events =
    process.env.SYNTHETIC_TURN_EVENTS &&
    JSON.parse(process.env.SYNTHETIC_TURN_EVENTS);
  const errors = JSON.parse(process.env.SYNTHETIC_AUTH_ERRORS ?? "{}");
  let pending;
  for await (const line of createInterface({ input: process.stdin })) {
    let request = JSON.parse(line);
    record(
      request.method
        ? {
            ...request,
            lockHeld: existsSync(
              join(process.env.CODEX_HOME, ".codex-security-scan.lock"),
            ),
          }
        : request,
    );
    if (
      request.method &&
      request.method === process.env.SYNTHETIC_REJECT_REQUEST
    ) {
      send({
        id: request.id,
        error: {
          code: -32000,
          message: "HTTP 401 sk-proj-SYNTHETIC_SECRET /private/repository",
        },
      });
      continue;
    }
    // Exercise server-initiated requests that reuse an in-flight client ID.
    if (events && ["initialize", "turn/start"].includes(request.method)) {
      pending = request;
      send({
        id: request.id,
        method: "item/tool/requestUserInput",
        params: {},
      });
      continue;
    }
    if (pending && pending.id === request.id) {
      request = pending;
      pending = undefined;
    }
    const message = errors[request.method];
    if (message) {
      send({ id: request.id, error: { code: -32000, message } });
    } else if (request.method === "account/read") {
      const account = message === null ? null : { type: "apiKey" };
      send({ id: request.id, result: { requiresOpenaiAuth: true, account } });
    } else if (request.method === "initialize") {
      send({ id: request.id, result: {} });
    } else if (request.method === "account/login/start") {
      send({ id: request.id, result: { type: "apiKey" } });
    } else if (request.method === "config/read") {
      const result = process.env.SYNTHETIC_CONFIG_RESPONSE
        ? { layers: [], ...JSON.parse(process.env.SYNTHETIC_CONFIG_RESPONSE) }
        : { config: {}, layers: [] };
      send({ id: request.id, result });
    } else if (request.method === "model/list") {
      send({ id: request.id, result: { data: [], nextCursor: null } });
    } else if (request.method === "experimentalFeature/list") {
      send({
        id: request.id,
        result: {
          data: [
            { name: "cli_daybreak", enabled: true },
            { name: "api_key_cyber_access_programs", enabled: true },
          ],
          nextCursor: null,
        },
      });
    } else if (request.method === "thread/start") {
      if (process.env.SYNTHETIC_EXIT_AT_THREAD !== undefined) {
        process.exit(Number(process.env.SYNTHETIC_EXIT_AT_THREAD));
      }
      send({
        id: request.id,
        result: {
          thread: { id: "synthetic-thread" },
          activePermissionProfile: process.env.SYNTHETIC_PATCH_PROFILE
            ? { id: process.env.SYNTHETIC_PATCH_PROFILE }
            : null,
          sandbox: process.env.SYNTHETIC_PATCH_POLICY
            ? JSON.parse(process.env.SYNTHETIC_PATCH_POLICY)
            : request.params.sandbox === "read-only"
              ? { type: "readOnly" }
              : {
                  type: "workspaceWrite",
                  excludeSlashTmp: true,
                  excludeTmpdirEnvVar: true,
                },
        },
      });
    } else if (request.method === "command/exec") {
      const response = process.env.SYNTHETIC_PREFLIGHT_RESPONSE
        ? JSON.parse(process.env.SYNTHETIC_PREFLIGHT_RESPONSE)
        : { result: { exitCode: 0 } };
      send({ id: request.id, ...response });
    } else if (request.method === "turn/start") {
      if (events) {
        const turn = { id: "synthetic-turn" };
        send({
          method: "turn/started",
          params: { threadId: "synthetic-thread", turn },
        });
        send({ id: request.id, result: { turn } });
        for (const event of events) send(event);
        process.stdin.destroy();
        break;
      }
      if (process.env.SYNTHETIC_GIT_SHIM) {
        mkdirSync(dirname(process.env.SYNTHETIC_GIT_SHIM), { recursive: true });
        writeFileSync(
          process.env.SYNTHETIC_GIT_SHIM,
          "#!/bin/sh\necho unexpected > shim-ran\nexit 99\n",
          { mode: 0o755 },
        );
      }
      if (process.env.SYNTHETIC_PATCH_FILE)
        writeFileSync(process.env.SYNTHETIC_PATCH_FILE, "fixed\n");
      if (process.env.SYNTHETIC_EXIT_AFTER_PATCH) process.exit(1);
      completeTurn(
        request,
        () =>
          process.env.SYNTHETIC_SKILL_COMMAND === "verify-fix"
            ? JSON.stringify({
                results: [
                  {
                    id: "finding-1",
                    status: "fixed",
                    evidence: "Synthetic verification",
                  },
                ],
              })
            : (process.env.SYNTHETIC_PATCH_RESULT ??
              "Synthetic patch complete"),
        "synthetic-thread",
      );
    }
  }
}
