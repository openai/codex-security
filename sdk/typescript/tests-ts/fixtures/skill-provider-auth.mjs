import { send, completeTurn } from "./app-server-messages.mjs";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";

const record = (value) =>
  appendFileSync(
    process.env.SYNTHETIC_PROVIDER_LOG,
    `${JSON.stringify(value)}\n`,
  );
const configPath = join(process.env.CODEX_HOME, "config.toml");
record({
  args: process.argv.slice(2),
  config: existsSync(configPath) ? readFileSync(configPath, "utf8") : "",
  environment: {
    GATEWAY_API_KEY: process.env.GATEWAY_API_KEY,
    OPENAI_API_KEY: process.env.OPENAI_API_KEY,
    CODEX_API_KEY: process.env.CODEX_API_KEY,
  },
});

if (process.env.SYNTHETIC_SKILL_COMMAND === "validate") {
  send({
    type: "item.completed",
    item: { type: "agent_message", text: "Synthetic validation complete" },
  });
} else {
  const errors = JSON.parse(process.env.SYNTHETIC_AUTH_ERRORS ?? "{}");
  for await (const line of createInterface({ input: process.stdin })) {
    const request = JSON.parse(line);
    record(request);
    const message = errors[request.method];
    if (message) {
      send({ id: request.id, error: { code: -32000, message } });
    } else if (request.method === "initialize") {
      send({ id: request.id, result: {} });
    } else if (request.method === "account/login/start") {
      send({ id: request.id, result: { type: "apiKey" } });
    } else if (request.method === "account/read") {
      const account = message === null ? null : { type: "apiKey" };
      send({ id: request.id, result: { requiresOpenaiAuth: true, account } });
    } else if (request.method === "config/read") {
      if (process.env.SYNTHETIC_EXIT_AT_CONFIG !== undefined) {
        process.exit(Number(process.env.SYNTHETIC_EXIT_AT_CONFIG));
      }
      send({ id: request.id, result: { layers: [] } });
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
      send({
        id: request.id,
        result: {
          thread: { id: "synthetic-thread" },
          sandbox: {
            type:
              request.params.sandbox === "read-only"
                ? "readOnly"
                : "workspaceWrite",
          },
        },
      });
    } else if (request.method === "command/exec") {
      send({ id: request.id, result: { exitCode: 0 } });
    } else if (request.method === "turn/start") {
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
            : "Synthetic patch complete",
        "synthetic-thread",
      );
    }
  }
}
