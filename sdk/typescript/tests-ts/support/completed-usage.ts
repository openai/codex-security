import { Codex } from "@openai/codex-sdk";
import { expect } from "bun:test";
import { access, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  OperationTelemetry,
  readOperationTelemetry,
  type OperationTelemetryEvent,
} from "../../src/operation-telemetry.js";
import { TestClient } from "./api-client.js";
import { preparedRuntime } from "./api-events.js";
import { nodeCommand } from "./shell.js";

export async function completedUsageFixture(
  root: string,
  operation: "patch" | "validation",
  ending: string,
  response: string,
  receipt: Record<string, number> | null,
) {
  const repository = join(root, "repository");
  const codexHome = join(root, "codex-home");
  const state = join(root, "state");
  await mkdir(repository);
  await mkdir(codexHome);
  const controller = new AbortController();
  const observed: Readonly<OperationTelemetryEvent>[] = [];
  const model = "gpt-5.6-terra";
  const environment = {
    CODEX_SECURITY_STATE_DIR: state,
    OPENAI_API_KEY: `synthetic-${operation}-usage-key`,
  };
  const events = [
    { type: "thread.started", thread_id: `${operation}-usage-thread` },
    {
      type: "item.completed",
      item: { id: "result", type: "agent_message", text: response },
    },
    {
      type: "turn.completed",
      usage: ending === "absent usage" ? undefined : receipt,
    },
  ];
  if (ending === "nonzero exit before completion") events.pop();
  const childScript = join(root, `${operation}-child.mjs`);
  await writeFile(
    childScript,
    `
    // The SDK probes exec --help without sending a prompt or closing stdin.
    if (process.argv.includes("--help")) process.exit(0);
    for await (const _chunk of process.stdin) {}
    for (const event of ${JSON.stringify(events)}) console.log(JSON.stringify(event));
    if (${ending.startsWith("canceled")}) {
      setInterval(() => {}, 1_000);
      await new Promise(() => {});
    }
    if (${ending.startsWith("nonzero exit")}) {
      console.error("Synthetic ${operation} child exit diagnostic.");
      process.exit(17);
    }
    process.exit(0);
  `,
  );
  let executions = 0;
  const client = new TestClient(
    { codexOverrides: { model, analytics: { enabled: false } } },
    {
      environment,
      prepareRuntime: async () => ({
        ...preparedRuntime(codexHome),
        environment,
      }),
      createOperationTelemetry: (options) => new OperationTelemetry(options),
      createCodex: (options) => {
        const codex = new Codex({
          ...options,
          codexPathOverride: nodeCommand().command,
          env: {
            ...options.env,
            NODE_OPTIONS: `--import=${pathToFileURL(childScript).href}`,
          },
        });
        return {
          startThread: (options) => {
            const thread = codex.startThread(options);
            const runStreamed = thread.runStreamed.bind(thread);
            thread.runStreamed = async (...args) => {
              executions++;
              const { events } = await runStreamed(...args);
              return {
                events: (async function* () {
                  for await (const event of events) {
                    if (
                      event.type === "turn.completed" &&
                      ending === "canceled on completion"
                    ) {
                      controller.abort(new Error("Synthetic cancellation."));
                    }
                    yield event;
                    if (
                      event.type === "turn.completed" &&
                      ending === "canceled after completion"
                    ) {
                      controller.abort(new Error("Synthetic cancellation."));
                    }
                  }
                })(),
              };
            };
            return thread;
          },
        };
      },
    },
  );

  return {
    client,
    request: {
      repositoryPath: repository,
      finding: "Synthetic candidate finding.",
      auth: "api-key" as const,
      signal: controller.signal,
      onTelemetry: (event: Readonly<OperationTelemetryEvent>) =>
        observed.push(event),
    },
    async readTerminalEvent() {
      expect(executions).toBe(1);
      await expect(access(join(codexHome, "sessions"))).rejects.toHaveProperty(
        "code",
        "ENOENT",
      );
      const saved = await readOperationTelemetry(state);
      expect(saved.parseFailures).toBe(0);
      expect(saved.events.map((event) => event.type)).toEqual([
        "attempt_started",
        "attempt_finished",
      ]);
      expect(observed.map((event) => event.eventId)).toEqual(
        saved.events.map((event) => event.eventId),
      );

      return saved.events.at(-1)!;
    },
  };
}
