import { assertNoError } from "../assertions.ts";
import { spawn } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { createInterface } from "node:readline";
import type { Readable } from "node:stream";

function consumeStreamLines(input: Readable, consume: (line: string) => void) {
  createInterface({ input, crlfDelay: Infinity }).on("line", (line) => {
    const trimmed = line.trim();
    if (trimmed) consume(trimmed);
  });
}

export function startRpcServer(
  parameters: {
    command: string;
    args?: string[];
    cwd?: string;
    env?: NodeJS.ProcessEnv;
    stderr?: "pipe" | "inherit";
  },
  options: {
    component?: string;
    timeoutMs?: number;
    terminateOnStop?: boolean;
  } = {},
) {
  const child = spawn(parameters.command, parameters.args ?? [], {
    cwd: parameters.cwd,
    env: parameters.env,
    stdio: ["pipe", "pipe", parameters.stderr ?? "pipe"],
  });
  const events = new EventEmitter();
  const messages: ReturnType<typeof JSON.parse>[] = [];
  const stderrLines: string[] = [];
  const stderrEvents: ReturnType<typeof JSON.parse>[] = [];
  let failure: Error | undefined;
  const fail = (error: Error) => {
    failure ??= error;
    events.emit("message");
  };
  child.on("error", fail);
  child.stdin!.on("error", fail);
  child.on("close", (code, signal) =>
    fail(
      new Error(
        `MCP server exited with ${signal ?? code} while waiting for a response.`,
      ),
    ),
  );
  consumeStreamLines(child.stdout!, (line) => {
    messages.push(JSON.parse(line));
    events.emit("message");
  });
  if (child.stderr)
    consumeStreamLines(child.stderr, (line) => {
      stderrLines.push(line);
      try {
        const event = JSON.parse(line);
        if (event.component === options.component) stderrEvents.push(event);
      } catch {}
    });
  const send = (message: object) =>
    child.stdin!.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n");
  const response = (id: number) =>
    messages.find(
      (message) => message.id === id && message.method === undefined,
    );
  const waitForMessage = async (
    predicate: (message: ReturnType<typeof JSON.parse>) => boolean,
    description = "matching JSON-RPC message",
    timeoutMs = options.timeoutMs ?? 30_000,
  ) => {
    const signal = AbortSignal.timeout(timeoutMs);
    while (true) {
      const message = messages.find(predicate);
      if (message) return message;
      if (failure) throw failure;
      try {
        await once(events, "message", { signal });
      } catch (error) {
        throw new Error(`Timed out waiting for ${description}`, {
          cause: error,
        });
      }
    }
  };
  const waitForResponse = (id: number, timeoutMs?: number) =>
    waitForMessage(
      (message) => message.id === id && message.method === undefined,
      `JSON-RPC response ${id}`,
      timeoutMs,
    );
  const request = (id: number, method: string, params = {}) => {
    send({ id, method, params });
    return waitForResponse(id);
  };
  const callTool = (id: number, params: Record<string, unknown>) =>
    request(id, "tools/call", params);
  return {
    pid: child.pid,
    exitCode: () => child.exitCode,
    notify: (method: string, params = {}) => send({ method, params }),
    sendRequest: (id: number, method: string, params = {}) =>
      send({ id, method, params }),
    sendResponse: (id: string, result: unknown) => send({ id, result }),
    sendError: (id: string, code: number, message: string) =>
      send({ id, error: { code, message } }),
    request,
    waitForMessage,
    waitForResponse,
    response,
    async initialize(name: string, capabilities: Record<string, unknown> = {}) {
      const response = await request(1, "initialize", {
        protocolVersion: "2025-11-25",
        capabilities,
        clientInfo: { name, version: "0.1.0" },
      });
      assertNoError(response);
      return response;
    },
    callTool,
    async callSuccessfulTool(id: number, params: Record<string, unknown>) {
      const response = await callTool(id, params);
      assertNoError(response);
      return response.result;
    },
    stderrEvents: () => [...stderrEvents],
    stderrText: () => stderrLines.join("\n"),
    async stop() {
      if (child.exitCode !== null || child.signalCode !== null) return;
      const exited = new Promise((resolve) =>
        child.once(options.terminateOnStop ? "close" : "exit", resolve),
      );
      child.stdin!.end();
      if (options.terminateOnStop) child.kill();
      else {
        const timer = setTimeout(() => child.kill("SIGKILL"), 2_000);
        child.once("exit", () => clearTimeout(timer));
      }
      await exited;
    },
  };
}
