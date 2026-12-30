import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { withCredentialHomeLock } from "./runtime.js";

interface Message {
  id?: number | string;
  method?: string;
  params?: { sandbox?: unknown; processId?: string };
}

// A stale logon triggers a native password reset and one retry. Let one
// executor finish that repair before any peer tries the old password.
// process/start replies when the child starts, independently of its exit.
// Sandboxed filesystem helpers (including AGENTS.md reads) also log on.
function launchesRunner({ method, params }: Message) {
  return (
    method === "process/start" ||
    method === "capabilityRoots/discoverV1" ||
    (method?.startsWith("fs/") && params?.sandbox != null)
  );
}

// Both sides can initiate RPCs. Forward the original lines unchanged, including
// callbacks and process I/O while the server is starting a sandbox.
export async function relayWindowsExecutor(
  home: string,
  client: { input: Readable; output: Writable },
  server: { input: Readable; output: Writable },
) {
  const cancel = new AbortController();
  const { signal } = cancel;
  const stopped = Promise.withResolvers<void>();
  let active: { id: number | string; done: () => void } | undefined;
  let queue = Promise.resolve();
  const pending = new Map<string, string[]>();

  async function send(stream: Writable, line: string) {
    signal.throwIfAborted();
    if (!stream.write(line + "\n")) await once(stream, "drain", { signal });
  }

  async function requests() {
    for await (const line of createInterface({ input: client.input })) {
      const request: Message = JSON.parse(line);
      const { id, method } = request;
      const processId = request.params?.processId;
      // Do not let terminate, signal or stdin overtake a queued start.
      // Control traffic for already running processes remains independent.
      const controls =
        processId !== undefined && method?.startsWith("process/")
          ? pending.get(processId)
          : undefined;
      if (controls && method !== "process/start") {
        controls.push(line);
        continue;
      }
      if (id === undefined || !launchesRunner(request)) {
        await send(server.output, line);
        continue;
      }
      if (method === "process/start" && processId !== undefined)
        pending.set(processId, []);
      queue = queue.then(() =>
        withCredentialHomeLock(
          home,
          async () => {
            signal.throwIfAborted();
            const reply = Promise.withResolvers<void>();
            active = { id, done: reply.resolve };
            await send(server.output, line);
            if (processId !== undefined) {
              const waiting = pending.get(processId);
              if (waiting)
                for (const control of waiting)
                  await send(server.output, control);
              pending.delete(processId);
            }
            await reply.promise;
            active = undefined;
          },
          signal,
        ),
      );
      queue.catch(stopped.reject);
    }
  }

  async function responses() {
    for await (const line of createInterface({ input: server.input })) {
      const response: Message = JSON.parse(line);
      if (
        active &&
        response.id === active.id &&
        !("method" in response) &&
        ("result" in response || "error" in response)
      )
        active.done();
      await send(client.output, line);
    }
  }

  const streams = [client.input, client.output, server.input, server.output];
  for (const stream of streams)
    stream.on("error", stopped.reject).once("close", stopped.resolve);
  try {
    await Promise.race([requests(), responses(), stopped.promise]);
  } finally {
    cancel.abort();
    active?.done();
    await queue.catch(() => {});
    for (const stream of streams)
      stream.off("error", stopped.reject).off("close", stopped.resolve);
  }
}

if (import.meta.main) {
  const [command, ...args] = process.argv.slice(2);
  const child = spawn(command!, args, {
    stdio: ["pipe", "pipe", "inherit"],
    windowsHide: true,
  });
  try {
    await Promise.race([
      once(child, "exit"),
      relayWindowsExecutor(
        process.cwd(),
        { input: process.stdin, output: process.stdout },
        { input: child.stdout, output: child.stdin },
      ),
    ]);
  } finally {
    process.stdin.destroy();
    child.stdin.end();
  }
}
