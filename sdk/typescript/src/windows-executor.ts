import { spawn } from "node:child_process";
import { once } from "node:events";
import { jsonLines } from "./json-lines.js";
import type { Readable, Writable } from "node:stream";
import { withCredentialHomeLock } from "./runtime.js";
import { logonQuietPeriods, waitForWindowsSetup } from "./windows-sandbox.js";

interface Message {
  error?: { code?: number; message?: string; data?: { kind?: string } };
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

// Only the native runner's pre-spawn rejection proves the user command
// never started. Never infer this from output, exit status or a partial error.
function rejectedLogon(request: Message, response: Message) {
  const { error } = response;
  if (
    error?.code !== -32603 ||
    "result" in response ||
    !request.params?.sandbox
  )
    return false;
  if (request.method === "process/start")
    return (
      request.params.processId !== undefined &&
      error.data?.kind === "spawnFailed" &&
      error.message === "CreateProcessWithLogonW failed: 1326"
    );
  // Only read-only helpers are safe to repeat. In particular fs/open can
  // replace a file and discovery batches can have partial results.
  return (
    [
      "fs/readFile",
      "fs/getMetadata",
      "fs/getMetadataBatch",
      "fs/canonicalize",
      "fs/readDirectory",
      "fs/walk",
    ].includes(request.method ?? "") &&
    error.data === undefined &&
    error.message ===
      "fs sandbox helper failed with status exit code: 1: windows sandbox failed: CreateProcessWithLogonW failed: 1326"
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
  let active:
    | {
        request: Message;
        cancelRetry: AbortController;
        done: (failure?: string) => void;
      }
    | undefined;
  let queue = Promise.resolve();
  const pending = new Map<string, string[]>();

  async function send(stream: Writable, line: string) {
    signal.throwIfAborted();
    if (!stream.write(line + "\n")) await once(stream, "drain", { signal });
  }

  // Once a control request or event identifies this process, a retry
  // could lose a cancellation or duplicate a command that already ran.
  function observeProcess(message: Message) {
    if (
      active &&
      message.params?.processId !== undefined &&
      message.params.processId === active.request.params?.processId &&
      message.method?.startsWith("process/")
    )
      active.cancelRetry.abort();
  }

  async function launch(request: Message, line: string) {
    const processId = request.params?.processId;
    const cancelRetry = new AbortController();
    const recovery = AbortSignal.any([signal, cancelRetry.signal]);
    for (let attempt = 0; ; attempt++) {
      const reply = Promise.withResolvers<string | undefined>();
      active = { request, cancelRetry, done: reply.resolve };
      await send(server.output, line);
      if (processId !== undefined) {
        const waiting = pending.get(processId);
        if (waiting?.length) {
          cancelRetry.abort();
          for (const control of waiting) await send(server.output, control);
        }
        pending.delete(processId);
      }
      const failed = await reply.promise;
      if (failed === undefined || signal.aborted) break;
      const quietMs = logonQuietPeriods[attempt];
      if (
        quietMs === undefined ||
        recovery.aborted ||
        !(await waitForWindowsSetup(quietMs, recovery)) ||
        recovery.aborted
      ) {
        if (!signal.aborted) await send(client.output, failed);
        break;
      }
    }
    active = undefined;
  }

  // Match readline's async iterator, which paused above 1024 queued lines.
  // Pausing after just 16 can hide EOF behind one pipe read during a blocked write.
  const readAhead = 1024 + 1;
  async function requests() {
    for await (const line of jsonLines(client.input, readAhead)) {
      const request: Message = JSON.parse(line);
      observeProcess(request);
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
        withCredentialHomeLock(home, () => launch(request, line), signal),
      );
      queue.catch(stopped.reject);
    }
  }

  async function responses() {
    for await (const line of jsonLines(server.input, readAhead)) {
      const response: Message = JSON.parse(line);
      observeProcess(response);
      if (
        active &&
        response.id === active.request.id &&
        !("method" in response) &&
        ("result" in response || "error" in response)
      ) {
        if (rejectedLogon(active.request, response)) {
          active.done(line);
          continue;
        }
        active.done();
      }
      await send(client.output, line);
    }
  }

  const inputs = [client.input, server.input];
  function onClose(this: Readable | Writable) {
    // At clean EOF, let jsonLines forward buffered messages this turn.
    // Still interrupt writes if the other side has stopped reading.
    if (inputs.some((input) => input === this && input.readableEnded))
      setImmediate(stopped.resolve);
    else stopped.resolve();
  }
  const streams = [...inputs, client.output, server.output];
  for (const stream of streams)
    stream.on("error", stopped.reject).once("close", onClose);
  try {
    await Promise.race([requests(), responses(), stopped.promise]);
  } finally {
    cancel.abort();
    active?.done();
    await queue.catch(() => {});
    for (const stream of streams)
      stream.off("error", stopped.reject).off("close", onClose);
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
