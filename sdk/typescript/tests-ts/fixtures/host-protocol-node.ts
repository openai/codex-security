import assert from "node:assert/strict";
import { once } from "node:events";
import { PassThrough, Writable } from "node:stream";
import { setImmediate as nextTurn } from "node:timers/promises";
import { runHostProtocol } from "../../src/host-protocol.js";

const scenario = process.argv[2];
if (scenario === "cli") {
  const { main } = await import(new URL("cli.js", import.meta.url).href);
  await main(process.argv.slice(3));
} else if (scenario === "silent-idle") {
  const input = new PassThrough({ emitClose: false });
  const done = runHostProtocol(input, process.stdout, {
    label: "Records",
    requestMethod: "review.run",
    async run() {
      throw new Error("Unexpected run");
    },
  });
  input.destroy();
  const code = await done;
  process.stderr.write(
    JSON.stringify({ code, listeners: input.listenerCount("data") }) + "\n",
  );
  process.exitCode = code;
} else if (scenario === "output") {
  const state = process.argv[3];
  const output = new Writable({
    autoDestroy: false,
    emitClose: state === "already-closed",
    write(_chunk, _encoding, callback) {
      if (state === "drain-error")
        setImmediate(callback, new Error("Buffered write failed"));
      else setImmediate(callback);
    },
    destroy(error, callback) {
      if (state === "delayed-error") setImmediate(callback, error);
      else callback(error);
    },
  });
  const drained = state === "draining" ? once(output, "finish") : undefined;
  if (drained) {
    output.write("first", assert.ifError);
    output.write("second", assert.ifError);
    output.end();
  } else if (state === "drain-error") {
    output.end("pending");
  } else if (state === "already-closed") {
    output.destroy();
    await once(output, "close");
  } else if (state === "already-errored") {
    output.destroy(new Error("Previous failure"));
    await once(output, "error");
  } else if (state === "queued-error" || state === "delayed-error") {
    output.destroy(new Error("Pending failure"));
  }
  const code = await runHostProtocol(process.stdin, output, {
    label: "Scan",
    requestMethod: "execution.run",
    async run(_params, _execute, signal) {
      const stopped = once(signal, "abort");
      output.end();
      await stopped;
      return { status: "incomplete" };
    },
  });
  await drained;
  // Let pending errors fire before checking cleanup or exiting.
  await nextTurn();
  for (const event of ["error", "finish", "close"])
    assert.equal(output.listenerCount(event), 0);
  process.exitCode = code;
} else {
  const output =
    scenario === "failed-terminal"
      ? new Writable({
          write(_chunk, _encoding, callback) {
            const fail = () =>
              callback(new Error("Synthetic terminal write failure"));
            if (process.argv[4] === "async") queueMicrotask(fail);
            else fail();
          },
        })
      : scenario === "close-after-flush"
        ? new Writable({
            write(_chunk, _encoding, callback) {
              this.end();
              callback();
            },
          })
        : scenario === "eof-before-flush"
          ? new Writable({
              write(_chunk, _encoding, callback) {
                process.stderr.write("writing\n");
                process.stdin.once("end", () => {
                  queueMicrotask(() => callback());
                });
              },
            })
          : process.stdout;
  // Windows stdout pipes write synchronously. Hold a native queued write
  // without blocking the event loop that must receive cancellation.
  if (scenario === "queued-execution") output.cork();
  const code = await runHostProtocol(process.stdin, output, {
    label: "Scan",
    requestMethod: "execution.run",
    awaitCancellationReceipt: true,
    async run(_params, execute, _signal, onProgress) {
      if (scenario === "progress-burst") {
        output.cork();
        const before = output.listenerCount("close");
        for (let i = 0; i < 24; i++) onProgress(i);
        const addedCloseListeners = output.listenerCount("close") - before;
        output.uncork();
        return { status: "completed", addedCloseListeners };
      }
      if (scenario === "queued-execution") {
        const execution = execute("request-1", {
          payload: "synthetic request",
        });
        process.stderr.write(
          JSON.stringify({ queued: output.writableLength > 0 }) + "\n",
        );
        await execution;
      }
      return { status: process.argv[3] ?? "completed" };
    },
  });
  process.stderr.write(JSON.stringify({ code }) + "\n");
  // Match the CLI: native stdout can remain open after destroy().
  process.exit(code);
}
