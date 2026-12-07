import assert from "node:assert/strict";
import { EventEmitter, getEventListeners } from "node:events";
import { Writable } from "node:stream";
import { setImmediate } from "node:timers/promises";
import type { BulkScanPrompt } from "../../src/bulk-scan-discovery.js";
import type { main as cliMain } from "../../src/cli.js";
import { capture } from "../cli-fixtures.js";

type Main = typeof cliMain;

export function createCliTest(
  main: Main,
  {
    stdout = false,
    stderr = false,
  }: { stdout?: boolean | null; stderr?: boolean | null } = {},
) {
  const output = capture(stdout);
  const error = capture(stderr);
  return {
    stdout: output,
    stderr: error,
    runCli: (args: Parameters<Main>[0], dependencies: Parameters<Main>[3]) =>
      main(args, output.stream, error.stream, dependencies),
  };
}

export function captureCli(
  main: Main,
  channel: "stdout" | "stderr",
  isTTY: boolean | null = false,
) {
  const output = capture(isTTY);
  return Object.assign(output, {
    run: (args: Parameters<Main>[0], dependencies: Parameters<Main>[3]) =>
      channel === "stdout"
        ? main(args, output.stream, capture().stream, dependencies)
        : main(args, capture().stream, output.stream, dependencies),
  });
}

export function runCapturedCli(
  main: Main,
  args: Parameters<Main>[0],
  dependencies: Parameters<Main>[3],
) {
  return main(args, capture().stream, capture().stream, dependencies);
}

export function selectionPrompt(
  select: BulkScanPrompt["select"],
  isInteractive = () => true,
) {
  return { isInteractive, select };
}

export function failingOutput(kind: "sync" | "async") {
  let wrote = false;
  const failure = new Error("Output stream failed.");
  const stream =
    kind === "sync"
      ? Object.assign(new EventEmitter(), {
          write(chunk: string) {
            if (chunk.length) wrote = true;
            throw failure;
          },
        })
      : new Writable({
          write(chunk, _encoding, callback) {
            if (chunk.length) wrote = true;
            queueMicrotask(() => callback(failure));
          },
        });
  return {
    stream,
    async check() {
      await setImmediate();
      assert.ok(wrote, "The diagnostic stream received no output");
      assert.equal(getEventListeners(stream, "error").length, 0);
    },
  };
}

export function createCliRunner(main: Main, dependencies: Parameters<Main>[3]) {
  return async (
    args: string[],
    terminal?: Parameters<typeof createCliTest>[1],
  ) => {
    const { runCli, stdout, stderr } = createCliTest(main, terminal);
    const status = await runCli(args, dependencies);
    return { status, stdout: stdout.text(), stderr: stderr.text() };
  };
}

export function delayedError(marker: string) {
  const error = new Error("Disconnected terminal.");
  const stream = new Writable({
    autoDestroy: false,
    write(chunk, _, done) {
      if (chunk.toString().includes(marker))
        globalThis.setImmediate(() => done(error));
      else done();
    },
  });
  let protectedAtFailure = false;
  stream.once("error", (failure) => {
    protectedAtFailure = failure === error && stream.listenerCount("error") > 0;
  });
  async function check() {
    await setImmediate();
    assert.equal(protectedAtFailure, true, marker);
    assert.equal(stream.listenerCount("error"), 0, marker);
  }
  return { stream, check };
}
