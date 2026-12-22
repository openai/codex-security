import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs, { promises } from "node:fs";
import {
  copyFile,
  mkdir,
  rename,
  rm,
  stat,
  utimes,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { executablePathForSpawn } from "../src/executable-path.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import {
  bindCodexExecutable,
  executor,
  verifyBoundCodexExecutable,
} from "./support/deep-scan-executor-module.ts";

const windows = { skip: process.platform !== "win32" };
const changed = { name: "DeepScanNonRetryableError" };
const fixed = new Date("2025-01-01T00:00:00Z");
async function setup(t: TestContext, name = "fixture.exe") {
  const root = await temporaryDirectory("worker-pin-", true);
  t.after(() => rm(root, { recursive: true, force: true }));
  const executable = path.join(root, name);
  const bind = (signal?: AbortSignal) =>
    bindCodexExecutable({ CODEX_CLI_PATH: executable }, root, signal);
  async function write(text: string) {
    await writeFile(executable, text);
    await utimes(executable, fixed, fixed);
  }
  await mkdir(path.dirname(executable), { recursive: true });
  await write("revision A");
  return { executable, bind, write };
}

export function registerWorkerExecutableFirstLaunchTests() {
  test(
    "a pinned long-path Windows binary survives its first execution",
    windows,
    async (t) => {
      const { executable, bind } = await setup(
        t,
        path.join(...Array(10).fill("nested executable directory"), "node.exe"),
      );
      await copyFile(process.execPath, executable);
      const bound = await bind();
      const { stdout } = await promisify(execFile)(
        executablePathForSpawn(executable),
        ["--version"],
        { windowsHide: true },
      );
      assert.equal(stdout.trim(), process.version);
      await verifyBoundCodexExecutable(bound);
    },
  );

  for (const change of ["content", "inode", "mtime"]) {
    test(`a same-size ${change} change invalidates the executable pin`, async (t) => {
      const { executable, bind, write } = await setup(t);
      const pin = await bind();
      if (change === "content") {
        // Keep inode, size and mtime stable. A coarse clock may need another tick.
        await write("revision B");
        const changedTime = async () =>
          (await stat(executable, { bigint: true })).ctimeNs !==
          pin.identity.ctimeNs;
        if (!(await changedTime())) {
          await delay(2200);
          await write("revision C");
          if (!(await changedTime()))
            return t.skip("filesystem did not advance change time");
        }
      } else if (change === "inode") {
        const copy = executable + ".new";
        await copyFile(executable, copy);
        await utimes(copy, fixed, fixed);
        await rename(copy, executable);
      } else {
        await utimes(executable, fixed, new Date("2025-01-02"));
      }
      await assert.rejects(verifyBoundCodexExecutable(pin), changed);
    });
  }

  test("already canceled pin requests propagate the caller's reason without inspecting the file", async (t) => {
    const { bind } = await setup(t);
    const pin = await bind();
    const reason = new Error("canceled");
    const abort = AbortSignal.abort(reason);
    const inspect = t.mock.method(promises, "stat");
    await assert.rejects(bind(abort), (error) => error === reason);
    await assert.rejects(
      verifyBoundCodexExecutable(pin, abort),
      (error) => error === reason,
    );
    assert.equal(inspect.mock.callCount(), 0);
  });

  for (const [phase, change] of [
    ["binding", "content"],
    ["verification", "content"],
    ["verification", "metadata only"],
    ["verification", "cancellation"],
  ]) {
    test(
      `Windows handles ${change} during pin ${phase}`,
      windows,
      async (t) => {
        const { executable, bind, write } = await setup(t);
        const pin = phase === "verification" ? await bind() : undefined;
        const controller = new AbortController();
        const reason = new Error("canceled during metadata churn");
        const time = (await stat(executable, { bigint: true })).ctimeNs;
        let observations = 0;
        const original = promises.stat;
        t.mock.method(
          promises,
          "stat",
          async (...args: Parameters<typeof original>) => {
            if (args[0] !== executable) return original(...args);
            observations++;
            if (observations === 2 && change === "content")
              await write("revision B");
            if (observations === 3 && change === "cancellation")
              controller.abort(reason);
            // The first digest read straddles a metadata transition. Later reads stabilize.
            const identity = await original(executable, { bigint: true });
            identity.ctimeNs = time + BigInt(Math.min(observations, 2));
            return identity;
          },
        );
        const pending = pin
          ? verifyBoundCodexExecutable(pin, controller.signal)
          : bind();
        if (change === "cancellation")
          await assert.rejects(pending, (e) => e === reason);
        else if (change === "content") await assert.rejects(pending, changed);
        else await pending;
        assert.ok(observations >= 2);
      },
    );
  }

  test("canceling a Windows digest releases the worker before a pending read finishes", async (t) => {
    const { executable } = await setup(t);
    const controller = new AbortController();
    const reason = new Error("canceled during digest");
    const create = fs.createReadStream;
    let stream: fs.ReadStream | undefined;
    let pending = false;
    const mock = t.mock.method(
      fs,
      "createReadStream",
      (...args: Parameters<typeof create>) => {
        if (args[0] !== executable || typeof args[1] === "string")
          return create(...args);
        stream = create(executable, {
          ...args[1],
          fs: {
            open: fs.open,
            close: fs.close,
            read(fd, buffer, offset, length, position, done) {
              fs.read(fd, buffer, offset, length, position, (...result) => {
                // The stream cannot close until its current read returns.
                pending = true;
                controller.abort(reason);
                setImmediate(() => {
                  pending = false;
                  done(...result);
                });
              });
            },
          },
        });
        return stream;
      },
    );
    t.after(() => {
      mock.mock.restore();
      syncBuiltinESMExports();
    });
    syncBuiltinESMExports();
    await assert.rejects(
      executor.codexExecutableDigest(executable, controller.signal),
      (error) => error === reason,
    );
    assert.ok(pending);
    assert.ok(stream?.destroyed);
    if (!stream.closed)
      await new Promise<void>((resolve) => stream!.once("close", resolve));
  });

  test(
    "cancellation during binding closes the active content stream",
    windows,
    async (t) => {
      const { executable, write, bind } = await setup(t);
      await write("bytes".repeat(32000));
      const controller = new AbortController();
      const reason = new Error("canceled during digest");
      const original = fs.createReadStream;
      let stream: fs.ReadStream | undefined;
      const reading = t.mock.method(
        fs,
        "createReadStream",
        (...args: Parameters<typeof original>) => {
          const opened = original(...args);
          if (args[0] === executable) {
            stream = opened;
            opened.once("data", () => controller.abort(reason));
          }
          return opened;
        },
      );
      syncBuiltinESMExports();
      try {
        await assert.rejects(bind(controller.signal), (e) => e === reason);
        assert.ok(stream);
        if (!stream.closed)
          await new Promise<void>((resolve) => stream!.once("close", resolve));
        assert.ok(stream.destroyed);
      } finally {
        reading.mock.restore();
        syncBuiltinESMExports();
      }
    },
  );
}
