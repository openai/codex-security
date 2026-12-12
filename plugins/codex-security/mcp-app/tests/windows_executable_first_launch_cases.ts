import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs, { promises as files } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { promisify } from "node:util";
import type * as Pins from "../src/deep-scan/worker-executable.js";
import { executablePathForSpawn } from "../src/executable-path.ts";
import { importSource } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const source = "src/deep-scan/worker-executable.ts";
const native = (await importSource(source)) as typeof Pins;
// Exercise the Windows content checks against real files on every CI host.
const windows = (await importSource(source, {
  define: { "process.platform": '"win32"' },
})) as typeof Pins;
const changed = {
  name: "DeepScanNonRetryableError",
  message: /changed after this Deep Scan started/,
};
const initial = "version A";
const updated = "version B";
const modified = 1700000000;

async function fixture(t: TestContext, pins = windows, name = "worker.exe") {
  const root = await temporaryDirectory("worker-executable-", true);
  t.after(() =>
    files.rm(root, { recursive: true, force: true, maxRetries: 10 }),
  );
  const file = path.join(root, name);
  await files.mkdir(path.dirname(file), { recursive: true });
  async function write(bytes: string, destination = file) {
    await files.writeFile(destination, bytes);
    await files.utimes(destination, modified, modified);
  }
  await write(initial);
  const controller = new AbortController();
  const { signal } = controller;
  const bind = () =>
    pins.bindCodexExecutable({ CODEX_CLI_PATH: "./" + name }, root, signal);
  const verify = (pin: Pins.BoundCodexExecutable) =>
    pins.verifyBoundCodexExecutable(pin, signal);
  function changeTime(clock: (read: number) => bigint | Promise<bigint>) {
    const stat = files.stat;
    let reads = 0;
    // Control only change time. Size, mtime, inode and the content stream come from disk.
    t.mock.method(files, "stat", async (...args: Parameters<typeof stat>) => {
      if (path.resolve(String(args[0])) !== file) return stat(...args);
      const ctimeNs = await clock(++reads);
      const identity = await stat(...args);
      assert.ok(identity);
      return Object.assign(identity, { ctimeNs });
    });
  }
  return { file, write, bind, verify, changeTime, controller };
}

export function registerWorkerExecutableFirstLaunchTests() {
  test(
    "a pinned long-path Windows binary survives its first execution",
    { skip: process.platform !== "win32" },
    async (t) => {
      const { file, bind, verify } = await fixture(
        t,
        native,
        path.join(...Array(10).fill("nested executable directory"), "node.exe"),
      );
      await files.copyFile(process.execPath, file);
      const pin = await bind();
      const { stdout } = await promisify(execFile)(
        executablePathForSpawn(pin.path),
        ["--version"],
        { windowsHide: true },
      );
      assert.equal(stdout.trim(), process.version);
      await verify(pin);
    },
  );

  test("non-files and empty files cannot establish an executable pin", async (t) => {
    const { file, bind, write } = await fixture(t, native);
    await write("");
    await assert.rejects(bind(), /non-empty file/);
    await files.rm(file);
    await files.mkdir(file);
    await assert.rejects(bind(), /non-empty file/);
  });

  test("the pin binds file identity and modification time independently of the bytes", async (t) => {
    const { file, bind, verify, write, changeTime } = await fixture(t);
    changeTime(() => 1n);
    const pin = await bind();
    await files.utimes(file, modified, modified + 5);
    await assert.rejects(verify(pin), changed);
    await write(initial + "!");
    await assert.rejects(verify(pin), changed);
    await write(initial);
    await verify(pin);
    await write(initial, file + ".new");
    await files.rename(file + ".new", file);
    await assert.rejects(verify(pin), changed);
  });

  test("a changed file with matching size and mtime invalidates the current host's pin", async (t) => {
    const { bind, verify, write, changeTime } = await fixture(t, native);
    let time = 1n;
    changeTime(() => time);
    const pin = await bind();
    await write(updated);
    time++;
    await assert.rejects(verify(pin), changed);
  });

  test("a Windows pin requires stable metadata across its initial digest", async (t) => {
    const { bind, write, changeTime } = await fixture(t);
    changeTime(async (read) => {
      if (read === 2) await write(updated);
      return read === 1 ? 1n : 2n;
    });
    await assert.rejects(bind(), changed);
  });

  test("Windows accepts a stable metadata-only change and checks the bytes again if metadata changes mid-read", async (t) => {
    const { bind, verify, write, changeTime } = await fixture(t);
    const pin = await bind();
    const times = [1n, 2n];
    changeTime(async () => {
      const current = times.shift() ?? 2n;
      if (current === 4n) await write(updated);
      return current;
    });
    await verify(pin);
    times.push(3n, 4n);
    await assert.rejects(verify(pin), changed);
  });

  test("cancellation before lookup or verification prevents metadata reads", async (t) => {
    const { bind, verify, controller } = await fixture(t);
    const pin = await bind();
    controller.abort(new Error("scan stopped"));
    const stat = t.mock.method(files, "stat");
    const stopped = (error: unknown) => error === controller.signal.reason;
    await assert.rejects(bind(), stopped);
    await assert.rejects(verify(pin), stopped);
    assert.equal(stat.mock.callCount(), 0);
  });

  for (const phase of ["binding", "verification"])
    test(`Windows ${phase} cancels while a digest read is pending`, async (t) => {
      const { bind, verify, changeTime, file, write, controller } =
        await fixture(t);
      await write(initial.repeat(32768));
      const pin = phase === "verification" ? await bind() : undefined;
      if (pin) changeTime(() => pin.identity.ctimeNs + 1n);
      let stream: fs.ReadStream | undefined;
      let pending = false;
      const create = fs.createReadStream;
      const mock = t.mock.method(
        fs,
        "createReadStream",
        (...args: Parameters<typeof create>) => {
          if (args[0] !== file || typeof args[1] === "string")
            return create(...args);
          stream = create(file, {
            ...args[1],
            fs: {
              open: fs.open,
              close: fs.close,
              read(fd, buffer, offset, length, position, done) {
                fs.read(fd, buffer, offset, length, position, (...result) => {
                  // Node delays the stream's close until this read completes.
                  pending = true;
                  controller.abort(new Error("scan stopped during read"));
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
        pin ? verify(pin) : bind(),
        (error) => error === controller.signal.reason,
      );
      assert.ok(
        pending,
        "worker must stop waiting before the read callback returns",
      );
      assert.ok(stream);
      assert.equal(stream.destroyed, true);
      if (!stream.closed)
        await new Promise<void>((resolve) => stream!.once("close", resolve));
      assert.ok(stream.bytesRead < Buffer.byteLength(initial) * 32768);
    });

  test("Windows honors cancellation while retrying an unstable digest", async (t) => {
    const { bind, verify, controller, changeTime } = await fixture(t);
    const pin = await bind();
    changeTime((read) => {
      if (read === 3)
        controller.abort(new Error("scan stopped during recheck"));
      return BigInt(Math.min(read, 3));
    });
    await assert.rejects(
      verify(pin),
      (error) => error === controller.signal.reason,
    );
  });
}
