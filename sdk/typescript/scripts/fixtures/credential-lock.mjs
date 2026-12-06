import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { lstat, readFile, utimes, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";

const [runtimeUrl, directory, mode] = process.argv.slice(2);
const {
  acquireCodexSecurityCredentialHomeLock: acquire,
  prepareCodexSecurityCredentialHome: prepare,
} = await import(runtimeUrl);

if (mode === "hold") {
  const release = await acquire(directory);
  const block = once(process.stdin, "data");
  process.stdout.write("locked\n");
  await block;
  await new Promise((resolve) => process.stdout.write("blocked\n", resolve));
  // Stop the heartbeat too. Allow an orphaned fixture to exit eventually.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 120_000);
  await release();
} else {
  const home = await prepare({ CODEX_SECURITY_STATE_DIR: directory });
  const lock = join(home, ".codex-security-scan.lock");
  const ownerPath = join(lock, "owner.json");
  const holder = spawn(
    process.execPath,
    [process.argv[1], runtimeUrl, home, "hold"],
    {
      stdio: ["pipe", "pipe", "inherit"],
      windowsHide: true,
      timeout: 90_000,
      killSignal: "SIGKILL",
    },
  );
  const exited = once(holder, "exit");
  const lines = createInterface({ input: holder.stdout });
  const output = lines[Symbol.asyncIterator]();
  async function expectOutput(expected) {
    const { value, done } = await output.next();
    if (done)
      throw new Error(
        "Holder exited before " + expected + ": " + (await exited),
      );
    assert.equal(value, expected);
  }

  try {
    await expectOutput("locked");
    const owner = JSON.parse(await readFile(ownerPath, "utf8"));
    assert.equal(owner.pid, holder.pid);
    const stale = new Date(Date.now() - 60_000);

    // Released clients would reclaim an aged directory unless its mtime advances.
    await utimes(lock, stale, stale);
    const deadline = Date.now() + 8_000;
    while ((await lstat(lock)).mtimeMs < stale.getTime() + 30_000) {
      assert.ok(Date.now() < deadline, "legacy reader saw no heartbeat");
      await delay(50);
    }

    holder.stdin.end("block\n");
    await expectOutput("blocked");
    await utimes(lock, stale, stale);
    // A live SQLite owner must outlast the former five-second heartbeat grace.
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6_000);
    try {
      await assert.rejects(acquire(home, controller.signal), {
        name: "AbortError",
      });
    } finally {
      clearTimeout(timeout);
    }
    assert.deepEqual(JSON.parse(await readFile(ownerPath, "utf8")), owner);

    assert.ok(holder.kill("SIGKILL"), "holder exited during contention");
    await exited;
    // Reuse a known live PID without relying on the OS to recycle one.
    await writeFile(ownerPath, JSON.stringify({ ...owner, pid: process.pid }));
    const release = await acquire(home, AbortSignal.timeout(5_000));
    await release();
  } finally {
    holder.kill("SIGKILL");
    await exited;
    lines.close();
  }
}
