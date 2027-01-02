import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { syncBuiltinESMExports, createRequire } from "node:module";
import { join } from "node:path";
import { strToU8, zipSync } from "fflate";

const fs = createRequire(import.meta.url)("node:fs");
const [root, scenario] = process.argv.slice(2);
const archive = join(root, "plugin.zip");
const destination = join(root, "extracted");
const checked = join(root, "checked.zip");
const manifest = ".codex-plugin/plugin.json";
const controller = new AbortController();
const fault = new Error(scenario);
const descriptors = new Set();

function zip(version) {
  return Buffer.from(
    zipSync({
      [manifest]: strToU8(JSON.stringify({ name: "codex-security", version })),
    }),
  );
}
if (scenario === "initial-fifo") {
  execFileSync("mkfifo", [archive]);
} else {
  const bytes = zip("1.2.3");
  if (scenario === "constructor-error" || scenario === "close-error") {
    // Validation accepts the central directory. The ZIP reader rejects disk 1.
    bytes.writeUInt16LE(1, bytes.length - 22 + 4);
  }
  fs.writeFileSync(archive, bytes);
}

function opened(path, fd) {
  if (path !== archive) return;
  descriptors.add(fd);
  if (scenario.startsWith("replace-") && !fs.existsSync(checked)) {
    // Move the held archive aside before recreating its name for Windows.
    fs.renameSync(archive, checked);
    if (scenario === "replace-fifo") execFileSync("mkfifo", [archive]);
    else fs.writeFileSync(archive, zip("9.8.7"));
  }
}

const { open, read, close, createWriteStream } = fs;
const openHandle = fs.promises.open;
fs.open = (path, ...args) => {
  const callback = args.pop();
  open(path, ...args, (error, fd) => {
    if (!error) opened(path, fd);
    callback(error, fd);
  });
};
// The vulnerable implementation validates with a FileHandle before reopening.
fs.promises.open = async (path, ...args) => {
  const handle = await openHandle(path, ...args);
  opened(path, handle.fd);
  return handle;
};
if (scenario === "read-error") {
  fs.read = (fd, ...args) => {
    if (descriptors.has(fd)) args.at(-1)(fault);
    else read(fd, ...args);
  };
}
if (scenario === "close-error") {
  fs.close = (fd, callback) =>
    close(fd, (error) => callback(descriptors.has(fd) ? fault : error));
}
let canceledStream;
if (scenario === "abort" || scenario === "write-error") {
  fs.createWriteStream = (...args) => {
    const stream = createWriteStream(...args);
    stream.once("pipe", (entry) => {
      if (scenario === "abort") {
        entry.once("data", () => {
          canceledStream = stream;
          controller.abort(fault);
        });
      } else queueMicrotask(() => stream.destroy(fault));
    });
    return stream;
  };
}
syncBuiltinESMExports();

const { extractPluginZip } = await import("../../src/runtime.ts");
const extraction = extractPluginZip(archive, destination, controller.signal);
if (scenario.startsWith("replace-")) {
  const plugin = await extraction;
  assert.deepEqual(fs.readdirSync(root).sort(), [
    "checked.zip",
    "extracted",
    "plugin.zip",
  ]);
  assert.equal(
    JSON.parse(fs.readFileSync(join(plugin, manifest), "utf8")).version,
    "1.2.3",
  );
} else {
  await assert.rejects(extraction, (error) => {
    if (scenario === "abort") {
      assert.equal(error, fault);
      assert.equal(canceledStream.destroyed, true);
      assert.equal(
        canceledStream.writableFinished,
        false,
        "canceled ZIP entry finished writing",
      );
    } else {
      assert.equal(error.name, "PluginBootstrapError");
      if (scenario === "initial-fifo")
        assert.match(error.cause.message, /missing end of central directory/);
      else if (scenario === "constructor-error")
        assert.match(
          error.cause.message,
          /multi-disk zip files are not supported/,
        );
      else assert.equal(error.cause, fault);
    }
    return true;
  });
  assert.deepEqual(fs.readdirSync(root), ["plugin.zip"]);
}

// Closing can finish after extraction settles. Check the actual archive descriptors.
process.once("beforeExit", () => {
  assert.ok(descriptors.size > 0);
  for (const fd of descriptors)
    assert.throws(() => fs.fstatSync(fd), { code: "EBADF" });
  console.log("closed");
});
