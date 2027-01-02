import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { test, type TestContext } from "node:test";
import { importSource, bundledMcpDefine } from "./import-module.ts";

const { writeHostedScopeInventory } = (await importSource(
  "src/helpers/hosted-scope-inventory.ts",
)) as typeof import("../src/helpers/hosted-scope-inventory.ts");

const { generateInventory } = (await importSource(
  "src/helpers/generate-inventory.ts",
  { define: bundledMcpDefine("helpers") },
)) as typeof import("../src/helpers/generate-inventory.ts");
const linux = { skip: process.platform !== "linux" };

function fixture(t: TestContext) {
  const base = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "hosted-scope-")));
  t.after(() => fs.rmSync(base, { force: true, recursive: true }));
  // Exercise the fixture's real permissions independently of the runner's
  // temp mount and unmapped UIDs in a user namespace.
  const lstat = fs.lstatSync;
  t.mock.method(fs, "lstatSync", (...args: Parameters<typeof fs.lstatSync>) => {
    const info = lstat(...args);
    const path = String(args[0]);
    if (
      info?.isDirectory() &&
      typeof info.mode === "number" &&
      (path === "/" || base.startsWith(path + "/"))
    ) {
      info.uid = 0;
      info.mode &= ~0o022;
    }
    return info;
  });
  const parent = join(base, "state");
  fs.mkdirSync(parent, { mode: 0o700 });
  const alias = join(base, "state-alias");
  fs.symlinkSync(parent, alias);
  const scopes = join(base, "scopes.json");
  const repo = join(base, "repo");
  const output = join(base, "scan", "input.jsonl");
  function write(
    directory = parent,
    { text = "inventory row\n", checkout = repo, scanOutput = output } = {},
  ) {
    return writeHostedScopeInventory(directory, scopes, checkout, scanOutput, [
      Buffer.from(text),
    ]);
  }
  return { base, parent, alias, repo, write, output, scopes };
}

test(
  "private inventories remain readable through the executor's state directory name",
  linux,
  (t) => {
    const { base, parent, alias, write } = fixture(t);
    const mask = process.umask(0o777);
    try {
      const first = write(parent, { text: "one\n" });
      const second = write(alias, { text: "two\n" });
      assert.ok(first && second && first !== second);
      for (const [path, state, expected] of [
        [first, parent, "one\n"],
        [second, alias, "two\n"],
      ]) {
        assert.equal(dirname(path), state);
        assert.equal(fs.statSync(path).mode & 0o777, 0o600);
        assert.equal(fs.readFileSync(path, "utf8"), expected);
      }
      const transferred = join(base, "transferred-state");
      fs.renameSync(parent, transferred);
      fs.unlinkSync(alias);
      fs.symlinkSync(transferred, alias);
      assert.equal(fs.readFileSync(second, "utf8"), "two\n");
    } finally {
      process.umask(mask);
    }
  },
);

test(
  "hosted scratch skips a private directory beneath a replaceable ancestor",
  linux,
  (t) => {
    const { base, parent, write } = fixture(t);
    fs.chmodSync(base, 0o770);
    assert.equal(write(), undefined);
    assert.deepEqual(fs.readdirSync(parent), []);
  },
);

test(
  "an alternate name for the checkout or output still excludes scratch",
  linux,
  (t) => {
    const { base, repo, parent, alias, write } = fixture(t);
    assert.equal(write(parent, { checkout: alias }), undefined);
    assert.equal(
      write(parent, { scanOutput: join(alias, "inventory") }),
      undefined,
    );
    fs.mkdirSync(repo, { mode: 0o700 });
    const checkoutLink = join(repo, "link-to-state");
    fs.symlinkSync(parent, checkoutLink);
    const offered = join(base, "offered-state");
    fs.symlinkSync(checkoutLink, offered);
    assert.equal(write(offered), undefined);
    assert.deepEqual(fs.readdirSync(parent), []);
  },
);

test(
  "a state alias cannot pass through a replaceable directory",
  linux,
  (t) => {
    const { base, parent, write } = fixture(t);
    const shared = join(base, "shared");
    fs.mkdirSync(shared);
    fs.chmodSync(shared, 0o770);
    const hop = join(shared, "state-link");
    fs.symlinkSync(parent, hop);
    const nested = join(base, "outer-link");
    fs.symlinkSync("shared/state-link", nested);
    const trailing = join(base, "trailing-link");
    fs.symlinkSync("outer-link/", trailing);
    for (const alias of [hop, trailing]) {
      assert.equal(write(alias), undefined);
      assert.deepEqual(fs.readdirSync(parent), []);
    }
  },
);

test("state containing a symlink followed by .. falls back", linux, (t) => {
  const { base, parent, write } = fixture(t);
  const sub = join(parent, "sub");
  fs.mkdirSync(sub, { mode: 0o700 });
  const link = join(base, "link-to-sub");
  fs.symlinkSync(sub, link);
  assert.equal(write(`${link}/..`), undefined);
  assert.deepEqual(fs.readdirSync(parent), ["sub"]);
});

test(
  "an already-private state file works when the mount refuses chmod",
  linux,
  (t) => {
    const { parent, write } = fixture(t);
    const mask = process.umask(0o077);
    t.after(() => process.umask(mask));
    t.mock.method(fs, "fchmodSync", () => {
      throw Object.assign(new Error("chmod denied"), { code: "EPERM" });
    });
    const path = write(parent, { text: "private" });
    assert.ok(path);
    assert.equal(fs.statSync(path).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(path, "utf8"), "private");
  },
);

for (const unsupported of ["mode", "owner"] as const) {
  test(
    `a filesystem reporting the wrong ${unsupported} never receives inventory bytes`,
    linux,
    (t) => {
      const { parent, write } = fixture(t);
      const fstat = fs.fstatSync;
      t.mock.method(
        fs,
        "fstatSync",
        (...args: Parameters<typeof fs.fstatSync>) => {
          const file = fstat(...args);
          if (unsupported === "mode" && typeof file.mode === "number")
            file.mode |= 0o044;
          if (unsupported === "owner" && typeof file.uid === "number")
            file.uid = process.geteuid!() + 1;
          return file;
        },
      );
      const chmod = t.mock.method(fs, "fchmodSync");
      const written = t.mock.method(fs, "writeFileSync");
      assert.equal(write(parent, { text: "private" }), undefined);
      assert.equal(chmod.mock.callCount(), 0);
      assert.equal(written.mock.callCount(), 0);
      assert.deepEqual(fs.readdirSync(parent), []);
    },
  );
}

for (const fault of [
  "write",
  "renamed",
  "truncate",
  "close",
  "close replacement",
]) {
  test("partial scratch cleanup for " + fault, linux, (t) => {
    const { parent, write } = fixture(t);
    const moved = join(parent, "moved");
    const actual = fs.writeFileSync,
      close = fs.closeSync;
    let scratch = "";
    let writer = -1,
      closed = 0,
      linkedAtClose = false;
    t.mock.method(fs, "writeFileSync", (fd: number, bytes: Buffer) => {
      writer = fd;
      scratch = join(parent, fs.readdirSync(parent)[0]);
      actual(fd, bytes.subarray(0, 3));
      if (fault.startsWith("close")) return;
      if (fault === "renamed") {
        fs.renameSync(scratch, moved);
        actual(scratch, "replacement");
      }
      throw new Error("disk full");
    });
    if (fault === "truncate")
      t.mock.method(fs, "ftruncateSync", () => {
        throw new Error("truncate denied");
      });
    t.mock.method(fs, "closeSync", (fd: number) => {
      close(fd);
      if (fd !== writer) return;
      closed++;
      linkedAtClose = fs.existsSync(scratch);
      if (fault === "close replacement") {
        fs.unlinkSync(scratch);
        actual(scratch, "replacement");
      }
      if (fault.startsWith("close")) throw new Error("quota exceeded");
    });
    assert.equal(write(), undefined);
    assert.equal(closed, 1);
    if (fault === "renamed") assert.equal(fs.statSync(moved).size, 0);
    if (fault === "renamed" || fault === "close replacement")
      assert.equal(fs.readFileSync(scratch, "utf8"), "replacement");
    else assert.deepEqual(fs.readdirSync(parent), []);
    if (fault === "write") assert.equal(linkedAtClose, false);
  });
}

function recovery(t: TestContext) {
  const { base, repo, scopes, output } = fixture(t);
  const scan = dirname(output);
  fs.mkdirSync(repo);
  fs.mkdirSync(scan);
  fs.writeFileSync(join(repo, "file.ts"), "source");
  fs.writeFileSync(scopes, '["file.ts"]');
  const sentinel = join(base, "sentinel");
  fs.writeFileSync(sentinel, "keep");
  const run = async () => {
    const result = await generateInventory("make-hosted-repo-scope-input", {
      repo,
      scopesFile: scopes,
      out: output,
      stateDir: repo,
    });
    assert.deepEqual(result, { output, count: 1 });
    assert.deepEqual(fs.readdirSync(scan), [basename(output)]);
    assert.equal(fs.readFileSync(output, "utf8"), '{"path":"file.ts"}\n');
    assert.equal(fs.readFileSync(sentinel, "utf8"), "keep");
  };
  return { run, output, sentinel };
}

test(
  "fallback replaces links and makes the fresh output readable on fixed-mode mounts",
  linux,
  async (t) => {
    const { run, output, sentinel } = recovery(t);
    const mask = process.umask(0o777);
    t.after(() => process.umask(mask));
    fs.symlinkSync(sentinel, output);
    await run();
    assert(fs.statSync(output).mode & 0o400);
    fs.unlinkSync(output);
    process.umask(0o022);
    fs.linkSync(sentinel, output);
    t.mock.method(fs, "fchmodSync", () => {
      throw new Error("unsupported");
    });
    await run();
    assert.equal(fs.statSync(output).mode & 0o777, 0o644);
    fs.unlinkSync(output);
    fs.mkdirSync(output);
    await assert.rejects(run(), { code: "EEXIST" });
    assert(fs.statSync(output).isDirectory());
  },
);

test(
  "fallback retries partial and delayed writes on a mount publishing a new inode at close",
  linux,
  async (t) => {
    const { run, output, sentinel } = recovery(t);
    const rename = fs.renameSync,
      open = fs.openSync,
      close = fs.closeSync,
      write = fs.writeFileSync;
    t.mock.method(fs, "renameSync", () => {
      throw new Error("unsupported");
    });
    let fault = "write";
    let writer = -1;
    t.mock.method(fs, "openSync", (...args: Parameters<typeof open>) => {
      if (String(args[0]) === output && writer >= 0)
        throw new Error("writer still open");
      const fd = open(...args);
      if (String(args[0]) === output && args[1] === "wx") writer = fd;
      return fd;
    });
    t.mock.method(fs, "writeFileSync", (fd: number, bytes: Buffer) => {
      if (fd === writer && fault === "write") {
        write(fd, bytes.subarray(0, 1));
        throw new Error("disk full");
      }
      write(fd, bytes);
    });
    t.mock.method(fs, "closeSync", (fd: number) => {
      close(fd);
      if (fd !== writer) return;
      writer = -1;
      if (fault === "close") throw new Error("quota exceeded");
      fs.copyFileSync(output, output + ".published");
      rename(output + ".published", output);
    });
    fs.linkSync(sentinel, output);
    await assert.rejects(run(), /disk full/);
    fault = "close";
    await assert.rejects(run(), /quota exceeded/);
    await assert.rejects(run(), /quota exceeded/);
    fault = "";
    await run();
  },
);
