import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import fs from "node:fs";
import childProcess from "node:child_process";
import { constants, tmpdir } from "node:os";
import { join, win32 } from "node:path";
import { saveEnvironment } from "./support/environment.ts";
import {
  createSourceSampler,
  PREVIEW_READ_BYTES,
  renderTextPreview,
  sampleFile,
} from "../src/helpers/source-preview.ts";
import {
  bundledMcpDefine,
  importSource,
  syncBuiltinMocks,
} from "./import-module.ts";

const define = bundledMcpDefine("helpers");
const { blobPreviews, runTool } = await importSource(
  "src/helpers/inventory-git.ts",
  {
    define,
  },
);

const posix = { skip: process.platform === "win32" };
const input = Buffer.from([0, 128, 255, 10]);
function directory(t: TestContext) {
  const dir = fs.mkdtempSync(join(tmpdir(), "inventory-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("Windows scopes and tool checks agree across drive and UNC namespaces", async () => {
  const options = { alias: { "node:path": "node:path/win32" } };
  const { inside } = await importSource(
    "src/helpers/inventory-paths.ts",
    options,
  );
  const { isWithin } = await importSource("src/trusted-executable.ts", options);
  for (const root of [String.raw`C:\repo`, String.raw`\\server\share\repo`]) {
    const extended = win32.toNamespacedPath(root);
    for (const [repo, alias] of [
      [root, extended],
      [extended, root],
    ]) {
      const child = win32.join(alias, "tools", "rg.exe");
      assert.equal(isWithin(repo, child), true);
      assert.equal(inside(repo, child), "tools/rg.exe");
      assert.equal(inside(repo, alias), ".");
      assert.throws(() => inside(repo, alias + "-other"), /inside repo/);
    }
  }
  assert.equal(isWithin("C:\\repo", "D:\\repo"), false);
  assert.equal(
    isWithin(String.raw`\\server\share`, String.raw`\\server\other`),
    false,
  );
});

test(
  "scoped Git inventories reject ambiguous case changes only inside the selection",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { generateInventory } = await importSource(
      "src/helpers/generate-inventory.ts",
      { define },
    );
    const root = directory(t);
    const repo = join(root, "repo");
    const scopesFile = join(root, "scopes.json");
    const out = join(root, "files.jsonl");
    const git = (...args: string[]) =>
      childProcess.execFileSync("git", args, { cwd: repo });
    fs.mkdirSync(join(repo, "src"), { recursive: true });
    fs.mkdirSync(join(repo, "Équipe"));
    fs.writeFileSync(join(repo, "Équipe/normal.ts"), "selected");
    fs.writeFileSync(join(repo, "src/Routes.ts"), "original");
    git("init", "-q");
    git("config", "core.ignorecase", "true");
    git("add", ".");
    fs.renameSync(join(repo, "src/Routes.ts"), join(repo, "src/routes.ts"));
    fs.writeFileSync(join(repo, "src/ROUTES.ts"), "other");

    async function inventory(
      scope: string,
      excludePaths: string[] = [],
      hosted = false,
    ) {
      fs.writeFileSync(scopesFile, JSON.stringify([scope]));
      await generateInventory(
        hosted ? "make-hosted-repo-scope-input" : "make-repo-scope-input",
        { repo, scopesFile, out, excludePaths },
      );
      return JSON.parse(fs.readFileSync(out, "utf8"));
    }

    const expected = { path: "Équipe/normal.ts" };
    assert.deepEqual(await inventory("Équipe"), expected);
    assert.deepEqual(await inventory("Équipe", [], true), expected);
    assert.deepEqual(await inventory(".", ["src"]), expected);
    assert.deepEqual(
      await inventory(".", ["src/ROUTES.ts", "src/routes.ts"]),
      expected,
    );
    assert.deepEqual(await inventory("src/routes.ts"), {
      path: "src/routes.ts",
    });
    git("update-index", "--add", "--cacheinfo", `160000,${"1".repeat(40)},Dep`);
    fs.mkdirSync(join(repo, "dep"));
    fs.mkdirSync(join(repo, "DEP"));
    fs.writeFileSync(join(repo, ".git/info/exclude"), "ignored\n");
    fs.writeFileSync(join(repo, "ignored"), "cache");
    assert.deepEqual(await inventory(".", ["src", "dep", "DEP"]), expected);
    await assert.rejects(inventory("src"), /Ambiguous Git working tree path/);
    await assert.rejects(
      inventory(".", ["src/ROUTES.ts"]),
      /Ambiguous Git working tree path/,
    );

    fs.renameSync(join(repo, "src"), join(repo, "Src"));
    fs.mkdirSync(join(repo, "SRC"));
    assert.deepEqual(await inventory("Équipe"), expected);
    await assert.rejects(inventory("Src"), /Ambiguous Git working tree path/);
  },
);

test(
  "a Unicode scope skips unreadable unrelated index paths",
  posix,
  async (t) => {
    const { scopedGitListing } = await importSource(
      "src/helpers/inventory-git.ts",
      { define },
    );
    const root = directory(t);
    const scope = "Équipe/src";
    const target = join(root, scope);
    fs.mkdirSync(target, { recursive: true });
    const other = join(root, "private");
    fs.mkdirSync(join(other, "lib"), { recursive: true });
    const { selected } = scopedGitListing(
      root,
      target,
      scope,
      Buffer.from("false"),
    );
    fs.chmodSync(other, 0);
    try {
      assert.equal(selected("private/lib/file.ts"), undefined);
      assert.deepEqual(selected(scope + "/file.ts"), ["file.ts"]);
    } finally {
      fs.chmodSync(other, 0o700);
    }
  },
);

test("root and scoped inventories preserve a Unicode gitlink renamed to ASCII", async (t) => {
  const { directoryPaths } = await importSource(
    "src/helpers/inventory-git.ts",
    { define },
  );
  const root = directory(t);
  const git = (...args: string[]) =>
    childProcess.execFileSync("git", args, { cwd: root });
  git("init", "-q");
  git("config", "core.ignorecase", "true");
  git(
    "update-index",
    "--add",
    "--cacheinfo",
    `160000,${"1".repeat(40)},Équipe/sd\u212a`,
  );
  const target = join(root, "Équipe", "sdk");
  fs.mkdirSync(target, { recursive: true });
  const file = join(target, "file.ts");
  fs.writeFileSync(file, "source");
  fs.writeFileSync(join(root, ".git/info/exclude"), "sdk/\n");
  assert.ok((await directoryPaths(root)).includes(file));
  assert.ok((await directoryPaths(target)).includes(file));
});

test("deep gitlink scopes fit the Windows command line", async (t) => {
  const { gitlinkQuery } = await importSource("src/helpers/inventory-git.ts", {
    define,
  });
  const root = directory(t);
  const git = (...args: string[]) =>
    childProcess.execFileSync("git", args, { cwd: root });
  const name = "d/".repeat(200) + "dep";
  git("init", "-q");
  git("config", "core.longpaths", "true");
  git(
    "update-index",
    "--add",
    "--cacheinfo",
    `160000,${"1".repeat(40)},${name}`,
  );
  const query = gitlinkQuery(root, name + "/src", () => Buffer.from("true"));
  assert.ok(query.args.join(" ").length < 32_767);
  assert.ok(
    git(...query.args)
      .toString()
      .includes("\t" + name + "\0"),
  );
});

test("scoped inventories include admitted gitlink descendants", async (t) => {
  const { generateInventory } = await importSource(
    "src/helpers/generate-inventory.ts",
    { define },
  );
  const root = directory(t);
  const repo = join(root, "repo");
  const scopesFile = join(root, "scopes.json");
  const out = join(root, "files.jsonl");
  const git = (...args: string[]) =>
    childProcess.execFileSync("git", args, { cwd: repo });
  fs.mkdirSync(join(repo, "nested/src"), { recursive: true });
  git("init", "-q");
  git("config", "core.ignorecase", "true");
  git(
    "update-index",
    "--add",
    "--cacheinfo",
    `160000,${"1".repeat(40)},nested`,
  );
  const path = "nested/src/file.ts";
  fs.writeFileSync(join(repo, path), "source");
  fs.mkdirSync(join(repo, "nested/src/.git"));
  fs.writeFileSync(join(repo, ".git/info/exclude"), "nested/\n");
  for (const scope of ["nested/src", "nested"]) {
    fs.writeFileSync(scopesFile, JSON.stringify([scope]));
    await generateInventory("make-repo-scope-input", { repo, scopesFile, out });
    assert.equal(fs.readFileSync(out, "utf8").trim(), JSON.stringify({ path }));
  }
  git("init", "-q", "nested/src");
  fs.writeFileSync(join(repo, "nested/src/.git/info/exclude"), "ignored\n");
  fs.writeFileSync(join(repo, "nested/src/ignored"), "cache");
  // A directory replacing an ordinary indexed file is still filtered.
  fs.writeFileSync(join(repo, "item"), "");
  git("add", "item");
  fs.unlinkSync(join(repo, "item"));
  fs.mkdirSync(join(repo, "item"));
  fs.writeFileSync(join(repo, "item/ignored"), "cache");
  fs.writeFileSync(join(repo, ".git/info/exclude"), "item/ignored\n");
  const omitted = join(repo, "nested/omitted");
  fs.mkdirSync(omitted);
  fs.writeFileSync(join(omitted, "file"), "");
  for (const scope of ["nested", "."]) {
    fs.writeFileSync(scopesFile, JSON.stringify([scope]));
    fs.chmodSync(omitted, 0o400);
    try {
      await generateInventory("make-repo-scope-input", {
        repo,
        scopesFile,
        out,
        excludePaths: ["nested/omitted"],
      });
    } finally {
      fs.chmodSync(omitted, 0o700);
    }
    assert.equal(fs.readFileSync(out, "utf8").trim(), JSON.stringify({ path }));
  }
  const { checkoutSnapshot } = await importSource(
    "src/workbench/registration-target.ts",
  );
  const { inspectTarget } = await importSource(
    "src/workbench/setup-inspection.ts",
  );
  git("config", "core.ignorecase", "false");
  const snapshot = checkoutSnapshot(inspectTarget(join(repo, "nested")));
  assert.ok(await snapshot.digest());
  fs.unlinkSync(join(repo, "nested/src/.git/HEAD"));
  await assert.rejects(snapshot.digest(), /nested Git working tree/iu);
  fs.writeFileSync(scopesFile, JSON.stringify(["nested/src"]));
  await assert.rejects(
    generateInventory("make-repo-scope-input", { repo, scopesFile, out }),
    /nested Git working tree/iu,
  );
});

test("inventory keeps a competing writer's temporary file", async (t) => {
  const { generateInventory } = await importSource(
    "src/helpers/generate-inventory.ts",
    { define },
  );
  const repo = directory(t);
  const options = { repo, scope: ".git", out: join(repo, "inventory") };
  fs.mkdirSync(join(repo, options.scope));
  fs.writeFileSync(options.out, "old");
  const open = fs.openSync;
  let occupied: fs.PathLike | undefined;
  t.mock.method(fs, "openSync", (...args: Parameters<typeof open>) => {
    if (args[1] === "wx") {
      occupied = args[0];
      fs.writeFileSync(occupied, "other writer");
    }
    return open(...args);
  });
  syncBuiltinMocks(t);
  await assert.rejects(generateInventory("generate-in-scope-files", options), {
    code: "EEXIST",
  });
  assert.equal(fs.readFileSync(options.out, "utf8"), "old");
  assert.ok(occupied);
  assert.equal(fs.readFileSync(occupied, "utf8"), "other writer");
});

test(
  "both named and numeric exec-format errors dispatch text through the shell",
  posix,
  async (t) => {
    const root = directory(t);
    const tool = join(root, "plain tool");
    fs.writeFileSync(
      tool,
      'printf "%s" "$1"\n/bin/cat <&3\nif [ "$2" = signal ]; then kill -TERM $$; fi\nexit "$2"\n',
      { mode: 0o700 },
    );
    const original = childProcess.spawn;
    let failure: Error;
    t.mock.method(
      childProcess,
      "spawn",
      (...args: Parameters<typeof original>) => {
        if (args[0] === tool) throw failure;
        return original(...args);
      },
    );
    syncBuiltinMocks(t);
    const argument = "spaces 'quoted' $literal\n";
    for (const [code, errno, status] of [
      ["ENOEXEC", undefined, "127"],
      ["Unknown error", -constants.errno.ENOEXEC, "signal"],
    ] as const) {
      failure = Object.assign(new Error(code), { code, errno });
      const result = await runTool(tool, [argument, status], root, input, 3);
      assert.equal(result.status, status === "127" ? 127 : null);
      assert.equal(result.signal, status === "signal" ? "SIGTERM" : null);
      assert.deepEqual(
        result.stdout,
        Buffer.concat([Buffer.from(argument), input]),
      );
    }
    failure = Object.assign(new Error("other"), { code: "EACCES" });
    await assert.rejects(runTool(tool, []), (error) => error === failure);
  },
);

for (const argument of ["ordinary", "raw-\udcff"]) {
  test(
    "keeps input and startup status separate for " + argument,
    posix,
    async (t) => {
      const root = directory(t);
      for (const fd of [0, 3]) {
        const statusFd = fd === 3 ? 4 : 3;
        const program = `
if ( : >&${statusFd} ) 2>/dev/null; then exit 3; fi
/bin/cat <&${fd}
if [ ${fd} -eq 3 ]; then /bin/cat >&2; fi
exit 126
`;
        const result = await runTool(
          "/bin/sh",
          ["-c", program, argument],
          root,
          input,
          fd,
        );
        assert.equal(result.status, 126);
        assert.deepEqual(result.stdout, input);
        assert.equal(result.stderr, "");
      }
      const denied = join(root, "non-executable");
      fs.writeFileSync(denied, "plain", { mode: 0o600 });
      const missing = join(root, "missing-interpreter");
      fs.writeFileSync(missing, "#!/missing-codex-test-interpreter\n", {
        mode: 0o700,
      });
      await assert.rejects(runTool(missing, [argument], root, input, 3), {
        code: "ENOENT",
      });
      await assert.rejects(runTool(denied, [argument], root, input), {
        code: "EACCES",
      });
    },
  );
}
test(
  "POSIX tools retain loader settings across the raw argument shell bridge",
  { skip: process.platform === "win32" },
  async () => {
    const names = ["LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"];
    const restore = saveEnvironment(names);
    try {
      for (const name of names) process.env[name] = "/fixture/libraries";
      const argument = "raw-\udcff";
      {
        const result = await runTool(process.execPath, [
          "-e",
          `process.stdout.write(JSON.stringify(${JSON.stringify(names)}.map(name => process.env[name])));`,
          argument,
        ]);
        assert.equal(result.status, 0, result.stderr);
        assert.equal(result.stderr, "");
        assert.deepEqual(JSON.parse(result.stdout.toString()), [
          "/fixture/libraries",
          "/fixture/libraries",
        ]);
        for (const name of names)
          assert.equal(process.env[name], "/fixture/libraries");
      }
    } finally {
      restore();
    }
  },
);

for (const platform of ["linux", "win32"]) {
  test(`Git paths retain platform byte encoding on ${platform}`, async () => {
    const { decodeGitPath, encodeGitPath } = await importSource(
      "src/helpers/inventory-git.ts",
      {
        define: {
          "process.platform": JSON.stringify(platform),
          ...define,
        },
      },
    );
    const bytes =
      platform === "win32"
        ? Buffer.from("résumé/😀\0ordinary\0")
        : Buffer.concat([
            Buffer.from("résumé/😀/high-"),
            Buffer.from([0xed, 0xa0, 0x80]),
            Buffer.from("/low-"),
            Buffer.from([0xed, 0xbf, 0xbf]),
            Buffer.from("\0ordinary\0"),
          ]);
    const text =
      platform === "win32"
        ? "résumé/😀\0ordinary\0"
        : "résumé/😀/high-\udced\udca0\udc80/low-\udced\udcbf\udcbf\0ordinary\0";
    assert.equal(decodeGitPath(bytes), text);
    assert.deepEqual(encodeGitPath(text), bytes);
  });
}

test("single-line previews keep indentation and respect UTF-8 byte limits after trimming blank lines", () => {
  const line = "  single source line 😀";
  const padding = " ".repeat(PREVIEW_READ_BYTES - 64);
  for (const text of [line, padding + "\r\n" + line, line + "\n" + padding]) {
    const data = Buffer.from(text);
    const size = Buffer.byteLength(line);
    assert.equal(renderTextPreview(data, size), line);
    assert.equal(renderTextPreview(data, size - 1), line.slice(0, -2));
  }
});

test("distinct inode numbers above the double precision limit remain distinct", async (t) => {
  const original = fs.statSync;
  t.mock.method(fs, "statSync", (...args: Parameters<typeof original>) => {
    const [path, options] = args;
    if (!["left", "right"].includes(String(path))) return original(...args);
    const ino = String(path) === "left" ? 9007199254740992n : 9007199254740993n;
    return options?.bigint ? { dev: 1n, ino } : { dev: 1, ino: Number(ino) };
  });
  syncBuiltinMocks(t);
  const { sameFile } = await importSource("src/helpers/inventory-paths.ts", {
    define: { ...define, "process.platform": '"linux"' },
  });
  assert.equal(sameFile("left", "right"), false);
  assert.equal(sameFile("left", "left"), true);
});

test("source sampling keeps split UTF-16 units when input buffers are reused", () => {
  const sampler = createSourceSampler();
  const chunk = Buffer.from([0xff, 0xfe, 0x61]);
  sampler.consume(chunk);
  chunk.fill(0);
  sampler.consume(chunk.subarray(0, 1));
  assert.deepEqual(sampler.finish(), [
    Buffer.from([0xff, 0xfe, 0x61, 0]),
    false,
  ]);
});

test("UTF-16 binary checks ignore zeros across code unit boundaries", () => {
  // An odd first read keeps a split unit across subsequent even reads.
  const sampler = createSourceSampler();
  const prefix = Buffer.alloc(PREVIEW_READ_BYTES + 1, 1);
  prefix.set([0xff, 0xfe]);
  assert.ok(sampler.consume(prefix));
  for (const chunk of [[0, 1], [1, 0], []])
    assert.ok(sampler.consume(Buffer.from(chunk)));
  assert.equal(sampler.consume(Buffer.from([0])), false);

  // Both byte orders have adjacent zero bytes between characters.
  const text = Buffer.from("\ufeffaĀa", "utf16le");
  for (const bytes of [text, Buffer.from(text).swap16()]) {
    for (const zeros of [0, 1, 2]) {
      const input = Buffer.concat([bytes, Buffer.alloc(zeros)]);
      const binary = zeros === 2;
      for (let split = 0; split < input.length; split++) {
        const sampler = createSourceSampler();
        sampler.consume(input.subarray(0, split));
        sampler.consume(input.subarray(split));
        assert.deepEqual(sampler.finish(), [
          binary ? Buffer.alloc(0) : input,
          binary,
        ]);
      }
    }
  }
});

const utf16 = Buffer.from("\ufeff" + "Ā source\n".repeat(8000), "utf16le");
const shortRead = (call: number) => [1, 3, 5, 4096][call % 4];

test(
  "short reads preserve split BOMs and detect binary data beyond the preview",
  posix,
  (t) => {
    const file = join(directory(t), "source");
    const original = fs.readSync;
    let calls = 0;
    t.mock.method(
      fs,
      "readSync",
      (
        fd: number,
        buf: Buffer,
        start: number,
        length: number,
        position: number,
      ) => {
        return original(
          fd,
          buf,
          start,
          Math.min(length, shortRead(calls++)),
          position,
        );
      },
    );
    syncBuiltinMocks(t);
    for (const data of [
      Buffer.from([0xff]),
      Buffer.from([0xfe, 0xff, 0]),
      Buffer.from("source".repeat(12000)),
      utf16,
      Buffer.from(utf16).swap16(),
    ]) {
      fs.writeFileSync(file, data);
      calls = 0;
      assert.deepEqual(sampleFile(file), [
        data.subarray(0, PREVIEW_READ_BYTES),
        false,
      ]);
      calls = 0;
      assert.deepEqual(sampleFile(file, { preview: false }), [
        data.subarray(0, 2),
        false,
      ]);
      fs.appendFileSync(file, Buffer.from([0, 0]));
      calls = 0;
      assert.equal(sampleFile(file)[1], true);
      calls = 0;
      assert.equal(sampleFile(file, { preview: false })[1], true);
    }
  },
);

test("binary-only sampling retains just the BOM prefix and checks late NULs", () => {
  for (const binary of [false, true]) {
    const sampler = createSourceSampler({ preview: false });
    sampler.consume(utf16.subarray(0, 1));
    sampler.consume(utf16.subarray(1));
    sampler.consume(Buffer.from([0]));
    sampler.consume(Buffer.from([binary ? 0 : 1]));
    const [sample, detected] = sampler.finish();
    assert.equal(detected, binary);
    assert.equal(sample.length, binary ? 0 : 2);
  }
});

test("Git returns only requested preview text and checks the whole blob for binary data", async (t) => {
  const cwd = directory(t);
  childProcess.execFileSync("git", ["init", "-q"], { cwd });
  const blob = (contents: string) =>
    childProcess
      .execFileSync("git", ["hash-object", "-w", "--stdin"], {
        cwd,
        input: contents,
        encoding: "utf8",
      })
      .trim();
  const text = blob("résumé\n");
  const binary = blob("x".repeat(70_000) + "\0");
  assert.deepEqual(
    await blobPreviews(cwd, [
      { name: text, previewBytes: 0 },
      { name: "missing\nfile blob", previewBytes: 10 },
      { name: binary, previewBytes: 4 },
      { name: text, previewBytes: 3 },
    ]),
    [
      { binary: false, preview: "" },
      undefined,
      { binary: true, preview: "" },
      { binary: false, preview: "ré" },
    ],
  );
});

test("multiline previews keep whole code points and literal ellipses within the shared budget", () => {
  const data = Buffer.from(" \r\nαβ\rx\n...\n😀😃\n  ");
  assert.equal(renderTextPreview(data, 11), "α\nx\n...\n");
  assert.equal(renderTextPreview(data, 14), "α\nx\n...\n");
  assert.equal(renderTextPreview(data, 15), "αβ\nx\n...\n😀");
  const literals = Buffer.from("...\n...\nx");
  assert.equal(renderTextPreview(literals, 8), "...\n...\n");
  assert.equal(renderTextPreview(literals, 7), "...\n...");
});
