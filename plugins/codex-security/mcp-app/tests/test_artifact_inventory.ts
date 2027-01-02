import { fixtureGit } from "./support/git-fixture.mjs";
import { replaceEnvironment } from "./support/environment.ts";
import { readJsonLines } from "./support/json.ts";
import { after, test } from "node:test";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import assert from "node:assert/strict";
import { execFile as nodeExecFile } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { bundledMcpDefine, importSource } from "./import-module.ts";

const execFile = promisify(nodeExecFile);
const temporaryDirectories = createTemporaryDirectories(true);

const {
  prepareCodexSecurityReviewItems: prepare,
  listCodexSecurityReviewItems: list,
} = await importSource("src/artifact-inventory.ts", {
  define: bundledMcpDefine("helpers"),
});

// EUC-JP Perl source ("日本語コメント", "テスト", "こんにちは"), encoded as
// bytes because Node has no EUC-JP encoder. Non-UTF-8 text must stay eligible.
const EUC_JP_PERL_BASE = Buffer.from(
  "2320c6fccbdcb8eca5b3a5e1a5f3a5c80a6d7920246e616d65203d2022a5c6a5b9a5c8223b0a7072696e7420226261736520246e616d655c6e223b0a",
  "hex",
);
const EUC_JP_PERL_HEAD = Buffer.from(
  "2320c6fccbdcb8eca5b3a5e1a5f3a5c80a6d7920246e616d65203d2022a5c6a5b9a5c8223b0a7072696e742022436f6e74656e742d547970653a20746578742f706c61696e5c6e5c6e223b0a7072696e742022a4b3a4f3a4cba4c1a4cf20246e616d655c6e223b0a",
  "hex",
);

after(() => temporaryDirectories.cleanup());

test("inventory keeps literal source names and writes their original bytes in order", async () => {
  const { root, repoRoot, scan, scanInventory, writeRepositoryFile } =
    await createFixture();
  // An empty .git placeholder above a checkout is not a repository.
  await mkdir(path.join(root, ".git"));
  const paths = [
    "./-source.py",
    "./.hidden/handler.ts",
    "./src/name-\uFFFD.ts",
    "./src/\uFEFF来源.ts",
    "./src/🙂.ts",
  ];
  for (const name of [...paths].reverse())
    await writeRepositoryFile(name, "source\n");
  const bytes = paths.map((name) => Buffer.from(name + "\n"));
  if (!["darwin", "win32"].includes(process.platform)) {
    const raw = Buffer.from("./src/name-\xff.ts", "latin1");
    await writeFile(
      Buffer.concat([Buffer.from(repoRoot + "/"), raw]),
      "raw name\n",
    );
    paths.splice(3, 0, "./src/name-\udcff.ts");
    bytes.splice(3, 0, Buffer.concat([raw, Buffer.from("\n")]));
  }
  await checkInventory(scan, paths);
  assert.deepEqual(await readFile(scanInventory), Buffer.concat(bytes));
  await checkInventory({ ...scan, scope: "-source.py" }, ["-source.py"]);
});
test(
  "diff inventories carry present and deleted raw-byte paths into the candidate ledger",
  { skip: process.platform !== "linux" },
  async () => {
    const { normalizeCandidatesCommand } = await importSource(
      "src/helpers/normalize-candidates.ts",
    );
    const { recordCodexSecurityDiscoveryCandidates } = await importSource(
      "src/artifact-discovery.ts",
      {
        define: bundledMcpDefine("server"),
      },
    );
    const f = await createFixture(true);
    const { root, repoRoot: repo, scanInventory: scope } = f;
    const raw = (name: string) =>
      Buffer.concat([Buffer.from(repo + "/"), Buffer.from(name, "latin1")]);
    const present = raw("caf\xe9.py");
    const deleted = raw("old-\xff.py");
    await writeFile(present, "first\n");
    await writeFile(deleted, "old file\n");
    const baseRevision = f.commit();
    await unlink(deleted);
    await writeFile(present, "changed\n");
    const headRevision = f.commit();
    const context = {
      ...diff(f.scan, "range", baseRevision, headRevision),
    };
    await prepare(context);
    assert.deepEqual(
      await readFile(scope),
      Buffer.from("caf\xe9.py\nold-\xff.py\n", "latin1"),
    );
    const paths = ["caf\udce9.py", "old-\udcff.py"];
    const candidates = paths.map((path) => ({
      cwe_ids: ["CWE-20"],
      locations: [{ path, start_line: 1, role: "source" }],
      summary: "Synthetic candidate",
      evidence: "Synthetic evidence",
    }));
    await recordCodexSecurityDiscoveryCandidates({ candidates }, context);
    const ledger = await readJsonLines(
      path.join(path.dirname(scope), "candidate_ledger.jsonl"),
    );
    assert.deepEqual(ledger.map((row) => row.locations[0].path).sort(), paths);

    const input = path.join(root, "candidates.jsonl");
    const output = path.join(root, "combined.jsonl");
    await writeFile(input, JSON.stringify(candidates[0]));
    const args = [
      "--input",
      input,
      "--out",
      output,
      "--repo-root",
      repo,
      "--in-scope-files",
      scope,
    ];
    assert.equal(normalizeCandidatesCommand(args), 2);
    args.push("--allow-missing-in-scope");
    assert.equal(normalizeCandidatesCommand(args), 0);
    const retained = await readFile(output, "utf8");
    assert.equal(JSON.parse(retained).locations[0].path, paths[0]);

    // Candidate JSON is UTF-8 even when path bytes are not.
    await writeFile(input, Buffer.from([0xff]));
    assert.equal(normalizeCandidatesCommand(args), 2);
    assert.equal(await readFile(output, "utf8"), retained);
  },
);

test("literal inventory includes ignored tracked files and preserves them on an index error", async (t) => {
  const { scan, scanInventory, git, writeRepositoryFile } =
    await createFixture(true);
  await writeRepositoryFile(".gitignore", "*.ts\n");
  for (const name of ["a.ts", "b.ts", "ignored.ts"])
    await writeRepositoryFile("-generated/" + name, "source\n");
  const paths = ["-generated/a.ts", "-generated/b.ts"];
  git("add", "--force", "--", ...paths);
  t.after(replaceEnvironment({ GIT_GLOB_PATHSPECS: "1" }));
  t.after(replaceEnvironment({ GIT_ICASE_PATHSPECS: "1" }));
  const scoped = { ...scan, scope: "-generated" };
  assert.deepEqual(await prepare(scoped), { reviewItemsTotal: paths.length });
  const first = await list(scoped, { limit: 1 });
  assert.deepEqual(first.items, [{ path: paths[0] }]);
  assert.ok(first.nextCursor);
  assert.deepEqual(await list(scoped, { limit: 1, cursor: first.nextCursor }), {
    items: [{ path: paths[1] }],
  });
  await assert.rejects(list(scoped, { cursor: "3" }), /cursor/i);
  const previous = await readFile(scanInventory);
  await writeRepositoryFile(".git/index", "invalid");
  await assert.rejects(prepare(scan), /git ls-files.*fatal:.*index/isu);
  assert.deepEqual(await readFile(scanInventory), previous);
  t.after(replaceEnvironment({ CODEX_SECURITY_GIT: "" }));
  await checkInventory(scan, ["./.gitignore"]);
});
test("inventory skips Git directories and pointers at every depth", async () => {
  const fixture = await createFixture(true);
  for (const [name, source] of [
    ["vendor/lib/.git/HEAD", "ref: refs/heads/main\n"],
    ["vendor/lib/.git/hooks/example.py", "export {};\n"],
    ["vendor/lib/handler.py", "export {};\n"],
    ["vendor/worktree/.git", "gitdir: ../../.git/worktrees/example\n"],
    ["vendor/worktree/handler.py", "export {};\n"],
    [".gitignore", "*.skip\n"],
    [".github/workflows/check.yml", "name: example\n"],
    ["src/widget.git", "example\n"],
  ] as const) {
    await fixture.writeRepositoryFile(name, source);
  }

  await checkInventory(fixture.scan, [
    "./.github/workflows/check.yml",
    "./.gitignore",
    "./src/widget.git",
    "./vendor/lib/handler.py",
    "./vendor/worktree/handler.py",
  ]);

  const metadataScope = { ...fixture.scan, scope: "vendor/lib/.git/hooks" };
  await checkInventory(metadataScope, []);
});

test("a revision diff includes changed text in alternate encodings and applies configured exclusions", async (t) => {
  const fixture = await createFixture(true);
  await fixture.writeRepositoryFile("src/legacy.cgi", EUC_JP_PERL_BASE);
  await fixture.writeRepositoryFile("src/deleted.pm", "use strict;\n");
  await fixture.writeRepositoryFile("src/unrelated.ts", "unchanged\n");
  const baseRevision = fixture.commit();

  await fixture.writeRepositoryFile("src/legacy.cgi", EUC_JP_PERL_HEAD);
  await fixture.writeRepositoryFile("src/binary.pm", Buffer.from([0x00, 0xff]));
  await fixture.writeRepositoryFile("src/entrypoint", "#!/usr/bin/env perl\n");
  await fixture.writeRepositoryFile("tests/example.t", "use Test::More;\n");
  await unlink(path.join(fixture.repoRoot, "src/deleted.pm"));
  const headRevision = fixture.commit();
  const context = diff(fixture.scan, "range", baseRevision, headRevision);
  await checkInventory(context, [
    "src/deleted.pm",
    "src/entrypoint",
    "src/legacy.cgi",
    "tests/example.t",
  ]);
  t.after(
    replaceEnvironment({
      CODEX_SECURITY_EXCLUDE_PATHS: JSON.stringify(["tests", "src/deleted.pm"]),
    }),
  );
  await checkInventory(context, ["src/entrypoint", "src/legacy.cgi"]);
});

test("renaming a control into an excluded directory still inventories the removal", async (t) => {
  const fixture = await createFixture(true);
  await fixture.writeRepositoryFile("strict.conf", "strict\n");
  const base = fixture.commit();
  await fixture.writeRepositoryFile("archive/strict.conf", "strict\n");
  await unlink(path.join(fixture.repoRoot, "strict.conf"));
  const head = fixture.commit();
  t.after(replaceEnvironment({ CODEX_SECURITY_EXCLUDE_PATHS: '["archive"]' }));
  await checkInventory(diff(fixture.scan, "range", base, head), [
    "strict.conf",
  ]);
});

test("working inventories include staged, unstaged and untracked changes", async () => {
  const fixture = await createFixture(true);
  await fixture.writeRepositoryFile("src/changed.ts", "old\n");
  const revision = fixture.commit();
  await fixture.writeRepositoryFile("src/changed.ts", "edited\n");
  await fixture.writeRepositoryFile("src/staged.ts", "staged\n");
  fixture.git("add", "src/staged.ts");
  await fixture.writeRepositoryFile("src/untracked.ts", "untracked\n");
  const context = diff(fixture.scan, "working_tree", revision);
  await checkInventory(context, [
    "src/changed.ts",
    "src/staged.ts",
    "src/untracked.ts",
  ]);
});

test("working-tree inventory expands untracked repositories using their own ignore rules", async () => {
  const { git, scan, commit, writeRepositoryFile } = await createFixture(true);
  await writeRepositoryFile("base.py", "export {};\n");
  const revision = commit();
  await writeRepositoryFile("nested/committed.py", "old\n");
  git("-C", "nested", "init", "-q");
  git("-C", "nested", "add", "committed.py");
  git("-C", "nested", "commit", "-qm", "Nested revision");
  await writeRepositoryFile("nested/.git/info/exclude", "*.py\n");
  await writeRepositoryFile("nested/ignored.py", "ignored\n");
  await writeRepositoryFile("nested/new.ts", "new\n");
  await writeRepositoryFile("nested/binary", Buffer.from([0]));
  await checkInventory(diff(scan, "working_tree", revision), [
    "nested/committed.py",
    "nested/new.ts",
  ]);
});

const driver = `
  import assert from "node:assert/strict";
  const [modulePath, context, settingsJson] = process.argv.slice(1);
  const { bundledMcpDefine, importSource } = await import(modulePath);
  const { prepareCodexSecurityReviewItems } = await importSource("src/artifact-inventory.ts", {
    define: bundledMcpDefine("helpers"),
  });
  const settings = JSON.parse(settingsJson);
  Object.assign(process.env, settings);
  const result = await prepareCodexSecurityReviewItems(JSON.parse(context));
  for (const [name, value] of Object.entries(settings)) {
    assert.equal(process.env[name], value, name);
  }
  console.log(JSON.stringify(result));
`;

for (const raw of [false, true]) {
  test(
    raw
      ? "raw POSIX arguments and settings reach the inventory helper and Git"
      : "the inventory helper inherits caller settings and loads a relative preload",
    { skip: raw && process.platform === "win32" },
    async () => {
      const {
        root,
        repoRoot,
        scan,
        commit,
        writeRepositoryFile,
        scanInventory,
      } = await createFixture(true);
      const revision = commit();
      await writeRepositoryFile("visible.py", "visible\n");
      await writeRepositoryFile("hidden.py", "hidden\n");
      // macOS permits undecodable environment bytes but requires UTF-8 filenames.
      const mac = process.platform === "darwin";
      const suffix = raw ? (mac ? "雪" : "\udcff") : "";
      const file = (name: string) => path.join(root, name) + suffix;
      const disk = (name: string) =>
        Buffer.concat([
          Buffer.from(path.join(root, name)),
          raw && !mac ? Buffer.from([0xff]) : Buffer.from(suffix),
        ]);
      const home = file("selected home");
      const repo = file("selected repository");
      await rename(repoRoot, disk("selected repository"));
      await mkdir(disk("selected home"));
      const ignore = Buffer.concat([
        disk("selected home"),
        Buffer.from("/global-ignore"),
      ]);
      await writeFile(ignore, "hidden.py\n");
      const excludes =
        raw && mac
          ? JSON.stringify(path.join(home, "global-ignore"))
          : "~/global-ignore";
      await writeFile(
        disk("global config"),
        "[core]\nexcludesFile = " + excludes + "\n",
      );
      const gitEnv = {
        HOME: raw && mac ? home + "\udcff" : home,
        GIT_CONFIG_GLOBAL: file("global config"),
      };
      const marker = path.join(root, "inventory.json");
      const preload = path.join(root, "preload.cjs");
      const settings = {
        ...(!raw ? gitEnv : {}),
        PATH:
          path.join(root, "selected tools") +
          path.delimiter +
          (process.env.PATH ?? ""),
        NODE_OPTIONS:
          "--require " +
          JSON.stringify(
            path.relative(process.cwd(), preload).split(path.sep).join("/"),
          ),
        CODEX_MCP_NODE_PATH: path.join(root, "unused-node"),
        LD_LIBRARY_PATH: path.join(root, "selected libraries"),
        DYLD_LIBRARY_PATH: path.join(root, "selected dylibs"),
      };
      await writeFile(
        preload,
        `
        const fs = require("node:fs");
        const env = {};
        for (const name of ${JSON.stringify(Object.keys(settings))}) env[name] = process.env[name];
        const child = {
          node: process.execPath,
          script: process.argv[1],
          cwd: process.cwd(),
          env,
          stdin: process.platform === "win32" ? 0 : fs.readFileSync(0).length,
        };
        fs.writeFileSync(${JSON.stringify(marker)}, JSON.stringify(child));
      `,
      );
      const args = [
        "--experimental-strip-types",
        "--input-type=module",
        "-e",
        driver,
        new URL("./import-module.ts", import.meta.url).href,
        JSON.stringify({
          ...diff(scan, "working_tree", revision),
          repoRoot: repo,
        }),
        JSON.stringify(settings),
      ];
      let result;
      if (raw) {
        // TMPDIR can be inside the protected checkout. The executable must be external.
        const tools = await mkdtemp("/tmp/inventory-tools-");
        temporaryDirectories.track(tools);
        const selectedPath =
          path.join(tools, "selected git") + (mac ? suffix : "");
        const selectedGit = mac
          ? selectedPath
          : Buffer.concat([Buffer.from(selectedPath), Buffer.from([0xff])]);
        const used = path.join(root, "git-invoked");
        await writeFile(
          selectedGit,
          '#!/bin/sh\n: > "$GIT_PROBE"\nexec git "$@"\n',
          { mode: 0o700 },
        );
        // Use a fixed executable fixture to export bytes Node cannot encode.
        const launcher = path.join(tools, "raw-settings");
        await writeFile(
          launcher,
          String.raw`#!/bin/sh
byte=$(printf '\377')
export HOME="$HOME$byte"
if [ "$1" = posix ]; then
  export GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL$byte" CODEX_SECURITY_GIT="$CODEX_SECURITY_GIT$byte"
fi
shift
exec "$@"
`,
          { mode: 0o700 },
        );
        result = await execFile(
          launcher,
          [mac ? "mac" : "posix", process.execPath, ...args],
          {
            env: {
              ...process.env,
              HOME: home.replace(/\udcff$/u, ""),
              GIT_CONFIG_GLOBAL: file("global config").replace(/\udcff$/u, ""),
              CODEX_SECURITY_GIT: selectedPath,
              GIT_PROBE: used,
            },
          },
        );
        assert.equal(await readFile(used, "utf8"), "");
      } else result = await execFile(process.execPath, args);
      assert.deepEqual(JSON.parse(result.stdout), { reviewItemsTotal: 1 });
      assert.equal(await readFile(scanInventory, "utf8"), "visible.py\n");
      assert.deepEqual(JSON.parse(await readFile(marker, "utf8")), {
        node: process.execPath,
        script: path.join(scan.pluginRoot, "mcp", "helpers.mjs"),
        cwd: process.cwd(),
        env: settings,
        stdin: 0,
      });
    },
  );
}

test(
  "invalid filenames leave the last valid inventory available until a successful refresh",
  { skip: process.platform === "win32" },
  async () => {
    const fixture = await createFixture(true);
    const { scanInventory, repoRoot, writeRepositoryFile } = fixture;
    const scan = diff(fixture.scan, "working_tree", fixture.commit());
    await writeRepositoryFile("a.ts", "");
    await checkInventory(scan, ["a.ts"]);
    const previous = await readFile(scanInventory);
    for (const name of ["bad\\name.ts", "bad\tname.ts"]) {
      await writeRepositoryFile(name, "");
      await assert.rejects(prepare(scan), /inventory row 2 has an unsafe/);
      assert.deepEqual(await list(scan), { items: [{ path: "a.ts" }] });
      assert.deepEqual(await readFile(scanInventory), previous);
      assert.deepEqual(await readdir(path.dirname(scanInventory)), [
        "in_scope_files.txt",
      ]);
      await unlink(path.join(repoRoot, name));
    }
    await writeRepositoryFile("b.ts", "");
    await checkInventory(scan, ["a.ts", "b.ts"]);
    assert.deepEqual(await readdir(path.dirname(scanInventory)), [
      "in_scope_files.txt",
    ]);
  },
);

test("a missing helper output cannot replace an inventory but a completed empty one can", async () => {
  const { root, scan, scanInventory } = await createFixture();
  const pluginRoot = path.join(root, "no-op plugin");
  await writeInventory(path.join(pluginRoot, "mcp/helpers.mjs"), "");
  await writeInventory(scanInventory, "previous.py\n");
  await assert.rejects(
    prepare({ ...scan, pluginRoot }),
    /review_items.*unavailable/,
  );
  assert.equal(await readFile(scanInventory, "utf8"), "previous.py\n");
  await checkInventory(scan, []);
  assert.equal(await readFile(scanInventory, "utf8"), "");
  assert.deepEqual(await readdir(path.dirname(scanInventory)), [
    "in_scope_files.txt",
  ]);
});

for (const interrupted of [true, false]) {
  test(
    interrupted
      ? "a terminated inventory helper cannot publish partial output"
      : "a successful helper cannot publish a row beyond the schema length limit",
    async (t) => {
      const { root, scan, scanInventory, writeRepositoryFile } =
        await createFixture();
      await writeRepositoryFile("partial.py", "");
      const previous = Buffer.from("previous.py\r\n");
      await writeInventory(scanInventory, previous);
      const preload = path.join(root, "interrupt.cjs");
      await writeFile(
        preload,
        `const fs = require("node:fs");
        const write = fs.writeFileSync;
        fs.writeFileSync = (fd, data, ...args) => {
          write(fd, data, ...args);
          if (String(data) !== "./partial.py\\n") return;
          if (!${interrupted}) return write(fd, "x".repeat(4097));
          if (process.platform === "win32") process.exit(17);
          process.kill(process.pid, "SIGTERM");
        };
        require("node:module").syncBuiltinESMExports();`,
      );
      t.after(
        replaceEnvironment({
          NODE_OPTIONS: "--require " + JSON.stringify(preload),
        }),
      );
      await assert.rejects(
        prepare(scan),
        interrupted ? /SIGTERM|status 17/ : /inventory row 2 has an unsafe/,
      );
      assert.deepEqual(await readFile(scanInventory), previous);
      assert.deepEqual(await readdir(path.dirname(scanInventory)), [
        "in_scope_files.txt",
      ]);
    },
  );
}

test("an unsafe inventory row prevents returning a partial page", async () => {
  const fixture = await createFixture();
  await writeInventory(
    fixture.scanInventory,
    "./src/valid.ts\n../outside.ts\n",
  );
  await assert.rejects(
    list(fixture.scan, { limit: 1 }),
    /inventory row 2 has an unsafe repository path/,
  );
});

test("a linked inventory is rejected", async () => {
  const fixture = await createFixture();
  const outside = path.join(fixture.root, "outside.txt");
  await writeFile(outside, "src/outside.ts\n");
  await mkdir(path.dirname(fixture.scanInventory), { recursive: true });
  await symlink(outside, fixture.scanInventory);

  await assert.rejects(list(fixture.scan), /safe|regular|symlink/i);
});

test("missing and unreadable inventory errors include the cause", async () => {
  const fixture = await createFixture();

  await assert.rejects(
    list(fixture.scan),
    /review_items.*(?:unavailable|missing|read)/i,
  );
  if (process.platform !== "win32" && process.getuid?.() !== 0) {
    await writeInventory(fixture.scanInventory, "./src/a.ts\n");
    try {
      await chmod(fixture.scanInventory, 0o000);
      await assert.rejects(
        list(fixture.scan),
        (error: Error & { cause?: NodeJS.ErrnoException }) => {
          assert.equal(error.cause?.code, "EACCES");
          assert.equal(
            error.message,
            `review_items: the requested artifact cannot be read: ${error.cause.message}`,
          );
          return true;
        },
      );
    } finally {
      await chmod(fixture.scanInventory, 0o600);
    }
    assert.deepEqual(await list(fixture.scan), {
      items: [{ path: "./src/a.ts" }],
    });
  }
});

test("invalid bindings and unsafe selections leave the previous inventory intact", async () => {
  const { scan, scanInventory } = await createFixture();
  const previous = "./src/original.ts\n";
  await writeInventory(scanInventory, previous);
  for (const [context, reason] of [
    [{ ...scan, layout: "worker" }, /only a parent scan/],
    [{ ...scan, pluginRoot: undefined }, /no bound plugin context/],
    [{ ...scan, scope: "../outside" }, /review_items.*scope/],
    [{ ...scan, mode: "diff" }, /no authoritative change set/],
    [diff(scan, "range", "HEAD", ""), /invalid authoritative change set/],
    [diff(scan, "working_tree", "HEAD\0--out\0unexpected", "HEAD"), /NUL/],
  ] as const) {
    await assert.rejects(prepare(context), reason);
    assert.equal(await readFile(scanInventory, "utf8"), previous);
  }
});

type Scan = Awaited<ReturnType<typeof createFixture>>["scan"];
function diff(
  scan: Scan,
  kind: "working_tree" | "range",
  baseRevision: string,
  headRevision = baseRevision,
) {
  return {
    ...scan,
    mode: "diff",
    targetContract: { diffTarget: { kind, baseRevision, headRevision } },
  };
}
async function checkInventory(scan: Scan, paths: string[]) {
  assert.deepEqual(await prepare(scan), { reviewItemsTotal: paths.length });
  assert.deepEqual(await list(scan), {
    items: paths.map((path) => ({ path })),
  });
}
async function createFixture(versioned = false) {
  const root = await temporaryDirectories.create("inventory-");
  const repoRoot = path.join(root, "source tree");
  const scanRoot = path.join(root, "scan output");
  await mkdir(repoRoot);
  await mkdir(scanRoot);
  const git = (...args: string[]) => fixtureGit(repoRoot, args);
  if (versioned) git("init", "-q");
  return {
    root,
    repoRoot,
    git,
    writeRepositoryFile: (file: string, source: string | Buffer) =>
      writeInventory(path.join(repoRoot, file), source),
    scanInventory: path.join(
      scanRoot,
      "artifacts",
      "02_discovery",
      "in_scope_files.txt",
    ),
    commit() {
      git("add", ".");
      git("commit", "--allow-empty", "-qm", "fixture");
      return git("rev-parse", "HEAD");
    },
    scan: {
      root: scanRoot,
      repoRoot,
      layout: "scan",
      scope: ".",
      pluginRoot: path.resolve(
        import.meta.dirname,
        "../../../../sdk/typescript/_bundled_plugin",
      ),
    },
  };
}
async function writeInventory(destination: string, source: string | Buffer) {
  await mkdir(path.dirname(destination), { recursive: true });
  await writeFile(destination, source);
}
