import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import nodeFs, { promises as fs } from "node:fs";
import { mkdir, rm, symlink } from "node:fs/promises";
import { join, toNamespacedPath } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { after, test, type TestContext } from "node:test";
import {
  bundledMcpUrl,
  bundledMcpDefine,
  importSource,
} from "./import-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { registerWorkerExecutableFirstLaunchTests } from "./windows_executable_first_launch_cases.ts";

const define = bundledMcpDefine("helpers");
const windows = { skip: process.platform !== "win32" };
const packagedHelper = bundledMcpUrl("helpers");
const { resolvedPathText } = (await importSource(
  "src/helpers/helper-files.ts",
  {
    define,
  },
)) as typeof import("../src/helpers/helper-files.ts");
const { expandHome } = (await importSource(
  "src/helpers/resolve-security-md.ts",
)) as typeof import("../src/helpers/resolve-security-md.ts");
const { sqliteFilename } = (await importSource(
  "src/windows-path.ts",
)) as typeof import("../src/windows-path.ts");
const directories = createTemporaryDirectories(true);
after(() => directories.cleanup());

const { replaceArtifactText } = (await importSource(
  "src/artifact-io.ts",
)) as typeof import("../src/artifact-io.js");

const { writeJsonAtomic } = (await importSource(
  "src/deep-scan/artifacts.ts",
)) as typeof import("../src/deep-scan/artifacts.js");

test("a failed Deep Scan JSON rename preserves the diagnostic and cleans its staging file", async (t) => {
  const directory = await directories.create("deep-scan-json-");
  const destination = join(directory, "heartbeat.json");
  await fs.writeFile(destination, "old");
  const failure = Object.assign(new Error("synthetic rename failure"), {
    code: "EIO",
  });
  t.mock.method(fs, "rename", async () => {
    throw failure;
  });
  await assert.rejects(
    writeJsonAtomic(destination, { beat: 2 }),
    (error) => error === failure,
  );
  assert.equal(await fs.readFile(destination, "utf8"), "old");
  assert.deepEqual(await fs.readdir(directory), ["heartbeat.json"]);
});

test(
  "Windows publishes the Deep Scan heartbeat after a reader releases the old file",
  windows,
  async (t) => {
    const directory = join(
      await directories.create("held-artifact-"),
      "nested",
    );
    const destination = join(directory, "heartbeat.json");
    await writeJsonAtomic(destination, { beat: 1 });
    const reader = await fs.open(destination, "r");
    t.after(() => reader.close());
    const rename = fs.rename.bind(fs);
    let conflicts = 0;
    t.mock.method(
      fs,
      "rename",
      async (...args: Parameters<typeof fs.rename>) => {
        try {
          return await rename(...args);
        } catch (error) {
          if (args[1] === destination && conflicts === 0) {
            conflicts++;
            assert.deepEqual(
              JSON.parse(await fs.readFile(destination, "utf8")),
              { beat: 1 },
            );
            await reader.close();
          }
          throw error;
        }
      },
    );
    await writeJsonAtomic(destination, { beat: 2 });
    assert.equal(conflicts, 1);
    assert.deepEqual(JSON.parse(await fs.readFile(destination, "utf8")), {
      beat: 2,
    });
    assert.deepEqual(await fs.readdir(directory), ["heartbeat.json"]);
  },
);

test(
  "Windows retains the old artifact and cleans the temporary file when a reader stays open",
  windows,
  async () => {
    const directory = await directories.create("locked-artifact-");
    const destination = join(directory, "result.jsonl");
    await fs.writeFile(destination, "old");
    const reader = await fs.open(destination, "r");
    try {
      await assert.rejects(
        replaceArtifactText(destination, "new"),
        (error: NodeJS.ErrnoException) =>
          ["EPERM", "EBUSY", "EACCES"].includes(error.code ?? ""),
      );
      assert.equal(await fs.readFile(destination, "utf8"), "old");
      assert.deepEqual(await fs.readdir(directory), ["result.jsonl"]);
    } finally {
      await reader.close();
    }
  },
);

test(
  "preserves ordinary Windows SQLite spellings for short paths and verbatim-sensitive components",
  windows,
  () => {
    const root = "C:/synthetic";
    const long = join(root, "a".repeat(128), "b".repeat(128));
    for (const filename of [
      join(root, "workbench.sqlite3"),
      join(long, "state.", "workbench.sqlite3"),
      join(long, "state ", "workbench.sqlite3"),
      `\\\\.\\C:\\..\\synthetic\\${long.slice(3)}`,
      `\\\\?\\C:\\example\\..\\synthetic\\${long.slice(3)}`,
      `\\\\first.invalid\\..\\second.invalid\\share\\${long.slice(3)}`,
      `\\\\first.invalid\\\\share\\${long.slice(3)}`,
      `\\\\first.invalid\\share.\\${long.slice(3)}`,
      "/".repeat(3) +
        "synthetic/share/" +
        "a".repeat(128) +
        "/" +
        "b".repeat(128),
      "\\".repeat(3) +
        "synthetic\\share\\" +
        "a".repeat(128) +
        "\\" +
        "b".repeat(128),
    ]) {
      assert.equal(sqliteFilename(filename), filename);
    }
    const share = `\\\\first.invalid\\share`;
    assert.equal(
      sqliteFilename(`${share}\\\\${long.slice(3)}`),
      toNamespacedPath(`${share}\\${long.slice(3)}`),
    );
  },
);

test(
  "the severity reader rejects NUL even before a parent path component",
  windows,
  async () => {
    const state = await directories.create("invalid-sqlite-name-");
    const helper = fileURLToPath(packagedHelper);
    execFileSync(process.execPath, [helper, "database-info"], {
      input: JSON.stringify(state),
      windowsHide: true,
    });
    const invalid = `${state}\\${"x".repeat(Math.max(1, 260 - state.length))}\0\\..`;
    assert.ok(invalid.length >= 260);
    const read = (stateDirectory: string) =>
      execFileSync(process.execPath, [helper, "read-severity-classification"], {
        input: JSON.stringify({
          stateDirectory,
          payload: { scanId: "synthetic" },
        }),
        stdio: "pipe",
        windowsHide: true,
      });
    read(state);
    assert.throws(() => read(invalid));
  },
);

test(
  "opens and reopens a workbench database beyond Windows MAX_PATH",
  windows,
  async (t) => {
    const root = await directories.create("codex-long-workbench-");
    const filename = "workbench.sqlite3";
    const padding = Math.max(0, 260 - join(root, filename).length);
    const state = join(root, "x".repeat(padding));
    const expected = join(state, filename);
    if (Buffer.byteLength(toNamespacedPath(expected)) > 1032) {
      t.skip(
        "Temporary root exceeds the SQLite filename limit for this fixture",
      );
      return;
    }
    for (const suffix of ["", "/\\"]) {
      const output = execFileSync(
        process.execPath,
        [fileURLToPath(packagedHelper), "database-info"],
        {
          encoding: "utf8",
          input: JSON.stringify(state + suffix),
          windowsHide: true,
        },
      );
      assert.equal(JSON.parse(output).databasePath, expected);
    }
    const database = new DatabaseSync(toNamespacedPath(expected), {
      readOnly: true,
    });
    try {
      assert.equal(
        database.prepare("PRAGMA journal_mode").get()?.journal_mode,
        "wal",
      );
    } finally {
      database.close();
    }
  },
);

test(
  "POSIX home expansion removes boundary separators while retaining literal suffixes",
  { skip: process.platform === "win32" },
  () => {
    for (const [home, path, expected] of [
      ["/", "~", "/"],
      ["/", "~/.codex", "/.codex"],
      ["//", "~/.codex", "/.codex"],
      ["", "~", "/"],
      ["", "~/child", "/child"],
      [
        "/synthetic/home///",
        "~/alias/../child",
        "/synthetic/home/alias/../child",
      ],
      ["/synthetic/home/", "//literal/path", "//literal/path"],
    ] as const)
      assert.equal(expandHome(path, home), expected);
  },
);

test("resolved text preserves ordinary paths, aliases, and missing suffixes", async () => {
  const root = await directories.create("helper-path-");
  const target = join(root, "target");
  const alias = join(root, "alias");
  await mkdir(target);
  await symlink(
    target,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  assert.equal(resolvedPathText(target), target);
  assert.equal(resolvedPathText(alias), target);
  assert.equal(
    resolvedPathText(join(alias, "missing"), false),
    join(target, "missing"),
  );
  assert.throws(
    () => resolvedPathText(join(alias, "missing")),
    /ENOENT|filesystem error/u,
  );
  if (process.platform !== "win32")
    assert.throws(
      () => resolvedPathText(`${root}/missing/../target`, false),
      /ENOENT/u,
    );
});

const { git, runTool } = await importSource("src/helpers/inventory-git.ts", {
  define,
});
function restoreSettings(t: TestContext, keys: string[]) {
  const saved = keys.map((key) => [key, process.env[key]] as const);
  t.after(() => {
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
}

test(
  "Windows inventory honors an explicit Git .com executable beside a .com.exe sibling",
  windows,
  async (t) => {
    const root = await directories.create("inventory-git-com-");
    const repo = join(root, "repository with spaces");
    const tools = join(root, "trusted tools");
    const preload = join(root, "probe.cjs");
    const callerCwd = process.cwd();
    const names = [
      "CODEX_SECURITY_GIT",
      "NODE_OPTIONS",
      "INVENTORY_PROCESS_FIXTURE",
    ];
    restoreSettings(t, names);
    nodeFs.mkdirSync(repo);
    nodeFs.mkdirSync(tools);
    // Preloads run before Node handles Git's -c arguments as syntax checking.
    nodeFs.writeFileSync(
      preload,
      `const fs = require('node:fs');
fs.writeFileSync(1, fs.readFileSync(0));
fs.writeFileSync(2, JSON.stringify({
  executable: process.execPath,
  args: [...process.execArgv, ...process.argv.slice(1)],
  cwd: process.cwd(),
  setting: process.env.INVENTORY_PROCESS_FIXTURE,
}));
process.exit(23);
`,
    );
    process.env.NODE_OPTIONS = `--require ${JSON.stringify(preload.replaceAll("\\", "/"))}`;
    process.env.INVENTORY_PROCESS_FIXTURE = "configured target";
    for (const [basename, argument] of [
      ["git.com", "ordinary"],
      [".COM", "出力\ttab"],
    ]) {
      const executable = join(tools, basename);
      nodeFs.copyFileSync(process.execPath, executable);
      nodeFs.copyFileSync(process.execPath, `${executable}.exe`);
      process.env.CODEX_SECURITY_GIT = executable;
      {
        const args = ["--fixture", argument];
        const result = await git(repo, args);
        assert.equal(result.status, 23, result.stderr);
        assert.equal(result.signal, null);
        assert.deepEqual(result.stdout, Buffer.alloc(0));
        assert.deepEqual(JSON.parse(result.stderr), {
          executable,
          args: [
            "-c",
            join(callerCwd, "core.fsmonitor=false"),
            "-c",
            "i18n.logOutputEncoding=UTF-8",
            "-C",
            repo,
            ...args,
          ],
          cwd: callerCwd,
          setting: "configured target",
        });

        const input = Buffer.from([0, 128, 255, 10]);
        const toolArgs = ["-e", "", argument];
        const tool = await runTool(executable, toolArgs, repo, input);
        assert.equal(tool.status, 23, tool.stderr);
        assert.equal(tool.signal, null);
        assert.deepEqual(tool.stdout, input);
        assert.deepEqual(JSON.parse(tool.stderr), {
          executable,
          args: toolArgs,
          cwd: repo,
          setting: "configured target",
        });
        assert.equal(process.cwd(), callerCwd);
      }
    }
  },
);

test(
  "Windows tools preserve PATH selection and resolve relative PATH and cwd-only executables",
  windows,
  async (t) => {
    const root = await directories.create("inventory-relative-path-");
    const repo = join(root, "repo");
    const tools = join(repo, "tools");
    const shim = join(root, "shim");
    const callerCwd = process.cwd();
    const originalExecutable = process.execPath;
    t.after(() => {
      process.execPath = originalExecutable;
    });
    const names = [
      "PATH",
      "INVENTORY_PROCESS_FIXTURE",
      "NoDefaultCurrentDirectoryInExePath",
    ];
    restoreSettings(t, names);
    nodeFs.mkdirSync(tools, { recursive: true });
    nodeFs.copyFileSync(process.execPath, join(tools, "rg.exe"));
    nodeFs.mkdirSync(shim);
    nodeFs.copyFileSync(process.execPath, join(shim, "node.exe"));
    nodeFs.copyFileSync(process.execPath, join(shim, "rg.exe"));
    process.env.INVENTORY_PROCESS_FIXTURE = "target setting";
    delete process.env.NoDefaultCurrentDirectoryInExePath;
    for (const location of ["relative PATH", "PATH collision", "cwd only"]) {
      process.env.PATH = location === "relative PATH" ? "tools" : tools;
      process.execPath =
        location === "PATH collision"
          ? join(shim, "node.exe")
          : originalExecutable;
      if (location === "cwd only")
        nodeFs.renameSync(join(tools, "rg.exe"), join(repo, "rg.exe"));
      {
        const argument = "出力";
        const result = await runTool(
          "rg",
          [
            "-e",
            "process.stdout.write(JSON.stringify({executable:process.execPath,cwd:process.cwd(),setting:process.env.INVENTORY_PROCESS_FIXTURE}));",
            argument,
          ],
          repo,
        );
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(JSON.parse(result.stdout.toString()), {
          executable: join(location === "cwd only" ? repo : tools, "rg.exe"),
          cwd: repo,
          setting: "target setting",
        });
        assert.equal(result.stderr, "");
        assert.equal(process.cwd(), callerCwd);
      }
    }
  },
);

// The Windows CI job runs this entry point directly and retains native TAP results.
registerWorkerExecutableFirstLaunchTests();
