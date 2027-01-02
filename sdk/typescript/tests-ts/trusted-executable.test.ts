import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import {
  lstat,
  mkdir,
  readFile,
  realpath,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { basename, delimiter, dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, expect, test } from "bun:test";
import {
  inspectTrustedExecutable,
  resolveTrustedExecutable,
  withProtectedExecutableRoots,
} from "../src/trusted-executable.js";
import { bundledCodexSdkEnvironment } from "../src/codex-sdk-environment.js";
import { resolveCodexCommand } from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { nodeCommand } from "./support/shell.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "trusted-executable-");

const windows = process.platform === "win32";
const posix = test.skipIf(windows);
const dirLink = windows ? "junction" : "dir";
const git = windows ? "git.exe" : "git";
const module = new URL("../src/trusted-executable.ts", import.meta.url).href;

async function fixture() {
  const root = await temporaryDirectory();
  const repository = join(root, "source");
  const trusted = join(root, "trusted tools");
  await Promise.all([mkdir(repository), mkdir(trusted)]);
  return { root, repository, trusted };
}
function binary(path: string, contents = "#!/bin/sh\nexit 72\n") {
  return writeFile(path, contents, { mode: 0o700 });
}

async function resolveWindowsExecutable(
  candidate: string,
  path: string,
  repository: string,
  mode?: "campaign" | "hosted",
) {
  const env = { Path: path, KEEP: "ok" };
  if (windows) {
    const select = () => resolveTrustedExecutable(candidate, env, repository);
    if (mode === "hosted")
      return inspectTrustedExecutable(candidate, env, repository, mode);
    return mode === "campaign"
      ? withProtectedExecutableRoots([repository], select)
      : select();
  }
  // Exercise the Windows suffix rules in POSIX CI in an isolated process.
  const result = spawnSync(
    process.execPath,
    [
      "-e",
      `
    Object.defineProperty(process,"platform",{value:"win32"});
    const {inspectTrustedExecutable,resolveTrustedExecutable,withProtectedExecutableRoots}=await import(process.argv[1]);
    const [candidate,env,root,mode]=JSON.parse(process.argv[2]);
    const select=()=>resolveTrustedExecutable(candidate,env,root);
    console.log(JSON.stringify(await (mode==="hosted"?inspectTrustedExecutable(candidate,env,root,mode):mode==="campaign"?withProtectedExecutableRoots([root],select):select())));
    `,
      module,
      JSON.stringify([candidate, env, repository, mode]),
    ],
    { encoding: "utf8" },
  );
  expect(result.status, result.stderr).toBe(0);
  return JSON.parse(result.stdout) as Awaited<
    ReturnType<typeof resolveTrustedExecutable>
  >;
}
test("keeps executable search boundaries isolated between concurrent campaigns", async () => {
  const first = await temporaryDirectory();
  const second = await temporaryDirectory();
  const environment = { PATH: [first, second].join(delimiter) };
  const inspectPath = async () =>
    (await inspectTrustedExecutable("git", environment, [])).environment[
      "PATH"
    ];
  expect(
    await Promise.all([
      withProtectedExecutableRoots([first], inspectPath),
      withProtectedExecutableRoots([second], inspectPath),
      inspectPath(),
    ]),
  ).toEqual([second, first, environment.PATH]);
});

test.skipIf(process.platform === "win32")(
  "campaigns isolate links into checkouts that materialize later",
  async () => {
    const first = await temporaryDirectory(),
      second = await temporaryDirectory(),
      tools = await temporaryDirectory();
    const alternate = join(dirname(first), basename(first).toUpperCase());
    const firstAlias = existsSync(alternate) ? alternate : first;
    for (const [name, directory] of [
      ["first", firstAlias],
      ["second", second],
    ] as const)
      await symlink(join(directory, "tool"), join(tools, name));
    // One checkout starts missing, the other replaces a link to a trusted tool.
    await symlink("/bin/sh", join(first, "tool"));
    await symlink(join(firstAlias, "tool"), join(tools, "git"));
    const bothInspected = Promise.withResolvers<void>();
    let pendingInspections = 2;
    const environments = await Promise.all(
      [first, second].map((root) =>
        withProtectedExecutableRoots([root], async () => {
          const input = { PATH: tools };
          // Capture both PATHs before either checkout changes a shared link target.
          const command = await inspectTrustedExecutable(
            "git",
            input,
            [],
          ).finally(() => {
            if (--pendingInspections === 0) bothInspected.resolve();
          });
          await bothInspected.promise;
          const path = command.environment["PATH"]!;
          if (root === first) {
            expect(command.executable).toBeNull();
            await unlink(join(root, "tool"));
          }
          await writeFile(join(root, "tool"), "#!/bin/sh\nexit 73\n", {
            mode: 0o700,
          });
          const selected = root === first ? "first" : "second";
          expect(
            spawnSync(selected, [], { env: { PATH: path } }).error,
          ).toMatchObject({ code: "ENOENT" });
          const neighbor = root === first ? "second" : "first";
          expect((await lstat(join(path, neighbor))).isSymbolicLink()).toBe(
            true,
          );
          return path;
        }),
      ),
    );
    expect(environments[0]).not.toBe(environments[1]);
    for (const path of environments) expect(existsSync(path)).toBe(false);
  },
);

test("relative PATH entries retain a trusted launcher and drop empty, source and aliased source paths", async () => {
  const { root, repository, trusted } = await fixture();
  const alias = join(root, "alias");
  await binary(join(repository, git));
  await symlink(repository, alias, dirLink);
  const wrapper = join(trusted, "wrapper");
  await binary(wrapper, '#!/bin/sh\nprintf %s "$0"\n');
  const path = join(trusted, git);
  await symlink(wrapper, path, "file");
  const PATH = [
    "",
    ...[repository, alias, trusted].map((dir) => relative(process.cwd(), dir)),
  ].join(delimiter);
  const command = await resolveTrustedExecutable(
    "git",
    { path: repository, PATH, KEEP: "ok" },
    repository,
  );
  expect(command).toEqual({
    executable: path,
    environment: { PATH: trusted, KEEP: "ok" },
  });
  if (!windows) {
    const child = spawnSync(command!.executable, [], {
      env: command!.environment,
      encoding: "utf8",
    });
    expect(child.stdout).toBe(path);
  }
});

test("a failed lookup sanitizes PATH for a tool installed later", async () => {
  const { root, repository, trusted } = await fixture();
  const tools = join(root, windows ? "installation" : "tool:installation");
  await mkdir(join(tools, "version"), { recursive: true });
  await binary(join(repository, git));
  await symlink(join(repository, git), join(tools, git), "file");
  await symlink(join(tools, "version"), join(root, "current"), dirLink);
  const entry = windows ? tools : join(root, "current") + "/..";
  const env = { PATH: [entry, trusted].join(delimiter) };
  const absent = await inspectTrustedExecutable("git", env, repository);
  expect(absent).toEqual({ executable: null, environment: { PATH: trusted } });
  if (!windows) {
    await binary(join(trusted, git), "#!/bin/sh\nexit 0\n");
    expect(
      spawnSync("/usr/bin/env", ["git"], { env: absent.environment }).status,
    ).toBe(0);
    await unlink(join(tools, git));
    await binary(join(tools, git));
    expect(
      (await resolveTrustedExecutable("git", env, repository))?.environment[
        "PATH"
      ],
    ).toBe(env.PATH);
  }
});

test("hosted Git comes from PATH after excluding an unchecked Node launcher", async () => {
  const { root, repository, trusted } = await fixture();
  const mixed = join(root, "mixed");
  await mkdir(mixed);
  await binary(join(mixed, git));
  await binary(join(trusted, git));
  const node = windows ? "node.exe" : "node";
  await binary(join(repository, node));
  await symlink(join(repository, node), join(mixed, node), "file");
  const inspected = await inspectTrustedExecutable(
    "git",
    { PATH: [mixed, trusted].join(delimiter) },
    repository,
    "hosted",
  );
  expect(inspected.executable).toBe(join(trusted, git));
  expect(inspected.environment["PATH"]).toBe(trusted);
});

posix(
  "an explicitly selected launcher escapes both protected lexical and canonical parents",
  async () => {
    const { root, repository, trusted } = await fixture();
    const wrapper = join(trusted, "wrapper");
    await binary(wrapper);
    await symlink(wrapper, join(repository, "python"));
    const alias = join(root, "repo-alias");
    await symlink(repository, alias);
    await symlink(trusted, join(repository, "bin"));
    await symlink(wrapper, join(trusted, "python"));
    for (const name of [
      join(repository, "python"),
      join(alias, "python"),
      join(repository, "bin", "python"),
    ]) {
      expect(
        (await resolveTrustedExecutable(name, { PATH: "" }, repository))
          ?.executable,
      ).toBe(wrapper);
    }
    const trustedAlias = join(trusted, "python");
    expect(
      (await resolveTrustedExecutable(trustedAlias, { PATH: "" }, repository))
        ?.executable,
    ).toBe(trustedAlias);
  },
);

posix(
  "Node resolves parent traversal before testing and selecting a Python launcher",
  async () => {
    const { root, repository, trusted } = await fixture();
    const intended = join(trusted, "python");
    const child = join(trusted, "child");
    await mkdir(child);
    await symlink(child, join(root, "linked"));
    await binary(join(root, "python"));
    await binary(intended);
    const runtime = join(root, "runtime.mjs");
    const built = spawnSync(
      process.execPath,
      [
        "build",
        fileURLToPath(new URL("../src/runtime.ts", import.meta.url)),
        "--target=node",
        "--format=esm",
        "--outfile",
        runtime,
      ],
      { encoding: "utf8" },
    );
    expect(built.status, built.stderr).toBe(0);
    const script = String.raw`
    import assert from "node:assert/strict";
    import {chmod,unlink} from "node:fs/promises";
    import {relative} from "node:path";
    const {resolveTrustedExecutable} = await import(process.argv[1]);
    const {resolvePluginPython} = await import(process.argv[2]);
    const [root,source,tools]=process.argv.slice(3);
    const executable=tools+"/python", suffix="/linked/../python";
    const env={HOME:root,PATH:""};
    const select=(parent,protectedRoot=source)=>resolveTrustedExecutable(parent+suffix,env,protectedRoot);
    assert.equal((await select(root)).executable,executable);
    assert.equal(await resolvePluginPython({environment:env,configuredPath:"~"+suffix,protectedRoot:source}),executable);
    await unlink(root+"/python");
    assert.equal((await select(relative(process.cwd(),root))).executable,executable);
    assert.equal(await resolvePluginPython({environment:{...env,PYTHON:"~\\linked\\..\\python"},protectedRoot:source}),executable);
    assert.equal(await select(root,tools),null);
    await chmod(executable,0o600);
    assert.equal(await select(root),null);
  `;
    const result = spawnSync(
      "node",
      [
        "--experimental-strip-types",
        "--input-type=module",
        "-e",
        script,
        module,
        pathToFileURL(runtime).href,
        root,
        repository,
        trusted,
      ],
      { encoding: "utf8" },
    );
    expect(result.status, result.stderr).toBe(0);
  },
);

test("hosted Windows Git skips a directory with a checkout-owned batch alias", async () => {
  const { root, repository, trusted } = await fixture();
  await binary(join(root, "git.exe"));
  await binary(join(trusted, "git.exe"));
  await binary(join(repository, "git.cmd"));
  await symlink(join(repository, "git.cmd"), join(root, "git.cmd"), "file");
  const command = await resolveWindowsExecutable(
    "git",
    [root, trusted].join(delimiter),
    repository,
    "hosted",
  );
  expect(command?.environment["PATH"]).toBe(trusted);
  expect(command?.executable).toBe(join(trusted, "git.exe"));
});

test("Windows selects only native invocation suffixes and rejects canonical batch targets", async () => {
  const { root, repository, trusted } = await fixture();
  for (const name of ["git", "git.cmd", "git.bat", "git.exe.exe"])
    await binary(join(root, name));
  const path = [root, trusted].join(delimiter);
  const select = async (candidate: string) =>
    (await resolveWindowsExecutable(candidate, path, repository))?.executable ??
    null;
  const exe = join(trusted, "git.exe"),
    com = join(trusted, "git.com");
  await symlink(join(root, "git.cmd"), exe, "file");
  expect(await select("git")).toBeNull();
  expect(await select(join(root, "git.cmd"))).toBeNull();
  await binary(com);
  expect(await select("git")).toBe(com);
  expect(await select("git.com")).toBe(com);
  await unlink(exe);
  await symlink(join(root, "git"), exe, "file");
  expect(await select("git")).toBe(exe);
  expect(await select("git.exe")).toBe(exe);
  expect(await select(join(trusted, "git"))).toBe(exe);
});

test.skipIf(!windows)(
  "Windows strips quoted repository junctions from mixed-case PATH and ignores PATHEXT ordering",
  async () => {
    const { root, repository, trusted } = await fixture();
    const alias = join(root, "alias");
    await symlink(repository, alias, "junction");
    await binary(join(repository, "tool.exe"));
    await binary(join(trusted, "tool.cmd"));
    const executable = join(trusted, "tool.exe");
    await symlink(await realpath(process.execPath), executable, "file");
    const PATHEXT = ".CMD;.BAT;.COM;.EXE";
    const result = await resolveTrustedExecutable(
      "tool",
      {
        pAtH: [repository, alias, "a;" + root + ";b", trusted]
          .map((v) => '"' + v + '"')
          .join(delimiter),
        PATHEXT,
      },
      repository,
    );
    expect(result).toEqual({
      executable,
      environment: { PATH: trusted, PATHEXT },
    });
  },
);

test("Windows campaign children exclude direct, relayed and linked-parent tool paths through a source", async () => {
  const { root, repository: source, trusted: tools } = await fixture();
  const aliases = join(root, "aliases"),
    pending = join(root, "pending"),
    nodeAliases = join(root, "node-aliases"),
    via = join(root, "relay");
  for (const dir of [aliases, pending, nodeAliases, via]) await mkdir(dir);
  const spelling = existsSync(join(root, "SOURCE"))
    ? join(root, "SOURCE")
    : source;
  const linkedParent = join(root, "linked-parent");
  await symlink(spelling, linkedParent, dirLink);
  await symlink(join(spelling, "git.exe"), join(via, "git.exe"), "file");
  const node = nodeCommand().command;
  await symlink(node, join(tools, "git.exe"), "file");
  await symlink(node, join(tools, "node.exe"), "file");
  await symlink(node, join(source, "git.exe"), "file");
  await writeFile(join(source, "node.exe"), "checkout-owned executable");
  await symlink(
    join(spelling, "node.exe"),
    join(nodeAliases, "node.exe"),
    "file",
  );
  await symlink(join(via, "git.exe"), join(aliases, "git.exe"), "file");
  await symlink(join(linkedParent, "rg.exe"), join(pending, "rg.com"), "file");
  if (process.platform !== "win32")
    await symlink(join(pending, "rg.com"), join(pending, "rg"));
  const command = await resolveWindowsExecutable(
    "git",
    [pending, aliases, nodeAliases, tools].join(delimiter),
    source,
    "campaign",
  );
  expect(command).toEqual({
    executable: join(tools, "git.exe"),
    environment: { KEEP: "ok", PATH: tools },
  });
  await unlink(join(source, "git.exe"));
  for (const name of ["git.exe", "rg.exe"])
    await writeFile(join(source, name), "checkout-owned executable");
  const environment = bundledCodexSdkEnvironment(
    resolveCodexCommand({}).command,
    {
      PATH: process.env["PATH"] ?? "",
    },
  );
  await symlink(
    Bun.which("rg", { PATH: environment["PATH"] })!,
    join(tools, process.platform === "win32" ? "rg.exe" : "rg"),
    "file",
  );
  const checkout = join(root, "checkout");
  await mkdir(checkout);
  await writeFile(join(checkout, "visible.ts"), "");
  const inventory = spawnSync(
    "node.exe",
    [
      join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
      "generate-in-scope-files",
      "--repo",
      checkout,
      "--scope",
      ".",
      "--out",
      join(root, "inventory.txt"),
    ],
    { env: command!.environment, encoding: "utf8" },
  );
  expect(inventory.status, inventory.stderr).toBe(0);
  expect(await readFile(join(root, "inventory.txt"), "utf8")).toContain(
    "visible.ts",
  );
});
