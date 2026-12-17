import { spawnSync } from "node:child_process";
import {
  chmod,
  copyFile,
  cp,
  mkdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, join, parse } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestDirectory } from "./support/temporary-directories.js";
const temporaryDirectory = useTestDirectory(afterEach, "mcp-launcher-");
const node = Bun.which("node")!;

async function installWindowsLauncher(plugin: string) {
  const launcher = join("scripts", "launch_codex_security_mcp.cmd");
  await mkdir(join(plugin, "scripts"), { recursive: true });
  await mkdir(join(plugin, "mcp"), { recursive: true });
  await copyFile(join(PLUGIN_ROOT, launcher), join(plugin, launcher));
  return join(plugin, launcher);
}

function runBatch(
  command: string,
  cwd: string,
  environment: NodeJS.ProcessEnv,
  input?: string,
) {
  return spawnSync(
    join(process.env["SystemRoot"]!, "System32", "cmd.exe"),
    ["/d", "/s", "/c", `"${command}"`],
    {
      cwd,
      env: { SystemRoot: process.env["SystemRoot"], ...environment },
      encoding: "utf8",
      windowsHide: true,
      windowsVerbatimArguments: true,
      input,
    },
  );
}

test.skipIf(process.platform !== "win32")(
  "Checkmarx collection never probes batch launcher runtimes",
  async () => {
    const root = await temporaryDirectory();
    const launcher = await installWindowsLauncher(root);
    const decoy = join(root, "decoy.cmd");
    await writeFile(decoy, "@echo probed\r\n");
    const result = runBatch(
      `"${launcher}" --helper collect-checkmarx --help`,
      root,
      {
        CODEX_BROWSER_USE_NODE_PATH: decoy,
      },
    );
    expect(result.stdout).toBe("");
    expect(result.stderr).toContain("Checkmarx PowerShell");
    expect(result.status).toBe(1);
  },
);

function nodeCaches(root: string) {
  const runtime = join(
    "codex-runtimes",
    "codex-primary-runtime",
    "dependencies",
    "node",
    "bin",
    "node.exe",
  );
  return {
    LOCALAPPDATA: join(
      root,
      "OpenAI",
      "Codex",
      "runtimes",
      "cua_node",
      "fixture",
      "bin",
      "node.exe",
    ),
    XDG_CACHE_HOME: join(root, runtime),
    USERPROFILE: join(root, ".cache", runtime),
  };
}

async function installHelper(plugin: string, source: string) {
  const scripts = join(plugin, "scripts");
  const mcp = join(plugin, "mcp");
  await mkdir(scripts, { recursive: true });
  await mkdir(mcp);
  const launcher = join(scripts, "launch_codex_security_mcp");
  await copyFile(
    join(PLUGIN_ROOT, "scripts", "launch_codex_security_mcp"),
    launcher,
  );
  await chmod(launcher, 0o700);
  await writeFile(join(mcp, "helpers.mjs"), source);
  return launcher;
}

test.skipIf(process.platform !== "win32")(
  "runs the documented policy command with long and literal paths and preserves exit codes with inherited ERRORLEVEL",
  async () => {
    const root = await temporaryDirectory("policy-launch-");
    const reference = await readFile(
      join(PLUGIN_ROOT, "references", "security-guidance.md"),
      "utf8",
    );
    const command = reference.match(
      /```powershell\r?\n([\s\S]+?)\r?\n```/u,
    )?.[1];
    expect(command).toBeDefined();
    const selected = join(
      root,
      "p".repeat(100),
      "q".repeat(100),
      "plugin %QA_TOKEN%",
    );
    const launcher = join("scripts", "launch_codex_security_mcp.cmd");
    expect(join(selected, launcher).length).toBeGreaterThanOrEqual(260);
    await installWindowsLauncher(selected);
    await cp(join(PLUGIN_ROOT, "mcp"), join(selected, "mcp"), {
      recursive: true,
    });
    const repo = join(root, "repo %QA_TOKEN% !QA_TOKEN! [1]");
    const scope = "-nested %QA_TOKEN% !QA_TOKEN! [2]";
    await mkdir(join(repo, scope), { recursive: true });
    await writeFile(join(repo, "SECURITY.md"), "literal repository policy\n");
    await writeFile(join(repo, scope, "SECURITY.md"), "literal scope policy\n");
    const custom = join(root, "custom launcher");
    await mkdir(join(custom, "scripts"), { recursive: true });
    await writeFile(
      join(custom, launcher),
      "@echo selected custom launcher 1>&2\r\n@exit /b 23\r\n",
    );
    const system = join(process.env["SystemRoot"]!, "System32");
    const shells = [
      join(system, "WindowsPowerShell", "v1.0", "powershell.exe"),
    ];
    const pwsh = Bun.which("pwsh.exe");
    if (pwsh !== null) shells.push(pwsh);
    for (const shell of shells) {
      const run = (
        plugin: string,
        scopePath: string,
        pathExtensions = ".COM;.EXE;.BAT;.CMD",
        strict = false,
      ) =>
        spawnSync(
          shell,
          [
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            Buffer.from(
              [
                ...(strict
                  ? [
                      "$PSNativeCommandArgumentPassing = 'Standard'",
                      "$PSNativeCommandUseErrorActionPreference = $true",
                      "$ErrorActionPreference = 'Stop'",
                    ]
                  : []),
                "$global:LASTEXITCODE = 0",
                command,
                'Write-Output "after-policy $PSNativeCommandArgumentPassing/$PSNativeCommandUseErrorActionPreference/$ErrorActionPreference"',
              ].join("\n"),
              "utf16le",
            ).toString("base64"),
          ],
          {
            cwd: root,
            encoding: "utf8",
            windowsHide: true,
            env: {
              SystemRoot: process.env["SystemRoot"],
              PATH: system,
              PATHEXT: pathExtensions,
              // Both successful and failing helpers must override this inherited value.
              ERRORLEVEL: "7",
              CODEX_MCP_NODE_PATH: Bun.which("node")!,
              CODEX_SECURITY_PLUGIN_ROOT: plugin,
              CODEX_SECURITY_REPOSITORY: repo,
              scopePolicyPath: scopePath,
              QA_TOKEN: "expanded-directory",
            },
          },
        );
      const success = run(selected, scope);
      expect(success.status, success.stderr || success.error?.message).toBe(0);
      expect(success.stdout, success.stderr).toContain(
        "literal repository policy",
      );
      expect(success.stdout).toContain("literal scope policy");
      expect(success.stdout).toContain("after-policy");
      const missing = run(selected, "missing");
      expect(missing.status).toBe(2);
      expect(missing.stderr).toContain("scan scope does not exist");
      expect(missing.stdout).not.toContain("after-policy");
      const customFailure = run(custom, scope);
      expect(customFailure.status).toBe(23);
      expect(customFailure.stderr).toContain("selected custom launcher");
      expect(customFailure.stdout).not.toContain("after-policy");
      if (shell === shells[0]) {
        const unavailable = run(custom, scope, "");
        expect(unavailable.status).not.toBe(0);
        expect(unavailable.stderr).toContain("cmd.exe exit code");
        expect(unavailable.stdout).not.toContain("after-policy");
      } else {
        const strictSuccess = run(selected, scope, undefined, true);
        expect(strictSuccess.status, strictSuccess.stderr).toBe(0);
        expect(strictSuccess.stdout).toContain("literal scope policy");
        expect(strictSuccess.stdout).toContain(
          "after-policy Standard/True/Stop",
        );
        const strictFailure = run(custom, scope, undefined, true);
        expect(strictFailure.status).toBe(23);
        expect(strictFailure.stderr).toContain("selected custom launcher");
        expect(strictFailure.stdout).not.toContain("after-policy");
      }
    }
  },
);

test.skipIf(process.platform !== "win32")(
  "launches the PATH Node executable independently of command extensions and the caller directory",
  async () => {
    const root = await temporaryDirectory();
    const caller = join(root, "caller");
    const launcherEnv = {
      SystemRoot: process.env["SystemRoot"],
      HOME: root,
      USERPROFILE: root,
      LOCALAPPDATA: root,
      XDG_CACHE_HOME: root,
    };
    const runtime = join(root, "Node runtime");
    const launcher = await installWindowsLauncher(join(root, "plugin"));
    const server = join(root, "plugin", "mcp", "server.mjs");
    await mkdir(caller);
    await mkdir(runtime);
    await copyFile(node, join(runtime, "node.exe"));
    await writeFile(
      server,
      `console.log(JSON.stringify({ executable: process.execPath, cwd: process.cwd(), args: process.argv.slice(2) }));\nprocess.exitCode = 23;\n`,
    );
    const marker = join(root, "command-used");
    for (const directory of [caller, runtime]) {
      for (const name of ["node.cmd", "where.cmd"]) {
        await writeFile(
          join(directory, name),
          `@echo off\n> "${marker}" echo used\nexit /b 0\n`,
        );
      }
    }
    // Native candidates in the caller directory must not participate either.
    await copyFile(node, join(caller, "node.exe"));
    await copyFile(node, join(caller, "where.exe"));
    const path = `;.;;relative-bin;"${runtime}";`;
    const result = runBatch(
      `"${launcher}" --stdio "argument with spaces"`,
      caller,
      { ...launcherEnv, PATH: path, PATHEXT: ".CMD;.EXE;.BAT;.COM" },
    );
    expect(
      result.status,
      `PATH=${path}\n${result.stderr || result.error?.message || ""}`,
    ).toBe(23);
    expect(JSON.parse(result.stdout)).toEqual({
      executable: join(runtime, "node.exe"),
      cwd: parse(launcher).root,
      args: ["--stdio", "argument with spaces"],
    });
    const missing = runBatch(`"${launcher}" --stdio`, caller, {
      ...launcherEnv,
      PATH: ";.;relative-bin;",
    });
    expect(missing.status, missing.stderr || missing.error?.message).toBe(127);
    expect(missing.stdout).toBe("");
    expect(missing.stderr).toContain("could not find a Node runtime");
    await expect(readFile(marker)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test.skipIf(process.platform !== "win32")(
  "explicit Windows Node selection precedes every relocated runtime cache",
  async () => {
    const root = await temporaryDirectory();
    const launcher = await installWindowsLauncher(join(root, "plugin"));
    const mcp = join(root, "plugin", "mcp");
    const explicit = join(root, "explicit %RUNTIME% !RUNTIME!", "node.exe");
    await mkdir(dirname(explicit), { recursive: true });
    await copyFile(node, explicit);
    for (const script of ["server.mjs", "helpers.mjs"])
      await writeFile(
        join(mcp, script),
        `import { readFileSync } from "node:fs";\nconsole.log(JSON.stringify({ executable: process.execPath, cwd: process.cwd(), args: process.argv.slice(2), input: readFileSync(0, "utf8") }));\nprocess.exitCode = 23;\n`,
      );
    const argument = "argument with spaces %RUNTIME% !RUNTIME!";
    const caches = nodeCaches(root);
    for (const cached of Object.values(caches)) {
      await mkdir(dirname(cached), { recursive: true });
      await copyFile(node, cached);
    }
    const environment: NodeJS.ProcessEnv = {
      PATH: "",
      LOCALAPPDATA: root,
      XDG_CACHE_HOME: root,
      USERPROFILE: root,
      CODEX_MCP_NODE_PATH: explicit,
      LAUNCH_ARGUMENT: argument,
      RUNTIME: "expanded-runtime",
    };
    const launch = (helper: boolean, executable: string) => {
      const args = helper ? ["--helper", "fixture-helper"] : ["--stdio"];
      const result = runBatch(
        `"${launcher}" ${args.join(" ")} "%LAUNCH_ARGUMENT%"`,
        root,
        environment,
        "launcher input\n",
      );
      expect(result.status, result.stderr || result.error?.message).toBe(23);
      expect(JSON.parse(result.stdout)).toEqual({
        executable,
        cwd: helper ? root : parse(launcher).root,
        args: [...args, argument],
        input: "launcher input\n",
      });
    };
    launch(false, explicit);
    launch(true, explicit);
    delete environment["CODEX_MCP_NODE_PATH"];
    for (const [variable, cache] of Object.entries(caches)) {
      launch(false, cache);
      delete environment[variable];
    }
  },
);

test.skipIf(process.platform !== "win32")(
  "Windows selects managed Node by SQLite capability without probing the checkout PATH",
  async () => {
    const root = await temporaryDirectory();
    const launcher = await installWindowsLauncher(root);
    const cache = join(root, "cache %RUNTIME% !RUNTIME!");
    const caches = nodeCaches(cache);
    for (const executable of Object.values(caches)) {
      await mkdir(dirname(executable), { recursive: true });
      await copyFile(node, executable);
    }
    const preload = join(root, "sqlite.cjs");
    const marker = join(root, "path-node-ran");
    await writeFile(
      preload,
      `const sqlite = require("node:sqlite");
if (process.execPath === ${JSON.stringify(caches.LOCALAPPDATA)}) sqlite.DatabaseSync = undefined;
if (process.execPath === ${JSON.stringify(caches.XDG_CACHE_HOME)}) sqlite.backup = undefined;
if (process.execPath === ${JSON.stringify(caches.USERPROFILE)} && !process.env.USERPROFILE)
  require("node:fs").writeFileSync(${JSON.stringify(marker)}, "used");
`,
    );
    await writeFile(
      join(root, "mcp", "helpers.mjs"),
      `import { readFileSync } from "node:fs";
console.log(JSON.stringify([process.execPath, process.argv.slice(2), readFileSync(0, "utf8")]));
process.exitCode = 23;
`,
    );
    const env: NodeJS.ProcessEnv = {
      LOCALAPPDATA: cache,
      XDG_CACHE_HOME: cache,
      USERPROFILE: cache,
      PATH: "",
      RUNTIME: "expanded",
      NODE_OPTIONS: `--require=${JSON.stringify(preload)}`,
    };
    const launch = (command: string, executable: string) => {
      const result = runBatch(
        `"${launcher}" --helper ${command}`,
        root,
        env,
        "helper input",
      );
      expect(result.status, result.stderr || result.error?.message).toBe(23);
      expect(JSON.parse(result.stdout)).toEqual([
        executable,
        ["--helper", command],
        "helper input",
      ]);
    };
    launch("database-info", caches.XDG_CACHE_HOME);
    launch("snapshot-sqlite", caches.USERPROFILE);
    env["CODEX_MCP_NODE_PATH"] = caches.XDG_CACHE_HOME;
    launch("snapshot-sqlite", caches.XDG_CACHE_HOME);
    delete env["CODEX_MCP_NODE_PATH"];
    delete env["USERPROFILE"];
    env["PATH"] = dirname(caches.USERPROFILE);
    launch("snapshot-sqlite", caches.LOCALAPPDATA);
    delete env["XDG_CACHE_HOME"];
    launch("resolve-security-md", caches.LOCALAPPDATA);
    await expect(readFile(marker)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test.skipIf(process.platform === "win32")(
  "preserves helper argument bytes, stdin, and exit status",
  async () => {
    const root = await temporaryDirectory();
    const launcher = await installHelper(
      join(root, "plugin with spaces"),
      `import { readFileSync } from "node:fs";
const payload = Buffer.from(readFileSync(3, "ascii").trim(), "hex");
console.log(JSON.stringify({
  args: process.argv.slice(2),
  payload: payload.toString("hex"),
  stdin: readFileSync(0).toString("hex"),
}));
process.exitCode = 23;
`,
    );
    const argument = 'space "quote" back\\slash\nline\t雪';
    const largeArgument = "x".repeat(70_000);
    const input = Buffer.from("original stdin\n\0tail");
    const result = spawnSync(
      "/bin/sh",
      [
        "-c",
        'exec "$1" --helper probe "$2" "" "raw-$(printf \'\\377\')" "$3"',
        "helper-test",
        launcher,
        argument,
        largeArgument,
      ],
      {
        input,
        encoding: "utf8",
        env: { ...process.env, CODEX_MCP_NODE_PATH: node },
        maxBuffer: Infinity,
      },
    );
    expect(result.status, result.stderr || result.error?.message).toBe(23);
    expect(result.stderr).toBe("");
    const expectedPayload = Buffer.concat([
      Buffer.from(
        [
          process.env["HOME"] === undefined ? "" : "x",
          process.env["HOME"] ?? "",
          "probe",
          argument,
          "",
          "raw-",
        ].join("\0"),
      ),
      Buffer.from([0xff, 0]),
      Buffer.from(largeArgument + "\0"),
    ]);
    expect(JSON.parse(result.stdout)).toEqual({
      args: ["--helper"],
      payload: expectedPayload.toString("hex"),
      stdin: input.toString("hex"),
    });
  },
);

const busybox = process.platform === "linux" ? Bun.which("busybox") : null;
test
  .skipIf(process.platform === "win32")
  .each([
    { shell: "system shell", interpreter: [] },
    ...(busybox
      ? [{ shell: "BusyBox ash", interpreter: [busybox, "ash"] }]
      : []),
  ])(
  "launches argument-only helpers with closed stdin ($shell)",
  async ({ interpreter }) => {
    const root = await temporaryDirectory();
    const launcher = await installHelper(
      join(root, "plugin with spaces"),
      `import { readFileSync } from "node:fs";
const payload = Buffer.from(readFileSync(3, "ascii").trim(), "hex");
console.log(JSON.stringify({ payload: payload.toString("hex") }));
process.exitCode = 23;
`,
    );
    const result = spawnSync(
      "/bin/sh",
      [
        "-c",
        'exec 0<&-; exec "$@"',
        "helper-test",
        ...interpreter,
        launcher,
        "--helper",
        "probe",
        "argument with spaces",
      ],
      {
        encoding: "utf8",
        env: { ...process.env, CODEX_MCP_NODE_PATH: node },
      },
    );
    expect(result.status, result.stderr || result.error?.message).toBe(23);
    expect(result.stderr).toBe("");
    expect(JSON.parse(result.stdout)).toEqual({
      payload: Buffer.from(
        [
          process.env["HOME"] === undefined ? "" : "x",
          process.env["HOME"] ?? "",
          "probe",
          "argument with spaces",
          "",
        ].join("\0"),
      ).toString("hex"),
    });
  },
);

for (const mode of ["managed", "PATH"] as const) {
  test.skipIf(process.platform !== "darwin")(
    `resolves security policy with ${mode} Node and filesystem writes denied`,
    async () => {
      const root = await temporaryDirectory();
      const repository = join(root, "repository with spaces");
      await mkdir(join(repository, "service"), { recursive: true });
      await writeFile(join(repository, "SECURITY.md"), "root policy\n");
      await writeFile(
        join(repository, "service", "SECURITY.md"),
        "scoped policy\n",
      );
      const result = spawnSync(
        "/usr/bin/sandbox-exec",
        [
          "-p",
          "(version 1) (allow default) (deny file-write*)",
          join(PLUGIN_ROOT, "scripts", "launch_codex_security_mcp"),
          "--helper",
          "resolve-security-md",
          "--repo",
          repository,
          "--scope",
          "service",
          "--out",
          "-",
        ],
        {
          encoding: "utf8",
          env: {
            ...process.env,
            CODEX_MCP_NODE_PATH: mode === "managed" ? node : "",
            CODEX_BROWSER_USE_NODE_PATH: "",
            CODEX_ELECTRON_RESOURCES_PATH: "",
            CODEX_CLI_PATH: "",
            XDG_CACHE_HOME: join(root, "unused cache"),
            PATH: dirname(node),
          },
        },
      );
      expect(result.status, result.stderr || result.error?.message).toBe(0);
      expect(result.stderr).toBe("");
      expect(result.stdout).toContain("root policy\n");
      expect(result.stdout).toContain("scoped policy\n");
    },
  );
}

for (const [signal, exitCode] of [
  ["SIGTERM", 23],
  ["SIGINT", 130],
  ["SIGHUP", 129],
] as const) {
  test.skipIf(process.platform === "win32")(
    `forwards ${signal} and waits for the helper`,
    async () => {
      const root = await temporaryDirectory();
      const launcherPath = await installHelper(
        root,
        `import { readFileSync } from "node:fs";
readFileSync(3);
process.on("SIGTERM", () => process.exit(23));
console.log(JSON.stringify({ pid: process.pid }));
setInterval(() => {}, 1000);
`,
      );
      const launcher = Bun.spawn([launcherPath, "--helper", "probe"], {
        env: { ...process.env, CODEX_MCP_NODE_PATH: node },
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
      });
      let helperPid: number | undefined;
      let deadline: ReturnType<typeof setTimeout> | undefined;
      try {
        const reader = launcher.stdout.getReader();
        const ready = await reader.read();
        reader.releaseLock();
        expect(ready.done).toBe(false);
        helperPid = JSON.parse(new TextDecoder().decode(ready.value)).pid;
        launcher.kill(signal);
        const result = await Promise.race([
          launcher.exited,
          new Promise<never>((_, reject) => {
            deadline = setTimeout(
              () => reject(new Error("The helper did not terminate.")),
              5000,
            );
          }),
        ]);
        expect(result).toBe(exitCode);
        expect(() => process.kill(helperPid!, 0)).toThrow("ESRCH");
        expect(await new Response(launcher.stderr).text()).toBe("");
      } finally {
        if (deadline !== undefined) clearTimeout(deadline);
        if (launcher.exitCode === null) launcher.kill("SIGKILL");
        if (helperPid !== undefined) {
          try {
            process.kill(helperPid, "SIGKILL");
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
          }
        }
        await launcher.exited;
      }
    },
  );
}

test.each(["server", "helper"] as const)(
  "starts the packaged %s with managed Node and an empty PATH",
  async (mode) => {
    const root = await temporaryDirectory("codex-security-node-");
    const config = JSON.parse(
      await readFile(join(PLUGIN_ROOT, ".mcp.json"), "utf8"),
    ).mcpServers["codex-security"] as {
      command: string;
      args: string[];
      env_vars: string[];
    };
    expect(config.env_vars).toContain("CODEX_MCP_NODE_PATH");
    let managedNode: string;
    const marker = join(root, "managed-node-used");
    if (process.platform !== "win32") {
      managedNode = join(root, "managed node");
      const quote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`;
      await writeFile(
        managedNode,
        `#!/bin/sh\nprintf used > ${quote(marker)}\nexec ${quote(node)} "$@"\n`,
      );
      await chmod(managedNode, 0o700);
    } else {
      const directory = join(root, "%RUNTIME%");
      await mkdir(directory);
      managedNode = join(directory, "node.cmd");
      await writeFile(
        managedNode,
        `@echo used>"${marker}"\r\n@"${node}" %*\r\n`,
      );
    }
    const launcher = join(PLUGIN_ROOT, config.command);
    const windows = process.platform === "win32";
    const args =
      mode === "helper"
        ? [
            "--helper",
            "resolve-security-md",
            "--repo",
            "repository with spaces",
            "--scope",
            ".",
            "--out",
            "output with spaces/guidance.md",
          ]
        : config.args;
    if (mode === "helper") {
      await mkdir(join(root, "repository with spaces"));
      await writeFile(
        join(root, "repository with spaces", "SECURITY.md"),
        "helper policy\n",
      );
    }
    const result = spawnSync(
      windows ? (process.env["ComSpec"] ?? "cmd.exe") : launcher,
      windows
        ? [
            "/d",
            "/s",
            "/c",
            `""${launcher}.cmd" ${args.map((arg) => `"${arg}"`).join(" ")}"`,
          ]
        : args,
      {
        cwd: mode === "helper" ? root : PLUGIN_ROOT,
        env: {
          PATH: "",
          HOME: root,
          USERPROFILE: root,
          LOCALAPPDATA: root,
          XDG_CACHE_HOME: root,
          ...(process.env["SystemRoot"] === undefined
            ? {}
            : { SystemRoot: process.env["SystemRoot"] }),
          CODEX_MCP_NODE_PATH: managedNode,
          RUNTIME: "other-runtime",
        },
        encoding: "utf8",
        // Bun 1.3.14 can report an immediate ETIMEDOUT for synchronous
        // Windows .cmd launches. The enclosing test timeout still bounds it.
        ...(windows ? {} : { timeout: 10_000 }),
        windowsHide: true,
        windowsVerbatimArguments: windows,
        input:
          mode === "server"
            ? JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "initialize",
                params: {
                  protocolVersion: "2025-11-25",
                  capabilities: {},
                  clientInfo: { name: "launcher-test", version: "1.0.0" },
                },
              }) + "\n"
            : undefined,
      },
    );
    expect(result.status, result.stderr || result.error?.message).toBe(0);
    if (mode === "helper") {
      expect(result.stdout).toBe("");
      expect(
        await readFile(join(root, "output with spaces", "guidance.md"), "utf8"),
      ).toContain("helper policy");
    } else {
      expect(JSON.parse(result.stdout).result.serverInfo.name).toBe(
        "codex-security",
      );
    }
    expect((await readFile(marker, "utf8")).trim()).toBe("used");
  },
);

test.skipIf(process.platform !== "win32")(
  "returns helper status to a calling batch file and ignores repository Node candidates",
  async () => {
    const root = await temporaryDirectory();
    const runtime = join(root, "runtime with spaces");
    const repository = join(root, "repository with spaces");
    await mkdir(runtime);
    await mkdir(repository);
    const managedNode = join(runtime, "node.exe");
    await copyFile(node, managedNode);
    const batchNode = join(runtime, "managed-node.cmd");
    await writeFile(batchNode, `@"${managedNode}" %*\r\n`);
    await writeFile(join(repository, "SECURITY.md"), "repository policy\n");
    await mkdir(join(repository, "%POLICY%"));
    await writeFile(
      join(repository, "%POLICY%", "SECURITY.md"),
      "literal percent policy\n",
    );
    await mkdir(join(repository, "other"));
    await writeFile(join(repository, "other", "SECURITY.md"), "wrong policy\n");
    await writeFile(join(repository, "node.exe"), "repository executable");
    await writeFile(
      join(repository, "node.cmd"),
      "@echo repository-node-executed\r\n@exit /b 99\r\n",
    );
    const caller = join(root, "caller.cmd");
    const launcher = join(
      PLUGIN_ROOT,
      "scripts",
      "launch_codex_security_mcp.cmd",
    );
    await writeFile(
      caller,
      [
        "@echo off",
        `call "${launcher}" --helper resolve-security-md --repo . --scope . --out "../guidance.md"`,
        "echo first-returned:%errorlevel%",
        `call "${launcher}" --helper resolve-security-md --repo . --scope missing`,
        "echo second-returned:%errorlevel%",
        'set "literal_scope=%%POLICY%%"',
        'set "literal_output=../%%OUTPUT%%.md"',
        `call "${launcher}" --helper resolve-security-md --repo . --scope "%%literal_scope%%" --out "%%literal_output%%"`,
        "echo percent-returned:%errorlevel%",
        "exit /b 0",
        "",
      ].join("\r\n"),
    );
    for (const mode of ["managed", "PATH", "batch"]) {
      await rm(join(root, "%OUTPUT%.md"), { force: true });
      const result = runBatch(`"${caller}"`, repository, {
        PATH: mode === "PATH" ? runtime : "",
        PATHEXT: ".CMD;.EXE;.BAT;.COM",
        HOME: root,
        USERPROFILE: root,
        LOCALAPPDATA: root,
        XDG_CACHE_HOME: root,
        POLICY: "other",
        OUTPUT: "wrong",
        ...(mode === "managed"
          ? { CODEX_MCP_NODE_PATH: managedNode }
          : mode === "batch"
            ? { CODEX_MCP_NODE_PATH: batchNode }
            : {}),
      });
      expect(result.status, result.stderr || result.error?.message).toBe(0);
      expect(result.stdout).toBe(
        "first-returned:0\r\nsecond-returned:2\r\npercent-returned:0\r\n",
      );
      expect(result.stderr).toContain("scan scope does not exist");
      expect(await readFile(join(root, "guidance.md"), "utf8")).toContain(
        "repository policy",
      );
      expect(await readFile(join(root, "%OUTPUT%.md"), "utf8")).toContain(
        "literal percent policy",
      );
    }
  },
);
