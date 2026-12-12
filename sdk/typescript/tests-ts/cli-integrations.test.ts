import { describe, expect, setDefaultTimeout, test } from "bun:test";
import {
  link,
  mkdir,
  readFile,
  readdir,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { basename, join, resolve, sep } from "node:path";
import { homedir } from "node:os";
import { startMcpClient } from "../../../plugins/codex-security/mcp-app/tests/support/mcp-client.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { runCommand } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const cliTestTimeoutMs = Number(
  process.env["CODEX_SECURITY_TEST_TIMEOUT_MS"] ?? 30_000,
);
setDefaultTimeout(cliTestTimeoutMs);

const cli = join(import.meta.dir, "../src/cli.ts");
const defaultLauncher = { command: process.execPath, args: [cli, "--mcp"] };

function runFrom(cwd: string, env: NodeJS.ProcessEnv, ...args: string[]) {
  return runCommand(process.execPath, [cli, ...args], {
    env,
    cwd,
    timeout: cliTestTimeoutMs,
  });
}

async function isolatedCli(root: string, environment: NodeJS.ProcessEnv = {}) {
  const home = join(root, "home");
  const project = join(root, "project");
  await Promise.all([mkdir(home), mkdir(project)]);
  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    APPDATA: join(home, "AppData", "Roaming"),
    LOCALAPPDATA: join(home, "AppData", "Local"),
    XDG_CACHE_HOME: join(root, "cache"),
    XDG_CONFIG_HOME: join(root, "config"),
    XDG_DATA_HOME: join(root, "data"),
    CODEX_HOME: join(root, "codex"),
    CI: "1",
    ...environment,
  };
  return {
    home,
    project,
    env,
    run: (...args: string[]) => runFrom(project, env, ...args),
    inSubprocess: (name: string) =>
      runTestInSubprocess(import.meta.path, name, env, project),
  };
}

describe("integration command dispatch", () => {
  test("inspects integration commands before either installer can act", async () => {
    await using temp = await scopedTemporaryDirectory("cli-inspection-");
    const { home, project, run } = await isolatedCli(temp.path);
    for (const args of [
      ["skills", "add", "--no-global", "--schema", "--json"],
      ["--json", "codex-security", "mcp", "add", "--agent=amp", "--schema"],
    ]) {
      const result = await run(...args);
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout).options.properties.noGlobal.type).toBe(
        "boolean",
      );
    }
    const version = await run("skill", "add", "--version");
    expect(version.status, version.stderr).toBe(0);
    expect(version.stdout).toMatch(/^\d+\.\d+\.\d+/);
    const help = await run("--mcp", "--help");
    expect(help.status, help.stderr).toBe(0);
    expect(help.stdout).toContain("Usage: codex-security");
    expect(await readdir(home)).toEqual([]);
    expect(await readdir(project)).toEqual([]);
  });

  test.each([
    ["mcp add --agent=cursor --command --no-global", "--command"],
    ["skills add surplus", "Unexpected positional argument"],
    ["skills add --scope=user --no-global", "conflicts with --no-global"],
    ["mcp add --agent=cursor --all", "Choose --all or --agent"],
    [
      "mcp add --agent=cursor --exec=server --package=server",
      "Choose one of --exec, --package or --command",
    ],
    [
      "mcp add --agent=cursor --arg=--mcp",
      "Use --arg with --exec or --package",
    ],
    ["mcp add --agent=amp --filter-output --llms", "--filter-output"],
    ["skills add --no-glboal", "--no-glboal"],
    ["skills add --depth=NaN", "depth"],
    ["mcp add --agent amp --no-global", "Amp supports only --scope user"],
    [
      "mcp add --agent=cursor --agent=claude-desktop --no-global",
      "does not support project registration",
    ],
  ])(
    "rejects %s before writing a client configuration",
    async (args, message) => {
      await using temp = await scopedTemporaryDirectory("cli-inspection-");
      const { home, project, run } = await isolatedCli(temp.path);
      const result = await run(...args.split(" "));
      expect(result.status).toBe(2);
      expect(result.stderr).toContain(message);
      expect(await readdir(home)).toEqual([]);
      expect(await readdir(project)).toEqual([]);
    },
  );

  test.each([
    { group: "mcp", term: "read-only info tool" },
    { group: "skills", term: "Codex Security plugin" },
  ])(
    "$group help identifies the integration being managed",
    async ({ group, term }) => {
      await using temp = await scopedTemporaryDirectory(
        "cli-integration-help-",
      );
      const { run } = await isolatedCli(temp.path);
      const result = await run(group, "--help");
      expect(result.status).toBe(0);
      expect(result.stdout.replace(/\s+/gu, " ")).toContain(term);
    },
  );

  test.each([
    ["zsh", "cs skill ls --format=json --de --json", 4, "--depth:"],
    ["zsh", "cs info --co --mcp --help --update --schema", 2, "--config:"],
    ["bash", "codex-security scan --mode d --mcp --format=invalid", 3, "deep"],
    ["bash", "cs scan --mode", 3, "standard\vdeep"],
    ["bash", "cs exploitability check --format ht", undefined, "html"],
    ["zsh", "cs info --format=ya --help", 2, "--format=yaml"],
    ["bash", "cs info --format=ya", undefined, "--format=yaml"],
    ["bash", "cs scan --mode =", 3, "standard\vdeep"],
    ["bash", "cs info --format = ya", 4, "yaml"],
    ["bash", "cs --token-limit = 50 scan --format m", undefined, ""],
    [
      "bash",
      "cs --token-limit = 50 exploitability check --format h",
      undefined,
      "html",
    ],
    [
      "bash",
      "cs --format = h --token-limit = 50 exploitability check",
      3,
      "html",
    ],
    ["bash", "cs --filter-output = login scan --mode = d", undefined, "deep"],
    ["bash", "cs scan --format=m", undefined, ""],
    ["bash", "cs scans rerun --format m", undefined, ""],
    ["bash", "cs scans --format m resume", 3, ""],
    ["bash", "cs scan -- --format=j", undefined, ""],
    [
      "bash",
      "cs exploitability --filter-output check run start --format h",
      undefined,
      "",
    ],
    [
      "bash",
      "cs exploitability run finalize --format=h",
      undefined,
      "--format=html",
    ],
    ["bash", "cs --format m scan .", 2, ""],
    ["bash", "cs --format h exploitability check", 2, "html"],
    ["bash", "cs validate --format j --scan saved", 3, "json\vjsonl"],
    ["bash", "cs validate --format j -- --scan", 3, ""],
    ["bash", "cs logout --format j", undefined, ""],
    ["bash", "cs login --format=js", undefined, ""],
    ["bash", "cs login status --format j", undefined, "json\vjsonl"],
    ["bash", "cs validate --format js", undefined, ""],
    ["bash", "cs validate --scan saved --format js", undefined, "json\vjsonl"],
    ["bash", "cs --unknown = sk", 3, ""],
    ["nushell", "cs --unknown=sk", undefined, "[]"],
    ["fish", "cs skills add --scope=pro", undefined, "--scope=project"],
    ["nushell", "cs info --format=js", undefined, '"value":"--format=json"'],
    ["fish", "cs scans sh", undefined, "show\t"],
    ["nushell", "cs sk", undefined, '"value":"skills"'],
  ] as const)(
    "%s completes %s at the supplied cursor without dispatching",
    async (shell, words, index, candidate) => {
      await using temp = await scopedTemporaryDirectory("cli-shell-word-");
      const { home, project, run } = await isolatedCli(temp.path, {
        COMPLETE: shell,
        _COMPLETE_INDEX: index?.toString(),
        PATH: join(temp.path, "no-package-runners"),
        CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY: "1",
      });
      const result = await run("--", ...words.split(" "));
      expect(result.status).toBe(0);
      if (shell === "bash") expect(result.stdout).toBe(candidate);
      else expect(result.stdout).toContain(candidate);
      expect(result.stderr).toBe("");
      expect(await readdir(home)).toEqual([]);
      expect(await readdir(project)).toEqual([]);
    },
  );

  test("empty completion callbacks emit the shell registration script", async () => {
    await using temp = await scopedTemporaryDirectory("cli-shell-script-");
    const { run } = await isolatedCli(temp.path, { COMPLETE: "zsh" });
    const result = await run();
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("#compdef codex-security");
    expect(result.stdout).toContain("#compdef cs");
    expect(result.stdout).toContain("_files");
  });

  test("generated completion scripts preserve file fallback", async () => {
    await using temp = await scopedTemporaryDirectory("cli-fallback-");
    const { run } = await isolatedCli(temp.path);
    const fish = await run("completions", "fish");
    expect(fish.stdout).toContain("--command cs");
    expect(fish.stdout).not.toContain("--exclusive");
    expect((await run("completions", "nushell")).stdout).toContain(
      "is-empty) { null }",
    );
    expect((await run("completions", "zsh")).stdout).toContain("_files");
  });

  test("manifest examples keep the policy command copyable and label scan summaries", async () => {
    await using temp = await scopedTemporaryDirectory("cli-examples-");
    const { run } = await isolatedCli(temp.path);
    const result = await run("--llms-full");
    expect(result.stdout).toMatch(
      /policy \. --output-dir \.\.\/policy-draft --json[ \t]*$/mu,
    );
    expect(result.stdout).toContain("> ../scan-result.json");
  });

  test("the command manifest includes integration leaves without installing them", async () => {
    await using temp = await scopedTemporaryDirectory(
      "cli-integration-discovery-",
    );
    const { home, project, run } = await isolatedCli(temp.path);
    const manifest = await run("--llms", "--json");
    expect(manifest.status).toBe(0);
    const commands = JSON.parse(manifest.stdout).commands.map(
      (entry: { name: string }) => entry.name,
    );
    for (const command of [
      "completions",
      "mcp add",
      "mcp doctor",
      "skills add",
      "skills list",
    ])
      expect(commands).toContain(command);
    expect(await readdir(home)).toEqual([]);
    expect(await readdir(project)).toEqual([]);
  });

  test("registers selected clients from the installed SDK with no package runners on PATH", async () => {
    await using temp = await scopedTemporaryDirectory("cli-project-clients-");
    const { home, project, run } = await isolatedCli(temp.path, {
      PATH: join(temp.path, "no-executables"),
      npm_config_user_agent: "pnpm/11",
      npm_execpath: join(temp.path, "unavailable-pnpm.cjs"),
    });
    await mkdir(join(project, ".cursor"));
    const decoy = join(project, "node_modules", "add-mcp");
    await mkdir(decoy, { recursive: true });
    await writeFile(
      join(decoy, "package.json"),
      JSON.stringify({ name: "add-mcp", main: "missing.js" }),
    );
    const local = await run("mcp", "add", "--no-global", "--json");
    expect(local.status).toBe(0);
    expect(JSON.parse(local.stdout)).toMatchObject({
      agents: ["Cursor"],
      command: expect.stringMatching(/ --mcp$/u),
    });
    const projectConfig = JSON.parse(
      await readFile(join(project, ".cursor", "mcp.json"), "utf8"),
    );
    expect(projectConfig.mcpServers["codex-security"]).toEqual(defaultLauncher);
    expect(await readdir(home)).toEqual([]);
    const global = await run(
      "mcp",
      "add",
      "--agent=amp",
      "--agent",
      "amp",
      "--command",
      "my-tool --mcp",
      "--json",
    );
    expect(global.status).toBe(0);
    expect(JSON.parse(global.stdout)).toMatchObject({
      agents: ["Amp"],
      command: "my-tool --mcp",
    });
    const userConfig = JSON.parse(
      await readFile(join(home, ".config", "amp", "settings.json"), "utf8"),
    );
    expect(userConfig["amp.mcpServers"]["codex-security"]).toEqual({
      command: "my-tool",
      args: ["--mcp"],
    });
  });

  test("refreshes a user registration and starts the same CLI in another directory", async () => {
    await using temp = await scopedTemporaryDirectory("cli-mcp-refresh-");
    const { env, run } = await isolatedCli(temp.path, {
      PATH: join(temp.path, "no-executables"),
    });
    await mkdir(env.CODEX_HOME);
    const file = join(env.CODEX_HOME, "config.toml");
    await writeFile(
      file,
      `[mcp_servers.codex-security]
command = "npx"
args = ["--yes", "@openai/codex-security", "--mcp"]
`,
    );
    const result = await run("mcp", "add", "--agent=codex", "--json");
    expect(result.status, result.stderr).toBe(0);
    const config = Bun.TOML.parse(await readFile(file, "utf8")) as {
      mcp_servers: { "codex-security": typeof defaultLauncher };
    };
    const launcher = config.mcp_servers["codex-security"];
    expect(launcher).toEqual(defaultLauncher);
    const client = await startMcpClient(
      { ...launcher, cwd: temp.path, env: env as Record<string, string> },
      "cli-registration-test",
    );
    try {
      expect(client.getServerVersion()?.name).toBe("codex-security");
    } finally {
      await client.close();
    }
  });

  test("empty scopes require explicit targets and --all registers compatible project clients", async () => {
    await using temp = await scopedTemporaryDirectory("cli-mcp-targets-");
    const { project, home, run } = await isolatedCli(temp.path, {
      PATH: join(temp.path, "no-executables"),
    });
    for (const scope of ["project", "user"]) {
      const result = await run("mcp", "add", "--scope", scope);
      expect(result.status).toBe(2);
      expect(result.stderr).toContain("--agent");
      expect(result.stderr).toContain("--all");
      expect(await readdir(project)).toEqual([]);
      expect(await readdir(home)).toEqual([]);
    }
    const result = await run(
      "mcp",
      "add",
      "--scope=project",
      "--all",
      "--json",
    );
    expect(result.status, result.stderr).toBe(0);
    expect(JSON.parse(result.stdout).agents).toContain("Cursor");
    expect(JSON.parse(result.stdout).agents.length).toBeGreaterThan(1);
    expect(await readdir(home)).toEqual([]);
  });

  test("user detection follows the configured Codex profile", async () => {
    await using temp = await scopedTemporaryDirectory("cli-mcp-codex-home-");
    const profile = join(temp.path, "custom-profile");
    const { home, run } = await isolatedCli(temp.path, { CODEX_HOME: profile });
    await mkdir(profile);
    const httpsUrl = "hTtPs://mcp.example.invalid/MCP?mode=ReadOnly";
    const result = await run("mcp", "add", "--command", httpsUrl, "--json");
    expect(result.status, result.stderr).toBe(0);
    expect(JSON.parse(result.stdout).agents).toEqual(["Codex"]);
    const config = Bun.TOML.parse(
      await readFile(join(profile, "config.toml"), "utf8"),
    );
    expect(config).toMatchObject({
      mcp_servers: { "codex-security": { url: httpsUrl } },
    });
    expect(await readdir(home)).toEqual([]);
  });

  const launchers = "MCP registration preserves the selected launcher";
  test(launchers, async () => {
    await using temp = await scopedTemporaryDirectory("cli-mcp-launcher-");
    const isolated = await isolatedCli(temp.path);
    if (isolated.inSubprocess(launchers)) return;
    const home = homedir();
    const { expectCliExit } = await import("./support/cli-expect.js");
    const executable = String.raw`C:\Program Files\tool's "server".exe`;
    const filename = "server with spaces.exe";
    await mkdir("server");
    await writeFile(filename, "", { mode: 0o700 });
    const args = ["--mcp", "", "two words", "--json", "one=two"];
    const httpUrl = "HTTP://mcp.example.invalid/MCP?mode=ReadOnly";
    const nonAsciiScheme = "httpſ://mcp.example.invalid";
    for (const [launcher, expected] of [
      // Re-register the command entry produced by older versions for this URL.
      [[`--exec=${httpUrl}`], { command: httpUrl, args: [] }],
      [[`--command=${httpUrl}`], { url: httpUrl }],
      [[`--command=${nonAsciiScheme}`], { command: nonAsciiScheme, args: [] }],
      [
        ["--exec", executable, ...args.map((value) => `--arg=${value}`)],
        { command: executable, args },
      ],
      [
        ["--package=@acme/server", "--arg=--mcp"],
        { command: "npx", args: ["--yes", "--", "@acme/server", "--mcp"] },
      ],
      [
        [
          String.raw`--command=node C:\tools\server.js --label="two words" --mcp`,
        ],
        {
          command: "node",
          args: [String.raw`C:\tools\server.js`, "--label=two words", "--mcp"],
        },
      ],
      ...[
        resolve(filename),
        "." + sep + filename,
        join("..", basename(process.cwd()), filename),
      ].map(
        (command) => [[`--command=${command}`], { command, args: [] }] as const,
      ),
      [
        [`--command=.\\"${filename}" --mcp`],
        { command: `.\\${filename}`, args: ["--mcp"] },
      ],
      [
        ['--command=/usr/bin/node "server entry.js" --mcp'],
        { command: "/usr/bin/node", args: ["server entry.js", "--mcp"] },
      ],
    ] as const) {
      await expectCliExit(
        0,
        ["mcp", "add", "--agent=cursor", "--agent=amp", "--json", ...launcher],
        undefined,
      );
      const cursor = JSON.parse(
        await readFile(join(home, ".cursor", "mcp.json"), "utf8"),
      );
      const amp = JSON.parse(
        await readFile(join(home, ".config", "amp", "settings.json"), "utf8"),
      );
      expect(cursor.mcpServers["codex-security"]).toEqual(expected);
      expect(amp["amp.mcpServers"]["codex-security"]).toEqual(expected);
    }
  });

  test("project registration keeps linked configurations inside the project", async () => {
    await using temp = await scopedTemporaryDirectory("cli-project-links-");
    const { home, project, run } = await isolatedCli(temp.path);
    const dir = join(project, ".cursor");
    const external = join(home, "mcp.json");
    const register = () =>
      run("mcp", "add", "--agent=cursor", "--no-global", "--json");
    await writeFile(external, "{}");
    await symlink(home, dir, process.platform === "win32" ? "junction" : "dir");
    expect((await register()).status).toBe(2);
    await unlink(dir);
    await mkdir(dir);
    await link(external, join(dir, "mcp.json"));
    expect((await register()).status).toBe(2);
    expect(await readFile(external, "utf8")).toBe("{}");
  });

  test.each(["mcp_servers", "mcp_servers.codex-security"])(
    "Codex registration does not overwrite a non-table %s",
    async (key) => {
      await using temp = await scopedTemporaryDirectory("mcp-invalid-");
      const { env, run } = await isolatedCli(temp.path);
      await mkdir(env.CODEX_HOME);
      const config = join(env.CODEX_HOME, "config.toml");
      const original = `${key} = 2026-01-01\n`;
      await writeFile(config, original);
      const result = await run("mcp", "add", "--agent=codex");
      expect(result.status, result.stderr).toBe(2);
      expect(result.stderr).toContain("Invalid Codex MCP");
      expect(await readFile(config, "utf8")).toBe(original);
    },
  );

  test("initial Codex registration preserves mixed TOML arrays in other servers", async () => {
    await using temp = await scopedTemporaryDirectory("mcp-register-");
    const { env, run } = await isolatedCli(temp.path);
    await mkdir(env.CODEX_HOME);
    const config = join(env.CODEX_HOME, "config.toml");
    await writeFile(
      config,
      `[mcp_servers.other]
command = "other"
env_vars = ["ONE", { name = "TWO", source = "local" }]
`,
    );
    const result = await run("mcp", "add", "--agent=codex", "--json");
    expect(result.status, result.stderr).toBe(0);
    expect(Bun.TOML.parse(await readFile(config, "utf8"))).toEqual({
      mcp_servers: {
        "codex-security": defaultLauncher,
        other: {
          command: "other",
          env_vars: ["ONE", { name: "TWO", source: "local" }],
        },
      },
    });
  });

  test("Codex registration retains server preferences across launcher updates", async () => {
    await using temp = await scopedTemporaryDirectory("mcp-policy-");
    const { env, run } = await isolatedCli(temp.path);
    await mkdir(env.CODEX_HOME);
    const config = join(env.CODEX_HOME, "config.toml");
    await writeFile(
      config,
      `[mcp_servers.codex-security]
command = "example-server"
env = { MODE = "example" }
enabled = false
disabled_tools = ["info"]
[mcp_servers.other]
command = "other"
`,
    );
    const result = await run("mcp", "add", "--json");
    expect(result.status, result.stderr).toBe(0);
    expect(Bun.TOML.parse(await readFile(config, "utf8"))).toEqual({
      mcp_servers: {
        "codex-security": {
          ...defaultLauncher,
          enabled: false,
          disabled_tools: ["info"],
        },
        other: { command: "other" },
      },
    });
    const unchanged = "# user notes\n" + (await readFile(config, "utf8"));
    await writeFile(config, unchanged);
    expect((await run("mcp", "add", "--agent=codex", "--json")).status).toBe(0);
    expect(await readFile(config, "utf8")).toBe(unchanged);
  });

  test.each([
    ["sample-server", 'command = "sample-server"\nenv = { MODE = "test" }'],
    ["https://mcp.example.invalid", 'url = "https://mcp.example.invalid"'],
  ])(
    "Codex keeps the existing config for %s with implicit launcher defaults",
    async (command, settings) => {
      await using temp = await scopedTemporaryDirectory("mcp-defaults-");
      const { env, run } = await isolatedCli(temp.path);
      await mkdir(env.CODEX_HOME);
      const path = join(env.CODEX_HOME, "config.toml");
      const original = `# Server settings\n[mcp_servers.codex-security]\n${settings}\n`;
      await writeFile(path, original);
      const result = await run(
        "mcp",
        "add",
        "--agent=codex",
        "--command",
        command,
        "--json",
      );
      expect(result.status, result.stderr).toBe(0);
      expect(await readFile(path, "utf8")).toBe(original);
    },
  );

  const grouping = "lists installed guidance at the selected grouping depth";
  test(grouping, async () => {
    await using temp = await scopedTemporaryDirectory("cli-skill-grouping-");
    const isolated = await isolatedCli(temp.path);
    if (isolated.inSubprocess(grouping)) return;
    const project = process.cwd();
    const home = homedir();
    const { main } = await import("../src/cli.js");
    const { captureCli } = await import("./support/cli-run.js");
    async function run(...args: string[]) {
      const stdout = captureCli(main, "stdout");
      expect(await stdout.run(args, undefined)).toBe(0);
      return stdout.text();
    }
    const skills = await run(
      "skill",
      "add",
      "--no-global",
      "--depth=0",
      "--json",
    );
    const installed = JSON.parse(skills).skills;
    expect(installed).toHaveLength(1);
    expect(installed[0]).toStartWith(project);
    const list = await run("skill", "ls", "--depth=0", "--json");
    expect(JSON.parse(list)).toMatchObject([
      {
        name: "codex-security",
        installed: true,
        locations: [{ scope: "project", path: join(installed[0], "SKILL.md") }],
      },
    ]);
    const human = await run("skills", "list", "--depth", "0");
    expect(human).toContain("1 skill (1 installed)");
    const elsewhere = await runFrom(
      isolated.project,
      process.env,
      "skills",
      "list",
      "--depth=0",
      "--json",
    );
    expect(elsewhere.status, elsewhere.stderr).toBe(0);
    expect(JSON.parse(elsewhere.stdout)).toMatchObject([
      { installed: false, locations: [] },
    ]);
    await run("skills", "add", "--scope=user", "--depth=0", "--json");
    const combined = await run("skills", "list", "--depth=0", "--json");
    expect(JSON.parse(combined)[0].locations).toEqual([
      { scope: "project", path: join(installed[0], "SKILL.md") },
      {
        scope: "user",
        path: join(home, ".agents", "skills", "codex-security", "SKILL.md"),
      },
    ]);
    const defaultList = await run("skills", "list");
    expect(defaultList).toContain("Skill grouping depth: 1");
  });
});

test("project skills cannot replace a source directory through an internal link", async () => {
  await using tmp = await scopedTemporaryDirectory("cli-skill-links-");
  const { project, run } = await isolatedCli(tmp.path);
  const src = join(project, "src");
  const file = join(src, "codex-security", "source.ts");
  await mkdir(join(src, "codex-security"), { recursive: true });
  await writeFile(file, "keep");
  await mkdir(join(project, ".agents"));
  await symlink(
    src,
    join(project, ".agents", "skills"),
    process.platform === "win32" ? "junction" : "dir",
  );
  expect(
    (await run("skills", "add", "--scope=project", "--depth=0", "--json"))
      .status,
  ).toBe(2);
  expect(await readFile(file, "utf8")).toBe("keep");
});

test("registration combines project edits through a directory alias", async () => {
  await using tmp = await scopedTemporaryDirectory("cli-mcp-alias-");
  const { project, run } = await isolatedCli(tmp.path);
  const dir = join(project, ".cursor");
  await mkdir(dir);
  await symlink(
    dir,
    join(project, ".vscode"),
    process.platform === "win32" ? "junction" : "dir",
  );
  const path = join(dir, "mcp.json");
  await writeFile(path, "{}");
  const result = await run(
    "mcp",
    "add",
    "--agent=cursor",
    "--agent=vscode",
    "--scope=project",
    "--json",
  );
  expect(result.status, result.stderr).toBe(0);
  const json = JSON.parse(await readFile(path, "utf8"));
  for (const key of ["servers", "mcpServers"])
    expect(json[key]["codex-security"]).toBeDefined();
});

test("OpenCode keeps JSONC comments and exact neighboring numbers", async () => {
  await using tmp = await scopedTemporaryDirectory("cli-mcp-opencode-");
  const { project, run } = await isolatedCli(tmp.path);
  const path = join(project, "opencode.jsonc");
  for (const body of [
    "",
    '{"mcp":{"servers":{"other":{"timeout":9007199254740993}}}}',
  ]) {
    await writeFile(path, "// keep\n" + body);
    const result = await run(
      "mcp",
      "add",
      "--agent=opencode",
      "--scope=project",
      "--json",
    );
    expect(result.status, result.stderr).toBe(0);
    const text = await readFile(path, "utf8");
    expect(text).toContain("// keep");
    const mcp = JSON.parse(text.slice(text.indexOf("{"))).mcp;
    expect((body ? mcp.servers : mcp)["codex-security"]).toBeDefined();
    if (body) expect(text).toContain("9007199254740993");
  }
});

test("project skills refuse linked client parents before installing any skills", async () => {
  await using tmp = await scopedTemporaryDirectory("cli-skill-parents-");
  const { project, home, run } = await isolatedCli(tmp.path, {
    CLAUDE_CONFIG_DIR: join(tmp.path, "home", ".claude"),
  });
  await mkdir(join(home, ".claude"));
  const external = join(home, "outside");
  await mkdir(join(external, "skills", "codex-security"), { recursive: true });
  const file = join(external, "skills", "codex-security", "keep.md");
  await writeFile(file, "untouched");
  for (const name of [".agents", ".claude"]) {
    const link = join(project, name);
    await symlink(
      external,
      link,
      process.platform === "win32" ? "junction" : "dir",
    );
    const result = await run(
      "skills",
      "add",
      "--scope",
      "project",
      "--depth",
      "0",
      ...(name === ".agents" ? [] : ["--json"]),
    );
    expect(result.status, result.stderr).toBe(2);
    expect(await readFile(file, "utf8")).toBe("untouched");
    await unlink(link);
    expect(await readdir(project)).toEqual([]);
  }
});

test("registration rejects malformed project config before updating any client", async () => {
  await using tmp = await scopedTemporaryDirectory("cli-invalid-config-");
  const { project, run } = await isolatedCli(tmp.path);
  const dir = join(project, ".cursor");
  await mkdir(dir);
  const file = join(dir, "mcp.json");
  const text = '{ "mcpServers":{ "older":{}';
  await writeFile(file, text);
  const result = await run(
    "mcp",
    "add",
    "--scope",
    "project",
    "--agent",
    "codex",
    "--agent",
    "cursor",
    "--json",
  );
  expect(result.status).toBe(2);
  expect(await readdir(project)).toEqual([".cursor"]);
  expect(await readFile(file, "utf8")).toBe(text);
});

test("registration preserves unrelated TOML and JSONC entries on first install and refresh", async () => {
  const { agents } = await import("add-mcp");
  const { editMcpConfig } = await import("../src/cli-mcp-config.js");
  const edited = editMcpConfig(
    '{"theme":{"type":"dark"}}',
    agents.cursor,
    "test",
    { command: "test", args: [] },
    true,
  );
  expect(JSON.parse(edited!)).toHaveProperty("theme.type", "dark");
  const number = "9007199254740993";
  for (const [agent, original] of [
    [
      agents.codex,
      `# keep me\n[mcp_servers.other]\ncommand="safe"\nbig=${number}\n`,
    ],
    [
      agents.codex,
      `# keep me\n[mcp_servers]\ncodex-security={command="old"}\nother={command="safe",big=${number}}\n`,
    ],
    [
      agents.cursor,
      `{"mcpServers":{ // keep me\n "other":{"command":"safe","big":${number}}}}`,
    ],
  ] as const) {
    const edit = (s: string, command: string) =>
      editMcpConfig(s, agent, "codex-security", { command, args: [] }, true)!;
    const updated = edit(edit(original, "first-launcher"), "second-launcher");
    expect(updated).toContain(number);
    expect(updated).toContain("keep me");
    expect(updated).toContain("safe");
    expect(updated).toContain("second-launcher");
    expect(updated).not.toContain("first-launcher");
  }
});
