import { nodeCommand } from "./support/shell.js";
import { chmod, mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { afterEach, describe, expect, test, mock } from "bun:test";
import {
  accountStatus,
  CodexLoginHandle,
  loginApiKey,
  logout,
  readCodexHomeConfig,
} from "../src/auth.js";
import { PluginBootstrapError } from "../src/index.js";
import { runCodexCommand } from "../src/runtime.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-auth-",
  false,
);

afterEach(cleanup);

const node = nodeCommand();
function command(script: string) {
  return { ...node, args: ["-e", script, "--"] };
}
function login(
  script: string,
  onSuccess: () => void | Promise<void> = () => {},
) {
  return new CodexLoginHandle(
    command(script),
    ["login", "--device-auth"],
    {},
    onSuccess,
  );
}
async function instructions(output: string) {
  const handle = login(`process.stdout.write(${JSON.stringify(output)})`);
  await expect(handle.wait()).resolves.toMatchObject({ success: true });
  return handle;
}
const url = "https://auth.example.test/device";
const ready = `console.error("Open ${url}"); console.error("User code: ABCD-EFGH");`;

async function cancel(handle: CodexLoginHandle) {
  await handle.waitForInstructions({ deviceCode: true });
  handle.cancel();
  const deadline = new AbortController();
  try {
    return await Promise.race([
      handle.wait(),
      delay(5_000, undefined, { signal: deadline.signal }).then(() => {
        throw new Error("Canceled login did not settle.");
      }),
    ]);
  } finally {
    deadline.abort();
  }
}

// The descendant inherits the login pipe and writes only after the native login has exited.
function exitingParent(status: number, afterExit: string) {
  const descendant = `
    setTimeout(() => process.exit(2), 10_000).unref();
    const watcher = setInterval(() => {
      try { process.kill(Number(process.argv[1]), 0); return; }
      catch (error) { if (error.code !== "ESRCH") throw error; }
      clearInterval(watcher);
      ${afterExit}
    }, 25);
  `;
  return `
    const child = require("node:child_process").spawn(
      process.execPath, ["-e", ${JSON.stringify(descendant)}, String(process.pid)],
      {stdio:["ignore","ignore","inherit"]},
    );
    child.once("spawn",()=>process.exit(${status}));
  `;
}

describe("Codex authentication process boundary", () => {
  test("preserves configuration parse details and allows absent configuration", async () => {
    const home = join(
      await temporaryDirectory(),
      "configuration-\u009b-sk-proj-SYNTHETIC_SECRET",
    );
    await mkdir(home);
    const path = join(home, "config.toml");
    const environment = { CODEX_HOME: home };
    await expect(readCodexHomeConfig(environment)).resolves.toEqual({});
    await writeFile(
      path,
      '[model_providers.synthetic\nwire_api = "responses"\n',
    );
    const result = readCodexHomeConfig(environment);
    await expect(result).rejects.toThrow(path);
    await expect(result).rejects.toThrow("Invalid TOML");
    await expect(result).rejects.toMatchObject({
      name: "CodexSecurityError",
      message: expect.stringContaining("illegal character in key"),
      cause: expect.objectContaining({
        message: expect.stringContaining("model_providers.synthetic"),
      }),
    });
    const controller = new AbortController();
    const canceled = new Error("Synthetic configuration cancellation");
    controller.abort(canceled);
    await expect(
      readCodexHomeConfig(environment, controller.signal),
    ).rejects.toBe(canceled);
  });

  test.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "preserves native configuration permission failures",
    async () => {
      const home = await temporaryDirectory();
      const file = join(home, "config.toml");
      await writeFile(file, 'model = "synthetic"\n', { mode: 0o000 });
      try {
        await expect(
          readCodexHomeConfig({ CODEX_HOME: home }),
        ).rejects.toMatchObject({
          message: expect.stringContaining("EACCES"),
          cause: expect.objectContaining({ code: "EACCES", path: file }),
        });
      } finally {
        await chmod(file, 0o600);
      }
    },
  );

  test("sends the key on native login stdin", async () => {
    const echo = command(`
      console.log(JSON.stringify(process.argv.slice(1)));
      process.stdin.pipe(process.stdout);
    `);
    await expect(loginApiKey(echo, {}, " ")).rejects.toBeInstanceOf(
      PluginBootstrapError,
    );
    await expect(loginApiKey(echo, {}, "secret-key")).resolves.toMatchObject({
      success: true,
      stdout: '["login","--with-api-key"]\nsecret-key\n',
    });
  });

  test("handles a child closing API-key stdin before the write completes", async () => {
    await expect(
      loginApiKey(command("process.exit(1)"), {}, "x".repeat(16 * 1024 * 1024)),
    ).resolves.toMatchObject({ success: false, exitCode: 1 });
  });

  test("drains both large noninteractive streams", async () => {
    const child = command(
      'process.stdout.write("a".repeat(90000)); process.stderr.write("b".repeat(90000));',
    );
    await expect(runCodexCommand(child, [], {})).resolves.toMatchObject({
      success: true,
      stdout: "a".repeat(90000),
      stderr: "b".repeat(90000),
    });
  });

  test("reports a signed-out account even after a zero status and preserves native logout failures", async () => {
    const child = command(`
      const args=process.argv.slice(1).join(" ");
      if (args==="login status") console.error("Not logged in");
      else if (args==="logout") {console.error("store locked"); process.exitCode=1;}
    `);
    await expect(accountStatus(child, {})).resolves.toEqual({
      authenticated: false,
      details: "Not logged in",
    });
    await expect(logout(child, {})).rejects.toThrow("store locked");
  });

  test("ignores local callback URLs and plaintext login before quoted HTTPS instructions", async () => {
    const local = [
      "localhost",
      "localhost.",
      "callback.localhost",
      "127.0.0.2",
      "2130706433",
      "0x7f000001",
      "0.0.0.0",
      "[::1]",
      "[::]",
      "[::ffff:127.0.0.1]",
      "[::ffff:0.0.0.0]",
      "[::127.0.0.1]",
    ];
    const real = "https://127.auth.example.test/device?code=WRONG-CODE";
    const output = [
      ...local.map((host) => `Listening on https://${host}:1455.`),
      "Open http://auth.example.test/device",
      `Open "\u001b[32m${real}\u001b[0m"`,
      "Enter this one-time code",
      "\u001b[36m8356-V2EGR\u001b[0m",
    ].join("\n");
    const handle = await instructions(output);
    expect(handle.verificationUrl).toBe(real);
    expect(handle.userCode).toBe("8356-V2EGR");
  });

  test.each([
    ["Open [https://auth.example.test/device.]", url],
    ["Open [https://[2001:db8::]]", "https://[2001:db8::]"],
    ["Open [https://[2001:db8::3].]", "https://[2001:db8::3]"],
    [
      "Open [https://[2001:db8::4]:8443/device?challenge=ABCD.]",
      "https://[2001:db8::4]:8443/device?challenge=ABCD",
    ],
    ["Open http://[2001:db8::1]", null],
  ] as const)(
    "extracts the verification URL from %s",
    async (output, expected) => {
      expect((await instructions(output)).verificationUrl).toBe(expected);
    },
  );

  test("reads an ST-terminated hyperlink label and a labeled numeric code", async () => {
    const st = "\u001b\\";
    const link = `\u001b]8;;https://link.example.test/${st}${url}\u001b]8;;${st}`;
    const handle = await instructions(`Open ${link}\nUser code: 835612`);
    expect(handle.verificationUrl).toBe(url);
    expect(handle.userCode).toBe("835612");
  });

  test.each(["sync", "async"])(
    "propagates %s credential persistence failure",
    async (mode) => {
      const failure = new Error("Synthetic credential persistence failed");
      const handle = login("", () => {
        if (mode === "sync") throw failure;
        return Promise.reject(failure);
      });
      await expect(handle.wait()).rejects.toBe(failure);
    },
  );

  test("retains the instructions and large interactive output", async () => {
    const succeeded = mock();
    const handle = login(
      `${ready} process.stderr.write("v".repeat(90000));`,
      succeeded,
    );
    await handle.waitForInstructions({ deviceCode: true });
    expect(handle.verificationUrl).toBe(url);
    expect(handle.userCode).toBe("ABCD-EFGH");
    const result = await handle.wait();
    expect(result.success).toBe(true);
    expect(result.stderr).toContain("v".repeat(90000));
    expect(succeeded).toHaveBeenCalledTimes(1);
  });

  const diagnostic = "network timeout while authenticating";
  const emitDiagnostic = `console.error("${diagnostic}")`;
  async function expectDiagnostic(handle: CodexLoginHandle) {
    await expect(handle.waitForInstructions()).rejects.toThrow(diagnostic);
    await expect(handle.wait()).resolves.toMatchObject({
      success: false,
      exitCode: 1,
      stderr: expect.stringContaining(diagnostic),
    });
  }
  test("drains native stderr on failed login", async () => {
    await expectDiagnostic(login(`${emitDiagnostic}; process.exitCode=1;`));
  });
  test.skipIf(process.platform === "win32")(
    "drains inherited stderr after the login parent exits",
    async () => {
      await expectDiagnostic(login(exitingParent(1, emitDiagnostic)));
    },
  );

  test.each(["exit zero", "ignore"])(
    "rejects a canceled login whose SIGTERM handler will %s",
    async (action) => {
      const succeeded = mock();
      const handle = login(
        `
      process.on("SIGTERM", () => { ${action === "exit zero" ? "process.exit(0);" : ""} });
      ${ready}
      setTimeout(() => process.exit(2), 10_000);
    `,
        succeeded,
      );
      const result = await cancel(handle);
      expect(result.success).toBe(false);
      if (action === "exit zero" && process.platform !== "win32")
        expect(result.exitCode).toBe(0);
      expect(succeeded).not.toHaveBeenCalled();
    },
  );

  test.skipIf(process.platform === "win32")(
    "cancellation releases stderr held by a descendant after the parent exits",
    async () => {
      const directory = await temporaryDirectory();
      const hold = join(directory, "hold");
      await writeFile(hold, "hold");
      const succeeded = mock();
      const handle = login(
        exitingParent(
          0,
          `
      ${ready}
      setInterval(() => { if (!require("node:fs").existsSync(${JSON.stringify(hold)})) process.exit(0) },25);
    `,
        ),
        succeeded,
      );
      try {
        expect(await cancel(handle)).toMatchObject({
          success: false,
          exitCode: 0,
        });
        expect(succeeded).not.toHaveBeenCalled();
      } finally {
        await rm(hold);
        await handle.wait();
      }
    },
  );
});

test("private credential paths retain default GitHub stores with overrides", async () => {
  const root = await temporaryDirectory();
  const host = join(root, "host-appdata");
  const hostGh = join(root, "host-gh");
  const caller = join(root, "caller-appdata");
  const callerHome = join(root, "caller-home");
  const explicit = join(root, "explicit-gh");
  const xdg = join(root, "xdg");
  const auth = new URL("../src/auth.ts", import.meta.url).href;
  const script = `
const {codexSecurityPrivatePaths} = await import(${JSON.stringify(auth)});
Object.defineProperty(process, "platform", {value: "win32"});
process.env.AppData = ${JSON.stringify(host)};
process.env.GH_CONFIG_DIR = ${JSON.stringify(hostGh)};
const base = {CODEX_HOME: ${JSON.stringify(join(root, "codex"))}, AppData: ${JSON.stringify(caller)}, USERPROFILE: ${JSON.stringify(callerHome)}};
const outputs = [
  {...base, GH_CONFIG_DIR: ${JSON.stringify(explicit)}},
  {...base, XDG_CONFIG_HOME: ${JSON.stringify(xdg)}},
  {...base, GH_CONFIG_DIR: ${JSON.stringify(explicit)}, XDG_CONFIG_HOME: ${JSON.stringify(xdg)}}
].map(environment => {
  const paths = codexSecurityPrivatePaths(environment);
  const expected = [
    ${JSON.stringify(hostGh)},
    ${JSON.stringify(join(host, "GitHub CLI"))},
    ${JSON.stringify(join(caller, "GitHub CLI"))},
    ${JSON.stringify(join(callerHome, ".config", "gh"))}
  ];
  if (environment.GH_CONFIG_DIR) expected.push(environment.GH_CONFIG_DIR);
  if (environment.XDG_CONFIG_HOME) expected.push(${JSON.stringify(join(xdg, "gh"))});
  return expected.filter(path => !paths.includes(path));
});
console.log(JSON.stringify(outputs));
`;
  const child = Bun.spawnSync([process.execPath, "-e", script], {
    env: process.env,
  });
  expect(child.exitCode, child.stderr.toString()).toBe(0);
  expect(JSON.parse(child.stdout.toString())).toEqual([[], [], []]);
});
