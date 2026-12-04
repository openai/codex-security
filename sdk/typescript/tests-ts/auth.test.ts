import { existsSync } from "node:fs";
import { TestClient } from "./support/api-client.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { nodeCommand } from "./support/shell.js";
import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, test, mock } from "bun:test";
import {
  accountStatus,
  CodexLoginHandle,
  loginApiKey,
  logout,
  readCodexHomeConfig,
} from "../src/auth.js";
import { PluginBootstrapError } from "../src/index.js";
import { runCodexCommand, type CodexCommand } from "../src/runtime.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { bounded, waitForProcessExit } from "./support/test-subprocess.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-auth-",
  false,
);

afterEach(cleanup);

const fixture = fileURLToPath(
  new URL("./fixtures/authentication.mjs", import.meta.url),
);
const node = { ...nodeCommand(), args: [fixture] };
const codex = { ...node, args: [fixture, "codex"] };
const bun = { command: process.execPath, args: [fixture] };
const deviceInstructions =
  "Open https://auth.example.test/device\nUser code: ABCD-EFGH\n";
const verboseOutput = "verbose authentication output ".repeat(3_000);
const failureMessage = "network timeout while authenticating";

function observeLogin(command: CodexCommand, args: readonly string[]) {
  const onSuccess = mock();
  return {
    handle: new CodexLoginHandle(command, args, {}, onSuccess),
    onSuccess,
  };
}

function loginOutput(output: string) {
  return new CodexLoginHandle(node, ["write", output], {}, () => {});
}

function loginChild(root: string) {
  const pidFile = join(root, "child.pid");
  return {
    pidFile,
    async [Symbol.asyncDispose]() {
      if (!existsSync(pidFile)) return;
      const state = await readFile(pidFile, "utf8");
      await rm(pidFile);
      if (state === "expired") throw new Error("Login child watchdog expired.");
      await waitForProcessExit(Number(state));
    },
  };
}

async function cancelLogin(command: CodexCommand, args: string[]) {
  await using dir = await scopedTemporaryDirectory("login-");
  await using child = loginChild(dir.path);
  const { handle, onSuccess } = observeLogin(command, [
    ...args,
    deviceInstructions,
    child.pidFile,
  ]);
  await handle.waitForInstructions({ deviceCode: true });
  handle.cancel();
  const result = await bounded(
    handle.wait(),
    5000,
    "Login cancellation did not settle.",
  );
  expect(onSuccess).not.toHaveBeenCalled();
  return result;
}

async function closeDuringLogin(root: string, method: "key" | "device") {
  await mkdir(join(root, "codex-home"), { mode: 0o700 });
  await using child = loginChild(root);
  const client = TestClient.withDependencies({
    environment: {
      CODEX_SECURITY_STATE_DIR: root,
      CODEX_HOME: join(root, "ambient"),
    },
    resolveCodexCommand: () => ({
      ...node,
      args: [fixture, "pendingLogin", child.pidFile, deviceInstructions],
    }),
  });
  let pid: number;
  let login: Promise<unknown>;
  try {
    if (method === "device") {
      const handle = await client.loginChatGPTDeviceCode();
      expect(handle.verificationUrl).toBe("https://auth.example.test/device");
      expect(handle.userCode).toBe("ABCD-EFGH");
      login = handle.wait();
    } else {
      login = client.loginApiKey("secret-key").catch((error: unknown) => error);
    }
    const deadline = Date.now() + 10000;
    while (!Bun.file(child.pidFile).size && Date.now() < deadline)
      await Bun.sleep(25);
    pid = Number(await readFile(child.pidFile, "utf8"));
  } finally {
    await bounded(
      client.close(),
      5000,
      "SDK close did not settle login cleanup.",
    );
  }
  expect(() => process.kill(pid, 0), "login child survived close").toThrow();
  return Promise.race([login, "login still pending after close"]);
}

describe("SDK login cleanup", () => {
  test("forces interactive login children to settle during close", async () => {
    await using dir = await scopedTemporaryDirectory("login-");
    expect(await closeDuringLogin(dir.path, "device")).toMatchObject({
      success: false,
    });
  });

  test("aborts and waits for an in-flight API-key login during close", async () => {
    await using dir = await scopedTemporaryDirectory("login-");
    const home = join(dir.path, "codex-home");
    expect(await closeDuringLogin(dir.path, "key")).toMatchObject({
      name: "AbortError",
    });
    expect(existsSync(home)).toBe(true);
    if (process.platform !== "win32") {
      expect(await readFile(join(home, "auth.json"), "utf8")).toBe(
        "late write",
      );
    }
  }, 30_000);
});

describe("Codex authentication process boundary", () => {
  test("preserves configuration parse details and allows absent configuration", async () => {
    const home = await temporaryDirectory();
    const environment = { CODEX_HOME: home };
    await expect(readCodexHomeConfig(environment)).resolves.toEqual({});
    await writeFile(
      join(home, "config.toml"),
      '[model_providers.synthetic\nwire_api = "responses"\n',
    );
    await expect(readCodexHomeConfig(environment)).rejects.toMatchObject({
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

  test("persists API keys through the exact public Codex executable", async () => {
    await expect(loginApiKey(codex, {}, "")).rejects.toBeInstanceOf(
      PluginBootstrapError,
    );
    await expect(loginApiKey(codex, {}, "secret-key")).resolves.toMatchObject({
      success: true,
      exitCode: 0,
    });
  });

  test("handles a child closing API-key stdin before the write completes", async () => {
    const result = await runCodexCommand(
      { command: process.execPath },
      ["-e", "process.exit(1)"],
      {},
      "x".repeat(16 * 1024 * 1024),
    );
    expect(result).toMatchObject({ success: false, exitCode: 1 });
  });

  test("retains large noninteractive authentication output", async () => {
    for (const stream of ["stdout", "stderr"] as const) {
      const result = await runCodexCommand(bun, ["verbose", stream], {});
      expect(result.success).toBe(true);
      expect(result[stream]).toBe(verboseOutput);
    }
  });

  test("reports account state and performs logout", async () => {
    await expect(accountStatus(codex, {})).resolves.toMatchObject({
      authenticated: true,
      details: "Logged in using ChatGPT",
    });
    await expect(logout(codex, {})).resolves.toBeUndefined();
  });

  test("captures quoted interactive login metadata and completion", async () => {
    const { handle, onSuccess } = observeLogin(codex, [
      "login",
      "--device-auth",
    ]);
    await expect(handle.wait()).resolves.toMatchObject({ success: true });
    expect(handle.loginId).toBeNull();
    expect(handle.verificationUrl).toBe("https://127.auth.example.test/device");
    expect(handle.userCode).toBe("8356-V2EGR");
    expect(onSuccess).toHaveBeenCalled();
  });

  test.each([
    ["Open https://[2001:db8::1].", "https://[2001:db8::1]"],
    [
      "Open [https://auth.example.test/device]",
      "https://auth.example.test/device",
    ],
    ["Open [https://[2001:db8::]]", "https://[2001:db8::]"],
    [
      "Open [https://auth.example.test/device.]",
      "https://auth.example.test/device",
    ],
    ["Open [https://[2001:db8::3].]", "https://[2001:db8::3]"],
    [
      "Open [https://[2001:db8::4]/device?challenge=ABCD.]",
      "https://[2001:db8::4]/device?challenge=ABCD",
    ],
    ["Open [https://[2001:db8::5]:8443]", "https://[2001:db8::5]:8443"],
    ["Open [https://[::1]]", null],
    ["Open [https://[::ffff:127.0.0.1]]", null],
    ["Open http://[2001:db8::1]", null],
  ] as const)(
    "distinguishes IPv6 host brackets from surrounding punctuation: %s",
    async (output, expected) => {
      const handle = loginOutput(output + "\n");

      await expect(handle.wait()).resolves.toMatchObject({ success: true });
      expect(handle.verificationUrl).toBe(expected);
    },
  );

  test.each(["sync", "async"])(
    "rejects wait when required login completion fails: %s",
    async (mode) => {
      const failure = new Error("Synthetic credential persistence failed");
      const handle = new CodexLoginHandle(
        codex,
        ["login", "--device-auth"],
        {},
        () => {
          if (mode === "sync") throw failure;
          return Promise.reject(failure);
        },
      );
      await expect(handle.wait()).rejects.toBe(failure);
    },
  );

  test.each(["User code: RIGHT-CODE", "Code: RIGHT-CODE", "RIGHT-CODE"])(
    "ignores URL parameters when reading device instructions: %s",
    async (instruction) => {
      const url = "https://auth.example.test/device?code=WRONG-CODE";
      const handle = loginOutput(`Open ${url}\n${instruction}\n`);

      await expect(handle.wait()).resolves.toMatchObject({ success: true });
      expect(handle.verificationUrl).toBe(url);
      expect(handle.userCode).toBe("RIGHT-CODE");
    },
  );

  test.each([
    ["HTTP-only output", "", null],
    [
      "HTTP followed by HTTPS",
      "Open https://auth.example.test/device\n",
      "https://auth.example.test/device",
    ],
  ] as const)(
    "ignores external plaintext HTTP authentication URLs: %s",
    async (_description, httpsOutput, verificationUrl) => {
      const handle = loginOutput(
        `Open http://auth.example.test/device\n${httpsOutput}User code: ABCD-EFGH\n`,
      );

      await expect(handle.wait()).resolves.toMatchObject({ success: true });
      expect(handle.verificationUrl).toBe(verificationUrl);
      expect(handle.userCode).toBe("ABCD-EFGH");
    },
  );

  test("reads login URLs from hyperlinks terminated with ST", async () => {
    const url = "https://auth.example.test/device";
    const st = "\u001b\\";
    const link = `\u001b]8;;https://link.example.test/${st}${url}\u001b]8;;${st}`;
    const output = `Open ${link}\nUser code: ABCD-EFGH\n`;
    const handle = loginOutput(output);

    await expect(handle.wait()).resolves.toMatchObject({ success: true });
    expect(handle.verificationUrl).toBe(url);
    expect(handle.userCode).toBe("ABCD-EFGH");
  });

  test("retains large interactive output and login instructions", async () => {
    const { handle, onSuccess } = observeLogin(bun, [
      "verbose",
      "stderr",
      deviceInstructions,
    ]);

    await handle.waitForInstructions({ deviceCode: true });
    expect(handle.verificationUrl).toBe("https://auth.example.test/device");
    expect(handle.userCode).toBe("ABCD-EFGH");
    const result = await handle.wait();
    expect(result).toMatchObject({ success: true, exitCode: 0, stdout: "" });
    expect(result.stderr).toContain(verboseOutput);
    expect(onSuccess).toHaveBeenCalled();
  });

  for (const [name, args, skip] of [
    [
      "drains native login stderr before resolving authentication",
      ["write", failureMessage + "\n", "1"],
      false,
    ],
    [
      "drains inherited stderr before resolving interactive login",
      ["afterExit", "1", failureMessage + "\n"],
      process.platform === "win32",
    ],
  ] as const) {
    test.skipIf(skip)(name, async () => {
      const handle = new CodexLoginHandle(bun, args, {}, () => {});
      await expect(handle.waitForInstructions()).rejects.toThrow(
        failureMessage,
      );
      await expect(handle.wait()).resolves.toMatchObject({
        success: false,
        exitCode: 1,
        stderr: expect.stringContaining(failureMessage),
      });
    });
  }

  test.skipIf(process.platform === "win32")(
    "cancels login after the parent exits while a descendant holds stderr",
    async () => {
      expect(await cancelLogin(node, ["afterExit", "0"])).toMatchObject({
        success: false,
        exitCode: 0,
      });
    },
  );

  for (const [name, action] of [
    ["escalates cancellation when a login child ignores SIGTERM", "ignore"],
    ["does not report a canceled interactive login as successful", "exit"],
  ] as const) {
    test(name, async () => {
      expect(await cancelLogin(bun, ["interruptible", action])).toMatchObject({
        success: false,
      });
    });
  }
});

test("retains the Codex configuration path and parsing error", async () => {
  const root = join(
    await temporaryDirectory(),
    "configuration-\u009b-sk-proj-SYNTHETIC_SECRET",
  );
  await mkdir(root);
  const path = join(root, "config.toml");
  await writeFile(path, "invalid = [");
  try {
    await readCodexHomeConfig({ CODEX_HOME: root });
    throw new Error("Expected invalid configuration to fail");
  } catch (error) {
    expect(String(error)).toContain(path);
    expect(String(error)).toContain("Invalid TOML");
  }
});
