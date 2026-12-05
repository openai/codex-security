import * as childProcess from "node:child_process";
import { existsSync } from "node:fs";
import * as fs from "node:fs/promises";
import { join } from "node:path";
import { expect, mock, spyOn, test } from "bun:test";
import type { JsonObject } from "../src/index.js";
import * as runtime from "../src/runtime.js";
import * as auth from "../src/auth.js";
import * as targets from "../src/targets.js";
import { main, runCodexSkillCommand } from "../src/cli.js";
import { dependencies, fakeResult } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { TestClient } from "./support/api-client.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

function environmentAt(root: string) {
  return {
    CODEX_HOME: join(root, "ambient"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
}

function watchLock(onRequest: () => void) {
  const lock = runtime.withCredentialHomeLock;
  return spyOn(runtime, "withCredentialHomeLock").mockImplementation(
    (...args) => {
      onRequest();
      return lock(...args);
    },
  );
}

for (const surface of ["CLI", "SDK"] as const) {
  test.each(["status", "logout"] as const)(
    `${surface} serializes status import and logout when %s starts first`,
    async (first) => {
      await using root = await scopedTemporaryDirectory("auth-race-");
      const environment = environmentAt(root.path);
      const source = join(environment.CODEX_HOME, "auth.json");
      const content = '{"auth_mode":"chatgpt"}\n';
      await fs.mkdir(environment.CODEX_HOME, { mode: 0o700 });
      await fs.writeFile(source, content, { mode: 0o600 });
      const home =
        await runtime.prepareCodexSecurityCredentialHome(environment);
      const credentials = join(home, "auth.json");
      if (first === "logout") await fs.link(source, credentials);

      const paused = Promise.withResolvers<void>();
      const resume = Promise.withResolvers<void>();
      const contending = Promise.withResolvers<void>();
      let calls = 0;
      using _lock = watchLock(() => {
        if (++calls === 2) contending.resolve();
      });
      async function pause(at: typeof first) {
        if (at !== first) return;
        paused.resolve();
        await resume.promise;
      }
      const copy = fs.copyFile;
      using _copy = spyOn(fs, "copyFile").mockImplementation(
        async (...args) => {
          if (String(args[0]) === source) await pause("status");
          return copy(...args);
        },
      );
      let checks = 0;
      const authenticated = () => {
        checks++;
        return existsSync(credentials);
      };
      async function remove() {
        if (first === "logout") expect(existsSync(credentials)).toBe(false);
        await fs.rm(credentials, { force: true });
        await pause("logout");
      }
      using _status = spyOn(auth, "accountStatus").mockImplementation(
        async () => ({
          authenticated: authenticated(),
          details: "Synthetic status",
        }),
      );
      using _logout = spyOn(auth, "logout").mockImplementation(remove);
      const create = () =>
        TestClient.withDependencies({
          environment,
          resolveCodexCommand: () => ({ command: process.execPath }),
        });
      await using statusClient = create();
      await using logoutClient = create();
      async function run(operation: typeof first) {
        if (surface === "SDK") {
          if (operation === "status") return statusClient.account();
          return logoutClient.logout();
        }
        const cli = createCliTest(main);
        const code = await cli.runCli(
          operation === "status" ? ["login", "status"] : ["logout"],
          {
            ...dependencies({ environment }),
            runCodex: async (args) => {
              if (args[0] === "logout") {
                await remove();
                return 0;
              }
              return authenticated() ? 0 : 1;
            },
          },
        );
        if (operation === "logout") expect(code, cli.stderr.text()).toBe(0);
      }

      const waiting = [run(first)];
      try {
        const reached = await Promise.race([
          paused.promise.then(() => true),
          waiting[0]!.then(() => false),
        ]);
        expect(reached).toBe(true);
        const second = run(first === "logout" ? "status" : "logout");
        waiting.push(second);
        await Promise.race([second, contending.promise]);
        resume.resolve();
        await Promise.all(waiting);
        expect(checks).toBe(1);
        expect(existsSync(credentials)).toBe(false);
        expect(await fs.readFile(source, "utf8")).toBe(content);
        expect(
          await runtime.codexSecurityCredentialAllowsAmbientImport(home),
        ).toBe(false);
      } finally {
        resume.resolve();
        await Promise.allSettled(waiting);
      }
    },
  );
}

test.each(["account", "logout"] as const)(
  "SDK close cancels %s waiting for the credential-home lock",
  async (operation) => {
    await using root = await scopedTemporaryDirectory("auth-cancel-");
    const environment = environmentAt(root.path);
    const home = await runtime.prepareCodexSecurityCredentialHome(environment);
    const release = await runtime.acquireCodexSecurityCredentialHomeLock(home);
    const waiting = Promise.withResolvers<void>();
    using _lock = watchLock(waiting.resolve);
    const invoke = mock(() => ({ command: process.execPath }));
    await using client = TestClient.withDependencies({
      environment,
      resolveCodexCommand: invoke,
    });
    const pending = client[operation]();
    try {
      await Promise.race([waiting.promise, pending]);
      await client.close();
      await expect(pending).rejects.toHaveProperty("name", "AbortError");
      expect(invoke).not.toHaveBeenCalled();
    } finally {
      await release();
    }
  },
);

const verificationAbort =
  "batched verification cancels stored authentication before starting a worker";
test(verificationAbort, async () => {
  if (runTestInSubprocess(import.meta.filename, verificationAbort)) return;

  await using root = await scopedTemporaryDirectory("verify-auth-");
  const directory = join(root.path, "repository");
  const environment = environmentAt(root.path);
  using resolveRoots = spyOn(targets, "enclosingGitWorktreeRoots");
  using acquire = spyOn(runtime, "acquireCodexSecurityCredentialHomeLock");
  const probeSource =
    "if (process.argv.slice(-2).join(' ') !== 'login status') process.exit(1); " +
    // Acknowledge the first interrupt with a second real signal while the probe is still running.
    "process.on('SIGTERM', () => process.kill(process.ppid, 'SIGTERM')); " +
    "process.stdout.write('ready'); setTimeout(() => process.exit(1), 4_000);";
  const start = childProcess.spawn;
  const probes: childProcess.ChildProcess[] = [];
  using spawns = spyOn(childProcess, "spawn").mockImplementation(((
    ...args: Parameters<typeof start>
  ) => {
    const child = start(...args);
    const argv = args[1];
    if (
      !Array.isArray(argv) ||
      argv[1] !== probeSource ||
      argv.at(-2) !== "login" ||
      argv.at(-1) !== "status"
    )
      return child;
    probes.push(child);
    child.stdout!.once("data", () => {
      if (process.platform === "win32") process.emit("SIGINT");
      else process.kill(process.pid, "SIGINT");
    });
    return child;
  }) as typeof start);
  await fs.mkdir(directory);
  const result = fakeResult(["high", "high"]);
  result.findings.findings.forEach((finding, index) => {
    Object.assign(finding, {
      occurrenceId: `occ_${index}`,
      findingId: `csf_${index}`,
      codeEvidence: [{ path: "source.ts", code: "a".repeat(600_000) }],
    });
  });
  const deps = dependencies({
    result,
    environment,
    onWorkbench: () => ({
      scan: {
        scanId: "scan",
        targetPath: directory,
        findings: result.findings.findings as unknown as JsonObject[],
      },
    }),
    onCodex: (args, output) =>
      runCodexSkillCommand(
        args,
        output,
        {
          command: process.execPath,
          args: ["-e", probeSource, "--"],
        },
        environment,
      ),
  });
  const runCodex = mock(deps.runCodex);
  const { stdout, stderr, runCli } = createCliTest(main);
  const exit = await runCli(
    ["verify-fix", "--scan", "scan", "--auth", "chatgpt", "--json"],
    {
      ...deps,
      runCodex,
      addSignalListener: (signal, listener) => process.on(signal, listener),
      removeSignalListener: (signal, listener) => process.off(signal, listener),
    },
  );
  expect(exit, stdout.text() + stderr.text()).toBe(130);
  const signal = acquire.mock.calls[0]![1];
  expect(signal?.reason).toBe("SIGINT");
  expect(
    resolveRoots.mock.calls.some(([, requested]) => requested === signal),
  ).toBe(true);
  expect(runCodex).toHaveBeenCalledTimes(1);
  expect(probes).toHaveLength(1);
  expect(
    spawns.mock.calls.some(
      ([, argv]) => Array.isArray(argv) && argv[0] === "app-server",
    ),
  ).toBe(false);
  if (process.platform !== "win32")
    expect(probes[0]!.signalCode).toBe("SIGKILL");
  const home = await runtime.prepareCodexSecurityCredentialHome(environment);
  const release = await runtime.acquireCodexSecurityCredentialHomeLock(home);
  await release();
});
