import * as childProcess from "node:child_process";
import { existsSync } from "node:fs";
import * as fs from "node:fs/promises";
import { join } from "node:path";
import * as timers from "node:timers/promises";
import { expect, mock, spyOn, test } from "bun:test";
import type { JsonObject } from "../src/index.js";
import * as auth from "../src/auth.js";
import { main, runCodexSkillCommand } from "../src/cli.js";
import * as runtime from "../src/runtime.js";
import * as targets from "../src/targets.js";
import { capture, dependencies, fakeResult } from "./cli-fixtures.js";
import { runCapturedCli } from "./support/cli-run.js";
import { nodeCommand } from "./support/shell.js";
import { TestClient } from "./support/api-client.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

function credentialEnvironment(root: string) {
  return {
    CODEX_HOME: join(root, "ambient"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
}

// The credential lock sleeps on contention. Wait for that boundary before releasing its owner.
async function expectLockWait(pending: Promise<unknown>) {
  const waiting = Promise.withResolvers<string>();
  const delay = timers.setTimeout;
  using lockDelay = spyOn(timers, "setTimeout").mockImplementation(
    (...args) => {
      waiting.resolve("waiting");
      return delay(...args);
    },
  );
  expect(await Promise.race([pending, waiting.promise])).toBe("waiting");
  return lockDelay.mock.calls[0]![2]?.signal;
}

for (const surface of ["CLI", "SDK"] as const) {
  for (const first of ["status", "logout"] as const) {
    const name = `${surface} keeps credentials removed when ${first} starts before a concurrent ${first === "status" ? "logout" : "status"}`;
    test(name, async () => {
      if (runTestInSubprocess(import.meta.path, name)) return;

      await using directory = await scopedTemporaryDirectory(
        "codex-security-auth-concurrency-",
      );
      const environment = credentialEnvironment(directory.path);
      const ambientHome = environment.CODEX_HOME;
      const source = join(ambientHome, "auth.json");
      await fs.mkdir(ambientHome, { mode: 0o700 });
      await fs.writeFile(source, '{"auth_mode":"chatgpt"}\n', { mode: 0o600 });
      const paused = Promise.withResolvers<string>();
      const resume = Promise.withResolvers<void>();
      const pause = async () => {
        paused.resolve("paused");
        await resume.promise;
      };
      const copyFile = fs.copyFile;
      using _copy = spyOn(fs, "copyFile").mockImplementation(
        async (...args) => {
          if (first === "status" && String(args[0]) === source) await pause();
          return copyFile(...args);
        },
      );
      const home =
        await runtime.prepareCodexSecurityCredentialHome(environment);
      const credentials = join(home, "auth.json");
      if (first === "logout") {
        await fs.link(source, credentials);
      }
      const removeCredentials = async (): Promise<void> => {
        if (first === "logout") expect(existsSync(credentials)).toBe(false);
        await fs.rm(credentials, { force: true });
        if (first === "logout") await pause();
      };
      const authenticated = mock(() => existsSync(credentials));
      async function exercise(
        operations: Record<"status" | "logout", () => Promise<unknown>>,
      ) {
        const firstOperation = operations[first]();
        let secondOperation: Promise<unknown> | undefined;
        try {
          expect(await Promise.race([paused.promise, firstOperation])).toBe(
            "paused",
          );
          secondOperation =
            operations[first === "status" ? "logout" : "status"]();
          await expectLockWait(secondOperation);
        } finally {
          resume.resolve();
          await Promise.allSettled([firstOperation, secondOperation]);
        }
        await Promise.all([firstOperation, secondOperation]);
        expect(authenticated).toHaveBeenCalledTimes(1);
        expect(existsSync(credentials)).toBe(false);
        expect(await fs.readFile(source, "utf8")).toBe(
          '{"auth_mode":"chatgpt"}\n',
        );
        expect(
          await runtime.codexSecurityCredentialAllowsAmbientImport(home),
        ).toBe(false);
      }
      if (surface === "CLI") {
        const run = async (args: string[]): Promise<number> =>
          await runCapturedCli(main, args, {
            ...dependencies({ environment }),
            runCodex: async (command) => {
              if (command[0] === "logout") {
                await removeCredentials();
                return 0;
              }
              return authenticated() ? 0 : 1;
            },
          });
        await exercise({
          status: async () => {
            expect([0, 1]).toContain(await run(["login", "status"]));
          },
          logout: async () => {
            expect(await run(["logout"])).toBe(0);
          },
        });
      } else {
        using _account = spyOn(auth, "accountStatus").mockImplementation(
          async () => ({
            authenticated: authenticated(),
            details: "Synthetic credential status",
          }),
        );
        using _logout = spyOn(auth, "logout").mockImplementation(
          removeCredentials,
        );
        const deps = {
          environment,
          resolveCodexCommand: () => ({ command: process.execPath }),
        };
        await using statusClient = TestClient.withDependencies(deps);
        await using logoutClient = TestClient.withDependencies(deps);
        await exercise({
          status: () => statusClient.account(),
          logout: () => logoutClient.logout(),
        });
      }
    });
  }
}

for (const operation of ["account", "logout", "loginChatGPT"] as const) {
  const name = `SDK close cancels ${operation} waiting for the credential-home lock`;
  test(name, async () => {
    if (runTestInSubprocess(import.meta.path, name)) return;

    await using directory = await scopedTemporaryDirectory(
      "codex-security-auth-cancel-",
    );
    const environment = credentialEnvironment(directory.path);
    const home = await runtime.prepareCodexSecurityCredentialHome(environment);
    const resolve = mock(nodeCommand);
    await using client = TestClient.withDependencies({
      environment,
      resolveCodexCommand: resolve,
    });
    const release = await runtime.acquireCodexSecurityCredentialHomeLock(home);
    const pending = client[operation]();
    try {
      const signal = await expectLockWait(pending);
      const closing = client.close();
      expect(signal?.aborted).toBe(true);
      await closing;
      await expect(pending).rejects.toMatchObject({ name: "AbortError" });
      if (operation !== "loginChatGPT") expect(resolve).not.toHaveBeenCalled();
    } finally {
      await release();
      await Promise.allSettled([pending]);
    }
  });
}

const verificationAbort =
  "batched verification cancels stored authentication before starting a worker";
test(verificationAbort, async () => {
  if (runTestInSubprocess(import.meta.path, verificationAbort)) return;

  await using fixture = await scopedTemporaryDirectory("verify-auth-");
  const root = fixture.path;
  const directory = join(root, "repository");
  const environment = credentialEnvironment(root);
  using roots = spyOn(targets, "enclosingGitWorktreeRoots").mockResolvedValue(
    [],
  );
  using lock = spyOn(runtime, "acquireCodexSecurityCredentialHomeLock");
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
  const stdout = capture();
  const stderr = capture();
  const exit = await main(
    ["verify-fix", "--scan", "scan", "--auth", "chatgpt", "--json"],
    stdout.stream,
    stderr.stream,
    {
      ...deps,
      runCodex,
      addSignalListener: (signal, listener) => process.on(signal, listener),
      removeSignalListener: (signal, listener) => process.off(signal, listener),
    },
  );
  expect(exit, stdout.text() + stderr.text()).toBe(130);
  expect(roots).toHaveBeenCalledTimes(1);
  expect(lock).toHaveBeenCalledTimes(1);
  const signal = roots.mock.calls[0]![1];
  expect(lock.mock.calls[0]![1]).toBe(signal);
  expect(signal?.reason).toBe("SIGINT");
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
