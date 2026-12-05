import { runTestInSubprocess } from "./support/test-subprocess.js";
import {
  type ChildProcess,
  spawn,
  type ChildProcessWithoutNullStreams,
} from "node:child_process";
import * as childProcess from "node:child_process";
import { getEventListeners, once } from "node:events";
import { existsSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  setImmediate as nextTurn,
  setTimeout as delay,
} from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { afterEach, expect, spyOn, test } from "bun:test";
import { runCodexSkillCommand } from "../src/cli.js";
import { CodexReviewRunner } from "../src/deduplication/codex-review.js";
import { sendFeedback } from "../src/feedback.js";
import { runCodexCommand } from "../src/runtime.js";
import { nodeCommand } from "./support/shell.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);
const fixture = fileURLToPath(
  new URL("fixtures/inherited-codex-pipes.mjs", import.meta.url),
);
const node = nodeCommand().command;

function observeSpawn(observer: (child: ChildProcess) => void) {
  const original = childProcess.spawn;
  return spyOn(childProcess, "spawn").mockImplementation(((
    ...args: Parameters<typeof spawn>
  ) => {
    const child = original(...args);
    observer(child);
    return child;
  }) as typeof spawn);
}

function heldPipes(root: string) {
  const release = join(root, "release");
  const deadline = new AbortController();
  const exited = Promise.withResolvers<void>();
  let child: ChildProcess | undefined;
  let completion: Promise<unknown> | undefined;
  let settled = false;
  const bounded = <T>(operation: Promise<T>, phase: string): Promise<T> =>
    Promise.race([
      operation,
      delay(5000, undefined, { signal: deadline.signal }).then(() => {
        throw new Error(`${phase} did not settle before holder release`);
      }),
    ]);
  async function marker(name: string) {
    while (!existsSync(`${release}.${name}`))
      await delay(10, undefined, { signal: deadline.signal });
  }
  return {
    release,
    observe(process: ChildProcess) {
      child = process;
      process.once("exit", () => exited.resolve());
    },
    track<T>(task: Promise<T>) {
      const result = task.then(
        (value) => ({ value, error: undefined }),
        (error: unknown) => ({ value: undefined, error }),
      );
      completion = result.then(() => {
        settled = true;
      });
      return () => bounded(result, "operation completion");
    },
    ready: () => bounded(marker("ready"), "fixture readiness"),
    ignored: () => bounded(marker("ignored"), "SIGTERM observation"),
    exited: () => bounded(exited.promise, "direct child exit"),
    async drain() {
      await nextTurn();
      expect(settled).toBe(false);
      // Let the reader consume the first byte of é before the holder sends its second byte.
      const prefix = Promise.withResolvers<void>();
      let text = "";
      const receive = (chunk: string | Buffer) => {
        text += chunk.toString();
        if (text.includes("late caf")) prefix.resolve();
      };
      const stderr = child!.stderr!;
      stderr.on("data", receive);
      try {
        await writeFile(release, "released");
        await bounded(prefix.promise, "partial diagnostic");
      } finally {
        stderr.off("data", receive);
        await writeFile(release + ".tail", "");
      }
    },
    async [Symbol.asyncDispose]() {
      try {
        await writeFile(release + ".tail", "");
        await writeFile(release, "released");
        if (child?.exitCode === null && child.signalCode === null)
          child.kill("SIGKILL");
        if (completion) await bounded(completion, "child cleanup");
        if (existsSync(release + ".ready"))
          await bounded(marker("done"), "holder cleanup");
      } finally {
        deadline.abort();
      }
    },
  };
}
test.each([
  ["SIGINT", 130],
  ["default reason", 143],
] as const)(
  "a running skill child honors controller abort (%s)",
  async (reason, status) => {
    const controller = new AbortController();
    const spawned = Promise.withResolvers<ReturnType<typeof spawn>>();
    using _observer = observeSpawn(spawned.resolve);
    const run = runCodexSkillCommand(
      [
        "-e",
        "process.on('SIGTERM', () => {}); process.stdout.write('{}\\n'); setTimeout(() => process.exit(77), 4000);",
        "--",
      ],
      {
        command: "verify-fix",
        signal: controller.signal,
        stdout: process.stdout,
        stderr: process.stderr,
      },
      { command: node },
      { ...process.env, CODEX_SECURITY_STATE_DIR: await temporaryDirectory() },
    );
    const child = await spawned.promise;
    try {
      await once(child.stdout!, "data");
      controller.abort(reason === "SIGINT" ? reason : undefined);
      expect(await run).toBe(status);
      if (process.platform === "win32") {
        expect(child.exitCode !== null || child.signalCode !== null).toBe(true);
        expect(child.exitCode).not.toBe(77);
      } else
        expect(child.signalCode).toBe(
          reason === "SIGINT" ? "SIGINT" : "SIGKILL",
        );
      expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
    } finally {
      child.kill("SIGKILL");
      await run;
    }
  },
);

const signalCase =
  "SIGTERM settles a skill whose child ignores it and whose descendant holds the pipes";
test.skipIf(process.platform === "win32")(signalCase, async () => {
  if (runTestInSubprocess(import.meta.path, signalCase)) return;
  const state = await temporaryDirectory();
  await using pipes = heldPipes(state);
  using _observer = observeSpawn(pipes.observe);
  const result = pipes.track(
    runCodexSkillCommand(
      [fixture, "active", pipes.release],
      { command: "validate", stdout: process.stdout, stderr: process.stderr },
      { command: node },
      { ...process.env, CODEX_SECURITY_STATE_DIR: state },
    ),
  );
  await pipes.ready();
  process.kill(process.pid, "SIGTERM");
  await pipes.ignored();
  await pipes.exited();
  expect(await result()).toEqual({ value: 143, error: undefined });
});

for (const mode of [
  "command-success",
  "command-failure",
  "command-active",
  "command-late",
  "archive-pending",
  "archive-committed",
]) {
  test(`command settles inherited pipes: ${mode}`, async () => {
    await using pipes = heldPipes(await temporaryDirectory());
    const controller = new AbortController();
    using _observer = observeSpawn(pipes.observe);
    const result = pipes.track(
      runCodexCommand(
        { command: node },
        [fixture, mode, pipes.release],
        {
          PATH: process.env["PATH"],
          SystemRoot: process.env["SystemRoot"],
        },
        undefined,
        controller.signal,
        { registrationHandshake: mode.startsWith("archive-") },
      ),
    );
    const active = mode === "command-active" || mode === "archive-pending";
    if (active) {
      await pipes.ready();
      controller.abort({ mode });
    }
    await pipes.exited();
    if (mode === "command-success" || mode === "command-failure")
      controller.abort({ mode });
    if (mode === "command-late" || mode === "archive-committed") {
      if (mode === "archive-committed") controller.abort({ mode });
      await pipes.drain();
    }
    const outcome = await result();
    if (active) {
      expect(outcome.error).toMatchObject({ name: "AbortError" });
    } else {
      expect(outcome.error).toBeUndefined();
      expect(outcome.value).toMatchObject({
        success: mode !== "command-failure",
        exitCode: mode === "command-failure" ? 7 : 0,
        stdout: mode === "archive-committed" ? "committed\n" : "",
      });
      if (mode === "command-late" || mode === "archive-committed") {
        expect(outcome.value!.stderr).toContain("initial diagnostic");
        expect(outcome.value!.stderr).toContain("late café 日本語 😀");
      }
    }
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });
}

for (const surface of ["review", "feedback"] as const) {
  for (const mode of [
    "abandoned",
    "success",
    "error",
    "unterminated",
    "late",
    "active",
    "spawn-error",
  ]) {
    test.skipIf(mode === "active" && process.platform === "win32")(
      `${surface} settles inherited pipes: ${mode}`,
      async () => {
        const root = await temporaryDirectory();
        const repository = join(root, "repository");
        await mkdir(repository);
        await using pipes = heldPipes(root);
        const environment = {
          PATH: process.env["PATH"],
          SystemRoot: process.env["SystemRoot"],
          CODEX_HOME: join(root, "home"),
          CODEX_SECURITY_STATE_DIR: join(root, "state"),
          OPENAI_API_KEY: "synthetic-review-key",
        };
        await mkdir(environment.CODEX_HOME, { mode: 0o700 });
        const controller = new AbortController();
        const reason = mode === "active" ? "synthetic interruption" : { mode };
        let child: ChildProcessWithoutNullStreams | undefined;
        let nativeAbort = getEventListeners(controller.signal, "abort");
        let nativeExit: ReturnType<ChildProcess["listeners"]> = [];
        let starts = 0;
        let retries = 0;
        let retryDiagnostic: string | undefined;
        const start: NonNullable<Parameters<typeof sendFeedback>[1]> = (
          _command,
          _args,
          options,
        ) => {
          starts++;
          child = spawn(
            mode === "spawn-error" ? join(root, "missing-codex") : node,
            [fixture, mode, pipes.release],
            options,
          ) as ChildProcessWithoutNullStreams;
          if (mode === "spawn-error") {
            nativeAbort = getEventListeners(controller.signal, "abort");
            nativeExit = child.listeners("exit");
          } else {
            pipes.observe(child);
            child.once("exit", () => {
              if (!["late", "active"].includes(mode)) controller.abort(reason);
            });
          }
          return child;
        };
        const task =
          surface === "feedback"
            ? sendFeedback(
                {
                  reason: "Synthetic feedback",
                  includeLogs: false,
                  environment,
                  workingDirectory: repository,
                  signal: controller.signal,
                },
                start,
              )
            : new CodexReviewRunner(
                environment,
                start,
                controller.signal,
                repository,
                {
                  wait: async () => {
                    retries++;
                    throw new Error("Stop the synthetic transport retry");
                  },
                },
                (event) => {
                  if (event.event === "review.retry")
                    retryDiagnostic = event.message;
                },
              ).run({
                stage: "pair-review",
                model: "synthetic-model",
                effort: "high",
                prompt: "Review synthetic findings.",
                schema: { type: "object" },
                validate: (value) => value,
              });
        const result = pipes.track(task);
        if (mode !== "spawn-error") {
          if (mode === "active") {
            await pipes.ready();
            controller.abort(reason);
            await pipes.ignored();
            expect(child!.exitCode).toBeNull();
            expect(child!.signalCode).toBeNull();
            expect(child!.stdout.destroyed).toBe(false);
            expect(child!.stderr.destroyed).toBe(false);
            if (surface === "review") child!.kill("SIGKILL");
          }
          await pipes.exited();
          if (mode === "active" && surface === "feedback")
            expect(child!.signalCode).toBe("SIGKILL");
        }
        if (mode === "late") {
          expect(child!.stdout.destroyed).toBe(false);
          expect(child!.stderr.destroyed).toBe(false);
          await pipes.drain();
        }
        const outcome = await result();
        if (mode === "success") {
          expect(outcome).toMatchObject({
            value:
              surface === "feedback"
                ? { feedbackId: "synthetic-feedback" }
                : { decision: "SAME" },
            error: undefined,
          });
        } else if (mode === "late") {
          expect(
            surface === "feedback"
              ? (outcome.error as Error).message
              : retryDiagnostic,
          ).toContain("late café 日本語 😀");
        } else if (mode === "spawn-error") {
          const { message } = outcome.error as Error;
          expect(message).toContain("missing-codex");
          expect(message).toMatch(/ENOENT|Executable not found/i);
        } else {
          expect(outcome.error).toBe(reason);
        }
        expect(starts).toBe(1);
        expect(retries).toBe(mode === "late" && surface === "review" ? 1 : 0);
        // A native spawn error can leave its own exit listener when the child never starts.
        const remainingAbort = getEventListeners(controller.signal, "abort");
        const remainingExit = child?.listeners("exit") ?? [];
        expect(remainingAbort.filter((f) => !nativeAbort.includes(f))).toEqual(
          [],
        );
        expect(remainingExit.filter((f) => !nativeExit.includes(f))).toEqual(
          [],
        );
      },
    );
  }
}
