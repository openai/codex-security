import { Database } from "bun:sqlite";
import { renameSync, writeFileSync } from "node:fs";
import { collidingInodes } from "./support/colliding-inodes.js";
import { nodeCommand } from "./support/shell.js";
import { parseJsonLines, readJsonLines } from "./support/json.js";
import {
  access,
  appendFile,
  chmod,
  lstat,
  mkdir,
  readFile,
  readdir,
  realpath,
  rename,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import * as filesystem from "node:fs/promises";
import { hostname } from "node:os";
import { basename, delimiter, join } from "node:path";
import { afterEach, describe, expect, spyOn, test, mock } from "bun:test";
import { buildGitHubCredentialArgs, runMultiscan } from "../src/multiscan.js";
import { gitOutput, normalizeTarget } from "../src/targets.js";
import { probeCodexSandbox, runCodexCommand } from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { rejecting } from "./support/errors.js";
import {
  type SecurityClient,
  type MultiscanOptions,
  createMultiscanFixtures,
  commit,
  git,
  repository,
  completedScan,
  completeRun,
  client,
  options,
  results,
} from "./support/multiscan.js";

const { temporaryDirectory, fixture, repositoryFixture, cleanup } =
  createMultiscanFixtures();
const testPosix = process.platform === "win32" ? test.skip : test;

afterEach(cleanup);

function saveInterruptedAttempt(paths: Parameters<typeof options>[0]) {
  return runMultiscan(
    options(paths, client(rejecting("Interrupted scan")), { maxAttempts: 1 }),
  );
}

function failRemoval(path: string, before?: () => Promise<void>) {
  const remove = filesystem.rm;
  return spyOn(filesystem, "rm").mockImplementation(async (...args) => {
    if (String(args[0]) === path) {
      await before?.();
      throw new Error("Checkout in use");
    }
    return remove(...args);
  });
}

const executable = (path: string, script: string) =>
  writeFile(path, script, { mode: 0o700 });

const linkDirectory = (target: string, path: string) =>
  symlink(target, path, process.platform === "win32" ? "junction" : "dir");

const alreadyRunning = "A multiscan supervisor is already running.";
const deadPid = 999_999_999;
async function replaceSupervisor(lock: string, owner: string) {
  await rename(lock, lock + ".stale");
  await mkdir(lock, { mode: 0o700 });
  await writeFile(join(lock, "owner.json"), owner, { mode: 0o600 });
}

const expire = (path: string) => {
  const old = new Date(performance.timeOrigin - 120_000);
  return utimes(path, old, old);
};

describe("multiscan", () => {
  test("requires a bare host when selecting GitHub credentials", () => {
    expect(buildGitHubCredentialArgs(undefined)).toEqual([]);
    for (const host of [
      "github.com/another-owner",
      "user@github.com",
      "github.com?token=secret",
      "github.com#fragment",
    ]) {
      expect(() => buildGitHubCredentialArgs(host)).toThrow(
        "GitHub credential host is invalid",
      );
    }
  });

  test("scans literal and configured targets at the pinned commit, then removes the checkouts", async () => {
    const { paths, source } = await repositoryFixture("payments");
    const literal = "~/space $HOME/%HOME%";
    await mkdir(join(source.path, literal), { recursive: true });
    await writeFile(join(source.path, literal, "target.ts"), "export {};");
    const revision = commit(source.path);
    await writeFile(join(source.path, "src", "app.ts"), "later");
    commit(source.path);
    await writeFile(
      paths.input,
      [
        "id,repository,revision,scope,mode",
        ["payments", source.path, revision, literal, "deep"].join(","),
        ["default", source.path, revision, "", ""].join(","),
      ].join("\n"),
    );

    const scanned: unknown[] = [];
    const run: SecurityClient["run"] = async (checkout, scan = {}) => {
      expect(git(checkout, "rev-parse", "HEAD")).toBe(revision);
      expect(await readFile(join(checkout, "src", "app.ts"), "utf8")).toContain(
        'name = "payments"',
      );
      const { paths: targets } = await normalizeTarget(checkout, scan.target!);
      scanned.push({ mode: scan.mode, target: scan.target, targets });
      return completeRun(checkout, scan);
    };
    const summary = await runMultiscan(
      options(paths, client(run), {
        scanOptionsByMode: { standard: { target: ["src"] } },
      }),
    );
    expect(scanned).toEqual([
      {
        mode: "deep",
        target: [join(paths.output, "checkouts", "payments", literal)],
        targets: [literal],
      },
      { mode: "standard", target: ["src"], targets: ["src"] },
    ]);
    expect(await readdir(join(paths.output, "checkouts"))).toEqual([]);
    expect(await results(summary.resultsPath)).toMatchObject([
      {
        id: "payments",
        repository: source.path,
        revision,
        scope: literal,
        mode: "deep",
        status: "completed",
        outputDir: join(paths.output, "artifacts", "payments", "attempt-1"),
      },
      { id: "default", status: "completed" },
    ]);
  });

  test("a completed receipt defers failed checkout cleanup to the next supervisor", async () => {
    const { paths } = await repositoryFixture("stubborn");
    const checkout = join(paths.output, "checkouts", "stubborn");
    const run = mock(completeRun);
    const configured = options(paths, client(run));
    {
      using _remove = failRemoval(checkout);
      const summary = await runMultiscan(configured);
      expect(summary).toMatchObject({ completed: 1, failed: 0 });
      expect(await results(summary.resultsPath)).toMatchObject([
        {
          status: "completed",
          cleanupPending: "checkout",
          error: "Multiscan checkout cleanup failed: Checkout in use",
        },
      ]);
      await access(checkout);
    }
    expect(await runMultiscan(configured)).toMatchObject({ skipped: 1 });
    expect(run).toHaveBeenCalledTimes(1);
    await expect(lstat(checkout)).rejects.toMatchObject({ code: "ENOENT" });
  });

  test("records recovery before cleanup and continues after failed removal without rewriting the receipt", async () => {
    const { paths, source } = await repositoryFixture("stubborn");
    await appendFile(
      paths.input,
      ["next", source.path, source.revision].join(",") + "\n",
    );
    const initial = await runMultiscan(
      options(paths, client(rejecting("Interrupted scan")), { maxAttempts: 1 }),
    );
    const checkout = join(
      paths.output,
      "recovery-checkouts",
      "stubborn",
      "attempt-2",
    );
    const progress = mock<NonNullable<MultiscanOptions["onProgress"]>>(
      () => {},
    );
    const run = mock(completeRun);
    const configured = options(paths, client(run));
    let committed = "";
    {
      using _remove = failRemoval(checkout, async () => {
        committed = await readFile(initial.resultsPath, "utf8");
      });
      const recovery = await runMultiscan({
        ...configured,
        recoverScan: async () => undefined,
        onProgress: progress,
      });
      expect(recovery).toMatchObject({ completed: 2, failed: 0 });
    }
    expect(progress).toHaveBeenCalledWith(
      expect.objectContaining({
        repository: "stubborn",
        attempt: 2,
        status: "completed",
        error: "Multiscan checkout cleanup failed: Checkout in use",
      }),
    );
    const rows = parseJsonLines(committed);
    expect(rows).toMatchObject([
      { status: "failed" },
      { status: "failed" },
      {
        id: "stubborn",
        status: "completed",
        attempt: 2,
        cleanupPending: "recovery-checkout",
      },
    ]);
    expect(rows[2]).not.toHaveProperty("error");
    const ledger = await readFile(initial.resultsPath, "utf8");
    expect(ledger.startsWith(committed)).toBe(true);
    expect(parseJsonLines(ledger.slice(committed.length))).toMatchObject([
      { id: "next", status: "completed" },
    ]);
    await access(checkout);
    expect(await runMultiscan(configured)).toMatchObject({ skipped: 2 });
    expect(run).toHaveBeenCalledTimes(2);
    await expect(lstat(checkout)).rejects.toMatchObject({ code: "ENOENT" });
  });

  test("resumed cleanup refuses linked parents even with a valid checkout marker", async () => {
    const { paths } = await repositoryFixture("done");
    const run = mock(completeRun);
    const configured = options(paths, client(run));
    const root = join(paths.output, "recovery-checkouts");
    const task = join(root, "done");
    const checkout = join(task, "attempt-2");
    await runMultiscan(
      options(paths, client(rejecting("Interrupted scan")), { maxAttempts: 1 }),
    );
    {
      using _remove = failRemoval(checkout);
      await runMultiscan({ ...configured, recoverScan: async () => undefined });
    }
    const moved = join(paths.root, "outside");
    for (const parent of [root, task]) {
      await rename(parent, moved);
      await linkDirectory(moved, parent);
      expect(await runMultiscan(configured)).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      await access(join(checkout, ".git"));
      await rm(parent);
      await rename(moved, parent);
    }
    expect(await runMultiscan(configured)).toMatchObject({ skipped: 1 });
    await expect(lstat(checkout)).rejects.toMatchObject({ code: "ENOENT" });
    expect(run).toHaveBeenCalledTimes(1);
  });

  test("preserves a crashed supervisor’s checkout on the first campaign attempt", async () => {
    const { paths } = await repositoryFixture("occupied-first", "demo");
    const checkout = join(paths.output, "checkouts", "demo");
    await mkdir(checkout, { recursive: true });
    const lock = join(paths.output, ".lock");
    await mkdir(lock);
    await writeFile(join(lock, "owner.json"), JSON.stringify({ pid: deadPid }));
    const note = join(checkout, "local-notes.txt");
    await writeFile(note, "Local work.\n");
    const run = mock<SecurityClient["run"]>(completeRun);
    const configured = options(paths, client(run));

    expect(await runMultiscan(configured)).toMatchObject({
      completed: 0,
      failed: 1,
    });
    expect(run).not.toHaveBeenCalled();
    expect(await readFile(note, "utf8")).toBe("Local work.\n");
    const ledger = join(paths.output, "results.jsonl");
    expect(await results(ledger)).toMatchObject([
      { attempt: 1, status: "failed", checkoutOccupied: true },
    ]);

    const recovered = await runMultiscan({
      ...configured,
      recoverScan: async () => undefined,
    });
    expect(recovered).toMatchObject({ completed: 1, failed: 0 });
    expect(run).toHaveBeenCalledTimes(1);
    expect(await readFile(note, "utf8")).toBe("Local work.\n");
  });

  test("continues later tasks when a failed scan leaves its checkout occupied", async () => {
    const { paths, source } = await repositoryFixture("cleanup-retry", "retry");
    await appendFile(paths.input, `next,${source.path},${source.revision}\n`);
    const checkout = join(paths.output, "checkouts", "retry");
    using _remove = failRemoval(checkout);
    const run = mock(completeRun).mockRejectedValueOnce(
      new Error("Original scan failure"),
    );
    const summary = await runMultiscan(options(paths, client(run)));
    expect(summary).toMatchObject({ total: 2, completed: 1, failed: 1 });
    expect(run).toHaveBeenCalledTimes(2);
    const receipts = await results(summary.resultsPath);
    expect(receipts).toMatchObject([
      {
        id: "retry",
        status: "failed",
        attempt: 1,
        error:
          "Original scan failure; Multiscan checkout cleanup failed: Checkout in use",
      },
      {
        id: "retry",
        status: "failed",
        attempt: 2,
        error: expect.stringContaining("move the retained checkout"),
      },
      { id: "next", status: "completed", attempt: 1 },
    ]);
    expect(receipts[0]).not.toHaveProperty("cleanupPending");
  });

  test("keeps a live supervisor exclusive even with a stale heartbeat and releases only its own lock", async () => {
    const { paths } = await repositoryFixture("exclusive");
    const lock = join(paths.output, ".lock");
    const ownerPath = join(lock, "owner.json");
    const identity = {
      pid: process.pid,
      hostname: hostname(),
      processStartedAt: performance.timeOrigin,
    };
    const replacement = { ...identity, ownerId: "another supervisor" };
    const progress = mock<NonNullable<MultiscanOptions["onProgress"]>>(
      ({ warning }) => {
        if (warning) writeFileSync(ownerPath, JSON.stringify(replacement));
      },
    );
    let aborted = false;
    const run: SecurityClient["run"] = async (checkout, scan) => {
      expect(JSON.parse(await readFile(ownerPath, "utf8"))).toEqual({
        ...identity,
        ownerId: expect.any(String),
      });
      if (process.platform !== "win32") {
        expect((await lstat(lock)).mode & 0o777).toBe(0o700);
        expect((await lstat(ownerPath)).mode & 0o777).toBe(0o600);
      }
      await expire(ownerPath);
      await expect(
        runMultiscan(options(paths, client(completeRun))),
      ).rejects.toThrow(alreadyRunning);
      scan?.onWarning?.("First worker warning");
      aborted = scan?.signal?.aborted === true;
      scan?.onWarning?.("Late worker warning");
      return completeRun(checkout, scan);
    };
    await expect(
      runMultiscan(
        options(paths, client(run), { maxAttempts: 1, onProgress: progress }),
      ),
    ).rejects.toThrow("no longer holds the output lock");
    expect(aborted).toBe(true);
    expect(progress.mock.calls.map(([event]) => event.warning)).toEqual([
      undefined,
      "First worker warning",
    ]);
    await expect(
      lstat(join(paths.output, "results.jsonl")),
    ).rejects.toMatchObject({ code: "ENOENT" });
    expect(JSON.parse(await readFile(ownerPath, "utf8"))).toEqual(replacement);
  });

  test("cancels a running sibling when a worker cannot verify lock ownership", async () => {
    const { paths, source } = await repositoryFixture("first");
    await appendFile(paths.input, `next,${source.path},${source.revision}\n`);
    const entered = Promise.withResolvers<void>();
    const run: SecurityClient["run"] = async (checkout, scan) => {
      if (basename(checkout) === "first") {
        const signal = scan!.signal!;
        entered.resolve();
        await new Promise((resolve) =>
          signal.addEventListener("abort", resolve, { once: true }),
        );
        signal.throwIfAborted();
      }
      await entered.promise;
      await filesystem.link(
        join(paths.output, ".lock", "owner.json"),
        join(paths.output, "linked-owner"),
      );
      return completeRun(checkout, scan);
    };
    await expect(
      runMultiscan(options(paths, client(run), { workers: 2 })),
    ).rejects.toThrow("Invalid multiscan lock file");
    await expect(
      lstat(join(paths.output, "results.jsonl")),
    ).rejects.toMatchObject({ code: "ENOENT" });
  });

  test.each([false, true])(
    "preserves the replacement lock and checkout without writing a receipt (recover: %p)",
    async (recover) => {
      const { paths } = await repositoryFixture("replacement");
      const ledger = join(paths.output, "results.jsonl");
      if (recover) await saveInterruptedAttempt(paths);
      const before = recover ? await readFile(ledger, "utf8") : undefined;
      const lock = join(paths.output, ".lock");
      const owner = join(lock, "owner.json");
      const takeOver = () => replaceSupervisor(lock, "replacement");
      const open = filesystem.open;
      using _open = spyOn(filesystem, "open").mockImplementation(
        async (...args) => {
          if (recover && args[0] === ledger) await takeOver();
          return open(...args);
        },
      );
      const settings = options(
        paths,
        client(async (...args) => {
          if (!recover) await takeOver();
          return completeRun(...args);
        }),
        recover ? { recoverScan: async () => undefined } : {},
      );
      await expect(runMultiscan(settings)).rejects.toThrow(
        "no longer holds the output lock",
      );
      if (before !== undefined)
        expect(await readFile(ledger, "utf8")).toBe(before);
      else
        await expect(lstat(ledger)).rejects.toMatchObject({ code: "ENOENT" });
      const checkout = recover
        ? join(paths.output, "recovery-checkouts", "replacement", "attempt-2")
        : join(paths.output, "checkouts", "replacement");
      expect((await lstat(checkout)).isDirectory()).toBe(true);
      expect(await readFile(owner, "utf8")).toBe("replacement");
    },
  );

  test("preserves unrelated lock files and SQLite journals", async () => {
    const { paths } = await repositoryFixture("occupied");
    const directory = join(paths.output, ".supervisor");
    await mkdir(directory, { mode: 0o700, recursive: true });
    for (const suffix of ["", "-journal"]) {
      const file = join(directory, "lock.sqlite3" + suffix);
      await writeFile(file, "keep");
      await expect(
        runMultiscan(options(paths, client(completeRun))),
      ).rejects.toThrow("Invalid multiscan lock file");
      expect(await readFile(file, "utf8")).toBe("keep");
      await rm(file);
    }
    const lock = join(paths.output, ".lock");
    const foreign = join(paths.root, "foreign");
    await mkdir(lock);
    await writeFile(foreign, JSON.stringify({ pid: deadPid }));
    await filesystem.link(foreign, join(lock, "owner.json"));
    await expect(
      runMultiscan(options(paths, client(completeRun))),
    ).rejects.toThrow("Invalid multiscan lock file");
    expect((await lstat(foreign)).nlink).toBe(2);
  });

  test("cancellation unwinds a contended guard and leaves the lease recoverable", async () => {
    const { paths } = await repositoryFixture("canceled");
    const directory = join(paths.output, ".supervisor");
    await mkdir(directory, { mode: 0o700, recursive: true });
    using contender = new Database(join(directory, "lock.sqlite3"));
    const controller = new AbortController();
    const reason = new Error(
      "Canceled while another supervisor holds the guard",
    );
    const run: SecurityClient["run"] = async (...args) => {
      const result = await completeRun(...args);
      contender.exec("BEGIN EXCLUSIVE");
      controller.abort(reason);
      return result;
    };
    await expect(
      runMultiscan(options(paths, client(run), { signal: controller.signal })),
    ).rejects.toBe(reason);
    await expect(
      lstat(join(paths.output, "results.jsonl")),
    ).rejects.toMatchObject({ code: "ENOENT" });

    contender.exec("ROLLBACK");
    await expire(join(paths.output, ".lock", "owner.json"));
    await expect(
      runMultiscan(
        options(paths, client(completeRun), {
          recoverScan: async () => undefined,
        }),
      ),
    ).resolves.toMatchObject({ completed: 1 });
  });

  test("defers expired lease takeover during checkout removal and receipt writes", async () => {
    const { paths } = await repositoryFixture("busy");
    const settings = options(paths, client(completeRun));
    const owner = join(paths.output, ".lock", "owner.json");
    const checked: string[] = [];
    let contending = false;
    const contend = async (operation: string) => {
      if (contending) return;
      contending = true;
      const current = await readFile(owner, "utf8");
      // Present a stale lease from another process while this write is pending.
      await writeFile(
        owner,
        JSON.stringify({ ...JSON.parse(current), hostname: "expired" }),
      );
      await utimes(owner, 1, 1);
      try {
        await expect(runMultiscan(settings)).rejects.toThrow(alreadyRunning);
        checked.push(operation);
      } finally {
        contending = false;
        await writeFile(owner, current);
      }
    };
    const remove = filesystem.rm;
    using _remove = spyOn(filesystem, "rm").mockImplementation(
      async (...args) => {
        if (args[0] === join(paths.output, "checkouts", "busy"))
          await contend("remove");
        return remove(...args);
      },
    );
    const open = filesystem.open;
    using _open = spyOn(filesystem, "open").mockImplementation(
      async (...args) => {
        const file = await open(...args);
        if (args[0] === join(paths.output, "results.jsonl")) {
          const write = file.writeFile.bind(file);
          file.writeFile = async (...args) => {
            await contend("write");
            return write(...args);
          };
        }
        return file;
      },
    );
    expect(await runMultiscan(settings)).toMatchObject({ completed: 1 });
    expect(checked).toEqual(["remove", "write"]);
  });

  test.each(["before", "during"])(
    "does not reserve another attempt when the lock is lost %s recovery",
    async (when) => {
      const { paths } = await repositoryFixture("abandoned");
      await saveInterruptedAttempt(paths);
      const artifacts = join(paths.output, "artifacts", "abandoned");
      await mkdir(join(artifacts, "attempt-1"), {
        recursive: true,
        mode: 0o700,
      });
      const lock = join(paths.output, ".lock");
      const loseLock = () => renameSync(lock, lock + ".stale");
      const recoverScan = mock(async () => {
        if (when === "during") loseLock();
        return undefined;
      });
      const settings = options(paths, client(completeRun), {
        recoverScan,
        onProgress: ({ status, attempt }) => {
          if (when === "before" && status === "started" && attempt === 1)
            loseLock();
        },
      });
      await expect(runMultiscan(settings)).rejects.toThrow(
        "no longer holds the output lock",
      );
      expect(recoverScan).toHaveBeenCalledTimes(when === "during" ? 1 : 0);
      expect(await readdir(artifacts)).toEqual(["attempt-1"]);
    },
  );

  const oldOwner = {
    pid: process.pid,
    hostname: hostname(),
    processStartedAt: performance.timeOrigin,
    ownerId: "previous",
  };
  test.each([
    ["incomplete", undefined],
    ["null", null],
    ["invalid legacy PID", { pid: Number.MAX_SAFE_INTEGER }],
    ["legacy live PID", { pid: process.pid }],
    [
      "reused PID",
      { ...oldOwner, processStartedAt: performance.timeOrigin - 60_000 },
    ],
    ["same PID on another host", { ...oldOwner, hostname: "other-host" }],
    ["PID missing locally", { ...oldOwner, pid: deadPid }],
  ] as const)(
    "keeps the %s lock until its timestamp expires",
    async (_kind, owner) => {
      const { paths } = await repositoryFixture("lease");
      const lock = join(paths.output, ".lock");
      await mkdir(lock, { recursive: true, mode: 0o700 });
      const path = owner === undefined ? lock : join(lock, "owner.json");
      if (owner !== undefined) await writeFile(path, JSON.stringify(owner));
      const configured = options(paths, client(completeRun));
      await expect(runMultiscan(configured)).rejects.toThrow(alreadyRunning);
      if (owner !== undefined)
        expect(await readFile(path, "utf8")).toBe(JSON.stringify(owner));
      await expire(path);
      expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
      expect(
        (await readdir(paths.output)).filter((name) =>
          name.startsWith(".lock"),
        ),
      ).toEqual([]);
    },
  );

  test("reclaims an interrupted lock recovery after expiry", async () => {
    const { paths } = await repositoryFixture("interrupted");
    const lock = join(paths.output, ".lock");
    await mkdir(lock, { recursive: true, mode: 0o700 });
    await writeFile(join(lock, "owner.json"), JSON.stringify({ pid: deadPid }));
    const claim = join(lock, ".recovering");
    await writeFile(claim, "");
    const configured = options(paths, client(completeRun));
    await expect(runMultiscan(configured)).rejects.toThrow(alreadyRunning);
    await expire(claim);
    expect(await runMultiscan(configured)).toMatchObject({ completed: 1 });
    await expect(lstat(lock)).rejects.toMatchObject({ code: "ENOENT" });
  });

  test("allows only one supervisor to recover an abandoned lock", async () => {
    const { paths } = await repositoryFixture("recovery-race", "race");
    const lock = join(paths.output, ".lock");
    await mkdir(lock, { recursive: true, mode: 0o700 });
    await writeFile(join(lock, "owner.json"), JSON.stringify({ pid: deadPid }));
    // Keep the winning supervisor active until the competitor settles.
    const finish = Promise.withResolvers<void>();
    let started = 0;
    const run = mock<SecurityClient["run"]>(async (checkout, scan) => {
      if (++started === 2) finish.resolve();
      await finish.promise;
      return completeRun(checkout, scan);
    });
    const compete = () =>
      runMultiscan(options(paths, client(run))).finally(() => finish.resolve());
    const outcomes = await Promise.allSettled([compete(), compete()]);
    expect(outcomes.map((o) => o.status).sort()).toEqual([
      "fulfilled",
      "rejected",
    ]);
    expect(run).toHaveBeenCalledTimes(1);
  });

  test("failed owner publication removes only the directory it created", async () => {
    const { paths } = await repositoryFixture("race");
    const lock = join(paths.output, ".lock");
    const ownerPath = join(lock, "owner.json");
    const configured = options(paths, client(completeRun));
    const write = filesystem.writeFile;
    let replace = false;
    let replaced = false;
    using _inspect = collidingInodes([lock], () => replaced);
    using _write = spyOn(filesystem, "writeFile").mockImplementation(
      async (path, data, settings) => {
        if (path !== ownerPath) return write(path, data, settings);
        if (replace) {
          await rename(lock, join(paths.output, ".lock-stale"));
          await mkdir(lock);
          replaced = true;
        }
        throw new Error("Owner publication failed");
      },
    );
    await expect(runMultiscan(configured)).rejects.toThrow(
      "Owner publication failed",
    );
    await expect(lstat(lock)).rejects.toMatchObject({ code: "ENOENT" });
    replace = true;
    await expect(runMultiscan(configured)).rejects.toThrow(
      "Owner publication failed",
    );
    expect(await readdir(lock)).toEqual([]);
  });

  test.skipIf(process.platform !== "win32")(
    "resumes campaigns across Windows repository path aliases",
    async () => {
      const paths = await fixture();
      const source = await repository(paths.root, "resume-alias");
      const inventory = (repositoryPath: string) =>
        `id,repository,revision\nresume,${repositoryPath},${source.revision}\n`;
      const security = client(mock(completeRun));

      await writeFile(paths.input, inventory(source.path));
      await runMultiscan(options(paths, security));
      await writeFile(paths.input, inventory(source.path.toUpperCase()));

      expect(await runMultiscan(options(paths, security))).toMatchObject({
        completed: 1,
        skipped: 1,
      });
      expect(security.run.mock.calls.length).toBe(1);
    },
  );

  testPosix(
    "bootstrap launchers and inventory helpers use the campaign's selected tool path",
    async () => {
      const { paths, source } = await repositoryFixture("source");
      const install = join(paths.root, "tool:installation");
      const tools = join(paths.root, "tools");
      await mkdir(install);
      await symlink(install, tools, "dir");
      await symlink(nodeCommand().command, join(tools, "node"));
      const launcher = join(tools, "codex");
      await executable(launcher, "#!/usr/bin/env node\nprocess.exit(0);\n");
      const aliases = [];
      for (const name of ["node", "rg"]) {
        const alias = join(paths.root, `${name}-aliases`);
        await mkdir(alias);
        await executable(join(source.path, name), "#!/bin/sh\nexit 73\n");
        await symlink(join(source.path, name), join(alias, name));
        aliases.push(alias);
      }
      const selected = join(paths.root, "operator-rg-ran");
      await executable(
        join(tools, "rg"),
        "#!/bin/sh\n: > \"$RG_MARKER\"\nprintf './src/app.ts\\0'\n",
      );
      const environment = {
        RG_MARKER: selected,
        PATH: [source.path, ...aliases, tools].join(delimiter),
      };
      const inventory = join(paths.root, "inventory.txt");
      const summary = await runMultiscan(
        options(
          paths,
          client(async (checkout, settings) => {
            await probeCodexSandbox({ command: launcher }, environment);
            const result = await runCodexCommand(
              { command: join(tools, "node") },
              [
                join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
                "generate-in-scope-files",
                "--repo",
                checkout,
                "--scope",
                ".",
                "--out",
                inventory,
              ],
              environment,
            );
            expect(result.success, result.stderr).toBe(true);
            return completeRun(checkout, settings);
          }),
          { maxAttempts: 1 },
        ),
      );
      expect((await results(summary.resultsPath))[0]).toMatchObject({
        status: "completed",
      });
      await access(selected);
      expect(await readFile(inventory, "utf8")).toBe("./src/app.ts\n");
    },
  );

  test("ignores repository-local Git shims while preserving credential configuration", async () => {
    if (
      runTestInSubprocess(
        import.meta.path,
        "ignores repository-local Git shims while preserving credential configuration",
      )
    )
      return;
    const paths = await fixture();
    const first = await repository(paths.root, "first");
    const second = await repository(paths.root, "second");
    await writeFile(
      paths.input,
      `id,repository,revision\nfirst,${first.path},${first.revision}\nsecond,${join(second.path, ".git")},${second.revision}\n`,
    );
    const shimDirectories = [first.path, second.path].map((root) =>
      join(root, "node_modules", ".bin"),
    );
    const shimMarker = join(paths.root, "shim-ran");
    const interpreterMarker = join(paths.root, "source-interpreter-ran");
    const gitMarker = join(paths.root, "operator-git-ran");
    for (const directory of shimDirectories) {
      await mkdir(directory, { recursive: true });
      await executable(
        join(directory, process.platform === "win32" ? "git.exe" : "git"),
        '#!/bin/sh\n: > "$SHIM_MARKER"\nexit 1\n',
      );
    }
    if (process.platform !== "win32") {
      const operatorBin = join(paths.root, "operator-bin");
      await mkdir(operatorBin);
      await executable(
        join(second.path, "sh"),
        '#!/bin/sh\n: > "$SHIM_MARKER"\nexec /bin/sh "$@"\n',
      );
      await symlink(join(second.path, "sh"), join(operatorBin, "sh"));
      const wrapperBin = join(paths.root, "wrapper-bin");
      await mkdir(wrapperBin);
      const sourceInterpreter = join(second.path, "interpreter");
      await symlink("/bin/sh", sourceInterpreter);
      const interpreterAlias = join(operatorBin, "interpreter");
      await symlink(sourceInterpreter, interpreterAlias);
      process.env["HOST_GIT"] = Bun.which("git")!;
      await executable(
        join(wrapperBin, "git"),
        "#!" +
          interpreterAlias +
          '\n: > "$INTERPRETER_MARKER"\nexec "$HOST_GIT" "$@"\n',
      );
      await executable(
        join(operatorBin, "git"),
        '#!/usr/bin/env sh\n: > "$GIT_MARKER"\nexec "$HOST_GIT" "$@"\n',
      );
      shimDirectories.push(wrapperBin, operatorBin);
    }
    const previousDirectory = process.cwd();
    try {
      process.chdir(first.path);
      process.env["SHIM_MARKER"] = shimMarker;
      process.env["INTERPRETER_MARKER"] = interpreterMarker;
      process.env["GIT_MARKER"] = gitMarker;
      process.env["PATH"] = [...shimDirectories, process.env["PATH"]].join(
        delimiter,
      );
      process.env["GIT_CONFIG_COUNT"] = "1";
      process.env["GIT_CONFIG_KEY_0"] = "multiscan.credential";
      process.env["GIT_CONFIG_VALUE_0"] = "SYNTHETIC_GIT_CREDENTIAL";

      const summary = await runMultiscan(
        options(
          paths,
          client(async (checkout, scanOptions = {}) => {
            const credential = await gitOutput(checkout, [
              "config",
              "--get",
              "multiscan.credential",
            ]);
            expect(credential).toBe("SYNTHETIC_GIT_CREDENTIAL");
            return await completedScan(scanOptions.outputDir!);
          }),
        ),
      );

      await expect(access(shimMarker)).rejects.toThrow();
      if (process.platform !== "win32") {
        await expect(access(interpreterMarker)).rejects.toThrow();
        await access(gitMarker);
      }
      expect(summary).toMatchObject({ completed: 2, failed: 0 });
    } finally {
      process.chdir(previousDirectory);
    }
  });

  test("fetch excludes mixed-case repository variables and scopes credentials to the selected host", async () => {
    if (
      runTestInSubprocess(
        import.meta.path,
        "fetch excludes mixed-case repository variables and scopes credentials to the selected host",
      )
    )
      return;
    const { paths } = await repositoryFixture("isolated");
    const trace = join(paths.root, "git-events.jsonl");

    const repositoryVariables = [
      "GIT_DIR",
      "GIT_COMMON_DIR",
      "gIt_Replace_Ref_Base",
      "Git_Dir",
      "gIt_Work_Tree",
      "Git_Index_File",
      "gIt_Object_Directory",
      "Git_Alternate_Object_Directories",
    ];
    for (const name of repositoryVariables) {
      process.env[name] = join(paths.root, "missing-" + name);
    }
    process.env["GIT_TRACE2_EVENT"] = trace;
    process.env["GIT_TRACE2_ENV_VARS"] = repositoryVariables.join(",");
    process.env["GIT_TRACE2_CONFIG_PARAMS"] = "credential.*";
    const inherited = repositoryVariables.map((name) => process.env[name]);
    const configured = options(paths, client(completeRun), {
      githubHost: "github.acme.example",
    });

    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      failed: 0,
    });
    expect(await runMultiscan(configured)).toMatchObject({ skipped: 1 });
    expect(repositoryVariables.map((name) => process.env[name])).toEqual(
      inherited,
    );

    const traceEvents = await readJsonLines(trace);
    const params = traceEvents.filter(({ event }) => event === "def_param");
    expect(params.filter(({ value }) => inherited.includes(value))).toEqual([]);
    const fetch = traceEvents.find(
      ({ event, name }) => event === "cmd_name" && name === "fetch",
    );
    const credentials = params.filter(
      ({ sid, param, scope }) =>
        sid === fetch.sid &&
        param.startsWith("credential.") &&
        (!scope || scope === "command"),
    );
    const param = "credential.https://github.acme.example.helper";
    expect(credentials).toMatchObject([
      { param, value: "" },
      { param, value: "!gh auth git-credential" },
    ]);
  });

  test("rejects output-directory links before writing through them", async () => {
    for (const directory of ["", "checkouts", "artifacts"]) {
      const { paths } = await repositoryFixture("victim");
      const external = join(paths.root, "external");
      await mkdir(external);
      if (directory) await mkdir(paths.output, { mode: 0o700 });
      await linkDirectory(external, join(paths.output, directory));
      const scans = mock(completeRun);
      await expect(runMultiscan(options(paths, client(scans)))).rejects.toThrow(
        "symbolic links",
      );
      expect(scans.mock.calls.length).toBe(0);
      expect(await readdir(external)).toEqual([]);
    }
  });

  test("rejects a campaign link created concurrently with output preparation", async () => {
    const { paths } = await repositoryFixture("concurrent-output");
    const external = join(paths.root, "external");
    await mkdir(external, { mode: 0o700 });
    const originalLstat = filesystem.lstat;
    using _inspect = spyOn(filesystem, "lstat").mockImplementation((async (
      ...args: Parameters<typeof originalLstat>
    ) => {
      try {
        return await originalLstat(...args);
      } catch (error) {
        if (
          args[0] === paths.output &&
          (error as NodeJS.ErrnoException).code === "ENOENT"
        ) {
          await linkDirectory(external, paths.output);
        }
        throw error;
      }
    }) as typeof originalLstat);
    await expect(
      runMultiscan(options(paths, client(completeRun))),
    ).rejects.toThrow("symbolic links");
    expect(await readdir(external)).toEqual([]);
  });

  test("rejects linked task artifacts for new scans and completed receipts", async () => {
    const { paths } = await repositoryFixture("victim");
    const scans = mock(completeRun);
    const configured = options(paths, client(scans), { maxAttempts: 1 });
    const { resultsPath } = await runMultiscan(configured);
    const artifacts = join(paths.output, "artifacts", "victim");
    const external = join(paths.root, "external");
    await rename(artifacts, external);
    await linkDirectory(external, artifacts);
    await expect(runMultiscan(configured)).rejects.toThrow("symbolic links");
    await rm(resultsPath);
    await rename(join(external, "attempt-1"), join(external, "retained"));
    expect(await runMultiscan(configured)).toMatchObject({ failed: 1 });
    expect(await results(resultsPath)).toMatchObject([
      { error: expect.stringContaining("symbolic links") },
    ]);
    expect(scans).toHaveBeenCalledTimes(1);
    expect(await readdir(external)).toEqual(["retained"]);
    await access(join(external, "retained", "report.md"));
  });

  test("rejects an output directory replaced during preparation when numeric identities collide", async () => {
    const { paths } = await repositoryFixture("race");
    await mkdir(paths.output, { mode: 0o700 });
    let inspections = 0;
    using _inspect = collidingInodes(
      [paths.output, await realpath(paths.output)],
      () => inspections++ > 0,
    );
    await expect(
      runMultiscan(options(paths, client(completeRun))),
    ).rejects.toThrow("changed during preparation");
    expect(await readdir(paths.output)).toEqual([]);
  });

  testPosix(
    "rejects other-user-writable campaigns while preserving readable existing campaigns",
    async () => {
      const { paths } = await repositoryFixture("sample");
      await mkdir(paths.output, { mode: 0o755 });
      const security = client(mock(completeRun));

      for (const mode of [0o720, 0o702]) {
        await chmod(paths.output, mode);
        await expect(runMultiscan(options(paths, security))).rejects.toThrow(
          "must not be group- or world-writable",
        );
        expect(security.run.mock.calls.length).toBe(0);
      }

      await chmod(paths.output, 0o755);
      expect(await runMultiscan(options(paths, security))).toMatchObject({
        total: 1,
        completed: 1,
        failed: 0,
      });
      const directory = join(paths.output, ".supervisor");
      const guard = join(directory, "lock.sqlite3");
      expect((await lstat(directory)).mode & 0o077).toBe(0);
      expect((await lstat(guard)).isFile()).toBe(true);

      await rm(guard);
      await chmod(directory, 0o755);
      await expect(runMultiscan(options(paths, security))).rejects.toThrow(
        "must not be accessible to other users",
      );
      expect(await readdir(directory)).toEqual([]);
      expect(security.run.mock.calls.length).toBe(1);
    },
  );

  testPosix("rejects campaigns beneath an unsafe shared parent", async () => {
    const { paths } = await repositoryFixture("sample");
    const parent = join(paths.root, "shared");
    await mkdir(parent, { mode: 0o777 });
    await chmod(parent, 0o777);
    const scans = mock(completeRun);

    await expect(
      runMultiscan(
        options(paths, client(scans), { outputDir: join(parent, "results") }),
      ),
    ).rejects.toThrow(
      "must not be group- or world-writable without the sticky bit",
    );
    expect(scans.mock.calls.length).toBe(0);
  });

  test("resumes receipts with trusted parent aliases and stays on validated paths when an alias moves", async () => {
    const { paths } = await repositoryFixture("sample");
    const parent = join(paths.root, "campaigns");
    const alias = join(paths.root, "alias");
    const redirected = join(paths.root, "redirected");
    await mkdir(parent);
    await mkdir(join(redirected, "results"), { recursive: true, mode: 0o700 });
    await linkDirectory(parent, alias);
    const output = join(alias, "results");
    const run = mock<SecurityClient["run"]>(async (checkout, scan) => {
      await rm(alias);
      await linkDirectory(redirected, alias);
      return completeRun(checkout, scan);
    });
    const configured = options(paths, client(run), { outputDir: output });
    const summary = await runMultiscan(configured);
    expect(summary.resultsPath).toBe(join(parent, "results", "results.jsonl"));
    const [receipt] = await results(summary.resultsPath);
    const suffix = join("artifacts", "sample", "attempt-1");
    expect(receipt).toMatchObject({
      status: "completed",
      outputDir: join(parent, "results", suffix),
    });
    expect(await readdir(join(redirected, "results"))).toEqual([]);
    await rm(alias);
    await linkDirectory(parent, alias);
    await writeFile(
      summary.resultsPath,
      JSON.stringify({ ...receipt, outputDir: join(output, suffix) }) + "\n",
    );
    expect(await runMultiscan(configured)).toMatchObject({
      completed: 1,
      skipped: 1,
      resultsPath: join(output, "results.jsonl"),
    });
    expect(run).toHaveBeenCalledTimes(1);
  });
});

test("uses the pinned object format over conflicting Git defaults, including older SHA-1 clients", async () => {
  if (
    runTestInSubprocess(
      import.meta.path,
      "uses the pinned object format over conflicting Git defaults, including older SHA-1 clients",
    )
  )
    return;
  for (const [format, fallback] of [
    ["sha256", "sha1"],
    ["sha1", "sha256"],
  ] as const) {
    const paths = await fixture();
    const source = await repository(paths.root, "source", format);
    await writeFile(
      paths.input,
      "id,repository,revision\njob," +
        source.path +
        "," +
        source.revision +
        "\n",
    );
    if (process.platform !== "win32" && format === "sha1") {
      const bin = await temporaryDirectory();
      process.env["HOST_GIT"] = Bun.which("git")!;
      await executable(
        join(bin, "git"),
        [
          "#!/bin/sh",
          "for argument do",
          '  case "$argument" in --object-format=*) exit 129 ;; esac',
          "done",
          'exec "$HOST_GIT" "$@"',
        ].join("\n"),
      );
      process.env["PATH"] = bin + ":" + process.env["PATH"];
    }
    process.env["GIT_DEFAULT_HASH"] = fallback;
    const run: SecurityClient["run"] = (checkout, scan) => {
      expect(process.env["GIT_DEFAULT_HASH"]).toBe(fallback);
      expect(git(checkout, "rev-parse", "--show-object-format")).toBe(format);
      expect(git(checkout, "rev-parse", "HEAD")).toBe(source.revision);
      return completeRun(checkout, scan);
    };
    const summary = await runMultiscan(options(paths, client(run)));
    expect(await results(summary.resultsPath)).toMatchObject([
      { status: "completed" },
    ]);
    expect(process.env["GIT_DEFAULT_HASH"]).toBe(fallback);
  }
});
